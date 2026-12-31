// =============================================================================
// 파일명: bench_search.cpp
// 경로: benchmarks/bench_search.cpp
// 목적: 전체 정렬과 검색 순서가 일치하는지 확인하고 순차 검색과 병렬 검색의 처리량을 비교함
// 작성자: AI전략팀
// 작성일: 2026-10-02
// 수정일: 2026-12-20
// =============================================================================

#include "cve/index_flat.hpp"

#include <algorithm>
#include <charconv>
#include <chrono>
#include <cmath>
#include <iomanip>
#include <iostream>
#include <limits>
#include <numeric>
#include <random>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

namespace {

using Clock = std::chrono::steady_clock;
using ReferenceResult = std::pair<double, cve::VectorId>; // 점수가 낮은 순서로 정렬하고 동점이면 ID가 작은 항목을 먼저 선택함

constexpr double score_tolerance = 1e-5;

std::size_t parse_size(const char* value, std::size_t fallback) {
    if (!value) return fallback;
    const std::string_view input(value);
    std::size_t parsed = 0;
    const auto end = input.data() + input.size();
    const auto [ptr, error] = std::from_chars(input.data(), end, parsed);
    if (error != std::errc{} || ptr != end || parsed == 0) {
        throw std::invalid_argument("benchmark arguments must be positive integers");
    }
    return parsed;
}

double elapsed_ms(Clock::time_point start) {
    return std::chrono::duration<double, std::milli>(Clock::now() - start).count();
}

struct TimingStats {
    double p50_ms;
    double p95_ms;
    double median_qps;
};

TimingStats summarize(std::vector<double>& samples, std::size_t queries_per_sample) {
    std::sort(samples.begin(), samples.end());
    const double lower_middle = samples[(samples.size() - 1) / 2];
    const double upper_middle = samples[samples.size() / 2];
    const auto p95_rank = static_cast<std::size_t>(std::ceil(0.95 * samples.size()));
    const double queries_per_second = 1000.0 * static_cast<double>(queries_per_sample);
    return {std::midpoint(lower_middle, upper_middle), samples[p95_rank - 1],
            std::midpoint(queries_per_second / upper_middle, queries_per_second / lower_middle)};
}

double squared_l2(const float* query, const float* vector, std::size_t dimension) {
    double score = 0.0;
    for (std::size_t i = 0; i < dimension; ++i) {
        const double diff = static_cast<double>(query[i]) - vector[i];
        score += diff * diff;
    }
    return score;
}

double cosine_distance(const float* query, const float* vector, std::size_t dimension) {
    double dot = 0.0, norm_q = 0.0, norm_v = 0.0;
    for (std::size_t i = 0; i < dimension; ++i) {
        const double x = query[i], y = vector[i];
        dot += x * y;
        norm_q += x * x;
        norm_v += y * y;
    }
    if (norm_q == 0.0 || norm_v == 0.0) return 1.0;
    return 1.0 - std::clamp(dot / (std::sqrt(norm_q) * std::sqrt(norm_v)), -1.0, 1.0);
}

bool check_results(const std::vector<ReferenceResult>& reference,
                   const std::vector<cve::SearchResult>& serial,
                   const std::vector<cve::SearchResult>& batch,
                   std::size_t repeat, std::size_t query, double& max_score_error) {
    if (serial.size() != reference.size() || batch.size() != reference.size()) {
        std::cerr << "result count mismatch at repeat=" << repeat << " query=" << query
                  << " reference=" << reference.size() << " serial=" << serial.size()
                  << " batch=" << batch.size() << '\n';
        return false;
    }

    for (std::size_t rank = 0; rank < reference.size(); ++rank) {
        const auto [score, id] = reference[rank];
        const auto& single = serial[rank];
        const auto& batched = batch[rank];
        const double tolerance = score_tolerance * std::max(1.0, score);
        const double score_error = std::abs(single.score - score);
        // 순차 검색과 병렬 검색은 같은 함수로 거리를 계산하므로 점수도 일치해야 함
        if (single.id != id || batched.id != id || single.score != batched.score ||
            !(score_error <= tolerance)) {
            std::cerr << std::setprecision(std::numeric_limits<double>::max_digits10)
                      << "result mismatch at repeat=" << repeat << " query=" << query
                      << " rank=" << rank + 1 << " reference_id=" << id
                      << " reference_score=" << score << " serial_id=" << single.id
                      << " serial_score=" << single.score << " batch_id=" << batched.id
                      << " batch_score=" << batched.score << " score_tolerance=" << tolerance << '\n';
            return false;
        }
        max_score_error = std::max(max_score_error, score_error);
    }
    return true;
}

} // 내부 함수 영역 끝

int main(int argc, char** argv) {
    try {
        const std::string_view metric = argc > 7 ? argv[7] : "l2";
        if (argc > 8 || (metric != "l2" && metric != "cosine")) {
            throw std::invalid_argument("usage: cve_search_benchmark [rows [dimension [queries "
                                        "[top_k [workers [repeats [l2|cosine]]]]]]]");
        }
        const std::size_t rows = parse_size(argc > 1 ? argv[1] : nullptr, 2048);
        const std::size_t dimension = parse_size(argc > 2 ? argv[2] : nullptr, 128);
        const std::size_t query_count = parse_size(argc > 3 ? argv[3] : nullptr, 64);
        const std::size_t top_k = parse_size(argc > 4 ? argv[4] : nullptr, 10);
        const std::size_t workers = parse_size(argc > 5 ? argv[5] : nullptr, 0);
        const std::size_t repeats = parse_size(argc > 6 ? argv[6] : nullptr, 1);
        constexpr auto max_size = std::numeric_limits<std::size_t>::max();
        if (rows > max_size / dimension || query_count > max_size / dimension) {
            throw std::length_error("benchmark dimensions overflow size_t");
        }
        if (query_count > max_size / repeats) {
            throw std::length_error("benchmark timing sample count overflows size_t");
        }

        std::mt19937 rng(20261002);
        std::uniform_real_distribution<float> distribution(-1.0f, 1.0f);
        std::vector<float> vectors(rows * dimension);
        std::vector<float> queries(query_count * dimension);
        for (float& value : vectors) value = distribution(rng);
        for (float& value : queries) value = distribution(rng);

        const auto distance = metric == "cosine" ? cosine_distance : squared_l2;
        cve::IndexFlat index(dimension, metric == "cosine" ? cve::MetricType::Cosine : cve::MetricType::L2);
        index.add_batch(vectors.data(), rows);

        const std::size_t k = std::min(top_k, rows);
        std::vector<std::vector<ReferenceResult>> reference(query_count);
        {
            std::vector<ReferenceResult> candidates(rows);
            for (std::size_t q = 0; q < query_count; ++q) {
                const float* query = queries.data() + q * dimension;
                for (std::size_t row = 0; row < rows; ++row) {
                    candidates[row] = {distance(query, vectors.data() + row * dimension, dimension),
                                       static_cast<cve::VectorId>(row)};
                }
                // 코사인 동점은 외부에 반환하는 float 거리로 판정하고 오차 비교에는 원래 double을 남김
                const auto compare = [&](const ReferenceResult& a, const ReferenceResult& b) {
                    if (metric != "cosine") return a < b;
                    return std::pair{static_cast<float>(a.first), a.second} <
                           std::pair{static_cast<float>(b.first), b.second};
                };
                std::partial_sort(candidates.begin(), candidates.begin() + k, candidates.end(), compare);
                reference[q].assign(candidates.begin(), candidates.begin() + k);
            }
        }

        // 처음 실행할 때 드는 준비 시간이 측정에 섞이지 않도록 두 방식을 미리 실행함
        for (std::size_t q = 0; q < query_count; ++q) {
            (void)index.search(queries.data() + q * dimension, top_k);
        }
        (void)index.search_batch(queries.data(), query_count, top_k, {}, workers);

        std::vector<double> per_query_ms;
        std::vector<double> serial_ms;
        std::vector<double> batch_ms;
        per_query_ms.reserve(query_count * repeats);
        serial_ms.reserve(repeats);
        batch_ms.reserve(repeats);
        double max_score_error = 0.0;
        for (std::size_t repeat = 0; repeat < repeats; ++repeat) {
            std::vector<std::vector<cve::SearchResult>> serial_results(query_count);
            const auto serial_start = Clock::now();
            for (std::size_t q = 0; q < query_count; ++q) {
                const auto start = Clock::now();
                serial_results[q] = index.search(queries.data() + q * dimension, top_k);
                per_query_ms.push_back(elapsed_ms(start));
            }
            serial_ms.push_back(elapsed_ms(serial_start));

            const auto batch_start = Clock::now();
            const auto batch_results = index.search_batch(queries.data(), query_count, top_k, {}, workers);
            batch_ms.push_back(elapsed_ms(batch_start));

            if (batch_results.size() != query_count) {
                std::cerr << "batch query count mismatch at repeat=" << repeat + 1
                          << " expected=" << query_count << " actual=" << batch_results.size() << '\n';
                return 1;
            }
            for (std::size_t q = 0; q < query_count; ++q) {
                if (!check_results(reference[q], serial_results[q], batch_results[q],
                                   repeat + 1, q, max_score_error)) {
                    return 1;
                }
            }
        }

        const auto single = summarize(per_query_ms, 1);
        const auto serial = summarize(serial_ms, query_count);
        const auto batch = summarize(batch_ms, query_count);
        std::cout << "IndexFlat exact-search benchmark\n"
                  << "metric=" << metric << '\n'
                  << "vectors=" << rows << " dimension=" << dimension
                  << " queries=" << query_count << " top_k=" << top_k << " repeats=" << repeats << '\n'
                  << "vector_payload_mib=" << std::fixed << std::setprecision(2)
                  << (static_cast<double>(vectors.size() * sizeof(float)) / (1024.0 * 1024.0)) << '\n'
                  << "reference_topk_match=" << query_count << '/' << query_count << '\n'
                  << "batch_reference_topk_match=" << query_count << '/' << query_count << '\n'
                  << "batch_serial_consistency=" << query_count << '/' << query_count << '\n'
                  << "reference_max_abs_score_error=" << std::scientific << std::setprecision(6)
                  << max_score_error << '\n'
                  << std::fixed << "serial_p50_ms=" << serial.p50_ms
                  << " serial_p95_ms=" << serial.p95_ms << " serial_median_qps=" << serial.median_qps << '\n'
                  << "single_query_p50_ms=" << single.p50_ms << " single_query_p95_ms=" << single.p95_ms << '\n'
                  << "batch_p50_ms=" << batch.p50_ms << " batch_p95_ms=" << batch.p95_ms
                  << " batch_median_qps=" << batch.median_qps
                  << " workers=" << (workers == 0 ? "auto" : std::to_string(workers)) << '\n';
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "benchmark error: " << error.what() << '\n';
        return 2;
    }
}
