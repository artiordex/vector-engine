#include "cve/distance.hpp"
#include "cve/index_flat.hpp"

#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <iomanip>
#include <limits>
#include <iostream>
#include <random>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

std::size_t parse_size(const char* value, std::size_t fallback) {
    if (!value) return fallback;
    char* end = nullptr;
    const unsigned long long parsed = std::strtoull(value, &end, 10);
    if (!end || *end != '\0' || parsed == 0 || parsed > static_cast<unsigned long long>(std::numeric_limits<std::size_t>::max())) {
        throw std::invalid_argument("benchmark arguments must be positive integers");
    }
    return static_cast<std::size_t>(parsed);
}

double percentile(std::vector<double> samples, double p) {
    if (samples.empty()) return 0.0;
    std::sort(samples.begin(), samples.end());
    const std::size_t index = static_cast<std::size_t>(p * static_cast<double>(samples.size() - 1));
    return samples[index];
}

} // namespace

int main(int argc, char** argv) {
    try {
        const std::size_t rows = parse_size(argc > 1 ? argv[1] : nullptr, 2048);
        const std::size_t dimension = parse_size(argc > 2 ? argv[2] : nullptr, 128);
        const std::size_t query_count = parse_size(argc > 3 ? argv[3] : nullptr, 64);
        const std::size_t top_k = parse_size(argc > 4 ? argv[4] : nullptr, 10);
        const std::size_t workers = argc > 5 ? parse_size(argv[5], 1) : 0;
        if (rows > SIZE_MAX / dimension || query_count > SIZE_MAX / dimension) {
            throw std::length_error("benchmark dimensions overflow size_t");
        }

        std::mt19937 rng(20261002);
        std::uniform_real_distribution<float> distribution(-1.0f, 1.0f);
        std::vector<float> vectors(rows * dimension);
        std::vector<float> queries(query_count * dimension);
        for (float& value : vectors) value = distribution(rng);
        for (float& value : queries) value = distribution(rng);

        cve::IndexFlat index(dimension, cve::MetricType::L2);
        index.add_batch(vectors.data(), rows);

        // Validate Top-K against an independent full-sort exact reference.
        std::size_t exact_matches = 0;
        const std::size_t k = std::min(top_k, rows);
        std::vector<cve::SearchResult> reference(rows);
        for (std::size_t q = 0; q < query_count; ++q) {
            const float* query = queries.data() + q * dimension;
            for (std::size_t row = 0; row < rows; ++row) {
                reference[row] = {static_cast<cve::VectorId>(row),
                    cve::compute_distance(cve::MetricType::L2, query,
                                          vectors.data() + row * dimension, dimension)};
            }
            std::partial_sort(reference.begin(), reference.begin() + k, reference.end());
            const auto actual = index.search(query, top_k);
            bool exact = actual.size() == k;
            for (std::size_t i = 0; exact && i < k; ++i) exact = actual[i].id == reference[i].id;
            if (exact) ++exact_matches;
        }

        std::vector<double> per_query_ms;
        per_query_ms.reserve(query_count);
        std::vector<std::vector<cve::SearchResult>> serial_results(query_count);
        const auto serial_start = std::chrono::steady_clock::now();
        for (std::size_t q = 0; q < query_count; ++q) {
            const auto start = std::chrono::steady_clock::now();
            serial_results[q] = index.search(queries.data() + q * dimension, top_k);
            per_query_ms.push_back(std::chrono::duration<double, std::milli>(
                std::chrono::steady_clock::now() - start).count());
        }
        const double serial_ms = std::chrono::duration<double, std::milli>(
            std::chrono::steady_clock::now() - serial_start).count();

        const auto batch_start = std::chrono::steady_clock::now();
        const auto batch_results = index.search_batch(queries.data(), query_count, top_k, {}, workers);
        const double batch_ms = std::chrono::duration<double, std::milli>(
            std::chrono::steady_clock::now() - batch_start).count();
        std::size_t batch_matches = 0;
        for (std::size_t row = 0; row < query_count; ++row) {
            if (batch_results[row].size() != serial_results[row].size()) continue;
            bool same = true;
            for (std::size_t col = 0; col < batch_results[row].size(); ++col) {
                same = same && batch_results[row][col].id == serial_results[row][col].id;
            }
            if (same) ++batch_matches;
        }

        const double serial_qps = static_cast<double>(query_count) * 1000.0 / serial_ms;
        const double batch_qps = static_cast<double>(query_count) * 1000.0 / batch_ms;
        std::cout << "IndexFlat exact-search benchmark\n"
                  << "vectors=" << rows << " dimension=" << dimension
                  << " queries=" << query_count << " top_k=" << top_k << '\n'
                  << "vector_payload_mib=" << std::fixed << std::setprecision(2)
                  << (static_cast<double>(vectors.size() * sizeof(float)) / (1024.0 * 1024.0)) << '\n'
                  << "reference_topk_match=" << exact_matches << '/' << query_count << '\n'
                  << "batch_serial_consistency=" << batch_matches << '/' << query_count << '\n'
                  << "serial_total_ms=" << serial_ms << " serial_qps=" << serial_qps << '\n'
                  << "single_query_p50_ms=" << percentile(per_query_ms, 0.50)
                  << " single_query_p95_ms=" << percentile(per_query_ms, 0.95) << '\n'
                  << "batch_total_ms=" << batch_ms << " batch_qps=" << batch_qps
                  << " workers=" << (workers == 0 ? "auto" : std::to_string(workers)) << '\n';
        return exact_matches == query_count && batch_matches == query_count ? 0 : 1;
    } catch (const std::exception& error) {
        std::cerr << "benchmark error: " << error.what() << '\n';
        return 2;
    }
}
