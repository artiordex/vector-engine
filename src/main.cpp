// =============================================================================
// 파일명: main.cpp
// 경로: src/main.cpp
// 목적: 예제 벡터에서 가장 가까운 5개를 찾고 평균 검색 시간을 출력함
// 작성자: AI전략팀
// 작성일: 2026-10-01
// 수정일: 2026-12-17
// =============================================================================

#include <iostream>
#include <vector>
#include <random>
#include <chrono>
#include <iomanip>
#include "cve/index_flat.hpp"
#include "cve/distance.hpp"

// 무작위 숫자를 뽑아 벡터의 길이가 1이 되도록 같은 수로 나눔
std::vector<float> generate_random_vector(std::size_t dim, std::mt19937& rng) {
    std::normal_distribution<float> dist(0.0f, 1.0f);
    std::vector<float> vec(dim);
    float norm = 0.0f;
    for (std::size_t i = 0; i < dim; ++i) {
        vec[i] = dist(rng);
        norm += vec[i] * vec[i];
    }
    norm = std::sqrt(norm);
    if (norm > 0.0f) {
        for (std::size_t i = 0; i < dim; ++i) {
            vec[i] /= norm;
        }
    }
    return vec;
}

int main() {
    std::cout << "====================================================\n";
    std::cout << "  vector-engine: 고속 C++20 벡터 검색 엔진 데모\n";
    std::cout << "====================================================\n\n";

    constexpr std::size_t DIMENSION = 768;    // 예제에서 한 벡터에 담는 숫자 개수임 실제 값은 모델마다 다름
    constexpr std::size_t NUM_VECTORS = 10000; // 검색할 벡터 수임
    constexpr std::size_t TOP_K = 5;

    std::cout << "[1] 인덱스 초기화 중...\n";
    std::cout << "    - 벡터 차원: " << DIMENSION << "\n";
    std::cout << "    - 인덱스 대상: " << NUM_VECTORS << " 건\n";
    std::cout << "    - 거리 지표: 코사인 거리 (Cosine Distance)\n";

    cve::IndexFlat index(DIMENSION, cve::MetricType::Cosine);
    index.reserve(NUM_VECTORS);

    std::mt19937 rng(42); // 실행할 때마다 같은 입력을 만들도록 시작값을 고정함

    std::cout << "\n[2] 데이터셋 생성 및 인덱스 적재 중...\n";
    auto t_start_build = std::chrono::high_resolution_clock::now();
    for (std::size_t i = 0; i < NUM_VECTORS; ++i) {
        auto vec = generate_random_vector(DIMENSION, rng);
        index.add(vec);
    }
    auto t_end_build = std::chrono::high_resolution_clock::now();
    auto build_duration = std::chrono::duration_cast<std::chrono::milliseconds>(t_end_build - t_start_build).count();
    std::cout << "    - 적재 완료: " << build_duration << " ms 소요\n";

    std::cout << "\n[3] 쿼리 벡터 탐색 실행 (Top-" << TOP_K << ")...\n";
    auto query_vec = generate_random_vector(DIMENSION, rng);

    // 같은 질의를 100회 검색해 한 번에 걸린 평균 시간을 마이크로초 단위로 구함
    constexpr int NUM_QUERIES = 100;
    auto t_start_search = std::chrono::high_resolution_clock::now();
    std::vector<cve::SearchResult> results;
    for (int q = 0; q < NUM_QUERIES; ++q) {
        results = index.search(query_vec, TOP_K);
    }
    auto t_end_search = std::chrono::high_resolution_clock::now();
    auto total_search_us = std::chrono::duration_cast<std::chrono::microseconds>(t_end_search - t_start_search).count();
    double avg_search_us = static_cast<double>(total_search_us) / NUM_QUERIES;

    std::cout << "\n[4] 검색 결과:\n";
    std::cout << "    --------------------------------------------\n";
    std::cout << "    순위 | 벡터 ID | 코사인 거리 | 유사도 (1-거리)\n";
    std::cout << "    --------------------------------------------\n";
    for (std::size_t rank = 0; rank < results.size(); ++rank) {
        float dist = results[rank].score;
        float sim = 1.0f - dist;
        std::cout << "    " << std::setw(4) << (rank + 1) << " | "
                  << std::setw(7) << results[rank].id << " | "
                  << std::fixed << std::setprecision(5) << dist << "     | "
                  << std::fixed << std::setprecision(5) << sim << "\n";
    }
    std::cout << "    --------------------------------------------\n";

    std::cout << "\n[5] 검색 성능 요약:\n";
    std::cout << "    - 단일 쿼리 평균 지연 시간: " << std::fixed << std::setprecision(2) << avg_search_us << " us ("
              << (avg_search_us / 1000.0) << " ms)\n";
    std::cout << "    - 초당 쿼리 처리량 (QPS): " << static_cast<int>(1000000.0 / avg_search_us) << " req/sec\n\n";

    return 0;
}
