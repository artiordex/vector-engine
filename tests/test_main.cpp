#include <iostream>
#include <vector>
#include <cmath>
#include <cassert>
#include <string>
#include "cve/distance.hpp"
#include "cve/vector_store.hpp"
#include "cve/index_flat.hpp"

// 경량 테스트 헬퍼
static int g_test_count = 0;
static int g_pass_count = 0;

#define EXPECT_TRUE(cond) do { \
    g_test_count++; \
    if (cond) { \
        g_pass_count++; \
    } else { \
        std::cerr << "  [FAIL] " << #cond << " (Line: " << __LINE__ << ")\n"; \
    } \
} while(0)

#define EXPECT_NEAR(a, b, eps) do { \
    g_test_count++; \
    if (std::abs((a) - (b)) <= (eps)) { \
        g_pass_count++; \
    } else { \
        std::cerr << "  [FAIL] " << #a << " (" << (a) << ") != " \
                  << #b << " (" << (b) << "), eps=" << (eps) \
                  << " (Line: " << __LINE__ << ")\n"; \
    } \
} while(0)

void test_distance_metrics() {
    std::cout << "[TEST] 거리 계산 지표 검증...\n";

    // 1. L2 거리
    std::vector<float> a = {1.0f, 2.0f, 3.0f, 4.0f, 5.0f, 6.0f, 7.0f, 8.0f, 9.0f};
    std::vector<float> b = {1.0f, 2.0f, 3.0f, 4.0f, 5.0f, 6.0f, 7.0f, 8.0f, 9.0f};
    EXPECT_NEAR(cve::compute_l2_sq_scalar(a.data(), b.data(), a.size()), 0.0f, 1e-5f);

    std::vector<float> c = {0.0f, 0.0f, 0.0f, 0.0f, 0.0f, 0.0f, 0.0f, 0.0f, 0.0f};
    float expected_sq = 1*1 + 2*2 + 3*3 + 4*4 + 5*5 + 6*6 + 7*7 + 8*8 + 9*9;
    EXPECT_NEAR(cve::compute_l2_sq_scalar(a.data(), c.data(), a.size()), expected_sq, 1e-4f);

#if defined(CVE_ENABLE_AVX2)
    // AVX2와 스칼라 결과 일치성
    float l2_scalar = cve::compute_l2_sq_scalar(a.data(), c.data(), a.size());
    float l2_avx2 = cve::compute_l2_sq_avx2(a.data(), c.data(), a.size());
    EXPECT_NEAR(l2_scalar, l2_avx2, 1e-4f);

    float dot_scalar = cve::compute_dot_scalar(a.data(), c.data(), a.size());
    float dot_avx2 = cve::compute_dot_avx2(a.data(), c.data(), a.size());
    EXPECT_NEAR(dot_scalar, dot_avx2, 1e-4f);
#endif

    // 2. 코사인 거리
    // 동일 방향 벡터의 코사인 거리 = 0.0
    EXPECT_NEAR(cve::compute_cosine_scalar(a.data(), a.data(), a.size()), 0.0f, 1e-4f);

    // 반대 방향 벡터의 코사인 거리 = 2.0
    std::vector<float> neg_a = {-1.0f, -2.0f, -3.0f, -4.0f, -5.0f, -6.0f, -7.0f, -8.0f, -9.0f};
    EXPECT_NEAR(cve::compute_cosine_scalar(a.data(), neg_a.data(), a.size()), 2.0f, 1e-4f);
}

void test_vector_store() {
    std::cout << "[TEST] VectorStore 저장 및 조회 무결성 검증...\n";
    constexpr std::size_t dim = 4;
    cve::VectorStore store(dim);

    EXPECT_TRUE(store.empty());
    EXPECT_TRUE(store.size() == 0);
    EXPECT_TRUE(store.dimension() == dim);

    std::vector<float> v0 = {1.0f, 2.0f, 3.0f, 4.0f};
    std::vector<float> v1 = {5.0f, 6.0f, 7.0f, 8.0f};

    cve::VectorId id0 = store.add_vector(v0);
    cve::VectorId id1 = store.add_vector(v1);

    EXPECT_TRUE(id0 == 0);
    EXPECT_TRUE(id1 == 1);
    EXPECT_TRUE(store.size() == 2);

    const float* ptr0 = store.get_vector(0);
    const float* ptr1 = store.get_vector(1);

    EXPECT_TRUE(ptr0 != nullptr);
    EXPECT_TRUE(ptr1 != nullptr);

    // 포인터 메모리 정렬 확인 (32바이트 정렬 여부)
    auto addr0 = reinterpret_cast<std::uintptr_t>(ptr0);
    EXPECT_TRUE(addr0 % 32 == 0);

    for (std::size_t i = 0; i < dim; ++i) {
        EXPECT_NEAR(ptr0[i], v0[i], 1e-6f);
        EXPECT_NEAR(ptr1[i], v1[i], 1e-6f);
    }
}

void test_index_flat() {
    std::cout << "[TEST] IndexFlat Top-K 최근접 탐색 검증...\n";
    constexpr std::size_t dim = 3;
    cve::IndexFlat index(dim, cve::MetricType::L2);

    std::vector<float> v0 = {0.0f, 0.0f, 0.0f};
    std::vector<float> v1 = {1.0f, 0.0f, 0.0f};
    std::vector<float> v2 = {2.0f, 0.0f, 0.0f};
    std::vector<float> v3 = {10.0f, 0.0f, 0.0f};

    index.add(v0);
    index.add(v1);
    index.add(v2);
    index.add(v3);

    EXPECT_TRUE(index.size() == 4);

    // 쿼리: {0.9f, 0.0f, 0.0f} -> 가장 가까운 순: v1 (거리 0.01), v0 (0.81), v2 (1.21)
    std::vector<float> query = {0.9f, 0.0f, 0.0f};
    auto results = index.search(query, 3);

    EXPECT_TRUE(results.size() == 3);
    EXPECT_TRUE(results[0].id == 1); // v1
    EXPECT_TRUE(results[1].id == 0); // v0
    EXPECT_TRUE(results[2].id == 2); // v2

    // 결과 오름차순(점수 증가 순) 검증
    EXPECT_TRUE(results[0].score <= results[1].score);
    EXPECT_TRUE(results[1].score <= results[2].score);
}

int main() {
    std::cout << "========================================\n";
    std::cout << "  cve_tests: 단위 테스트 러너 실행\n";
    std::cout << "========================================\n";

    test_distance_metrics();
    test_vector_store();
    test_index_flat();

    std::cout << "----------------------------------------\n";
    std::cout << "결과: 총 " << g_test_count << "개 중 "
              << g_pass_count << "개 성공\n";

    if (g_pass_count == g_test_count) {
        std::cout << "[ALL PASSED] 모든 단위 테스트를 통과함.\n";
        return 0;
    } else {
        std::cerr << "[FAILED] 일부 테스트가 실패함.\n";
        return 1;
    }
}
