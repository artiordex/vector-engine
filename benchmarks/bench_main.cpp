#include <iostream>
#include <vector>
#include <random>
#include <chrono>
#include <iomanip>
#include "cve/distance.hpp"

int main() {
    std::cout << "====================================================\n";
    std::cout << "  cve_benchmarks: 스칼라 vs AVX2 SIMD 성능 비교\n";
    std::cout << "====================================================\n\n";

    constexpr std::size_t DIM = 768; // 현대 임베딩 차원
    constexpr std::size_t ITERS = 200000; // 20만 회 연산

    std::cout << "설정: 벡터 차원 " << DIM << ", 반복 횟수 " << ITERS << " 회\n\n";

    std::mt19937 rng(1337);
    std::uniform_real_distribution<float> dist(-1.0f, 1.0f);

    std::vector<float> a(DIM);
    std::vector<float> b(DIM);
    for (std::size_t i = 0; i < DIM; ++i) {
        a[i] = dist(rng);
        b[i] = dist(rng);
    }

    // 1. L2 거리 스칼라 vs AVX2
    std::cout << "[1] L2 (유클리디안 거리 제곱) 벤치마크\n";

    volatile float dummy_sink = 0.0f;

    auto t0 = std::chrono::high_resolution_clock::now();
    for (std::size_t i = 0; i < ITERS; ++i) {
        dummy_sink += cve::compute_l2_sq_scalar(a.data(), b.data(), DIM);
    }
    auto t1 = std::chrono::high_resolution_clock::now();
    double ms_l2_scalar = std::chrono::duration<double, std::milli>(t1 - t0).count();

#if defined(CVE_ENABLE_AVX2)
    auto t2 = std::chrono::high_resolution_clock::now();
    for (std::size_t i = 0; i < ITERS; ++i) {
        dummy_sink += cve::compute_l2_sq_avx2(a.data(), b.data(), DIM);
    }
    auto t3 = std::chrono::high_resolution_clock::now();
    double ms_l2_avx2 = std::chrono::duration<double, std::milli>(t3 - t2).count();

    std::cout << "    - 스칼라 (Scalar) : " << std::fixed << std::setprecision(2) << ms_l2_scalar << " ms\n";
    std::cout << "    - AVX2 + FMA      : " << std::fixed << std::setprecision(2) << ms_l2_avx2 << " ms\n";
    std::cout << "    -> 가속 비율 (Speedup): " << std::setprecision(2) << (ms_l2_scalar / ms_l2_avx2) << "배 향상\n\n";
#else
    std::cout << "    - 스칼라 (Scalar) : " << ms_l2_scalar << " ms (AVX2 비활성화 상태)\n\n";
#endif

    // 2. 내적 (Dot Product) 스칼라 vs AVX2
    std::cout << "[2] 내적 (Dot Product) 벤치마크\n";

    t0 = std::chrono::high_resolution_clock::now();
    for (std::size_t i = 0; i < ITERS; ++i) {
        dummy_sink += cve::compute_dot_scalar(a.data(), b.data(), DIM);
    }
    t1 = std::chrono::high_resolution_clock::now();
    double ms_dot_scalar = std::chrono::duration<double, std::milli>(t1 - t0).count();

#if defined(CVE_ENABLE_AVX2)
    t2 = std::chrono::high_resolution_clock::now();
    for (std::size_t i = 0; i < ITERS; ++i) {
        dummy_sink += cve::compute_dot_avx2(a.data(), b.data(), DIM);
    }
    t3 = std::chrono::high_resolution_clock::now();
    double ms_dot_avx2 = std::chrono::duration<double, std::milli>(t3 - t2).count();

    std::cout << "    - 스칼라 (Scalar) : " << std::fixed << std::setprecision(2) << ms_dot_scalar << " ms\n";
    std::cout << "    - AVX2 + FMA      : " << std::fixed << std::setprecision(2) << ms_dot_avx2 << " ms\n";
    std::cout << "    -> 가속 비율 (Speedup): " << std::setprecision(2) << (ms_dot_scalar / ms_dot_avx2) << "배 향상\n\n";
#else
    std::cout << "    - 스칼라 (Scalar) : " << ms_dot_scalar << " ms (AVX2 비활성화 상태)\n\n";
#endif

    // 최적화 방지용 더미 사용
    if (dummy_sink == 123456.0f) {
        std::cout << dummy_sink << "\n";
    }

    return 0;
}
