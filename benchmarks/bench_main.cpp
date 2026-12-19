// =============================================================================
// 파일명: bench_main.cpp
// 경로: benchmarks/bench_main.cpp
// 목적: 좌표를 하나씩 계산할 때와 CPU로 묶어서 계산할 때의 시간을 비교함
// 작성자: AI전략팀
// 작성일: 2026-10-01
// 수정일: 2026-12-17
// =============================================================================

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

    constexpr std::size_t DIM = 768;
    constexpr std::size_t PAIR_COUNT = 64;
    constexpr std::size_t ITERS = 200000;

    std::cout << "설정: 차원 " << DIM << ", 벡터 쌍 " << PAIR_COUNT
              << ", 반복 횟수 " << ITERS << " 회\n\n";

    std::mt19937 rng(1337);
    std::uniform_real_distribution<float> dist(-1.0f, 1.0f);

    std::vector<float> a(PAIR_COUNT * DIM);
    std::vector<float> b(PAIR_COUNT * DIM);
    for (std::size_t i = 0; i < a.size(); ++i) {
        a[i] = dist(rng);
        b[i] = dist(rng);
    }

    // 같은 벡터 쌍으로 두 방식의 제곱 거리 계산 시간을 비교함
    std::cout << "[1] L2 (유클리디안 거리 제곱) 벤치마크\n";

    float l2_scalar_checksum = 0.0f;
    auto t0 = std::chrono::high_resolution_clock::now();
    for (std::size_t i = 0; i < ITERS; ++i) {
        const std::size_t offset = (i % PAIR_COUNT) * DIM;
        l2_scalar_checksum += cve::compute_l2_sq_scalar(a.data() + offset, b.data() + offset, DIM);
    }
    auto t1 = std::chrono::high_resolution_clock::now();
    const double ms_l2_scalar = std::chrono::duration<double, std::milli>(t1 - t0).count();
    float l2_avx2_checksum = 0.0f;

#if defined(CVE_ENABLE_AVX2)
    if (cve::avx2_runtime_supported()) {
        auto t2 = std::chrono::high_resolution_clock::now();
        for (std::size_t i = 0; i < ITERS; ++i) {
            const std::size_t offset = (i % PAIR_COUNT) * DIM;
            l2_avx2_checksum += cve::compute_l2_sq_avx2(a.data() + offset, b.data() + offset, DIM);
        }
        auto t3 = std::chrono::high_resolution_clock::now();
        const double ms_l2_avx2 = std::chrono::duration<double, std::milli>(t3 - t2).count();
        std::cout << "    - 스칼라 (Scalar) : " << std::fixed << std::setprecision(2) << ms_l2_scalar << " ms\n";
        std::cout << "    - AVX2 + FMA      : " << std::fixed << std::setprecision(2) << ms_l2_avx2 << " ms\n";
        std::cout << "    -> 가속 비율 (Speedup): " << std::setprecision(2) << (ms_l2_scalar / ms_l2_avx2) << "배\n\n";
    } else {
        std::cout << "    - 스칼라 (Scalar) : " << ms_l2_scalar << " ms (CPU 미지원으로 AVX2 생략)\n\n";
    }
#else
    std::cout << "    - 스칼라 (Scalar) : " << ms_l2_scalar << " ms (AVX2 미빌드)\n\n";
#endif

    volatile float l2_checksum_sink = l2_scalar_checksum + l2_avx2_checksum;
    (void)l2_checksum_sink;

    // 같은 입력으로 두 방식의 내적 계산 시간을 비교함
    std::cout << "[2] 내적 (Dot Product) 벤치마크\n";

    float dot_scalar_checksum = 0.0f;
    t0 = std::chrono::high_resolution_clock::now();
    for (std::size_t i = 0; i < ITERS; ++i) {
        const std::size_t offset = (i % PAIR_COUNT) * DIM;
        dot_scalar_checksum += cve::compute_dot_scalar(a.data() + offset, b.data() + offset, DIM);
    }
    t1 = std::chrono::high_resolution_clock::now();
    const double ms_dot_scalar = std::chrono::duration<double, std::milli>(t1 - t0).count();
    float dot_avx2_checksum = 0.0f;

#if defined(CVE_ENABLE_AVX2)
    if (cve::avx2_runtime_supported()) {
        const auto t2 = std::chrono::high_resolution_clock::now();
        for (std::size_t i = 0; i < ITERS; ++i) {
            const std::size_t offset = (i % PAIR_COUNT) * DIM;
            dot_avx2_checksum += cve::compute_dot_avx2(a.data() + offset, b.data() + offset, DIM);
        }
        const auto t3 = std::chrono::high_resolution_clock::now();
        const double ms_dot_avx2 = std::chrono::duration<double, std::milli>(t3 - t2).count();
        std::cout << "    - 스칼라 (Scalar) : " << std::fixed << std::setprecision(2) << ms_dot_scalar << " ms\n";
        std::cout << "    - AVX2 + FMA      : " << std::fixed << std::setprecision(2) << ms_dot_avx2 << " ms\n";
        std::cout << "    -> 가속 비율 (Speedup): " << std::setprecision(2) << (ms_dot_scalar / ms_dot_avx2) << "배\n\n";
    } else {
        std::cout << "    - 스칼라 (Scalar) : " << ms_dot_scalar << " ms (CPU 미지원으로 AVX2 생략)\n\n";
    }
#else
    std::cout << "    - 스칼라 (Scalar) : " << ms_dot_scalar << " ms (AVX2 미빌드)\n\n";
#endif
    volatile float dot_checksum_sink = dot_scalar_checksum + dot_avx2_checksum;
    (void)dot_checksum_sink;
    return 0;
}
