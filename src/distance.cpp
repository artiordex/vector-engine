// =============================================================================
// 파일명: distance.cpp
// 경로: src/distance.cpp
// 목적: 두 벡터의 점수를 계산하고 실행 환경에 맞는 계산 방식을 선택함
// 작성자: AI전략팀
// 작성일: 2026-10-01
// 수정일: 2026-12-20
// =============================================================================

#include "cve/distance.hpp"

#include <algorithm>
#include <cmath>
#include <stdexcept>

#if defined(CVE_ENABLE_AVX2) && defined(_MSC_VER)
#include <intrin.h>
#endif

namespace cve {

float compute_l2_sq_scalar(const float* a, const float* b, std::size_t dim) noexcept {
    float sum = 0.0f;
    for (std::size_t i = 0; i < dim; ++i) {
        const float diff = a[i] - b[i];
        sum += diff * diff;
    }
    return sum;
}

float compute_dot_scalar(const float* a, const float* b, std::size_t dim) noexcept {
    float sum = 0.0f;
    for (std::size_t i = 0; i < dim; ++i) sum += a[i] * b[i];
    return sum;
}

double detail::cosine_from_sums(double dot, double norm_a, double norm_b) noexcept {
    // float 좌표의 제곱과 두 제곱합의 곱은 double 범위 안임 같은 벡터의 두 길이를 따로 반올림하지 않음
    const double denominator = std::sqrt(norm_a * norm_b);
    if (denominator == 0.0) return 0.0;
    return std::clamp(dot / denominator, -1.0, 1.0);
}

static double cosine_similarity_scalar(const float* a, const float* b, std::size_t dim) noexcept {
    double dot = 0.0;
    double norm_a = 0.0;
    double norm_b = 0.0;
    for (std::size_t i = 0; i < dim; ++i) {
        const double x = a[i], y = b[i];
        dot += x * y;
        norm_a += x * x;
        norm_b += y * y;
    }
    return detail::cosine_from_sums(dot, norm_a, norm_b);
}

float compute_cosine_scalar(const float* a, const float* b, std::size_t dim) noexcept {
    return static_cast<float>(1.0 - cosine_similarity_scalar(a, b, dim));
}

double compute_cosine_similarity(const float* a, const float* b, std::size_t dim) noexcept {
#if defined(CVE_ENABLE_AVX2)
    if (avx2_runtime_supported()) return detail::cosine_similarity_avx2(a, b, dim);
#endif
    return cosine_similarity_scalar(a, b, dim);
}

bool avx2_runtime_supported() noexcept {
    static const bool supported = []() noexcept {
#if defined(CVE_ENABLE_AVX2) && defined(_MSC_VER) && (defined(_M_X64) || defined(_M_IX86))
        int registers[4]{};
        __cpuid(registers, 1);
        constexpr int osxsave_bit = 1 << 27;
        constexpr int avx_bit = 1 << 28;
        constexpr int fma_bit = 1 << 12;
        if ((registers[2] & (osxsave_bit | avx_bit | fma_bit)) != (osxsave_bit | avx_bit | fma_bit)) {
            return false;
        }
        // 운영체제가 벡터 연산에 쓰는 XMM과 YMM 레지스터 상태를 모두 보존하는지 확인함
        if ((_xgetbv(0) & 0x6) != 0x6) return false;
        __cpuidex(registers, 7, 0);
        constexpr int avx2_bit = 1 << 5;
        return (registers[1] & avx2_bit) != 0;
#elif defined(CVE_ENABLE_AVX2) && (defined(__GNUC__) || defined(__clang__))
        __builtin_cpu_init();
        return __builtin_cpu_supports("avx2") && __builtin_cpu_supports("fma");
#else
        return false;
#endif
    }();
    return supported;
}

float compute_distance(MetricType metric, const float* a, const float* b, std::size_t dim) {
    if (!a || !b) throw std::invalid_argument("distance input pointers must not be null");
    const bool use_avx2 = avx2_runtime_supported();
    switch (metric) {
        case MetricType::L2:
#if defined(CVE_ENABLE_AVX2)
            if (use_avx2) return compute_l2_sq_avx2(a, b, dim);
#else
            (void)use_avx2;
#endif
            return compute_l2_sq_scalar(a, b, dim);
        case MetricType::Cosine:
#if defined(CVE_ENABLE_AVX2)
            if (use_avx2) return compute_cosine_avx2(a, b, dim);
#endif
            return compute_cosine_scalar(a, b, dim);
        case MetricType::InnerProduct:
            // 내적이 클수록 먼저 나오도록 부호를 바꿔 다른 거리와 같은 오름차순으로 정렬함
#if defined(CVE_ENABLE_AVX2)
            if (use_avx2) return -compute_dot_avx2(a, b, dim);
#endif
            return -compute_dot_scalar(a, b, dim);
    }
    throw std::invalid_argument("unknown distance metric");
}

} // cve 이름 공간 끝
