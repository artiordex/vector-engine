#include "cve/distance.hpp"
#include <cmath>

#if defined(CVE_ENABLE_AVX2)
#include <immintrin.h>
#endif

namespace cve {

// ==========================================
// 1. 스칼라 구현
// ==========================================

float compute_l2_sq_scalar(const float* a, const float* b, std::size_t dim) noexcept {
    float sum = 0.0f;
    for (std::size_t i = 0; i < dim; ++i) {
        float diff = a[i] - b[i];
        sum += diff * diff;
    }
    return sum;
}

float compute_dot_scalar(const float* a, const float* b, std::size_t dim) noexcept {
    float sum = 0.0f;
    for (std::size_t i = 0; i < dim; ++i) {
        sum += a[i] * b[i];
    }
    return sum;
}

float compute_cosine_scalar(const float* a, const float* b, std::size_t dim) noexcept {
    float dot = 0.0f;
    float norm_a = 0.0f;
    float norm_b = 0.0f;

    for (std::size_t i = 0; i < dim; ++i) {
        dot += a[i] * b[i];
        norm_a += a[i] * a[i];
        norm_b += b[i] * b[i];
    }

    if (norm_a <= 0.0f || norm_b <= 0.0f) {
        return 1.0f;
    }

    float similarity = dot / (std::sqrt(norm_a) * std::sqrt(norm_b));
    // 부동소수점 오차로 인한 [-1.0, 1.0] 범위 보정
    if (similarity > 1.0f) similarity = 1.0f;
    if (similarity < -1.0f) similarity = -1.0f;
    return 1.0f - similarity;
}

// ==========================================
// 2. AVX2 / FMA 가속 구현
// ==========================================

#if defined(CVE_ENABLE_AVX2)

// __m256 8개 요소를 수평 합산하는 헬퍼 함수
static inline float hsum256_ps(__m256 v) noexcept {
    // 256비트 -> 128비트 추출 및 합산
    __m128 vlow = _mm256_castps256_ps128(v);
    __m128 vhigh = _mm256_extractf128_ps(v, 1);
    __m128 v128 = _mm_add_ps(vlow, vhigh);

    // 128비트 내 합산
    __m128 shuf = _mm_movehdup_ps(v128);
    __m128 sums = _mm_add_ps(v128, shuf);
    shuf = _mm_movehl_ps(shuf, sums);
    sums = _mm_add_ss(sums, shuf);
    return _mm_cvtss_f32(sums);
}

float compute_l2_sq_avx2(const float* a, const float* b, std::size_t dim) noexcept {
    std::size_t i = 0;
    __m256 acc0 = _mm256_setzero_ps();
    __m256 acc1 = _mm256_setzero_ps();

    // 16개 단위 루프 언롤링 (듀얼 누적기)
    for (; i + 15 < dim; i += 16) {
        __m256 va0 = _mm256_loadu_ps(a + i);
        __m256 vb0 = _mm256_loadu_ps(b + i);
        __m256 diff0 = _mm256_sub_ps(va0, vb0);
        acc0 = _mm256_fmadd_ps(diff0, diff0, acc0);

        __m256 va1 = _mm256_loadu_ps(a + i + 8);
        __m256 vb1 = _mm256_loadu_ps(b + i + 8);
        __m256 diff1 = _mm256_sub_ps(va1, vb1);
        acc1 = _mm256_fmadd_ps(diff1, diff1, acc1);
    }

    // 8개 단위 처리
    for (; i + 7 < dim; i += 8) {
        __m256 va = _mm256_loadu_ps(a + i);
        __m256 vb = _mm256_loadu_ps(b + i);
        __m256 diff = _mm256_sub_ps(va, vb);
        acc0 = _mm256_fmadd_ps(diff, diff, acc0);
    }

    acc0 = _mm256_add_ps(acc0, acc1);
    float total = hsum256_ps(acc0);

    // 자투리 요소 스칼라 처리
    for (; i < dim; ++i) {
        float diff = a[i] - b[i];
        total += diff * diff;
    }

    return total;
}

float compute_dot_avx2(const float* a, const float* b, std::size_t dim) noexcept {
    std::size_t i = 0;
    __m256 acc0 = _mm256_setzero_ps();
    __m256 acc1 = _mm256_setzero_ps();

    for (; i + 15 < dim; i += 16) {
        __m256 va0 = _mm256_loadu_ps(a + i);
        __m256 vb0 = _mm256_loadu_ps(b + i);
        acc0 = _mm256_fmadd_ps(va0, vb0, acc0);

        __m256 va1 = _mm256_loadu_ps(a + i + 8);
        __m256 vb1 = _mm256_loadu_ps(b + i + 8);
        acc1 = _mm256_fmadd_ps(va1, vb1, acc1);
    }

    for (; i + 7 < dim; i += 8) {
        __m256 va = _mm256_loadu_ps(a + i);
        __m256 vb = _mm256_loadu_ps(b + i);
        acc0 = _mm256_fmadd_ps(va, vb, acc0);
    }

    acc0 = _mm256_add_ps(acc0, acc1);
    float total = hsum256_ps(acc0);

    for (; i < dim; ++i) {
        total += a[i] * b[i];
    }

    return total;
}

float compute_cosine_avx2(const float* a, const float* b, std::size_t dim) noexcept {
    std::size_t i = 0;
    __m256 acc_dot = _mm256_setzero_ps();
    __m256 acc_na = _mm256_setzero_ps();
    __m256 acc_nb = _mm256_setzero_ps();

    for (; i + 7 < dim; i += 8) {
        __m256 va = _mm256_loadu_ps(a + i);
        __m256 vb = _mm256_loadu_ps(b + i);
        acc_dot = _mm256_fmadd_ps(va, vb, acc_dot);
        acc_na = _mm256_fmadd_ps(va, va, acc_na);
        acc_nb = _mm256_fmadd_ps(vb, vb, acc_nb);
    }

    float dot = hsum256_ps(acc_dot);
    float norm_a = hsum256_ps(acc_na);
    float norm_b = hsum256_ps(acc_nb);

    for (; i < dim; ++i) {
        dot += a[i] * b[i];
        norm_a += a[i] * a[i];
        norm_b += b[i] * b[i];
    }

    if (norm_a <= 0.0f || norm_b <= 0.0f) {
        return 1.0f;
    }

    float similarity = dot / (std::sqrt(norm_a) * std::sqrt(norm_b));
    if (similarity > 1.0f) similarity = 1.0f;
    if (similarity < -1.0f) similarity = -1.0f;
    return 1.0f - similarity;
}

#endif // CVE_ENABLE_AVX2

// ==========================================
// 3. 디스패처
// ==========================================

float compute_distance(MetricType metric, const float* a, const float* b, std::size_t dim) noexcept {
    switch (metric) {
        case MetricType::L2:
#if defined(CVE_ENABLE_AVX2)
            return compute_l2_sq_avx2(a, b, dim);
#else
            return compute_l2_sq_scalar(a, b, dim);
#endif
        case MetricType::Cosine:
#if defined(CVE_ENABLE_AVX2)
            return compute_cosine_avx2(a, b, dim);
#else
            return compute_cosine_scalar(a, b, dim);
#endif
        case MetricType::InnerProduct:
#if defined(CVE_ENABLE_AVX2)
            // 내적 거리는 작을수록 유사하도록 -dot 값 반환
            return -compute_dot_avx2(a, b, dim);
#else
            return -compute_dot_scalar(a, b, dim);
#endif
    }
    return 0.0f;
}

} // namespace cve
