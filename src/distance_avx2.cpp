// =============================================================================
// 파일명: distance_avx2.cpp
// 경로: src/distance_avx2.cpp
// 목적: CPU의 AVX2와 FMA 명령으로 여러 좌표를 한꺼번에 계산함
// 작성자: AI전략팀
// 작성일: 2026-10-02
// 수정일: 2026-12-17
// =============================================================================

#include "cve/distance.hpp"

#include <cmath>
#include <immintrin.h>

namespace cve {
namespace {

// 256비트에 담긴 실수 8개를 둘씩 더해 합계 하나로 만듦
inline float hsum256_ps(__m256 value) noexcept {
    const __m128 low = _mm256_castps256_ps128(value);
    const __m128 high = _mm256_extractf128_ps(value, 1);
    const __m128 pair = _mm_add_ps(low, high);
    const __m128 shuf = _mm_movehdup_ps(pair);
    const __m128 sums = _mm_add_ps(pair, shuf);
    const __m128 high_pair = _mm_movehl_ps(shuf, sums);
    return _mm_cvtss_f32(_mm_add_ss(sums, high_pair));
}

} // 내부 함수 영역 끝

float compute_l2_sq_avx2(const float* a, const float* b, std::size_t dim) noexcept {
    std::size_t i = 0;
    __m256 acc0 = _mm256_setzero_ps();
    __m256 acc1 = _mm256_setzero_ps();
    // 한 번에 8개씩 두 묶음을 따로 더함 행 시작 주소는 32바이트 경계에서 벗어날 수 있어 loadu를 사용함
    for (; i + 15 < dim; i += 16) {
        const __m256 diff0 = _mm256_sub_ps(_mm256_loadu_ps(a + i), _mm256_loadu_ps(b + i));
        const __m256 diff1 = _mm256_sub_ps(_mm256_loadu_ps(a + i + 8), _mm256_loadu_ps(b + i + 8));
        acc0 = _mm256_fmadd_ps(diff0, diff0, acc0);
        acc1 = _mm256_fmadd_ps(diff1, diff1, acc1);
    }
    for (; i + 7 < dim; i += 8) {
        const __m256 diff = _mm256_sub_ps(_mm256_loadu_ps(a + i), _mm256_loadu_ps(b + i));
        acc0 = _mm256_fmadd_ps(diff, diff, acc0);
    }
    float total = hsum256_ps(_mm256_add_ps(acc0, acc1));
    // 남은 좌표가 8개 미만이면 배열 끝을 넘지 않도록 한 개씩 계산함
    for (; i < dim; ++i) {
        const float diff = a[i] - b[i];
        total += diff * diff;
    }
    return total;
}

float compute_dot_avx2(const float* a, const float* b, std::size_t dim) noexcept {
    std::size_t i = 0;
    __m256 acc0 = _mm256_setzero_ps();
    __m256 acc1 = _mm256_setzero_ps();
    for (; i + 15 < dim; i += 16) {
        acc0 = _mm256_fmadd_ps(_mm256_loadu_ps(a + i), _mm256_loadu_ps(b + i), acc0);
        acc1 = _mm256_fmadd_ps(_mm256_loadu_ps(a + i + 8), _mm256_loadu_ps(b + i + 8), acc1);
    }
    for (; i + 7 < dim; i += 8) {
        acc0 = _mm256_fmadd_ps(_mm256_loadu_ps(a + i), _mm256_loadu_ps(b + i), acc0);
    }
    float total = hsum256_ps(_mm256_add_ps(acc0, acc1));
    for (; i < dim; ++i) total += a[i] * b[i];
    return total;
}

float compute_cosine_avx2(const float* a, const float* b, std::size_t dim) noexcept {
    std::size_t i = 0;
    // 같은 좌표를 다시 읽지 않도록 내적과 두 벡터의 길이 제곱을 한 번에 구함
    __m256 dot_acc = _mm256_setzero_ps();
    __m256 norm_a_acc = _mm256_setzero_ps();
    __m256 norm_b_acc = _mm256_setzero_ps();
    for (; i + 7 < dim; i += 8) {
        const __m256 va = _mm256_loadu_ps(a + i);
        const __m256 vb = _mm256_loadu_ps(b + i);
        dot_acc = _mm256_fmadd_ps(va, vb, dot_acc);
        norm_a_acc = _mm256_fmadd_ps(va, va, norm_a_acc);
        norm_b_acc = _mm256_fmadd_ps(vb, vb, norm_b_acc);
    }
    float dot = hsum256_ps(dot_acc);
    float norm_a = hsum256_ps(norm_a_acc);
    float norm_b = hsum256_ps(norm_b_acc);
    for (; i < dim; ++i) {
        dot += a[i] * b[i];
        norm_a += a[i] * a[i];
        norm_b += b[i] * b[i];
    }
    if (norm_a <= 0.0f || norm_b <= 0.0f) return 1.0f;
    float similarity = dot / (std::sqrt(norm_a) * std::sqrt(norm_b));
    if (similarity > 1.0f) similarity = 1.0f;
    if (similarity < -1.0f) similarity = -1.0f;
    return 1.0f - similarity;
}

} // cve 이름 공간 끝
