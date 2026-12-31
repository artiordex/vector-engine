// =============================================================================
// 파일명: distance_avx2.cpp
// 경로: src/distance_avx2.cpp
// 목적: CPU의 AVX2와 FMA 명령으로 여러 좌표를 한꺼번에 계산함
// 작성자: AI전략팀
// 작성일: 2026-10-02
// 수정일: 2026-12-20
// =============================================================================

#include "cve/distance.hpp"

#include <cmath>
#include <immintrin.h>
#include <limits>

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

struct CosineSums {
    __m256 dot = _mm256_setzero_ps();
    __m256 norm_a = _mm256_setzero_ps();
    __m256 norm_b = _mm256_setzero_ps();

    void add(const float* a, const float* b) noexcept {
        const __m256 va = _mm256_loadu_ps(a);
        const __m256 vb = _mm256_loadu_ps(b);
        dot = _mm256_fmadd_ps(va, vb, dot);
        norm_a = _mm256_fmadd_ps(va, va, norm_a);
        norm_b = _mm256_fmadd_ps(vb, vb, norm_b);
    }
};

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

double detail::cosine_similarity_avx2(const float* a, const float* b, std::size_t dim) noexcept {
    std::size_t i = 0;
    // 저장 형식은 float로 유지하면서 곱셈 전에 승격해 큰 좌표와 작은 좌표의 제곱을 보존함
    __m256d dot_acc = _mm256_setzero_pd();
    __m256d norm_a_acc = _mm256_setzero_pd();
    __m256d norm_b_acc = _mm256_setzero_pd();
    for (; i + 3 < dim; i += 4) {
        const __m256d va = _mm256_cvtps_pd(_mm_loadu_ps(a + i));
        const __m256d vb = _mm256_cvtps_pd(_mm_loadu_ps(b + i));
        dot_acc = _mm256_fmadd_pd(va, vb, dot_acc);
        norm_a_acc = _mm256_fmadd_pd(va, va, norm_a_acc);
        norm_b_acc = _mm256_fmadd_pd(vb, vb, norm_b_acc);
    }
    const auto sum = [](__m256d values) {
        const __m128d pair = _mm_add_pd(_mm256_castpd256_pd128(values), _mm256_extractf128_pd(values, 1));
        return _mm_cvtsd_f64(_mm_add_sd(pair, _mm_unpackhi_pd(pair, pair)));
    };
    double dot = sum(dot_acc);
    double norm_a = sum(norm_a_acc);
    double norm_b = sum(norm_b_acc);
    for (; i < dim; ++i) {
        const double x = a[i], y = b[i];
        dot += x * y;
        norm_a += x * x;
        norm_b += y * y;
    }
    return cosine_from_sums(dot, norm_a, norm_b);
}

float compute_cosine_avx2(const float* a, const float* b, std::size_t dim) noexcept {
    return static_cast<float>(1.0 - detail::cosine_similarity_avx2(a, b, dim));
}

bool detail::cosine_distance_exceeds_avx2(
    const float* a, const float* b, std::size_t dim, float cutoff) noexcept {
    // 두 묶음의 누적합을 따로 구해 한 묶음의 덧셈이 끝날 때까지 다음 묶음이 기다리지 않도록 함
    std::size_t i = 0;
    CosineSums first, second;
    for (; i + 15 < dim; i += 16) {
        first.add(a + i, b + i);
        second.add(a + i + 8, b + i + 8);
    }
    for (; i + 7 < dim; i += 8) {
        first.add(a + i, b + i);
    }
    float dot = hsum256_ps(_mm256_add_ps(first.dot, second.dot));
    float norm_a = hsum256_ps(_mm256_add_ps(first.norm_a, second.norm_a));
    float norm_b = hsum256_ps(_mm256_add_ps(first.norm_b, second.norm_b));
    for (; i < dim; ++i) {
        dot += a[i] * b[i];
        norm_a += a[i] * a[i];
        norm_b += b[i] * b[i];
    }
    // 좌표별 제곱이 비정규수가 될 수 있는 크기와 무한대는 원본 좌표에서 복구함
    const auto floor = std::numeric_limits<float>::min() * static_cast<float>(dim);
    if (norm_a < floor || norm_b < floor || !std::isfinite(norm_a) ||
        !std::isfinite(norm_b) || !std::isfinite(dot)) {
        return false;
    }
    // 레인마다 누적한 횟수에 합산 네 단계와 나머지 좌표를 포함함
    // 내적·두 제곱합과 반환 거리 반올림의 오차를 모두 감안해 경계 부근은 제외하지 않음
    const double margin = 4.0 * (dim / 16 + 12) * std::numeric_limits<float>::epsilon();
    const double distance = 1.0 - dot / std::sqrt(static_cast<double>(norm_a) * norm_b);
    return distance > cutoff + margin;
}

} // cve 이름 공간 끝
