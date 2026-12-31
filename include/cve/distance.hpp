// =============================================================================
// 파일명: distance.hpp
// 경로: include/cve/distance.hpp
// 목적: 두 벡터의 거리를 계산하는 함수와 CPU 가속 조건을 설명함
// 작성자: AI전략팀
// 작성일: 2026-10-01
// 수정일: 2026-12-20
// =============================================================================

#pragma once

#include <cstddef>
#include "cve/common.hpp"

namespace cve {

/// 두 배열에서 각각 dim개를 읽어 좌표 차이의 제곱을 모두 더함
float compute_l2_sq_scalar(const float* a, const float* b, std::size_t dim) noexcept;
/// 같은 위치의 두 값을 곱해 더한 내적을 그대로 반환함
float compute_dot_scalar(const float* a, const float* b, std::size_t dim) noexcept;
/// 두 벡터의 방향을 비교함 한쪽이라도 길이가 0이면 거리 1을 반환함
float compute_cosine_scalar(const float* a, const float* b, std::size_t dim) noexcept;
/// 유한한 두 배열에서 각각 dim개를 읽어 유사도 -1~1을 반환함 영벡터의 유사도는 0임
double compute_cosine_similarity(const float* a, const float* b, std::size_t dim) noexcept;

namespace detail {
double cosine_from_sums(double dot, double norm_a, double norm_b) noexcept;
#if defined(CVE_ENABLE_AVX2)
double cosine_similarity_avx2(const float* a, const float* b, std::size_t dim) noexcept;
// 상위 k개에 들어갈 수 없을 때만 참을 반환함 동점과 범위가 불확실한 값은 정밀 계산에 넘김
bool cosine_distance_exceeds_avx2(
    const float* a, const float* b, std::size_t dim, float cutoff) noexcept;
#endif
} // 내부 함수 영역 끝

#if defined(CVE_ENABLE_AVX2)
// 아래 세 함수는 위와 같은 값을 여러 좌표씩 계산함
// 직접 호출하기 전에 avx2_runtime_supported()가 참인지 확인해야 함
float compute_l2_sq_avx2(const float* a, const float* b, std::size_t dim) noexcept;
float compute_dot_avx2(const float* a, const float* b, std::size_t dim) noexcept;
float compute_cosine_avx2(const float* a, const float* b, std::size_t dim) noexcept;
#endif

/// 현재 빌드와 CPU, 운영체제가 모두 AVX2와 FMA를 지원하는지 확인함
[[nodiscard]] bool avx2_runtime_supported() noexcept;

/// a와 b의 앞 dim개를 비교해 검색 점수를 반환함 가속할 수 없으면 한 좌표씩 계산함
/// 내적은 여기서 부호를 바꿈 빈 포인터나 정의되지 않은 지표에는 invalid_argument 예외를 발생시킴
float compute_distance(MetricType metric, const float* a, const float* b, std::size_t dim);

} // cve 이름 공간 끝
