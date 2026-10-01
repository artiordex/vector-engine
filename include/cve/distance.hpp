#pragma once

#include <cstddef>
#include "cve/common.hpp"

namespace cve {

// 스칼라(기본) 거리 계산 함수
float compute_l2_sq_scalar(const float* a, const float* b, std::size_t dim) noexcept;
float compute_dot_scalar(const float* a, const float* b, std::size_t dim) noexcept;
float compute_cosine_scalar(const float* a, const float* b, std::size_t dim) noexcept;

#if defined(CVE_ENABLE_AVX2)
// AVX2 / FMA 가속 거리 계산 함수 (32바이트 정렬 메모리 최적화)
float compute_l2_sq_avx2(const float* a, const float* b, std::size_t dim) noexcept;
float compute_dot_avx2(const float* a, const float* b, std::size_t dim) noexcept;
float compute_cosine_avx2(const float* a, const float* b, std::size_t dim) noexcept;
#endif

// 시스템 환경에 따른 최적 거리 계산 디스패처
float compute_distance(MetricType metric, const float* a, const float* b, std::size_t dim) noexcept;

} // namespace cve
