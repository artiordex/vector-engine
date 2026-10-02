#pragma once

#include <cstddef>
#include "cve/common.hpp"

namespace cve {

float compute_l2_sq_scalar(const float* a, const float* b, std::size_t dim) noexcept;
float compute_dot_scalar(const float* a, const float* b, std::size_t dim) noexcept;
float compute_cosine_scalar(const float* a, const float* b, std::size_t dim) noexcept;

#if defined(CVE_ENABLE_AVX2)
// Direct AVX2 calls require avx2_runtime_supported() to be true.
float compute_l2_sq_avx2(const float* a, const float* b, std::size_t dim) noexcept;
float compute_dot_avx2(const float* a, const float* b, std::size_t dim) noexcept;
float compute_cosine_avx2(const float* a, const float* b, std::size_t dim) noexcept;
#endif

[[nodiscard]] bool avx2_runtime_supported() noexcept;

// Uses AVX2/FMA only when compiled in and supported by the current CPU/OS.
// Throws std::invalid_argument for a null input or unknown metric.
float compute_distance(MetricType metric, const float* a, const float* b, std::size_t dim);

} // namespace cve
