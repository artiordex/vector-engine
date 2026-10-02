#include "cve/distance.hpp"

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

float compute_cosine_scalar(const float* a, const float* b, std::size_t dim) noexcept {
    float dot = 0.0f;
    float norm_a = 0.0f;
    float norm_b = 0.0f;
    for (std::size_t i = 0; i < dim; ++i) {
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
#if defined(CVE_ENABLE_AVX2)
            if (use_avx2) return -compute_dot_avx2(a, b, dim);
#endif
            return -compute_dot_scalar(a, b, dim);
    }
    throw std::invalid_argument("unknown distance metric");
}

} // namespace cve
