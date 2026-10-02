#pragma once

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <limits>
#include <new>
#include <vector>
#if defined(_MSC_VER)
#include <malloc.h>
#endif

namespace cve {

using VectorId = uint32_t;

enum class MetricType {
    L2,           // Squared Euclidean distance (lower is better)
    Cosine,       // 1 - cosine similarity (lower is better)
    InnerProduct  // Negative dot product (lower is better)
};

struct SearchResult {
    VectorId id{0};
    float score{0.0f};

    // Stable total ordering: score first, then the lower insertion ID.
    bool operator<(const SearchResult& other) const noexcept {
        return score < other.score || (score == other.score && id < other.id);
    }
    bool operator>(const SearchResult& other) const noexcept {
        return other < *this;
    }
};

template <typename T, std::size_t Alignment = 32>
class AlignedAllocator {
    static_assert(Alignment >= alignof(T) && Alignment >= alignof(void*),
                  "Alignment must satisfy the type and platform requirements");
    static_assert((Alignment & (Alignment - 1)) == 0, "Alignment must be a power of two");
public:
    using value_type = T;
    using size_type = std::size_t;
    using difference_type = std::ptrdiff_t;

    AlignedAllocator() noexcept = default;
    template <typename U>
    AlignedAllocator(const AlignedAllocator<U, Alignment>&) noexcept {}

    [[nodiscard]] T* allocate(std::size_t n) {
        if (n == 0) return nullptr;
        if (n > std::numeric_limits<std::size_t>::max() / sizeof(T)) {
            throw std::bad_array_new_length();
        }
        const std::size_t bytes = n * sizeof(T);
#if defined(_MSC_VER)
        void* ptr = _aligned_malloc(bytes, Alignment);
        if (!ptr) throw std::bad_alloc();
#else
        void* ptr = nullptr;
        if (posix_memalign(&ptr, Alignment, bytes) != 0 || !ptr) {
            throw std::bad_alloc();
        }
#endif
        return static_cast<T*>(ptr);
    }

    void deallocate(T* ptr, [[maybe_unused]] std::size_t n) noexcept {
#if defined(_MSC_VER)
        _aligned_free(ptr);
#else
        std::free(ptr);
#endif
    }

    template <typename U>
    struct rebind { using other = AlignedAllocator<U, Alignment>; };

    bool operator==(const AlignedAllocator&) const noexcept { return true; }
    bool operator!=(const AlignedAllocator&) const noexcept { return false; }
};

using AlignedFloatVector = std::vector<float, AlignedAllocator<float, 32>>;

} // namespace cve
