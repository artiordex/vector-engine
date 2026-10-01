#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>
#include <memory>
#include <cstdlib>
#include <new>

namespace cve {

// 기본 타입 정의
using VectorId = uint32_t;

// 거리 지표 타입
enum class MetricType {
    L2,           // 유클리디안 거리 (작을수록 유사)
    Cosine,       // 코사인 거리 (1 - 코사인 유사도, 작을수록 유사)
    InnerProduct  // 내적 거리 (최대 내적 역수 또는 -dot, 작을수록 유사)
};

// 검색 결과 엔트리
struct SearchResult {
    VectorId id{0};
    float score{0.0f};

    bool operator<(const SearchResult& other) const noexcept {
        return score < other.score;
    }
    bool operator>(const SearchResult& other) const noexcept {
        return score > other.score;
    }
};

// AVX2(256비트) 정렬을 위한 32바이트 정렬 할당자
template <typename T, std::size_t Alignment = 32>
class AlignedAllocator {
public:
    using value_type = T;
    using size_type = std::size_t;
    using difference_type = std::ptrdiff_t;

    AlignedAllocator() noexcept = default;
    template <typename U>
    AlignedAllocator(const AlignedAllocator<U, Alignment>&) noexcept {}

    T* allocate(std::size_t n) {
        if (n == 0) return nullptr;
        std::size_t bytes = n * sizeof(T);
        
        // C++17 std::aligned_alloc 또는 posix_memalign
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
    struct rebind {
        using other = AlignedAllocator<U, Alignment>;
    };

    bool operator==(const AlignedAllocator&) const noexcept { return true; }
    bool operator!=(const AlignedAllocator&) const noexcept { return false; }
};

// 정렬된 std::vector 편의 별칭
using AlignedFloatVector = std::vector<float, AlignedAllocator<float, 32>>;

} // namespace cve
