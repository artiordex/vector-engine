// =============================================================================
// 파일명: common.hpp
// 경로: include/cve/common.hpp
// 목적: 검색 결과와 거리 계산 기준, 메모리 할당 방식을 정의함
// 작성자: AI전략팀
// 작성일: 2026-10-01
// 수정일: 2026-12-17
// =============================================================================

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

/// 벡터를 넣은 순서대로 0부터 부여하는 번호임
using VectorId = uint32_t;

/// 세 방식 모두 점수가 작을수록 검색 결과 앞에 배치함
enum class MetricType {
    L2,           // 같은 위치의 숫자끼리 뺀 뒤 차이의 제곱을 모두 더함
    Cosine,       // 1에서 코사인 유사도를 뺀 값임
    InnerProduct  // 내적이 클수록 앞에 오도록 부호를 바꾼 값임
};

struct SearchResult {
    VectorId id{0};
    float score{0.0f};

    // 점수가 같으면 작은 ID를 먼저 골라 매번 같은 순서로 반환함
    bool operator<(const SearchResult& other) const noexcept {
        return score < other.score || (score == other.score && id < other.id);
    }
    bool operator>(const SearchResult& other) const noexcept {
        return other < *this;
    }
};

/// 배열의 시작 주소를 기본 32바이트 경계에 맞춰 할당함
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

    /// 원소 n개를 담을 공간을 반환하며 크기가 넘치거나 할당에 실패하면 예외를 발생시킴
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

    /// 할당한 운영체제 함수에 맞춰 메모리를 해제함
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

} // cve 이름 공간 끝
