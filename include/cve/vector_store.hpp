#pragma once

#include <cstddef>
#include <span>
#include <vector>
#include "cve/common.hpp"

namespace cve {

// 캐시 친화적 32바이트 정렬 연속 메모리 벡터 저장소
class VectorStore {
public:
    explicit VectorStore(std::size_t dimension);
    ~VectorStore() = default;

    VectorStore(const VectorStore&) = default;
    VectorStore& operator=(const VectorStore&) = default;
    VectorStore(VectorStore&&) noexcept = default;
    VectorStore& operator=(VectorStore&&) noexcept = default;

    // 단일 벡터 추가 (내부 VectorId 반환)
    VectorId add_vector(std::span<const float> vec);

    // 원시 포인터 기반 추가
    VectorId add_vector(const float* vec_data);

    // 특정 ID의 벡터 데이터 포인터 조회 (32바이트 정렬 보장)
    [[nodiscard]] const float* get_vector(VectorId id) const noexcept;

    // 저장소 메트릭 조회
    [[nodiscard]] std::size_t size() const noexcept { return count_; }
    [[nodiscard]] std::size_t dimension() const noexcept { return dimension_; }
    [[nodiscard]] bool empty() const noexcept { return count_ == 0; }

    // 메모리 선할당
    void reserve(std::size_t capacity);

    // 전체 데이터 클리어
    void clear() noexcept;

    // 연속 원시 버퍼 접근
    [[nodiscard]] const float* raw_data() const noexcept { return data_.data(); }

private:
    std::size_t dimension_{0};
    std::size_t count_{0};
    AlignedFloatVector data_;
};

} // namespace cve
