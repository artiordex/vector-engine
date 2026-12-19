// =============================================================================
// 파일명: vector_store.hpp
// 경로: include/cve/vector_store.hpp
// 목적: 같은 차원의 벡터를 배열에 이어서 보관하는 저장소를 정의함
// 작성자: AI전략팀
// 작성일: 2026-10-01
// 수정일: 2026-12-17
// =============================================================================

#pragma once

#include <cstddef>
#include <span>
#include "cve/common.hpp"

namespace cve {

/// 벡터 한 개를 한 행으로 보고 모든 행을 한 배열에 이어서 저장함
/// 배열 시작 주소를 32바이트 경계에 맞추며 행마다 같은 수의 실수를 저장함
class VectorStore {
public:
    /// 한 행의 숫자 개수인 dimension은 1 이상이어야 함
    explicit VectorStore(std::size_t dimension);
    ~VectorStore() = default;

    VectorStore(const VectorStore&) = default;
    VectorStore& operator=(const VectorStore&) = default;
    VectorStore(VectorStore&&) noexcept = default;
    VectorStore& operator=(VectorStore&&) noexcept = default;

    /// 한 행을 복사하고 새 ID를 반환함 크기가 다르거나 무한대 또는 NaN이 있으면 거부함
    VectorId add_vector(std::span<const float> vec);
    /// 포인터로 넘길 때는 호출자가 한 행을 모두 읽을 수 있도록 보장해야 함
    VectorId add_vector(const float* vec_data);
    /// 기존 ID의 값만 바꿈 없는 ID를 지정하면 범위 오류가 발생함
    void set_vector(VectorId id, std::span<const float> vec);

    /// n_vectors × dimension개의 숫자를 먼저 검사한 후 한꺼번에 넣고 첫 ID를 반환함
    /// 행이 0개라면 새 ID가 생기지 않으므로 반환값으로 조회하면 안 됨
    VectorId add_batch(const float* batch_data, std::size_t n_vectors);

    /// 해당 행의 시작 주소를 반환함 없는 ID는 nullptr이며 재할당하거나 비우면 주소를 다시 받아야 함
    [[nodiscard]] const float* get_vector(VectorId id) const noexcept;
    [[nodiscard]] std::size_t size() const noexcept { return count_; }
    [[nodiscard]] std::size_t dimension() const noexcept { return dimension_; }
    [[nodiscard]] bool empty() const noexcept { return count_ == 0; }
    /// capacity는 미리 확보할 벡터 개수임
    void reserve(std::size_t capacity);
    /// 모든 행을 지우고 다음 ID를 0으로 초기화함
    void clear() noexcept;
    /// 전체 배열의 시작 주소임 ID에 dimension을 곱한 위치에서 해당 행이 시작함
    [[nodiscard]] const float* raw_data() const noexcept { return data_.data(); }

private:
    std::size_t dimension_{0};
    std::size_t count_{0};
    AlignedFloatVector data_;
};

} // cve 이름 공간 끝
