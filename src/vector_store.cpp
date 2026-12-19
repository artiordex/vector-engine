// =============================================================================
// 파일명: vector_store.cpp
// 경로: src/vector_store.cpp
// 목적: 벡터의 크기와 값을 검사하고 각 행을 연속된 메모리에 저장함
// 작성자: AI전략팀
// 작성일: 2026-10-01
// 수정일: 2026-12-17
// =============================================================================

#include "cve/vector_store.hpp"

#include <cmath>
#include <cstring>
#include <limits>
#include <stdexcept>
#include <vector>

namespace cve {
namespace {

std::size_t checked_product(std::size_t left, std::size_t right, const char* message) {
    // 곱한 뒤에는 큰 값이 작은 값으로 바뀔 수 있어 최대 크기를 먼저 나눠 확인함
    if (right != 0 && left > std::numeric_limits<std::size_t>::max() / right) {
        throw std::length_error(message);
    }
    return left * right;
}

void validate_finite(const float* values, std::size_t count) {
    for (std::size_t i = 0; i < count; ++i) {
        if (!std::isfinite(values[i])) {
            throw std::invalid_argument("vector values must be finite");
        }
    }
}

} // 내부 함수 영역 끝

VectorStore::VectorStore(std::size_t dimension) : dimension_(dimension) {
    if (dimension_ == 0) {
        throw std::invalid_argument("vector dimension must be positive");
    }
    (void)checked_product(dimension_, sizeof(float), "vector dimension is too large");
}

VectorId VectorStore::add_vector(std::span<const float> vec) {
    if (vec.size() != dimension_) {
        throw std::invalid_argument("input vector dimension does not match the store");
    }
    return add_batch(vec.data(), 1);
}

VectorId VectorStore::add_vector(const float* vec_data) {
    if (!vec_data) throw std::invalid_argument("vector pointer must not be null");
    return add_batch(vec_data, 1);
}

void VectorStore::set_vector(VectorId id, std::span<const float> vec) {
    if (static_cast<std::size_t>(id) >= count_) {
        throw std::out_of_range("vector ID does not exist");
    }
    if (vec.size() != dimension_) {
        throw std::invalid_argument("input vector dimension does not match the store");
    }
    validate_finite(vec.data(), vec.size());
    float* destination = data_.data() + static_cast<std::size_t>(id) * dimension_;
    // 기존 행을 입력으로 받을 때 읽는 곳과 쓰는 곳이 겹칠 수 있어 memmove로 복사함
    std::memmove(destination, vec.data(), dimension_ * sizeof(float));
}

VectorId VectorStore::add_batch(const float* batch_data, std::size_t n_vectors) {
    if (n_vectors == 0) {
        return count_ <= std::numeric_limits<VectorId>::max()
            ? static_cast<VectorId>(count_)
            : std::numeric_limits<VectorId>::max();
    }
    if (!batch_data) throw std::invalid_argument("batch data pointer must not be null");

    constexpr std::uint64_t id_limit =
        static_cast<std::uint64_t>(std::numeric_limits<VectorId>::max()) + 1ULL;
    constexpr std::uint64_t size_limit =
        static_cast<std::uint64_t>(std::numeric_limits<std::size_t>::max());
    constexpr std::uint64_t max_count = id_limit < size_limit ? id_limit : size_limit;
    if (static_cast<std::uint64_t>(count_) > max_count ||
        static_cast<std::uint64_t>(n_vectors) > max_count - static_cast<std::uint64_t>(count_)) {
        throw std::length_error("vector ID capacity exhausted");
    }

    const std::size_t value_count = checked_product(
        n_vectors, dimension_, "batch vector element count is too large");
    const std::size_t input_bytes = checked_product(
        value_count, sizeof(float), "batch vector byte size is too large");
    if (value_count > data_.max_size() - data_.size()) {
        throw std::length_error("vector store capacity exceeded");
    }
    validate_finite(batch_data, value_count);

    // 저장소에 있는 행을 다시 추가할 때는 배열을 늘리면 원래 주소가 무효가 될 수 있어 먼저 복사함
    std::vector<float> staged;
    if (!data_.empty()) {
        const auto source = reinterpret_cast<std::uintptr_t>(batch_data);
        const auto store = reinterpret_cast<std::uintptr_t>(data_.data());
        const std::size_t store_bytes = data_.size() * sizeof(float);
        if (input_bytes > std::numeric_limits<std::uintptr_t>::max() - source ||
            store_bytes > std::numeric_limits<std::uintptr_t>::max() - store) {
            throw std::length_error("vector address range overflow");
        }
        const auto source_end = source + input_bytes;
        const auto store_end = store + store_bytes;
        if (source < store_end && source_end > store) {
            staged.assign(batch_data, batch_data + value_count);
            batch_data = staged.data();
        }
    }

    const std::size_t first_id = count_;
    const std::size_t old_elements = data_.size();
    data_.resize(old_elements + value_count);
    std::memcpy(data_.data() + old_elements, batch_data, input_bytes);
    count_ += n_vectors;
    return static_cast<VectorId>(first_id);
}

const float* VectorStore::get_vector(VectorId id) const noexcept {
    if (static_cast<std::size_t>(id) >= count_) return nullptr;
    return data_.data() + static_cast<std::size_t>(id) * dimension_;
}

void VectorStore::reserve(std::size_t capacity) {
    const std::size_t elements = checked_product(
        capacity, dimension_, "requested vector store capacity is too large");
    if (elements > data_.max_size()) {
        throw std::length_error("requested vector store capacity exceeds allocator limits");
    }
    data_.reserve(elements);
}

void VectorStore::clear() noexcept {
    data_.clear();
    count_ = 0;
}

} // cve 이름 공간 끝
