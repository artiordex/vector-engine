#include "cve/vector_store.hpp"
#include <stdexcept>
#include <cstring>

namespace cve {

VectorStore::VectorStore(std::size_t dimension)
    : dimension_(dimension), count_(0) {
    if (dimension_ == 0) {
        throw std::invalid_argument("벡터 차원은 0보다 커야 합니다.");
    }
}

VectorId VectorStore::add_vector(std::span<const float> vec) {
    if (vec.size() != dimension_) {
        throw std::invalid_argument("입력 벡터 차원이 저장소 설정과 일치하지 않습니다.");
    }
    return add_vector(vec.data());
}

VectorId VectorStore::add_vector(const float* vec_data) {
    if (!vec_data) {
        throw std::invalid_argument("유효하지 않은 널 포인터입니다.");
    }

    std::size_t old_size = data_.size();
    data_.resize(old_size + dimension_);
    std::memcpy(data_.data() + old_size, vec_data, dimension_ * sizeof(float));

    VectorId new_id = static_cast<VectorId>(count_++);
    return new_id;
}

const float* VectorStore::get_vector(VectorId id) const noexcept {
    if (id >= count_) {
        return nullptr;
    }
    return data_.data() + (static_cast<std::size_t>(id) * dimension_);
}

void VectorStore::reserve(std::size_t capacity) {
    data_.reserve(capacity * dimension_);
}

void VectorStore::clear() noexcept {
    data_.clear();
    count_ = 0;
}

} // namespace cve
