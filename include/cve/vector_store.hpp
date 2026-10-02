#pragma once

#include <cstddef>
#include <span>
#include "cve/common.hpp"

namespace cve {

// Cache-friendly, 32-byte-aligned contiguous vector storage.
class VectorStore {
public:
    explicit VectorStore(std::size_t dimension);
    ~VectorStore() = default;

    VectorStore(const VectorStore&) = default;
    VectorStore& operator=(const VectorStore&) = default;
    VectorStore(VectorStore&&) noexcept = default;
    VectorStore& operator=(VectorStore&&) noexcept = default;

    VectorId add_vector(std::span<const float> vec);
    VectorId add_vector(const float* vec_data);
    void set_vector(VectorId id, std::span<const float> vec);

    // Adds a flattened batch atomically after validating dimensions and values.
    // Returns the first assigned ID; for an empty batch the value is informational only.
    VectorId add_batch(const float* batch_data, std::size_t n_vectors);

    [[nodiscard]] const float* get_vector(VectorId id) const noexcept;
    [[nodiscard]] std::size_t size() const noexcept { return count_; }
    [[nodiscard]] std::size_t dimension() const noexcept { return dimension_; }
    [[nodiscard]] bool empty() const noexcept { return count_ == 0; }
    void reserve(std::size_t capacity);
    void clear() noexcept;
    [[nodiscard]] const float* raw_data() const noexcept { return data_.data(); }

private:
    std::size_t dimension_{0};
    std::size_t count_{0};
    AlignedFloatVector data_;
};

} // namespace cve
