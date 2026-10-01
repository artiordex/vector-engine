#pragma once

#include <vector>
#include <span>
#include "cve/common.hpp"
#include "cve/vector_store.hpp"

namespace cve {

// 정확도 100% 보장 Flat(Brute-force) 인덱스
class IndexFlat {
public:
    IndexFlat(std::size_t dimension, MetricType metric = MetricType::L2);
    ~IndexFlat() = default;

    // 벡터 단건 추가
    VectorId add(std::span<const float> vec);
    VectorId add(const float* vec_data);

    // 벡터 다건 일괄 추가
    void add_batch(const float* batch_data, std::size_t n_vectors);

    // 단일 쿼리 Top-K 최근접 탐색
    [[nodiscard]] std::vector<SearchResult> search(
        std::span<const float> query,
        std::size_t top_k
    ) const;

    [[nodiscard]] std::vector<SearchResult> search(
        const float* query_data,
        std::size_t top_k
    ) const;

    // 메타데이터 조회
    [[nodiscard]] std::size_t size() const noexcept { return store_.size(); }
    [[nodiscard]] std::size_t dimension() const noexcept { return dimension_; }
    [[nodiscard]] MetricType metric() const noexcept { return metric_; }

    // 내부 스토리지 접근
    [[nodiscard]] const VectorStore& store() const noexcept { return store_; }

private:
    std::size_t dimension_{0};
    MetricType metric_{MetricType::L2};
    VectorStore store_;
};

} // namespace cve
