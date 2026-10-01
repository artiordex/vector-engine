#include "cve/index_flat.hpp"
#include "cve/distance.hpp"
#include <queue>
#include <algorithm>
#include <stdexcept>

namespace cve {

IndexFlat::IndexFlat(std::size_t dimension, MetricType metric)
    : dimension_(dimension), metric_(metric), store_(dimension) {}

VectorId IndexFlat::add(std::span<const float> vec) {
    return store_.add_vector(vec);
}

VectorId IndexFlat::add(const float* vec_data) {
    return store_.add_vector(vec_data);
}

void IndexFlat::add_batch(const float* batch_data, std::size_t n_vectors) {
    if (!batch_data && n_vectors > 0) {
        throw std::invalid_argument("배치 데이터가 유효하지 않습니다.");
    }
    store_.reserve(store_.size() + n_vectors);
    for (std::size_t i = 0; i < n_vectors; ++i) {
        store_.add_vector(batch_data + (i * dimension_));
    }
}

std::vector<SearchResult> IndexFlat::search(std::span<const float> query, std::size_t top_k) const {
    if (query.size() != dimension_) {
        throw std::invalid_argument("쿼리 벡터 차원이 일치하지 않습니다.");
    }
    return search(query.data(), top_k);
}

std::vector<SearchResult> IndexFlat::search(const float* query_data, std::size_t top_k) const {
    std::vector<SearchResult> results;
    if (!query_data || top_k == 0 || store_.empty()) {
        return results;
    }

    std::size_t n = store_.size();
    std::size_t actual_k = std::min(top_k, n);

    // Max-heap: 거리가 먼 항목이 top에 위치
    std::priority_queue<SearchResult> max_heap;

    const float* raw = store_.raw_data();
    for (std::size_t i = 0; i < n; ++i) {
        const float* vec_ptr = raw + (i * dimension_);
        float dist = compute_distance(metric_, query_data, vec_ptr, dimension_);

        if (max_heap.size() < actual_k) {
            max_heap.push(SearchResult{static_cast<VectorId>(i), dist});
        } else if (dist < max_heap.top().score) {
            max_heap.pop();
            max_heap.push(SearchResult{static_cast<VectorId>(i), dist});
        }
    }

    // 힙에서 꺼내어 오름차순(거리 가까운 순)으로 정렬
    results.resize(max_heap.size());
    for (std::size_t i = max_heap.size(); i > 0; --i) {
        results[i - 1] = max_heap.top();
        max_heap.pop();
    }

    return results;
}

} // namespace cve
