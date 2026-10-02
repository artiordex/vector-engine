#pragma once

#include <cstdint>
#include <filesystem>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>
#include <unordered_map>

#include "cve/common.hpp"
#include "cve/vector_store.hpp"

namespace cve {

enum class DataKind : std::uint8_t {
    Unknown = 0,
    Original = 1,
    Cleaned = 2
};

// Provenance used to connect a vector to its source/refined document chunk.
struct VectorMetadata {
    std::string document_id;
    std::string chunk_id;
    DataKind data_kind{DataKind::Unknown};
    std::string content_hash;
    std::string embedding_model;
    std::uint64_t revision{0};
};

struct SearchFilter {
    std::optional<std::string> document_id;
    std::optional<DataKind> data_kind;
    std::optional<std::string> embedding_model;
};

// Exact nearest-neighbor index with stable insertion IDs and tombstone deletion.
class IndexFlat {
public:
    IndexFlat(std::size_t dimension, MetricType metric = MetricType::L2);
    ~IndexFlat() = default;
    IndexFlat(const IndexFlat&) = default;
    IndexFlat& operator=(const IndexFlat&) = default;
    IndexFlat(IndexFlat&&) noexcept = default;
    IndexFlat& operator=(IndexFlat&&) noexcept = default;

    VectorId add(std::span<const float> vec);
    VectorId add(std::span<const float> vec, VectorMetadata metadata);
    VectorId add(const float* vec_data);
    VectorId upsert(std::span<const float> vec, VectorMetadata metadata);
    void add_batch(const float* batch_data, std::size_t n_vectors);
    void add_batch(const float* batch_data, std::size_t n_vectors,
                   std::span<const VectorMetadata> metadata);

    [[nodiscard]] bool remove(VectorId id);
    [[nodiscard]] std::size_t remove_document(std::string_view document_id);
    [[nodiscard]] const VectorMetadata* metadata(VectorId id) const noexcept;

    [[nodiscard]] std::vector<SearchResult> search(
        std::span<const float> query, std::size_t top_k) const;
    [[nodiscard]] std::vector<SearchResult> search(
        std::span<const float> query, std::size_t top_k, const SearchFilter& filter) const;
    [[nodiscard]] std::vector<SearchResult> search(
        const float* query, std::size_t top_k) const;
    [[nodiscard]] std::vector<SearchResult> search(
        const float* query, std::size_t top_k, const SearchFilter& filter) const;

    [[nodiscard]] std::vector<std::vector<SearchResult>> search_batch(
        const float* queries, std::size_t n_queries, std::size_t top_k,
        const SearchFilter& filter = {}, std::size_t worker_count = 0) const;

    [[nodiscard]] std::size_t size() const noexcept { return live_count_; }
    [[nodiscard]] std::size_t slots() const noexcept { return store_.size(); }
    [[nodiscard]] std::size_t dimension() const noexcept { return dimension_; }
    [[nodiscard]] MetricType metric() const noexcept { return metric_; }
    [[nodiscard]] const VectorStore& store() const noexcept { return store_; }

    void save(const std::filesystem::path& path) const;
    [[nodiscard]] static IndexFlat load(const std::filesystem::path& path);

private:
    [[nodiscard]] std::string identity_key(const VectorMetadata& metadata) const;
    void validate_metadata(const VectorMetadata& metadata) const;
    [[nodiscard]] bool matches_filter(VectorId id, const SearchFilter& filter) const noexcept;

    std::size_t dimension_{0};
    MetricType metric_{MetricType::L2};
    VectorStore store_;
    std::vector<VectorMetadata> metadata_;
    std::vector<std::uint8_t> active_;
    std::size_t live_count_{0};
    std::unordered_map<std::string, VectorId> identity_to_id_;
};

} // namespace cve
