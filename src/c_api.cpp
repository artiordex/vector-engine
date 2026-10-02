#include "cve/c_api.h"

#include "cve/index_flat.hpp"

#include <algorithm>
#include <exception>
#include <filesystem>
#include <limits>
#include <memory>
#include <mutex>
#include <new>
#include <shared_mutex>
#include <stdexcept>
#include <string>
#include <system_error>
#include <span>
#include <utility>
#include <vector>

namespace {

struct IndexHandle {
    explicit IndexHandle(std::size_t vector_dimension, cve::MetricType metric)
        : index(vector_dimension, metric), dimension(vector_dimension) {}
    explicit IndexHandle(cve::IndexFlat loaded_index)
        : index(std::move(loaded_index)), dimension(index.dimension()) {}

    cve::IndexFlat index;
    const std::size_t dimension;
    std::size_t worker_count{0}; // 0 selects hardware_concurrency.
    mutable std::shared_mutex mutex;
};

thread_local std::string last_error;

void clear_error() noexcept { last_error.clear(); }

void set_error(const char* message) noexcept {
    try {
        last_error = message ? message : "unknown C++ vector engine error";
    } catch (...) {
        last_error.clear();
    }
}

cve_status set_exception(const std::exception& exception) noexcept {
    set_error(exception.what());
    if (dynamic_cast<const std::invalid_argument*>(&exception)) return CVE_STATUS_INVALID_ARGUMENT;
    if (dynamic_cast<const std::length_error*>(&exception)) return CVE_STATUS_CAPACITY_EXCEEDED;
    if (dynamic_cast<const std::overflow_error*>(&exception)) return CVE_STATUS_NUMERIC_ERROR;
    if (dynamic_cast<const std::bad_array_new_length*>(&exception)) return CVE_STATUS_CAPACITY_EXCEEDED;
    if (dynamic_cast<const std::bad_alloc*>(&exception)) return CVE_STATUS_RESOURCE_EXHAUSTED;
    if (dynamic_cast<const std::filesystem::filesystem_error*>(&exception) ||
        dynamic_cast<const std::system_error*>(&exception) ||
        dynamic_cast<const std::runtime_error*>(&exception)) return CVE_STATUS_IO_ERROR;
    return CVE_STATUS_INTERNAL_ERROR;
}

IndexHandle* checked_handle(void* handle) {
    if (!handle) throw std::invalid_argument("handle must not be null");
    return static_cast<IndexHandle*>(handle);
}

cve::VectorMetadata to_cpp_metadata(const cve_vector_metadata& metadata) {
    cve::VectorMetadata result;
    if (metadata.document_id) result.document_id = metadata.document_id;
    if (metadata.chunk_id) result.chunk_id = metadata.chunk_id;
    if (metadata.content_hash) result.content_hash = metadata.content_hash;
    if (metadata.embedding_model) result.embedding_model = metadata.embedding_model;
    if (metadata.data_kind < CVE_DATA_UNKNOWN || metadata.data_kind > CVE_DATA_CLEANED) {
        throw std::invalid_argument("metadata data_kind must be a valid cve_data_kind");
    }
    result.data_kind = static_cast<cve::DataKind>(metadata.data_kind);
    result.revision = metadata.revision;
    return result;
}

cve::SearchFilter to_cpp_filter(const cve_search_filter* filter) {
    cve::SearchFilter result;
    if (!filter) return result;
    if (filter->document_id) result.document_id = filter->document_id;
    if (filter->embedding_model) result.embedding_model = filter->embedding_model;
    if (filter->data_kind != -1) {
        if (filter->data_kind < CVE_DATA_UNKNOWN || filter->data_kind > CVE_DATA_CLEANED) {
            throw std::invalid_argument("filter data_kind must be -1 or a valid cve_data_kind");
        }
        result.data_kind = static_cast<cve::DataKind>(filter->data_kind);
    }
    return result;
}

void set_required(cve_string_buffer& buffer, const std::string& value) {
    buffer.required = value.size() + 1;
}

bool buffer_too_small(const cve_string_buffer& buffer) noexcept {
    return !buffer.data || buffer.capacity < buffer.required;
}

void copy_string(cve_string_buffer& buffer, const std::string& value) {
    std::copy(value.begin(), value.end(), buffer.data);
    buffer.data[value.size()] = '\0';
}

bool checked_multiply(std::size_t left, std::size_t right, std::size_t& product) noexcept {
    if (right != 0 && left > std::numeric_limits<std::size_t>::max() / right) return false;
    product = left * right;
    return true;
}

cve_status search_one(
    void* handle, const float* query, size_t dimension, size_t top_k,
    const cve_search_filter* filter, uint32_t* out_ids, float* out_distances,
    size_t output_capacity, size_t* out_count) {
    clear_error();
    if (!query || !out_count) {
        set_error("query and out_count are required");
        return CVE_STATUS_INVALID_ARGUMENT;
    }
    *out_count = 0;
    try {
        IndexHandle* index_handle = checked_handle(handle);
        if (dimension != index_handle->dimension) {
            set_error("query dimension does not match the index");
            return CVE_STATUS_DIMENSION_MISMATCH;
        }
        const cve::SearchFilter cpp_filter = to_cpp_filter(filter);
        std::shared_lock lock(index_handle->mutex);
        const auto results = index_handle->index.search(
            std::span<const float>(query, dimension), top_k, cpp_filter);
        *out_count = results.size();
        if (output_capacity < results.size()) {
            set_error("search output capacity is too small");
            return CVE_STATUS_BUFFER_TOO_SMALL;
        }
        if (!results.empty() && (!out_ids || !out_distances)) {
            *out_count = 0;
            set_error("output buffers are required for non-empty results");
            return CVE_STATUS_INVALID_ARGUMENT;
        }
        for (std::size_t i = 0; i < results.size(); ++i) {
            out_ids[i] = results[i].id;
            out_distances[i] = results[i].score;
        }
        return CVE_STATUS_OK;
    } catch (const std::exception& exception) {
        *out_count = 0;
        return set_exception(exception);
    } catch (...) {
        *out_count = 0;
        set_error("failed to search vectors");
        return CVE_STATUS_INTERNAL_ERROR;
    }
}

cve_status search_batch(
    void* handle, const float* queries, size_t n_queries, size_t dimension,
    size_t top_k, const cve_search_filter* filter,
    uint32_t* out_ids, float* out_distances, size_t output_capacity,
    size_t* out_counts) {
    clear_error();
    if (n_queries > 0 && (!queries || !out_counts)) {
        set_error("queries and out_counts are required for a non-empty batch");
        return CVE_STATUS_INVALID_ARGUMENT;
    }
    try {
        IndexHandle* index_handle = checked_handle(handle);
        if (dimension != index_handle->dimension) {
            set_error("query batch dimension does not match the index");
            return CVE_STATUS_DIMENSION_MISMATCH;
        }
        const cve::SearchFilter cpp_filter = to_cpp_filter(filter);
        std::shared_lock lock(index_handle->mutex);
        const auto rows = index_handle->index.search_batch(
            queries, n_queries, top_k, cpp_filter, index_handle->worker_count);
        const std::size_t stride = rows.empty() ? 0 : rows.front().size();
        std::size_t required = 0;
        if (!checked_multiply(n_queries, stride, required)) {
            set_error("search output size overflow");
            return CVE_STATUS_CAPACITY_EXCEEDED;
        }
        if (output_capacity < required) {
            set_error("batch search output capacity is too small");
            return CVE_STATUS_BUFFER_TOO_SMALL;
        }
        if (required > 0 && (!out_ids || !out_distances)) {
            set_error("output buffers are required for non-empty results");
            return CVE_STATUS_INVALID_ARGUMENT;
        }
        for (std::size_t row = 0; row < rows.size(); ++row) {
            out_counts[row] = rows[row].size();
            for (std::size_t col = 0; col < rows[row].size(); ++col) {
                const std::size_t offset = row * stride + col;
                out_ids[offset] = rows[row][col].id;
                out_distances[offset] = rows[row][col].score;
            }
        }
        return CVE_STATUS_OK;
    } catch (const std::exception& exception) {
        return set_exception(exception);
    } catch (...) {
        set_error("failed to search query batch");
        return CVE_STATUS_INTERNAL_ERROR;
    }
}

} // namespace

extern "C" {

uint32_t cve_abi_version(void) {
    clear_error();
    return 1;
}

cve_status cve_index_create_ex(size_t dimension, int metric, void** out_handle) {
    clear_error();
    if (!out_handle) {
        set_error("out_handle must not be null");
        return CVE_STATUS_INVALID_ARGUMENT;
    }
    *out_handle = nullptr;
    if (dimension == 0 || metric < 0 || metric > 2) {
        set_error(dimension == 0 ? "dimension must be positive" : "metric must be 0, 1, or 2");
        return CVE_STATUS_INVALID_ARGUMENT;
    }
    try {
        auto created = std::make_unique<IndexHandle>(
            dimension, static_cast<cve::MetricType>(metric));
        *out_handle = created.release();
        return CVE_STATUS_OK;
    } catch (const std::exception& exception) {
        return set_exception(exception);
    } catch (...) {
        set_error("failed to create index");
        return CVE_STATUS_INTERNAL_ERROR;
    }
}

cve_status cve_index_load(const char* path, void** out_handle) {
    clear_error();
    if (!path || !out_handle) {
        set_error("path and out_handle are required");
        return CVE_STATUS_INVALID_ARGUMENT;
    }
    *out_handle = nullptr;
    try {
        auto loaded = cve::IndexFlat::load(path);
        auto handle = std::make_unique<IndexHandle>(std::move(loaded));
        *out_handle = handle.release();
        return CVE_STATUS_OK;
    } catch (const std::exception& exception) {
        return set_exception(exception);
    } catch (...) {
        set_error("failed to load index snapshot");
        return CVE_STATUS_INTERNAL_ERROR;
    }
}

cve_status cve_index_save(void* handle, const char* path) {
    clear_error();
    if (!path) {
        set_error("path must not be null");
        return CVE_STATUS_INVALID_ARGUMENT;
    }
    try {
        IndexHandle* index_handle = checked_handle(handle);
        std::shared_lock lock(index_handle->mutex);
        index_handle->index.save(path);
        return CVE_STATUS_OK;
    } catch (const std::exception& exception) {
        return set_exception(exception);
    } catch (...) {
        set_error("failed to save index snapshot");
        return CVE_STATUS_INTERNAL_ERROR;
    }
}

cve_status cve_index_set_worker_count(void* handle, size_t worker_count) {
    clear_error();
    try {
        IndexHandle* index_handle = checked_handle(handle);
        std::unique_lock lock(index_handle->mutex);
        index_handle->worker_count = worker_count;
        return CVE_STATUS_OK;
    } catch (const std::exception& exception) {
        return set_exception(exception);
    } catch (...) {
        set_error("failed to set batch worker count");
        return CVE_STATUS_INTERNAL_ERROR;
    }
}

cve_status cve_index_add_ex(
    void* handle, const float* vector, size_t dimension, uint32_t* out_id) {
    clear_error();
    if (!vector || !out_id) {
        set_error("vector and out_id are required");
        return CVE_STATUS_INVALID_ARGUMENT;
    }
    try {
        IndexHandle* index_handle = checked_handle(handle);
        if (dimension != index_handle->dimension) {
            set_error("vector dimension does not match the index");
            return CVE_STATUS_DIMENSION_MISMATCH;
        }
        std::unique_lock lock(index_handle->mutex);
        *out_id = index_handle->index.add(std::span<const float>(vector, dimension));
        return CVE_STATUS_OK;
    } catch (const std::exception& exception) {
        return set_exception(exception);
    } catch (...) {
        set_error("failed to add vector");
        return CVE_STATUS_INTERNAL_ERROR;
    }
}

cve_status cve_index_add_with_metadata(
    void* handle, const float* vector, size_t dimension,
    const cve_vector_metadata* metadata, uint32_t* out_id) {
    clear_error();
    if (!vector || !metadata || !out_id) {
        set_error("vector, metadata, and out_id are required");
        return CVE_STATUS_INVALID_ARGUMENT;
    }
    try {
        IndexHandle* index_handle = checked_handle(handle);
        if (dimension != index_handle->dimension) {
            set_error("vector dimension does not match the index");
            return CVE_STATUS_DIMENSION_MISMATCH;
        }
        auto cpp_metadata = to_cpp_metadata(*metadata);
        std::unique_lock lock(index_handle->mutex);
        *out_id = index_handle->index.add(std::span<const float>(vector, dimension),
                                          std::move(cpp_metadata));
        return CVE_STATUS_OK;
    } catch (const std::exception& exception) {
        return set_exception(exception);
    } catch (...) {
        set_error("failed to add vector metadata");
        return CVE_STATUS_INTERNAL_ERROR;
    }
}

cve_status cve_index_add_batch(
    void* handle, const float* vectors, size_t n_vectors, size_t dimension,
    uint32_t* out_first_id) {
    clear_error();
    if (!out_first_id || (n_vectors > 0 && !vectors)) {
        set_error("out_first_id and non-empty batch data are required");
        return CVE_STATUS_INVALID_ARGUMENT;
    }
    try {
        IndexHandle* index_handle = checked_handle(handle);
        if (dimension != index_handle->dimension) {
            set_error("batch dimension does not match the index");
            return CVE_STATUS_DIMENSION_MISMATCH;
        }
        std::unique_lock lock(index_handle->mutex);
        const std::size_t first_id = index_handle->index.slots();
        index_handle->index.add_batch(vectors, n_vectors);
        *out_first_id = first_id <= std::numeric_limits<uint32_t>::max()
            ? static_cast<uint32_t>(first_id) : std::numeric_limits<uint32_t>::max();
        return CVE_STATUS_OK;
    } catch (const std::exception& exception) {
        return set_exception(exception);
    } catch (...) {
        set_error("failed to add vector batch");
        return CVE_STATUS_INTERNAL_ERROR;
    }
}

cve_status cve_index_add_batch_with_metadata(
    void* handle, const float* vectors, size_t n_vectors, size_t dimension,
    const cve_vector_metadata* metadata, uint32_t* out_first_id) {
    clear_error();
    if (!out_first_id || (n_vectors > 0 && (!vectors || !metadata))) {
        set_error("out_first_id, vectors, and metadata are required for a non-empty batch");
        return CVE_STATUS_INVALID_ARGUMENT;
    }
    try {
        IndexHandle* index_handle = checked_handle(handle);
        if (dimension != index_handle->dimension) {
            set_error("batch dimension does not match the index");
            return CVE_STATUS_DIMENSION_MISMATCH;
        }
        std::vector<cve::VectorMetadata> cpp_metadata;
        cpp_metadata.reserve(n_vectors);
        for (std::size_t i = 0; i < n_vectors; ++i) cpp_metadata.push_back(to_cpp_metadata(metadata[i]));
        std::unique_lock lock(index_handle->mutex);
        const std::size_t first_id = index_handle->index.slots();
        index_handle->index.add_batch(vectors, n_vectors, cpp_metadata);
        *out_first_id = first_id <= std::numeric_limits<uint32_t>::max()
            ? static_cast<uint32_t>(first_id) : std::numeric_limits<uint32_t>::max();
        return CVE_STATUS_OK;
    } catch (const std::exception& exception) {
        return set_exception(exception);
    } catch (...) {
        set_error("failed to add vector batch with metadata");
        return CVE_STATUS_INTERNAL_ERROR;
    }
}

cve_status cve_index_upsert(
    void* handle, const float* vector, size_t dimension,
    const cve_vector_metadata* metadata, uint32_t* out_id) {
    clear_error();
    if (!vector || !metadata || !out_id) {
        set_error("vector, metadata, and out_id are required");
        return CVE_STATUS_INVALID_ARGUMENT;
    }
    try {
        IndexHandle* index_handle = checked_handle(handle);
        if (dimension != index_handle->dimension) {
            set_error("vector dimension does not match the index");
            return CVE_STATUS_DIMENSION_MISMATCH;
        }
        auto cpp_metadata = to_cpp_metadata(*metadata);
        std::unique_lock lock(index_handle->mutex);
        *out_id = index_handle->index.upsert(std::span<const float>(vector, dimension),
                                             std::move(cpp_metadata));
        return CVE_STATUS_OK;
    } catch (const std::exception& exception) {
        return set_exception(exception);
    } catch (...) {
        set_error("failed to upsert vector");
        return CVE_STATUS_INTERNAL_ERROR;
    }
}

cve_status cve_index_remove(void* handle, uint32_t id) {
    clear_error();
    try {
        IndexHandle* index_handle = checked_handle(handle);
        std::unique_lock lock(index_handle->mutex);
        if (!index_handle->index.remove(id)) {
            set_error("vector ID was not found or was already removed");
            return CVE_STATUS_NOT_FOUND;
        }
        return CVE_STATUS_OK;
    } catch (const std::exception& exception) {
        return set_exception(exception);
    } catch (...) {
        set_error("failed to remove vector");
        return CVE_STATUS_INTERNAL_ERROR;
    }
}

cve_status cve_index_remove_document(
    void* handle, const char* document_id, size_t* out_removed) {
    clear_error();
    if (!document_id || !out_removed) {
        set_error("document_id and out_removed are required");
        return CVE_STATUS_INVALID_ARGUMENT;
    }
    *out_removed = 0;
    try {
        IndexHandle* index_handle = checked_handle(handle);
        std::unique_lock lock(index_handle->mutex);
        *out_removed = index_handle->index.remove_document(document_id);
        return CVE_STATUS_OK;
    } catch (const std::exception& exception) {
        *out_removed = 0;
        return set_exception(exception);
    } catch (...) {
        *out_removed = 0;
        set_error("failed to remove document vectors");
        return CVE_STATUS_INTERNAL_ERROR;
    }
}

cve_status cve_index_get_metadata(
    void* handle, uint32_t id, cve_vector_metadata_output* out_metadata) {
    clear_error();
    if (!out_metadata) {
        set_error("out_metadata must not be null");
        return CVE_STATUS_INVALID_ARGUMENT;
    }
    try {
        IndexHandle* index_handle = checked_handle(handle);
        std::shared_lock lock(index_handle->mutex);
        const auto* metadata = index_handle->index.metadata(id);
        if (!metadata) {
            set_error("vector metadata was not found");
            return CVE_STATUS_NOT_FOUND;
        }
        set_required(out_metadata->document_id, metadata->document_id);
        set_required(out_metadata->chunk_id, metadata->chunk_id);
        set_required(out_metadata->content_hash, metadata->content_hash);
        set_required(out_metadata->embedding_model, metadata->embedding_model);
        if (buffer_too_small(out_metadata->document_id) || buffer_too_small(out_metadata->chunk_id) ||
            buffer_too_small(out_metadata->content_hash) || buffer_too_small(out_metadata->embedding_model)) {
            set_error("one or more metadata output buffers are too small");
            return CVE_STATUS_BUFFER_TOO_SMALL;
        }
        copy_string(out_metadata->document_id, metadata->document_id);
        copy_string(out_metadata->chunk_id, metadata->chunk_id);
        copy_string(out_metadata->content_hash, metadata->content_hash);
        copy_string(out_metadata->embedding_model, metadata->embedding_model);
        out_metadata->data_kind = static_cast<cve_data_kind>(metadata->data_kind);
        out_metadata->revision = metadata->revision;
        return CVE_STATUS_OK;
    } catch (const std::exception& exception) {
        return set_exception(exception);
    } catch (...) {
        set_error("failed to read vector metadata");
        return CVE_STATUS_INTERNAL_ERROR;
    }
}

cve_status cve_index_search_ex(
    void* handle, const float* query, size_t dimension, size_t top_k,
    uint32_t* out_ids, float* out_distances, size_t output_capacity,
    size_t* out_count) {
    return search_one(handle, query, dimension, top_k, nullptr, out_ids,
                      out_distances, output_capacity, out_count);
}

cve_status cve_index_search_filtered(
    void* handle, const float* query, size_t dimension, size_t top_k,
    const cve_search_filter* filter, uint32_t* out_ids, float* out_distances,
    size_t output_capacity, size_t* out_count) {
    return search_one(handle, query, dimension, top_k, filter, out_ids,
                      out_distances, output_capacity, out_count);
}

cve_status cve_index_search_batch(
    void* handle, const float* queries, size_t n_queries, size_t dimension,
    size_t top_k, uint32_t* out_ids, float* out_distances,
    size_t output_capacity, size_t* out_counts) {
    return search_batch(handle, queries, n_queries, dimension, top_k, nullptr,
                        out_ids, out_distances, output_capacity, out_counts);
}

cve_status cve_index_search_batch_filtered(
    void* handle, const float* queries, size_t n_queries, size_t dimension,
    size_t top_k, const cve_search_filter* filter,
    uint32_t* out_ids, float* out_distances,
    size_t output_capacity, size_t* out_counts) {
    return search_batch(handle, queries, n_queries, dimension, top_k, filter,
                        out_ids, out_distances, output_capacity, out_counts);
}

cve_status cve_index_size_ex(void* handle, size_t* out_size) {
    clear_error();
    if (!out_size) {
        set_error("out_size must not be null");
        return CVE_STATUS_INVALID_ARGUMENT;
    }
    *out_size = 0;
    try {
        IndexHandle* index_handle = checked_handle(handle);
        std::shared_lock lock(index_handle->mutex);
        *out_size = index_handle->index.size();
        return CVE_STATUS_OK;
    } catch (const std::exception& exception) {
        return set_exception(exception);
    } catch (...) {
        set_error("failed to read index size");
        return CVE_STATUS_INTERNAL_ERROR;
    }
}

void cve_index_destroy(void* handle) {
    clear_error();
    delete static_cast<IndexHandle*>(handle);
}

void* cve_index_create(size_t dimension, int metric) {
    void* handle = nullptr;
    if (cve_index_create_ex(dimension, metric, &handle) != CVE_STATUS_OK) return nullptr;
    return handle;
}

int cve_index_add(void* handle, const float* vector, size_t dimension, uint32_t* out_id) {
    return cve_index_add_ex(handle, vector, dimension, out_id) == CVE_STATUS_OK ? 0 : -1;
}

size_t cve_index_search(
    void* handle, const float* query, size_t dimension, size_t top_k,
    uint32_t* out_ids, float* out_distances) {
    size_t count = 0;
    if (cve_index_search_ex(handle, query, dimension, top_k, out_ids,
                            out_distances, top_k, &count) != CVE_STATUS_OK) return 0;
    return count;
}

size_t cve_index_size(void* handle) {
    size_t count = 0;
    if (cve_index_size_ex(handle, &count) != CVE_STATUS_OK) return 0;
    return count;
}

const char* cve_last_error(void) { return last_error.c_str(); }

} // extern "C"
