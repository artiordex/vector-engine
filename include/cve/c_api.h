#ifndef CVE_C_API_H
#define CVE_C_API_H

#include <stddef.h>
#include <stdint.h>

#if defined(_WIN32)
#  if defined(CVE_BUILD_SHARED)
#    define CVE_API __declspec(dllexport)
#  elif defined(CVE_USE_SHARED)
#    define CVE_API __declspec(dllimport)
#  else
#    define CVE_API
#  endif
#else
#  define CVE_API __attribute__((visibility("default")))
#endif

#ifdef __cplusplus
extern "C" {
#endif

typedef enum cve_status {
    CVE_STATUS_OK = 0,
    CVE_STATUS_INVALID_ARGUMENT = 1,
    CVE_STATUS_DIMENSION_MISMATCH = 2,
    CVE_STATUS_CAPACITY_EXCEEDED = 3,
    CVE_STATUS_BUFFER_TOO_SMALL = 4,
    CVE_STATUS_NUMERIC_ERROR = 5,
    CVE_STATUS_INTERNAL_ERROR = 6,
    CVE_STATUS_RESOURCE_EXHAUSTED = 7,
    CVE_STATUS_NOT_FOUND = 8,
    CVE_STATUS_IO_ERROR = 9
} cve_status;

typedef enum cve_data_kind {
    CVE_DATA_UNKNOWN = 0,
    CVE_DATA_ORIGINAL = 1,
    CVE_DATA_CLEANED = 2
} cve_data_kind;

typedef struct cve_vector_metadata {
    const char* document_id;
    const char* chunk_id;
    cve_data_kind data_kind;
    const char* content_hash;
    const char* embedding_model;
    uint64_t revision;
} cve_vector_metadata;

typedef struct cve_search_filter {
    const char* document_id;      /* NULL means any document. */
    int data_kind;                /* -1 means any; otherwise cve_data_kind. */
    const char* embedding_model;  /* NULL means any model. */
} cve_search_filter;

typedef struct cve_string_buffer {
    char* data;
    size_t capacity;
    size_t required; /* Includes the terminating NUL. */
} cve_string_buffer;

typedef struct cve_vector_metadata_output {
    cve_string_buffer document_id;
    cve_string_buffer chunk_id;
    cve_string_buffer content_hash;
    cve_string_buffer embedding_model;
    cve_data_kind data_kind;
    uint64_t revision;
} cve_vector_metadata_output;

/* Metric values: 0 = squared L2, 1 = cosine distance, 2 = negative inner product. */
CVE_API uint32_t cve_abi_version(void);
CVE_API cve_status cve_index_create_ex(size_t dimension, int metric, void** out_handle);
CVE_API cve_status cve_index_load(const char* path, void** out_handle);
CVE_API cve_status cve_index_save(void* handle, const char* path);
CVE_API cve_status cve_index_set_worker_count(void* handle, size_t worker_count);
CVE_API cve_status cve_index_add_ex(
    void* handle, const float* vector, size_t dimension, uint32_t* out_id);
CVE_API cve_status cve_index_add_with_metadata(
    void* handle, const float* vector, size_t dimension,
    const cve_vector_metadata* metadata, uint32_t* out_id);
/* Vector arrays are contiguous row-major (count * dimension floats). */
CVE_API cve_status cve_index_add_batch(
    void* handle, const float* vectors, size_t n_vectors, size_t dimension,
    uint32_t* out_first_id);
CVE_API cve_status cve_index_add_batch_with_metadata(
    void* handle, const float* vectors, size_t n_vectors, size_t dimension,
    const cve_vector_metadata* metadata, uint32_t* out_first_id);
CVE_API cve_status cve_index_upsert(
    void* handle, const float* vector, size_t dimension,
    const cve_vector_metadata* metadata, uint32_t* out_id);
CVE_API cve_status cve_index_remove(void* handle, uint32_t id);
CVE_API cve_status cve_index_remove_document(
    void* handle, const char* document_id, size_t* out_removed);
CVE_API cve_status cve_index_get_metadata(
    void* handle, uint32_t id, cve_vector_metadata_output* out_metadata);
CVE_API cve_status cve_index_search_ex(
    void* handle, const float* query, size_t dimension, size_t top_k,
    uint32_t* out_ids, float* out_distances, size_t output_capacity,
    size_t* out_count);
CVE_API cve_status cve_index_search_filtered(
    void* handle, const float* query, size_t dimension, size_t top_k,
    const cve_search_filter* filter, uint32_t* out_ids, float* out_distances,
    size_t output_capacity, size_t* out_count);
CVE_API cve_status cve_index_search_batch(
    void* handle, const float* queries, size_t n_queries, size_t dimension,
    size_t top_k, uint32_t* out_ids, float* out_distances,
    size_t output_capacity, size_t* out_counts);
CVE_API cve_status cve_index_search_batch_filtered(
    void* handle, const float* queries, size_t n_queries, size_t dimension,
    size_t top_k, const cve_search_filter* filter,
    uint32_t* out_ids, float* out_distances,
    size_t output_capacity, size_t* out_counts);
CVE_API cve_status cve_index_size_ex(void* handle, size_t* out_size);
CVE_API void cve_index_destroy(void* handle);

/* Compatibility wrappers. Search returns 0 on error; inspect cve_last_error(). */
CVE_API void* cve_index_create(size_t dimension, int metric);
CVE_API int cve_index_add(void* handle, const float* vector, size_t dimension, uint32_t* out_id);
CVE_API size_t cve_index_search(
    void* handle, const float* query, size_t dimension, size_t top_k,
    uint32_t* out_ids, float* out_distances);
CVE_API size_t cve_index_size(void* handle);

/* Batch output rows are packed with stride min(top_k, matching vector count).
   Output capacity counts entries; out_counts must have n_queries entries.
   For metadata output, required lengths include NUL; small buffers cause no partial copy. */
/* Calls on one handle may overlap for reads; destroy must be externally serialized.
   Thread-local text is valid until the next C ABI call on the same thread. */
CVE_API const char* cve_last_error(void);

#ifdef __cplusplus
}
#endif

#endif /* CVE_C_API_H */
