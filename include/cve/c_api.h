// =============================================================================
// 파일명: c_api.h
// 경로: include/cve/c_api.h
// 목적: C와 다른 언어에서 벡터 검색 엔진을 호출하는 방법을 정의함
// 작성자: AI전략팀
// 작성일: 2026-10-02
// 수정일: 2026-12-20
// =============================================================================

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

/// 함수가 성공하면 CVE_STATUS_OK를 반환함 실패 원인은 같은 스레드에서 cve_last_error()로 확인함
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

/// 문서의 원본과 정제본을 구별함 종류가 기록되지 않은 값은 UNKNOWN임
typedef enum cve_data_kind {
    CVE_DATA_UNKNOWN = 0,
    CVE_DATA_ORIGINAL = 1,
    CVE_DATA_CLEANED = 2
} cve_data_kind;

/// 문서 ID와 조각 ID는 함께 입력하거나 함께 비워 둠 문자열은 NUL로 끝나야 함
typedef struct cve_vector_metadata {
    const char* document_id;
    const char* chunk_id;
    cve_data_kind data_kind;
    const char* content_hash;
    const char* embedding_model;
    uint64_t revision;
} cve_vector_metadata;

typedef struct cve_search_filter {
    const char* document_id;      /* NULL이면 모든 문서를 포함함 */
    int data_kind;                /* -1이면 전체, 0이면 종류가 미상인 항목만 포함함 */
    const char* embedding_model;  /* NULL이면 모든 모델을 포함함 */
} cve_search_filter;

typedef struct cve_string_buffer {
    char* data;
    size_t capacity;
    size_t required; /* 문자열 끝을 나타내는 NUL까지 포함한 바이트 수임 */
} cve_string_buffer;

typedef struct cve_vector_metadata_output {
    cve_string_buffer document_id;
    cve_string_buffer chunk_id;
    cve_string_buffer content_hash;
    cve_string_buffer embedding_model;
    cve_data_kind data_kind;
    uint64_t revision;
} cve_vector_metadata_output;

/// C 함수 호출 규격의 버전을 반환함 현재 버전은 1임
CVE_API uint32_t cve_abi_version(void);
/// 유한한 좌표가 dimension개인 두 배열의 코사인 유사도 -1~1을 계산함
/// 차원은 1 이상이며 영벡터의 유사도는 0임 성공할 때만 out_similarity에 기록함
CVE_API cve_status cve_cosine_similarity(
    const float* a, const float* b, size_t dimension, float* out_similarity);
/// 차원이 1 이상인 빈 색인을 만들어 out_handle에 기록함 거리 기준은 0이 제곱 거리, 1이 코사인 거리, 2가 음의 내적임
CVE_API cve_status cve_index_create_ex(size_t dimension, int metric, void** out_handle);
/// 저장 파일을 검사해 색인을 복원하고 새 핸들을 out_handle에 기록함
CVE_API cve_status cve_index_load(const char* path, void** out_handle);
/// 삭제한 행과 문서 정보까지 임시 파일에 쓴 뒤 지정한 경로의 파일을 교체함
CVE_API cve_status cve_index_save(void* handle, const char* path);
/// 여러 질의를 동시에 처리할 스레드 수를 지정함 0이면 자동으로 정함
CVE_API cve_status cve_index_set_worker_count(void* handle, size_t worker_count);
/// 색인 차원과 같은 수의 유한한 실수를 한 행으로 복사해 out_id에 새 ID를 기록함
CVE_API cve_status cve_index_add_ex(
    void* handle, const float* vector, size_t dimension, uint32_t* out_id);
/// 벡터와 문서 정보를 함께 추가함 같은 문서·조각·종류·모델 조합이 검색 대상에 이미 있으면 거부함
CVE_API cve_status cve_index_add_with_metadata(
    void* handle, const float* vector, size_t dimension,
    const cve_vector_metadata* metadata, uint32_t* out_id);
/// n_vectors × dimension개의 실수를 행 순서로 이어서 전달함 행이 하나 이상이면 첫 ID를 기록함
CVE_API cve_status cve_index_add_batch(
    void* handle, const float* vectors, size_t n_vectors, size_t dimension,
    uint32_t* out_first_id);
/// 벡터마다 같은 순서로 문서 정보를 하나씩 전달함 성공하면 첫 ID를 기록함
CVE_API cve_status cve_index_add_batch_with_metadata(
    void* handle, const float* vectors, size_t n_vectors, size_t dimension,
    const cve_vector_metadata* metadata, uint32_t* out_first_id);
/// 문서 ID와 조각 ID를 반드시 지정함 같은 조합은 갱신하고 새 조합은 추가한 뒤 해당 ID를 기록함
CVE_API cve_status cve_index_upsert(
    void* handle, const float* vector, size_t dimension,
    const cve_vector_metadata* metadata, uint32_t* out_id);
/// 해당 ID를 검색에서 제외함 없거나 이미 삭제한 ID는 NOT_FOUND를 반환함
CVE_API cve_status cve_index_remove(void* handle, uint32_t id);
/// 한 문서의 모든 조각을 검색에서 빼고 out_removed에 이번에 제외한 개수를 기록함
CVE_API cve_status cve_index_remove_document(
    void* handle, const char* document_id, size_t* out_removed);
/// ID에 연결된 문서 정보를 읽음 공간이 부족하면 각 required에 필요한 크기만 기록하므로 공간 확보 후 다시 호출함
CVE_API cve_status cve_index_get_metadata(
    void* handle, uint32_t id, cve_vector_metadata_output* out_metadata);
/// 가까운 순서대로 최대 top_k개를 두 배열에 기록함 output_capacity는 각 배열에 들어가는 결과 개수임
/// 공간이 부족하면 결과를 복사하지 않고 out_count에 필요한 개수를 기록함
CVE_API cve_status cve_index_search_ex(
    void* handle, const float* query, size_t dimension, size_t top_k,
    uint32_t* out_ids, float* out_distances, size_t output_capacity,
    size_t* out_count);
/// 오름차순으로 중복 없이 나열한 허용 ID만 검색함 0건일 때는 결과도 0건임
CVE_API cve_status cve_index_search_subset(
    void* handle, const float* query, size_t dimension, size_t top_k,
    const uint32_t* allowed_ids, size_t allowed_count, uint32_t* out_ids,
    float* out_distances, size_t output_capacity, size_t* out_count);
/// 지정한 조건을 모두 만족하는 항목 중에서 검색함 filter가 NULL이면 조건을 적용하지 않음
CVE_API cve_status cve_index_search_filtered(
    void* handle, const float* query, size_t dimension, size_t top_k,
    const cve_search_filter* filter, uint32_t* out_ids, float* out_distances,
    size_t output_capacity, size_t* out_count);
/// 질의 n_queries개를 행 순서대로 전달함 out_counts에는 질의마다 한 칸씩 필요함
/// 각 결과 배열에 행 사이의 빈칸 없이 이어서 기록함 output_capacity는 한 배열의 전체 원소 수임
CVE_API cve_status cve_index_search_batch(
    void* handle, const float* queries, size_t n_queries, size_t dimension,
    size_t top_k, uint32_t* out_ids, float* out_distances,
    size_t output_capacity, size_t* out_counts);
/// 전체 질의에 같은 조건을 적용함 한 행의 결과 수는 top_k와 조건에 맞는 벡터 수 중 작은 값임
CVE_API cve_status cve_index_search_batch_filtered(
    void* handle, const float* queries, size_t n_queries, size_t dimension,
    size_t top_k, const cve_search_filter* filter,
    uint32_t* out_ids, float* out_distances,
    size_t output_capacity, size_t* out_counts);
/// 삭제한 행을 제외한 벡터 수를 out_size에 기록함
CVE_API cve_status cve_index_size_ex(void* handle, size_t* out_size);
/// 같은 핸들로 여러 검색을 동시에 실행할 수 있음 모든 호출이 끝난 뒤 핸들을 한 번만 해제해야 함
CVE_API void cve_index_destroy(void* handle);

/// 기존 호출 방식에 맞춘 생성 함수임 실패하면 NULL을 반환함
CVE_API void* cve_index_create(size_t dimension, int metric);
/// 성공하면 0, 실패하면 -1을 반환하는 호환 함수임
CVE_API int cve_index_add(void* handle, const float* vector, size_t dimension, uint32_t* out_id);
/// 결과 배열은 각각 top_k칸 이상이어야 함 결과가 없거나 실패하면 0을 반환하므로 cve_last_error()로 구분함
CVE_API size_t cve_index_search(
    void* handle, const float* query, size_t dimension, size_t top_k,
    uint32_t* out_ids, float* out_distances);
/// 현재 검색할 수 있는 벡터 수를 반환함 실패한 경우에도 0을 반환함
CVE_API size_t cve_index_size(void* handle);

/// 현재 스레드의 최근 오류 설명을 반환함 다음 엔진 호출 전에 필요한 내용을 복사해야 함
CVE_API const char* cve_last_error(void);

#ifdef __cplusplus
}
#endif

#endif /* CVE_C_API_H 선언 끝 */
