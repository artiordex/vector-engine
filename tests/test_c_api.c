// =============================================================================
// 파일명: test_c_api.c
// 경로: tests/test_c_api.c
// 목적: C 호출에서 잘못된 입력과 작은 출력 공간을 처리하고 파일을 복원하는지 검증함
// 작성자: AI전략팀
// 작성일: 2026-10-02
// 수정일: 2026-12-20
// =============================================================================

#if !defined(_WIN32)
#define _POSIX_C_SOURCE 200809L
#endif

#include "cve/c_api.h"

#include <errno.h>
#include <math.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#include <direct.h>
#include <windows.h>
#else
#include <unistd.h>
#endif

#define CHECK(condition) do { \
    if (!(condition)) { \
        fprintf(stderr, "C ABI check failed at line %d: %s (error: %s)\n", \
                __LINE__, #condition, cve_last_error()); \
        return 1; \
    } \
} while (0)

static const cve_vector_metadata snapshot_metadata = {
    "snapshot-doc", "snapshot-chunk", CVE_DATA_CLEANED,
    "synthetic-hash", "embed-v1", UINT64_C(0xfedcba9876543210)
};
static const float snapshot_vector[] = {0.15f, 0.0f};

static int check_snapshot(void* source, const char* path) {
    void* restored = NULL;
    CHECK(cve_index_save(source, path) == CVE_STATUS_OK);
    CHECK(cve_index_load(path, &restored) == CVE_STATUS_OK && restored != NULL);
    CHECK(cve_index_size(restored) == 4);

    char document[32], chunk[32], hash[32], model[32];
    cve_vector_metadata_output metadata = {
        {document, sizeof(document), 0}, {chunk, sizeof(chunk), 0},
        {hash, sizeof(hash), 0}, {model, sizeof(model), 0}, CVE_DATA_UNKNOWN, 0
    };
    CHECK(cve_index_get_metadata(restored, 3, &metadata) == CVE_STATUS_NOT_FOUND);
    CHECK(cve_index_get_metadata(restored, 4, &metadata) == CVE_STATUS_OK);
    CHECK(strcmp(document, snapshot_metadata.document_id) == 0);
    CHECK(strcmp(chunk, snapshot_metadata.chunk_id) == 0);
    CHECK(strcmp(hash, snapshot_metadata.content_hash) == 0);
    CHECK(strcmp(model, snapshot_metadata.embedding_model) == 0);
    CHECK(metadata.data_kind == snapshot_metadata.data_kind &&
          metadata.revision == snapshot_metadata.revision);

    const cve_search_filter filter = {snapshot_metadata.document_id, CVE_DATA_CLEANED, "embed-v1"};
    uint32_t ids[4];
    float distances[4];
    size_t count = 0;
    CHECK(cve_index_search_filtered(restored, snapshot_vector, 2, 4, &filter,
                                    ids, distances, 4, &count) == CVE_STATUS_OK);
    CHECK(count == 1 && ids[0] == 4 && distances[0] == 0.0f);
    CHECK(cve_index_add_ex(restored, snapshot_vector, 2, &ids[0]) == CVE_STATUS_OK && ids[0] == 5);
    cve_index_destroy(restored);
    CHECK(remove(path) == 0);
    return 0;
}

static int check_max_name_snapshot(void* source, const char* directory) {
#if defined(_WIN32)
    char absolute[MAX_PATH], volume[MAX_PATH], extended[MAX_PATH + 8];
    const DWORD length = GetFullPathNameA(directory, MAX_PATH, absolute, NULL);
    DWORD name_max = 0;
    if (length > 0 && length < MAX_PATH && GetVolumePathNameA(absolute, volume, MAX_PATH)) {
        GetVolumeInformationA(volume, NULL, 0, NULL, &name_max, NULL, NULL, 0);
    }
    if (name_max > 0) {
        const int unc = strncmp(absolute, "\\\\", 2) == 0;
        /* Windows의 전체 경로 길이 제한을 피하고 파일명 길이 제한만 확인하려고 확장 절대 경로를 사용함 */
        snprintf(extended, sizeof(extended), "%s%s", unc ? "\\\\?\\UNC\\" : "\\\\?\\",
                 absolute + (unc ? 2 : 0));
        directory = extended;
    }
    const char separator = '\\';
#else
    const long name_max = pathconf(directory, _PC_NAME_MAX);
    const char separator = '/';
#endif
    if (name_max <= 0) {
        puts("Skipping maximum-name snapshot check: filename limit unavailable");
        return 0;
    }

    const size_t parent_length = strlen(directory);
    CHECK((uintmax_t)name_max <= SIZE_MAX - parent_length - 2);
    char* path = malloc(parent_length + (size_t)name_max + 2);
    CHECK(path != NULL);
    memcpy(path, directory, parent_length);
    path[parent_length] = separator;
    memset(path + parent_length + 1, 'n', (size_t)name_max);
    path[parent_length + 1 + (size_t)name_max] = '\0';

    /* 파일 시스템이 이 이름을 허용하는지 먼저 확인해 엔진 오류와 구분함 */
    FILE* probe = NULL;
#if defined(_WIN32)
    const int open_error = fopen_s(&probe, path, "wb");
#else
    probe = fopen(path, "wb");
    const int open_error = probe ? 0 : errno;
#endif
    if (open_error == ENAMETOOLONG) {
        free(path);
        puts("Skipping maximum-name snapshot check: filesystem rejected the boundary path");
        return 0;
    }
    CHECK(probe != NULL);
    CHECK(fclose(probe) == 0);
    CHECK(remove(path) == 0);
    const int result = check_snapshot(source, path);
    free(path);
    return result;
}

int main(void) {
    void* index = NULL;
    const float vectors[] = {0.0f, 0.0f, 1.0f, 0.0f, 2.0f, 0.0f};
    const float query[] = {0.1f, 0.0f};
    uint32_t first_id = UINT32_MAX;
    size_t count = 0;
    uint32_t ids[4] = {UINT32_MAX, UINT32_MAX, UINT32_MAX, UINT32_MAX};
    float distances[4] = {NAN, NAN, NAN, NAN};

    CHECK(cve_abi_version() == 1);
    const float nearly_orthogonal[] = {-1e-9f, 1.0f};
    float similarity = 7.0f;
    CHECK(cve_cosine_similarity(query, NULL, 2, &similarity) == CVE_STATUS_INVALID_ARGUMENT);
    CHECK(cve_cosine_similarity(query, vectors, 2, NULL) == CVE_STATUS_INVALID_ARGUMENT);
    CHECK(cve_cosine_similarity(query, vectors, 0, &similarity) == CVE_STATUS_INVALID_ARGUMENT);
    CHECK(cve_cosine_similarity(query, vectors, SIZE_MAX, &similarity) == CVE_STATUS_INVALID_ARGUMENT);
    CHECK(similarity == 7.0f);
    CHECK(cve_cosine_similarity(query, nearly_orthogonal, 2, &similarity) == CVE_STATUS_OK);
    CHECK(similarity == -1e-9f);
    CHECK(cve_cosine_similarity(query, vectors, 2, &similarity) == CVE_STATUS_OK);
    CHECK(similarity == 0.0f);
    CHECK(cve_index_create_ex(2, 0, &index) == CVE_STATUS_OK);
    CHECK(index != NULL);
    const uint32_t missing_id = 0;
    CHECK(cve_index_search_subset(index, query, 2, 1, &missing_id, 1, ids, distances, 1, &count)
          == CVE_STATUS_INVALID_ARGUMENT && count == 0);
    CHECK(cve_index_add_batch(index, vectors, 3, 2, &first_id) == CVE_STATUS_OK);
    CHECK(first_id == 0);

    CHECK(cve_index_search_ex(index, query, 2, 3, ids, distances, 2, &count)
          == CVE_STATUS_BUFFER_TOO_SMALL);
    CHECK(count == 3);
    CHECK(cve_index_search_ex(index, query, 2, 3, ids, distances, 3, &count)
          == CVE_STATUS_OK);
    CHECK(count == 3 && ids[0] == 0 && ids[1] == 1 && ids[2] == 2);
    CHECK(distances[0] > 0.0099f && distances[0] < 0.0101f);

    {
        const uint32_t allowed[] = {1, 2};
        const uint32_t repeated[] = {1, 1};
        CHECK(cve_index_search_subset(index, query, 2, 1, allowed, 2, ids, distances, 1, &count)
              == CVE_STATUS_OK && count == 1 && ids[0] == 1);
        CHECK(cve_index_search_subset(index, query, 2, 1, NULL, 0, ids, distances, 1, &count)
              == CVE_STATUS_OK && count == 0);
        CHECK(cve_index_search_subset(index, query, 2, 1, repeated, 2, ids, distances, 1, &count)
              == CVE_STATUS_INVALID_ARGUMENT && count == 0);
        CHECK(cve_index_search_subset(index, query, 2, 0, repeated, 2, ids, distances, 0, &count)
              == CVE_STATUS_INVALID_ARGUMENT && count == 0);
        CHECK(cve_index_search_subset(index, query, 2, 0, allowed, 2, NULL, NULL, 0, &count)
              == CVE_STATUS_OK && count == 0);
        const float queries[] = {0.1f, 0.0f, 1.9f, 0.0f};
        uint32_t batch_ids[2] = {UINT32_MAX, UINT32_MAX};
        float batch_distances[2] = {NAN, NAN};
        size_t batch_counts[2] = {0, 0};
        CHECK(cve_index_search_batch(index, queries, 2, 2, 1,
                                     batch_ids, batch_distances, 2, batch_counts)
              == CVE_STATUS_OK);
        CHECK(batch_counts[0] == 1 && batch_counts[1] == 1);
        CHECK(batch_ids[0] == 0 && batch_ids[1] == 2);
    }

    CHECK(cve_index_set_worker_count(index, 2) == CVE_STATUS_OK);
    const float non_finite_values[] = {NAN, INFINITY, -INFINITY};
    for (size_t i = 0; i < sizeof(non_finite_values) / sizeof(non_finite_values[0]); ++i) {
        const float invalid_batch[] = {3.0f, 0.0f, non_finite_values[i], 0.0f};
        const float* invalid_vector = invalid_batch + 2;
        similarity = 7.0f;
        CHECK(cve_cosine_similarity(invalid_vector, query, 2, &similarity)
              == CVE_STATUS_INVALID_ARGUMENT && similarity == 7.0f);
        CHECK(cve_cosine_similarity(vectors, invalid_vector, 2, &similarity)
              == CVE_STATUS_INVALID_ARGUMENT && similarity == 7.0f);
        uint32_t new_id = UINT32_MAX;
        CHECK(cve_index_add_ex(index, invalid_vector, 2, &new_id)
              == CVE_STATUS_INVALID_ARGUMENT);
        CHECK(cve_index_size(index) == 3);
        CHECK(cve_index_add_batch(index, invalid_batch, 2, 2, &new_id)
              == CVE_STATUS_INVALID_ARGUMENT);
        CHECK(cve_index_size(index) == 3);
        CHECK(cve_index_search_ex(index, invalid_vector, 2, 3, ids, distances, 3, &count)
              == CVE_STATUS_INVALID_ARGUMENT);

        /* 여러 질의 중 하나가 실패하면 정상인 행의 결과까지 모두 쓰지 않아야 함 */
        uint32_t untouched_ids[2] = {71, 72};
        float untouched_distances[2] = {73.0f, 74.0f};
        size_t untouched_counts[2] = {75, 76};
        CHECK(cve_index_search_batch(index, invalid_batch, 2, 2, 1,
                                     untouched_ids, untouched_distances, 2, untouched_counts)
              == CVE_STATUS_INVALID_ARGUMENT);
        CHECK(untouched_ids[0] == 71 && untouched_ids[1] == 72);
        CHECK(untouched_distances[0] == 73.0f && untouched_distances[1] == 74.0f);
        CHECK(untouched_counts[0] == 75 && untouched_counts[1] == 76);

        CHECK(cve_index_search_ex(index, vectors, 2, 3, ids, distances, 3, &count)
              == CVE_STATUS_OK);
        CHECK(count == 3 && ids[0] == 0 && ids[1] == 1 && ids[2] == 2);
        CHECK(distances[0] == 0.0f && distances[1] == 1.0f && distances[2] == 4.0f);
    }

    {
        const float tagged_vector[] = {0.15f, 0.0f};
        cve_vector_metadata metadata = {
            "doc-a", "chunk-1", CVE_DATA_CLEANED, "sha-clean", "embed-v1", 3
        };
        uint32_t tagged_id = UINT32_MAX;
        CHECK(cve_index_add_with_metadata(index, tagged_vector, 2, &metadata, &tagged_id)
              == CVE_STATUS_OK);
        CHECK(tagged_id == 3);

        cve_search_filter filter = {"doc-a", CVE_DATA_CLEANED, "embed-v1"};
        CHECK(cve_index_search_filtered(index, query, 2, 4, &filter,
                                        ids, distances, 4, &count) == CVE_STATUS_OK);
        CHECK(count == 1 && ids[0] == tagged_id);

        char document_id[32] = {0};
        char chunk_id[32] = {0};
        char content_hash[32] = {0};
        char embedding_model[32] = {0};
        cve_vector_metadata_output output = {
            {NULL, 0, 0}, {NULL, 0, 0}, {NULL, 0, 0}, {NULL, 0, 0},
            CVE_DATA_UNKNOWN, 0
        };
        CHECK(cve_index_get_metadata(index, tagged_id, &output) == CVE_STATUS_BUFFER_TOO_SMALL);
        CHECK(output.document_id.required == sizeof("doc-a"));
        output.document_id.data = document_id;
        output.document_id.capacity = sizeof(document_id);
        output.chunk_id.data = chunk_id;
        output.chunk_id.capacity = sizeof(chunk_id);
        output.content_hash.data = content_hash;
        output.content_hash.capacity = sizeof(content_hash);
        output.embedding_model.data = embedding_model;
        output.embedding_model.capacity = sizeof(embedding_model);
        CHECK(cve_index_get_metadata(index, tagged_id, &output) == CVE_STATUS_OK);
        CHECK(output.data_kind == CVE_DATA_CLEANED && output.revision == 3);
        CHECK(document_id[0] == 'd' && chunk_id[0] == 'c' && content_hash[0] == 's');

        const float replacement[] = {0.12f, 0.0f};
        metadata.revision = 4;
        uint32_t upsert_id = UINT32_MAX;
        CHECK(cve_index_upsert(index, replacement, 2, &metadata, &upsert_id) == CVE_STATUS_OK);
        CHECK(upsert_id == tagged_id && cve_index_size(index) == 4);
        size_t removed = 0;
        CHECK(cve_index_remove_document(index, "doc-a", &removed) == CVE_STATUS_OK);
        CHECK(removed == 1 && cve_index_size(index) == 3);
    }

    CHECK(cve_index_size_ex(index, &count) == CVE_STATUS_OK && count == 3);
    CHECK(cve_index_search_ex(index, query, 1, 1, ids, distances, 1, &count)
          == CVE_STATUS_DIMENSION_MISMATCH);
    {
        uint32_t id = UINT32_MAX;
        CHECK(cve_index_add_with_metadata(index, snapshot_vector, 2, &snapshot_metadata, &id)
              == CVE_STATUS_OK);
        CHECK(id == 4);
        CHECK(cve_index_save(index, "") == CVE_STATUS_INVALID_ARGUMENT);

#if defined(_WIN32)
        char directory[64];
        snprintf(directory, sizeof(directory), "cve-c-api-%lu", (unsigned long)GetCurrentProcessId());
        CHECK(_mkdir(directory) == 0);
#else
        char directory[] = "cve-c-api-XXXXXX";
        CHECK(mkdtemp(directory) != NULL);
#endif
        char snapshot[sizeof(directory) + sizeof("/snapshot.idx")];
        snprintf(snapshot, sizeof(snapshot), "%s/snapshot.idx", directory);
        CHECK(check_snapshot(index, snapshot) == 0);
        CHECK(check_max_name_snapshot(index, directory) == 0);
#if defined(_WIN32)
        CHECK(_rmdir(directory) == 0);
#else
        CHECK(rmdir(directory) == 0);
#endif
        cve_index_destroy(index);
    }
    return 0;
}
