#include "cve/c_api.h"

#include <math.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#define CHECK(condition) do { \
    if (!(condition)) { \
        fprintf(stderr, "C ABI check failed at line %d: %s (error: %s)\n", \
                __LINE__, #condition, cve_last_error()); \
        return 1; \
    } \
} while (0)

int main(void) {
    void* index = NULL;
    const float vectors[] = {0.0f, 0.0f, 1.0f, 0.0f, 2.0f, 0.0f};
    const float query[] = {0.1f, 0.0f};
    uint32_t first_id = UINT32_MAX;
    size_t count = 0;
    uint32_t ids[4] = {UINT32_MAX, UINT32_MAX, UINT32_MAX, UINT32_MAX};
    float distances[4] = {NAN, NAN, NAN, NAN};

    CHECK(cve_abi_version() == 1);
    CHECK(cve_index_create_ex(2, 0, &index) == CVE_STATUS_OK);
    CHECK(index != NULL);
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

    {
        const float invalid_vector[] = {INFINITY, 0.0f};
        uint32_t new_id = UINT32_MAX;
        CHECK(cve_index_add_ex(index, invalid_vector, 2, &new_id)
              == CVE_STATUS_INVALID_ARGUMENT);
        CHECK(cve_index_size(index) == 3);
    }

    {
        const float invalid_batch[] = {0.1f, 0.0f, INFINITY, 0.0f};
        uint32_t untouched_ids[2] = {71, 72};
        float untouched_distances[2] = {73.0f, 74.0f};
        size_t untouched_counts[2] = {75, 76};
        CHECK(cve_index_search_batch(index, invalid_batch, 2, 2, 1,
                                     untouched_ids, untouched_distances, 2, untouched_counts)
              == CVE_STATUS_INVALID_ARGUMENT);
        CHECK(untouched_ids[0] == 71 && untouched_ids[1] == 72);
        CHECK(untouched_distances[0] == 73.0f && untouched_distances[1] == 74.0f);
        CHECK(untouched_counts[0] == 75 && untouched_counts[1] == 76);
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

    CHECK(cve_index_set_worker_count(index, 2) == CVE_STATUS_OK);
    CHECK(cve_index_size_ex(index, &count) == CVE_STATUS_OK && count == 3);
    CHECK(cve_index_search_ex(index, query, 1, 1, ids, distances, 1, &count)
          == CVE_STATUS_DIMENSION_MISMATCH);
    {
        const char* snapshot = "cve_c_api_test_snapshot.idx";
        (void)remove(snapshot);
        CHECK(cve_index_save(index, snapshot) == CVE_STATUS_OK);
        cve_index_destroy(index);
        index = NULL;
        CHECK(cve_index_load(snapshot, &index) == CVE_STATUS_OK && index != NULL);
        CHECK(cve_index_size(index) == 3);
        cve_index_destroy(index);
        (void)remove(snapshot);
    }
    return 0;
}
