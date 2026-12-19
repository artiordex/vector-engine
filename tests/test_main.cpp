// =============================================================================
// 파일명: test_main.cpp
// 경로: tests/test_main.cpp
// 목적: 거리 계산과 벡터 관리, 검색 순서, 삭제 후 복구를 검증함
// 작성자: AI전략팀
// 작성일: 2026-10-01
// 수정일: 2026-12-17
// =============================================================================

#include <iostream>
#include <vector>
#include <cmath>
#include <cassert>
#include <limits>
#include <filesystem>
#include <algorithm>
#include <stdexcept>
#include <string>
#include "cve/distance.hpp"
#include "cve/vector_store.hpp"
#include "cve/index_flat.hpp"

// 통과한 검사와 실패한 검사를 집계함
static int g_test_count = 0;
static int g_pass_count = 0;

#define EXPECT_TRUE(cond) do { \
    g_test_count++; \
    if (cond) { \
        g_pass_count++; \
    } else { \
        std::cerr << "  [FAIL] " << #cond << " (Line: " << __LINE__ << ")\n"; \
    } \
} while(0)

#define EXPECT_NEAR(a, b, eps) do { \
    g_test_count++; \
    if (std::abs((a) - (b)) <= (eps)) { \
        g_pass_count++; \
    } else { \
        std::cerr << "  [FAIL] " << #a << " (" << (a) << ") != " \
                  << #b << " (" << (b) << "), eps=" << (eps) \
                  << " (Line: " << __LINE__ << ")\n"; \
    } \
} while(0)

#define EXPECT_THROWS_AS(expression, exception_type) do { \
    g_test_count++; \
    bool threw = false; \
    try { (void)(expression); } catch (const exception_type&) { threw = true; } catch (...) {} \
    if (threw) ++g_pass_count; \
    else std::cerr << "  [FAIL] expected " << #exception_type << " from " << #expression \
                   << " (Line: " << __LINE__ << ")\n"; \
} while(0)

#define EXPECT_THROWS(expression) EXPECT_THROWS_AS(expression, std::exception)

static constexpr float non_finite_values[] = {
    std::numeric_limits<float>::quiet_NaN(),
    std::numeric_limits<float>::infinity(),
    -std::numeric_limits<float>::infinity()
};

void test_distance_metrics() {
    std::cout << "[TEST] 거리 계산 지표 검증...\n";

    // 9개 좌표로 가속 연산 후에 남은 한 좌표까지 계산하는지 확인함
    std::vector<float> a = {1.0f, 2.0f, 3.0f, 4.0f, 5.0f, 6.0f, 7.0f, 8.0f, 9.0f};
    std::vector<float> b = {1.0f, 2.0f, 3.0f, 4.0f, 5.0f, 6.0f, 7.0f, 8.0f, 9.0f};
    EXPECT_NEAR(cve::compute_l2_sq_scalar(a.data(), b.data(), a.size()), 0.0f, 1e-5f);

    std::vector<float> c = {0.0f, 0.0f, 0.0f, 0.0f, 0.0f, 0.0f, 0.0f, 0.0f, 0.0f};
    float expected_sq = 1*1 + 2*2 + 3*3 + 4*4 + 5*5 + 6*6 + 7*7 + 8*8 + 9*9;
    EXPECT_NEAR(cve::compute_l2_sq_scalar(a.data(), c.data(), a.size()), expected_sq, 1e-4f);

#if defined(CVE_ENABLE_AVX2)
    if (cve::avx2_runtime_supported()) {
        const float l2_scalar = cve::compute_l2_sq_scalar(a.data(), c.data(), a.size());
        const float l2_avx2 = cve::compute_l2_sq_avx2(a.data(), c.data(), a.size());
        EXPECT_NEAR(l2_scalar, l2_avx2, 1e-4f);

        const float dot_scalar = cve::compute_dot_scalar(a.data(), c.data(), a.size());
        const float dot_avx2 = cve::compute_dot_avx2(a.data(), c.data(), a.size());
        EXPECT_NEAR(dot_scalar, dot_avx2, 1e-4f);

        const float cosine_scalar = cve::compute_cosine_scalar(a.data(), a.data(), a.size());
        const float cosine_avx2 = cve::compute_cosine_avx2(a.data(), a.data(), a.size());
        EXPECT_NEAR(cosine_scalar, cosine_avx2, 1e-4f);
    }
#endif

    // 같은 방향을 가리키는 두 벡터의 코사인 거리는 0임
    EXPECT_NEAR(cve::compute_cosine_scalar(a.data(), a.data(), a.size()), 0.0f, 1e-4f);

    // 정반대 방향이면 코사인 거리는 2임
    std::vector<float> neg_a = {-1.0f, -2.0f, -3.0f, -4.0f, -5.0f, -6.0f, -7.0f, -8.0f, -9.0f};
    EXPECT_NEAR(cve::compute_cosine_scalar(a.data(), neg_a.data(), a.size()), 2.0f, 1e-4f);
    EXPECT_NEAR(cve::compute_cosine_scalar(c.data(), a.data(), a.size()), 1.0f, 1e-6f);
    EXPECT_NEAR(cve::compute_distance(cve::MetricType::L2, a.data(), c.data(), a.size()),
                expected_sq, 1e-4f);
}

void test_vector_store() {
    std::cout << "[TEST] VectorStore 저장 및 조회 무결성 검증...\n";
    constexpr std::size_t dim = 4;
    cve::VectorStore store(dim);
    EXPECT_THROWS(cve::VectorStore(std::numeric_limits<std::size_t>::max()));

    EXPECT_TRUE(store.empty());
    EXPECT_TRUE(store.size() == 0);
    EXPECT_TRUE(store.dimension() == dim);

    std::vector<float> v0 = {1.0f, 2.0f, 3.0f, 4.0f};
    std::vector<float> v1 = {5.0f, 6.0f, 7.0f, 8.0f};

    cve::VectorId id0 = store.add_vector(v0);
    cve::VectorId id1 = store.add_vector(v1);

    EXPECT_TRUE(id0 == 0);
    EXPECT_TRUE(id1 == 1);
    EXPECT_TRUE(store.size() == 2);

    const float* ptr0 = store.get_vector(0);
    const float* ptr1 = store.get_vector(1);

    EXPECT_TRUE(ptr0 != nullptr);
    EXPECT_TRUE(ptr1 != nullptr);

    // 배열 시작 주소가 32바이트의 배수인지 확인함
    auto addr0 = reinterpret_cast<std::uintptr_t>(ptr0);
    EXPECT_TRUE(addr0 % 32 == 0);

    for (std::size_t i = 0; i < dim; ++i) {
        EXPECT_NEAR(ptr0[i], v0[i], 1e-6f);
        EXPECT_NEAR(ptr1[i], v1[i], 1e-6f);
    }

    // 저장된 행을 다시 추가할 때 메모리 위치가 바뀌어도 값이 유지되는지 확인함
    const auto self_copy_id = store.add_vector(store.get_vector(0));
    EXPECT_TRUE(self_copy_id == 2 && store.size() == 3);
    const std::vector<float> batch = {9.0f, 10.0f, 11.0f, 12.0f,
                                      13.0f, 14.0f, 15.0f, 16.0f};
    const auto first_batch_id = store.add_batch(batch.data(), 2);
    EXPECT_TRUE(first_batch_id == 3 && store.size() == 5);
    const auto original_size = store.size();
    const std::vector<float> original(store.raw_data(), store.raw_data() + original_size * dim);
    float bad_batch[] = {17.0f, 18.0f, 19.0f, 20.0f,
                         5.0f, 0.0f, 7.0f, 8.0f};
    for (const float value : non_finite_values) {
        bad_batch[dim + 1] = value;
        const std::span<const float> invalid_row(bad_batch + dim, dim);
        EXPECT_THROWS_AS(store.add_vector(invalid_row), std::invalid_argument);
        EXPECT_TRUE(store.size() == original_size);
        EXPECT_THROWS_AS(store.add_batch(bad_batch, 2), std::invalid_argument);
        EXPECT_TRUE(store.size() == original_size &&
                    std::equal(original.begin(), original.end(), store.raw_data()));
    }

    const auto recovered_id = store.add_vector(std::span<const float>(bad_batch, dim));
    EXPECT_TRUE(recovered_id == original_size && store.size() == original_size + 1);
    const float* recovered = store.get_vector(recovered_id);
    EXPECT_TRUE(recovered != nullptr && std::equal(bad_batch, bad_batch + dim, recovered));
}

void test_index_flat() {
    std::cout << "[TEST] IndexFlat Top-K 최근접 탐색 검증...\n";
    constexpr std::size_t dim = 3;
    cve::IndexFlat index(dim, cve::MetricType::L2);

    // 미리 확보한 공간은 실제 행 수에 포함하지 않음 이후 추가할 때 같은 ID 순서를 유지함
    index.reserve(2);
    EXPECT_TRUE(index.size() == 0 && index.slots() == 0);
    std::vector<float> v0 = {0.0f, 0.0f, 0.0f};
    std::vector<float> v1 = {1.0f, 0.0f, 0.0f};
    std::vector<float> v2 = {2.0f, 0.0f, 0.0f};
    std::vector<float> v3 = {10.0f, 0.0f, 0.0f};

    index.add(v0);
    index.add(v1);
    index.add(v2);
    index.add(v3);

    EXPECT_TRUE(index.size() == 4);

    // 첫 좌표 0.9와의 차이를 제곱하면 v1은 0.01, v0은 0.81, v2는 1.21임
    std::vector<float> query = {0.9f, 0.0f, 0.0f};
    auto results = index.search(query, 3);

    EXPECT_TRUE(results.size() == 3);
    EXPECT_TRUE(results[0].id == 1);
    EXPECT_TRUE(results[1].id == 0);
    EXPECT_TRUE(results[2].id == 2);

    // 가까운 점부터 나오는지 확인함
    EXPECT_TRUE(results[0].score <= results[1].score);
    EXPECT_TRUE(results[1].score <= results[2].score);

    cve::IndexFlat tied(2, cve::MetricType::L2);
    const float same[] = {1.0f, 1.0f};
    tied.add(same);
    tied.add(same);
    const auto tied_results = tied.search(same, 2);
    EXPECT_TRUE(tied_results[0].id == 0 && tied_results[1].id == 1);

    for (const float value : non_finite_values) {
        const float bad_batch[] = {2.0f, 3.0f, 0.0f, value};
        const float* invalid_row = bad_batch + tied.dimension();
        EXPECT_THROWS_AS(tied.add(invalid_row), std::invalid_argument);
        EXPECT_TRUE(tied.size() == 2 && tied.slots() == 2);
        EXPECT_THROWS_AS(tied.add_batch(bad_batch, 2), std::invalid_argument);
        EXPECT_TRUE(tied.size() == 2 && tied.slots() == 2);
        EXPECT_THROWS_AS(tied.search(invalid_row, 1), std::invalid_argument);
        EXPECT_THROWS_AS(tied.search_batch(bad_batch, 2, 1, {}, 1), std::invalid_argument);
        EXPECT_THROWS_AS(tied.search_batch(bad_batch, 2, 1, {}, 2), std::invalid_argument);

        const auto unchanged = tied.search(same, 2);
        EXPECT_TRUE(unchanged.size() == 2 && unchanged[0].id == 0 && unchanged[1].id == 1 &&
                    unchanged[0].score == 0.0f && unchanged[1].score == 0.0f);
    }
    EXPECT_TRUE(tied.add(same) == 2 && tied.size() == 3 && tied.slots() == 3);
    EXPECT_THROWS(cve::IndexFlat(2, static_cast<cve::MetricType>(99)));
}


void test_metadata_delete_persistence_and_parallel_batch() {
    std::cout << "[TEST] 메타데이터, 삭제, snapshot 및 병렬 배치 검증...\n";
    cve::IndexFlat index(2, cve::MetricType::L2);
    const float original[] = {0.0f, 0.0f};
    const float cleaned[] = {0.25f, 0.0f};
    const float alternate_model[] = {0.5f, 0.0f};
    const float other_document[] = {10.0f, 0.0f};

    cve::VectorMetadata source_meta{"doc-a", "chunk-1", cve::DataKind::Original,
                                    "sha-original", "embed-v1", 1};
    cve::VectorMetadata clean_meta{"doc-a", "chunk-1", cve::DataKind::Cleaned,
                                   "sha-clean", "embed-v1", 1};
    cve::VectorMetadata model_meta{"doc-a", "chunk-1", cve::DataKind::Original,
                                   "sha-original", "embed-v2", 1};
    cve::VectorMetadata other_meta{"doc-b", "chunk-9", cve::DataKind::Original,
                                   "sha-b", "embed-v1", 7};

    const auto source_id = index.add(original, source_meta);
    const auto clean_id = index.add(cleaned, clean_meta);
    const auto model_id = index.add(alternate_model, model_meta);
    const auto other_id = index.add(other_document, other_meta);
    EXPECT_TRUE(source_id == 0 && clean_id == 1 && model_id == 2 && other_id == 3);

    cve::SearchFilter source_filter;
    source_filter.document_id = "doc-a";
    source_filter.data_kind = cve::DataKind::Original;
    source_filter.embedding_model = "embed-v1";
    const float query[] = {0.0f, 0.0f};
    auto filtered = index.search(query, 10, source_filter);
    EXPECT_TRUE(filtered.size() == 1 && filtered[0].id == source_id);

    source_meta.revision = 2;
    const float source_updated[] = {0.1f, 0.0f};
    EXPECT_TRUE(index.upsert(source_updated, source_meta) == source_id);
    EXPECT_TRUE(index.metadata(source_id)->revision == 2);
    EXPECT_TRUE(index.remove(clean_id));
    EXPECT_TRUE(!index.remove(clean_id));
    EXPECT_TRUE(index.size() == 3 && index.slots() == 4);

    const auto snapshot = std::filesystem::temp_directory_path() / "cve_vector_engine_roundtrip.idx";
    std::error_code ignored;
    std::filesystem::remove(snapshot, ignored);
    index.save(snapshot);
    auto restored = cve::IndexFlat::load(snapshot);
    EXPECT_TRUE(restored.size() == 3 && restored.slots() == 4);
    EXPECT_TRUE(restored.metadata(source_id) != nullptr);
    EXPECT_TRUE(restored.metadata(source_id)->content_hash == "sha-original");
    EXPECT_TRUE(restored.metadata(clean_id) == nullptr);
    auto restored_filtered = restored.search(query, 10, source_filter);
    EXPECT_TRUE(restored_filtered.size() == 1 && restored_filtered[0].id == source_id);

    const auto recreated_clean_id = restored.upsert(cleaned, clean_meta);
    EXPECT_TRUE(recreated_clean_id == 4); // 복원한 뒤에도 삭제한 ID를 다시 쓰지 않음
    EXPECT_TRUE(restored.remove_document("doc-a") == 3);
    EXPECT_TRUE(restored.size() == 1);

    const float queries[] = {0.0f, 0.0f, 10.0f, 0.0f, 9.0f, 0.0f};
    cve::SearchFilter document_filter;
    document_filter.document_id = "doc-b";
    const auto sequential = index.search_batch(queries, 3, 2, document_filter, 1);
    const auto parallel = index.search_batch(queries, 3, 2, document_filter, 3);
    EXPECT_TRUE(sequential.size() == parallel.size());
    for (std::size_t row = 0; row < sequential.size(); ++row) {
        EXPECT_TRUE(sequential[row].size() == parallel[row].size());
        EXPECT_TRUE(!parallel[row].empty() && parallel[row][0].id == other_id);
    }

    std::filesystem::remove(snapshot, ignored);
    EXPECT_THROWS(cve::IndexFlat::load(snapshot));
}

int main() {
    std::cout << "========================================\n";
    std::cout << "  cve_tests: 단위 테스트 러너 실행\n";
    std::cout << "========================================\n";

    test_distance_metrics();
    test_vector_store();
    test_index_flat();
    test_metadata_delete_persistence_and_parallel_batch();

    std::cout << "----------------------------------------\n";
    std::cout << "결과: 총 " << g_test_count << "개 중 "
              << g_pass_count << "개 성공\n";

    if (g_pass_count == g_test_count) {
        std::cout << "[ALL PASSED] 모든 단위 테스트를 통과함.\n";
        return 0;
    } else {
        std::cerr << "[FAILED] 일부 테스트가 실패함.\n";
        return 1;
    }
}
