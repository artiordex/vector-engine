// =============================================================================
// 파일명: index_flat.hpp
// 경로: include/cve/index_flat.hpp
// 목적: 문서 정보를 붙여 벡터를 저장하고 가까운 순서대로 찾는 방법을 정의함
// 작성자: AI전략팀
// 작성일: 2026-10-01
// 수정일: 2026-12-18
// =============================================================================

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

/// 원문과 정제본을 구분함 종류를 기록하지 않은 항목은 Unknown임
enum class DataKind : std::uint8_t {
    Unknown = 0,
    Original = 1,
    Cleaned = 2
};

/// 벡터가 나온 문서와 문서 안의 조각을 기록함 두 ID는 함께 지정하거나 함께 비워 둠
struct VectorMetadata {
    std::string document_id;
    std::string chunk_id;
    DataKind data_kind{DataKind::Unknown};
    std::string content_hash;  // 원문 내용의 변경 여부를 비교할 때 호출자가 기록하는 값임
    std::string embedding_model;
    std::uint64_t revision{0};  // 버전 번호임 최신 여부는 호출자가 판단함
};

/// 지정한 조건을 모두 만족하는 벡터만 거리 계산에 사용함
struct SearchFilter {
    std::optional<std::string> document_id;
    std::optional<DataKind> data_kind;
    std::optional<std::string> embedding_model;
    // 비어 있는 허용 목록은 검색 결과가 없음을 의미함 호출 중에만 참조함
    std::optional<std::span<const VectorId>> allowed_ids;
};

/// 검색 대상 전체와 거리를 비교하는 색인임 삭제해도 다른 벡터의 ID를 유지함
/// 각 입력은 dimension개의 유한한 숫자로 구성함 포인터를 넘길 때는 호출자가 길이를 보장함
class IndexFlat {
public:
    /// 차원은 1 이상이어야 하며 기본 점수는 좌표 차이의 제곱합임
    IndexFlat(std::size_t dimension, MetricType metric = MetricType::L2);
    ~IndexFlat() = default;
    IndexFlat(const IndexFlat&) = default;
    IndexFlat& operator=(const IndexFlat&) = default;
    IndexFlat(IndexFlat&&) noexcept = default;
    IndexFlat& operator=(IndexFlat&&) noexcept = default;

    /// 예상 총 행 수만큼 공간을 미리 확보함 삭제한 자리도 포함하며 현재 행 수와 ID는 그대로임
    void reserve(std::size_t total_slots);
    /// 한 행을 복사하고 새 ID를 반환함
    VectorId add(std::span<const float> vec);
    /// 같은 문서·조각·종류·모델 조합이 이미 검색 대상이면 추가를 거부함
    VectorId add(std::span<const float> vec, VectorMetadata metadata);
    VectorId add(const float* vec_data);
    /// 문서와 조각 ID가 필수임 같은 조합이 있으면 그 ID에 덮어쓰고 없으면 새 ID를 반환함
    VectorId upsert(std::span<const float> vec, VectorMetadata metadata);
    /// n_vectors개 행을 하나로 이은 배열을 넣음 한 행이라도 잘못되면 전체를 거부함
    void add_batch(const float* batch_data, std::size_t n_vectors);
    /// 문서 정보도 벡터와 같은 순서로 행마다 하나씩 전달함
    void add_batch(const float* batch_data, std::size_t n_vectors,
                   std::span<const VectorMetadata> metadata);

    /// 검색에서 제외하면 true를 반환함 이미 삭제했거나 없는 ID이면 false임
    [[nodiscard]] bool remove(VectorId id);
    /// 지정한 문서의 모든 조각을 검색에서 제외하고 이번에 제외한 개수를 반환함
    [[nodiscard]] std::size_t remove_document(std::string_view document_id);
    /// 없는 ID나 삭제한 ID는 nullptr임 색인을 변경한 뒤에는 포인터를 다시 받아야 함
    [[nodiscard]] const VectorMetadata* metadata(VectorId id) const noexcept;

    /// 가까운 순서대로 최대 top_k개의 ID와 점수를 반환함 동점이면 작은 ID가 앞섬
    [[nodiscard]] std::vector<SearchResult> search(
        std::span<const float> query, std::size_t top_k) const;
    [[nodiscard]] std::vector<SearchResult> search(
        std::span<const float> query, std::size_t top_k, const SearchFilter& filter) const;
    [[nodiscard]] std::vector<SearchResult> search(
        const float* query, std::size_t top_k) const;
    [[nodiscard]] std::vector<SearchResult> search(
        const float* query, std::size_t top_k, const SearchFilter& filter) const;

    /// 질의 n_queries개를 행 순서대로 받아 각 행의 검색 결과를 입력 순서대로 반환함
    /// worker_count가 0이면 동시에 처리할 수 있는 스레드 수를 기준으로 정함
    [[nodiscard]] std::vector<std::vector<SearchResult>> search_batch(
        const float* queries, std::size_t n_queries, std::size_t top_k,
        const SearchFilter& filter = {}, std::size_t worker_count = 0) const;

    /// 현재 검색할 수 있는 벡터 개수임
    [[nodiscard]] std::size_t size() const noexcept { return live_count_; }
    /// 삭제 표시가 남은 행까지 포함한 개수임
    [[nodiscard]] std::size_t slots() const noexcept { return store_.size(); }
    [[nodiscard]] std::size_t dimension() const noexcept { return dimension_; }
    [[nodiscard]] MetricType metric() const noexcept { return metric_; }
    [[nodiscard]] const VectorStore& store() const noexcept { return store_; }

    /// 삭제한 행의 데이터와 삭제 표시까지 파일에 저장해 복원 후에도 ID를 유지함
    void save(const std::filesystem::path& path) const;
    /// 파일 형식과 손상 여부를 검사한 뒤 새 색인을 반환함 검사에 실패하면 예외를 발생시킴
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

} // cve 이름 공간 끝
