#include "cve/index_flat.hpp"
#include "cve/distance.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <bit>
#include <cmath>
#include <exception>
#include <fstream>
#include <limits>
#include <mutex>
#include <queue>
#include <stdexcept>
#include <thread>
#include <system_error>
#include <type_traits>
#include <utility>
#include <unordered_set>

#if defined(_WIN32)
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <unistd.h>
#endif

namespace cve {
namespace {

constexpr std::array<std::uint8_t, 8> kFileMagic{'C', 'V', 'E', 'I', 'D', 'X', '1', 0};
constexpr std::uint32_t kFileVersion = 1;

std::uint64_t maximum_slots() noexcept {
    const std::uint64_t id_slots =
        static_cast<std::uint64_t>(std::numeric_limits<VectorId>::max()) + 1ULL;
    const std::uint64_t size_slots =
        static_cast<std::uint64_t>(std::numeric_limits<std::size_t>::max());
    return std::min(id_slots, size_slots);
}

std::string temporary_suffix() {
    static std::atomic<std::uint64_t> sequence{0};
#if defined(_WIN32)
    const auto process_id = static_cast<std::uint64_t>(GetCurrentProcessId());
#else
    const auto process_id = static_cast<std::uint64_t>(::getpid());
#endif
    const auto ticks = static_cast<std::uint64_t>(
        std::chrono::steady_clock::now().time_since_epoch().count());
    return ".tmp." + std::to_string(process_id) + "." + std::to_string(ticks) +
           "." + std::to_string(sequence.fetch_add(1, std::memory_order_relaxed));
}

bool valid_metric(MetricType metric) noexcept {
    return metric == MetricType::L2 || metric == MetricType::Cosine ||
           metric == MetricType::InnerProduct;
}

bool valid_kind(DataKind kind) noexcept {
    return kind == DataKind::Unknown || kind == DataKind::Original || kind == DataKind::Cleaned;
}

void validate_finite(const float* values, std::size_t count, const char* label) {
    for (std::size_t i = 0; i < count; ++i) {
        if (!std::isfinite(values[i])) {
            throw std::invalid_argument(std::string(label) + " values must be finite");
        }
    }
}

void append_u8(std::vector<std::uint8_t>& bytes, std::uint8_t value) {
    bytes.push_back(value);
}

void append_u32(std::vector<std::uint8_t>& bytes, std::uint32_t value) {
    for (unsigned shift = 0; shift < 32; shift += 8) {
        bytes.push_back(static_cast<std::uint8_t>((value >> shift) & 0xffU));
    }
}

void append_u64(std::vector<std::uint8_t>& bytes, std::uint64_t value) {
    for (unsigned shift = 0; shift < 64; shift += 8) {
        bytes.push_back(static_cast<std::uint8_t>((value >> shift) & 0xffU));
    }
}

void append_string(std::vector<std::uint8_t>& bytes, const std::string& value) {
    if (value.size() > std::numeric_limits<std::uint32_t>::max()) {
        throw std::length_error("metadata string is too large to persist");
    }
    append_u32(bytes, static_cast<std::uint32_t>(value.size()));
    bytes.insert(bytes.end(), value.begin(), value.end());
}

std::uint64_t checksum(const std::uint8_t* bytes, std::size_t size) noexcept {
    std::uint64_t hash = 14695981039346656037ULL;
    for (std::size_t i = 0; i < size; ++i) {
        hash ^= bytes[i];
        hash *= 1099511628211ULL;
    }
    return hash;
}

class Reader {
public:
    Reader(const std::vector<std::uint8_t>& bytes, std::size_t limit)
        : bytes_(bytes), limit_(limit) {}

    std::uint8_t u8() {
        require(1);
        return bytes_[position_++];
    }

    std::uint32_t u32() {
        require(4);
        std::uint32_t value = 0;
        for (unsigned shift = 0; shift < 32; shift += 8) {
            value |= static_cast<std::uint32_t>(bytes_[position_++]) << shift;
        }
        return value;
    }

    std::uint64_t u64() {
        require(8);
        std::uint64_t value = 0;
        for (unsigned shift = 0; shift < 64; shift += 8) {
            value |= static_cast<std::uint64_t>(bytes_[position_++]) << shift;
        }
        return value;
    }

    std::string string() {
        const std::uint32_t length = u32();
        require(length);
        const auto* first = reinterpret_cast<const char*>(bytes_.data() + position_);
        std::string value(first, length);
        position_ += length;
        return value;
    }

    [[nodiscard]] std::size_t remaining() const noexcept { return limit_ - position_; }
    [[nodiscard]] std::size_t position() const noexcept { return position_; }

private:
    void require(std::size_t count) const {
        if (count > limit_ - position_) {
            throw std::runtime_error("index file is truncated or malformed");
        }
    }

    const std::vector<std::uint8_t>& bytes_;
    std::size_t limit_;
    std::size_t position_{0};
};

void replace_file(const std::filesystem::path& source, const std::filesystem::path& target) {
#if defined(_WIN32)
    if (!MoveFileExW(source.c_str(), target.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        throw std::system_error(static_cast<int>(GetLastError()), std::system_category(),
                                "unable to replace index snapshot");
    }
#else
    std::filesystem::rename(source, target);
#endif
}

} // namespace

static_assert(std::is_nothrow_move_constructible_v<VectorMetadata>);
static_assert(std::is_nothrow_move_assignable_v<VectorMetadata>);
static_assert(std::numeric_limits<float>::is_iec559);

IndexFlat::IndexFlat(std::size_t dimension, MetricType metric)
    : dimension_(dimension), metric_(metric), store_(dimension) {
    if (!valid_metric(metric_)) throw std::invalid_argument("unknown distance metric");
}

void IndexFlat::validate_metadata(const VectorMetadata& metadata) const {
    if (!valid_kind(metadata.data_kind)) throw std::invalid_argument("unknown vector data kind");
    const auto contains_nul = [](const std::string& value) {
        return value.find('\0') != std::string::npos;
    };
    if (contains_nul(metadata.document_id) || contains_nul(metadata.chunk_id) ||
        contains_nul(metadata.content_hash) || contains_nul(metadata.embedding_model)) {
        throw std::invalid_argument("metadata strings must not contain NUL bytes");
    }
    if (metadata.document_id.empty() != metadata.chunk_id.empty()) {
        throw std::invalid_argument("document_id and chunk_id must both be set or both be empty");
    }
}

std::string IndexFlat::identity_key(const VectorMetadata& metadata) const {
    if (metadata.document_id.empty()) return {};
    std::string key;
    const std::size_t max_size = key.max_size();
    if (metadata.chunk_id.size() > max_size - 3 ||
        metadata.embedding_model.size() > max_size - metadata.chunk_id.size() - 3 ||
        metadata.document_id.size() > max_size - metadata.chunk_id.size() -
            metadata.embedding_model.size() - 3) {
        throw std::length_error("document/chunk identity is too large");
    }
    key.reserve(metadata.document_id.size() + metadata.chunk_id.size() +
                metadata.embedding_model.size() + 3);
    key.push_back(static_cast<char>(metadata.data_kind));
    key.append(metadata.document_id);
    key.push_back('\0');
    key.append(metadata.chunk_id);
    key.push_back('\0');
    key.append(metadata.embedding_model);
    return key;
}

VectorId IndexFlat::add(std::span<const float> vec) {
    return add(vec, VectorMetadata{});
}

VectorId IndexFlat::add(std::span<const float> vec, VectorMetadata metadata) {
    validate_metadata(metadata);
    const std::string key = identity_key(metadata);
    if (!key.empty() && identity_to_id_.contains(key)) {
        throw std::invalid_argument("an active vector already has this document/chunk identity");
    }
    if (static_cast<std::uint64_t>(store_.size()) >= maximum_slots()) {
        throw std::length_error("vector ID capacity exhausted");
    }

    const std::size_t slot = store_.size();
    metadata_.reserve(slot + 1);
    active_.reserve(slot + 1);
    auto identity = identity_to_id_.end();
    if (!key.empty()) identity = identity_to_id_.emplace(key, static_cast<VectorId>(slot)).first;
    try {
        const VectorId id = store_.add_vector(vec);
        metadata_.push_back(std::move(metadata));
        active_.push_back(1);
        ++live_count_;
        return id;
    } catch (...) {
        if (identity != identity_to_id_.end()) identity_to_id_.erase(identity);
        throw;
    }
}

VectorId IndexFlat::add(const float* vec_data) {
    if (!vec_data) throw std::invalid_argument("vector pointer must not be null");
    return add(std::span<const float>(vec_data, dimension_));
}

VectorId IndexFlat::upsert(std::span<const float> vec, VectorMetadata metadata) {
    validate_metadata(metadata);
    if (metadata.document_id.empty()) {
        throw std::invalid_argument("upsert requires document_id and chunk_id");
    }
    const std::string key = identity_key(metadata);
    const auto found = identity_to_id_.find(key);
    if (found == identity_to_id_.end()) return add(vec, std::move(metadata));

    store_.set_vector(found->second, vec);
    metadata_[found->second] = std::move(metadata);
    return found->second;
}

void IndexFlat::add_batch(const float* batch_data, std::size_t n_vectors) {
    if (n_vectors == 0) return;
    if (n_vectors > std::numeric_limits<std::size_t>::max() - store_.size()) {
        throw std::length_error("vector store capacity exceeded");
    }
    const std::size_t new_size = store_.size() + n_vectors;
    if (static_cast<std::uint64_t>(new_size) > maximum_slots()) {
        throw std::length_error("vector ID capacity exhausted");
    }
    metadata_.reserve(new_size);
    active_.reserve(new_size);
    store_.add_batch(batch_data, n_vectors);
    metadata_.resize(new_size);
    active_.resize(new_size, 1);
    live_count_ += n_vectors;
}

void IndexFlat::add_batch(const float* batch_data, std::size_t n_vectors,
                          std::span<const VectorMetadata> metadata) {
    if (metadata.size() != n_vectors) {
        throw std::invalid_argument("batch metadata count does not match vector count");
    }
    if (n_vectors == 0) return;
    if (n_vectors > std::numeric_limits<std::size_t>::max() - store_.size()) {
        throw std::length_error("vector store capacity exceeded");
    }
    const std::size_t first_slot = store_.size();
    const std::size_t new_size = first_slot + n_vectors;
    if (static_cast<std::uint64_t>(new_size) > maximum_slots()) {
        throw std::length_error("vector ID capacity exhausted");
    }

    std::vector<VectorMetadata> staged(metadata.begin(), metadata.end());
    std::vector<std::string> keys;
    keys.reserve(n_vectors);
    std::unordered_set<std::string> batch_keys;
    batch_keys.reserve(n_vectors);
    for (const auto& item : staged) {
        validate_metadata(item);
        std::string key = identity_key(item);
        if (!key.empty() && (identity_to_id_.contains(key) || !batch_keys.insert(key).second)) {
            throw std::invalid_argument("duplicate active document/chunk identity in batch");
        }
        keys.push_back(std::move(key));
    }

    metadata_.reserve(new_size);
    active_.reserve(new_size);
    if (batch_keys.size() > std::numeric_limits<std::size_t>::max() - identity_to_id_.size()) {
        throw std::length_error("metadata index capacity exceeded");
    }
    identity_to_id_.reserve(identity_to_id_.size() + batch_keys.size());
    std::vector<decltype(identity_to_id_)::iterator> inserted_entries;
    inserted_entries.reserve(batch_keys.size());
    try {
        for (std::size_t i = 0; i < keys.size(); ++i) {
            if (!keys[i].empty()) {
                auto [it, inserted] = identity_to_id_.emplace(
                    keys[i], static_cast<VectorId>(first_slot + i));
                if (!inserted) throw std::invalid_argument("duplicate active vector identity");
                inserted_entries.push_back(it);
            }
        }
        store_.add_batch(batch_data, n_vectors);
    } catch (...) {
        for (const auto it : inserted_entries) identity_to_id_.erase(it);
        throw;
    }
    for (auto& item : staged) metadata_.push_back(std::move(item));
    active_.insert(active_.end(), n_vectors, 1);
    live_count_ += n_vectors;
}

bool IndexFlat::remove(VectorId id) {
    if (static_cast<std::size_t>(id) >= active_.size() || active_[id] == 0) return false;
    active_[id] = 0;
    --live_count_;
    for (auto it = identity_to_id_.begin(); it != identity_to_id_.end(); ++it) {
        if (it->second == id) {
            identity_to_id_.erase(it);
            break;
        }
    }
    return true;
}

std::size_t IndexFlat::remove_document(std::string_view document_id) {
    if (document_id.empty()) return 0;
    std::size_t removed = 0;
    for (auto it = identity_to_id_.begin(); it != identity_to_id_.end();) {
        const VectorId id = it->second;
        if (metadata_[id].document_id == document_id) {
            active_[id] = 0;
            --live_count_;
            ++removed;
            it = identity_to_id_.erase(it);
        } else {
            ++it;
        }
    }
    return removed;
}

const VectorMetadata* IndexFlat::metadata(VectorId id) const noexcept {
    if (static_cast<std::size_t>(id) >= metadata_.size() || active_[id] == 0) return nullptr;
    return &metadata_[id];
}

bool IndexFlat::matches_filter(VectorId id, const SearchFilter& filter) const noexcept {
    const auto& item = metadata_[id];
    return (!filter.document_id || item.document_id == *filter.document_id) &&
           (!filter.data_kind || item.data_kind == *filter.data_kind) &&
           (!filter.embedding_model || item.embedding_model == *filter.embedding_model);
}

std::vector<SearchResult> IndexFlat::search(std::span<const float> query, std::size_t top_k) const {
    return search(query, top_k, SearchFilter{});
}

std::vector<SearchResult> IndexFlat::search(std::span<const float> query, std::size_t top_k,
                                             const SearchFilter& filter) const {
    if (query.size() != dimension_) {
        throw std::invalid_argument("query vector dimension does not match the index");
    }
    return search(query.data(), top_k, filter);
}

std::vector<SearchResult> IndexFlat::search(const float* query, std::size_t top_k) const {
    return search(query, top_k, SearchFilter{});
}

std::vector<SearchResult> IndexFlat::search(const float* query, std::size_t top_k,
                                             const SearchFilter& filter) const {
    if (!query) throw std::invalid_argument("query pointer must not be null");
    if (filter.data_kind && !valid_kind(*filter.data_kind)) {
        throw std::invalid_argument("unknown data kind in search filter");
    }
    validate_finite(query, dimension_, "query");
    std::vector<SearchResult> results;
    if (top_k == 0 || live_count_ == 0) return results;

    const std::size_t actual_k = std::min(top_k, live_count_);
    std::priority_queue<SearchResult> max_heap;
    const float* raw = store_.raw_data();
    for (std::size_t i = 0; i < active_.size(); ++i) {
        if (active_[i] == 0 || !matches_filter(static_cast<VectorId>(i), filter)) continue;
        const float score = compute_distance(metric_, query, raw + i * dimension_, dimension_);
        if (!std::isfinite(score)) {
            throw std::overflow_error("distance computation produced a non-finite score");
        }
        const SearchResult candidate{static_cast<VectorId>(i), score};
        if (max_heap.size() < actual_k) max_heap.push(candidate);
        else if (candidate < max_heap.top()) {
            max_heap.pop();
            max_heap.push(candidate);
        }
    }

    results.resize(max_heap.size());
    for (std::size_t i = max_heap.size(); i > 0; --i) {
        results[i - 1] = max_heap.top();
        max_heap.pop();
    }
    return results;
}

std::vector<std::vector<SearchResult>> IndexFlat::search_batch(
    const float* queries, std::size_t n_queries, std::size_t top_k,
    const SearchFilter& filter, std::size_t worker_count) const {
    if (n_queries == 0) return {};
    if (!queries) throw std::invalid_argument("query batch pointer must not be null");
    if (dimension_ > std::numeric_limits<std::size_t>::max() / n_queries) {
        throw std::length_error("query batch size overflow");
    }

    std::vector<std::vector<SearchResult>> results(n_queries);
    if (worker_count == 0) worker_count = std::thread::hardware_concurrency();
    if (worker_count == 0) worker_count = 1;
    worker_count = std::min(worker_count, n_queries);
    if (worker_count == 1) {
        for (std::size_t row = 0; row < n_queries; ++row) {
            results[row] = search(queries + row * dimension_, top_k, filter);
        }
        return results;
    }

    std::atomic<std::size_t> next_row{0};
    std::atomic<bool> failed{false};
    std::exception_ptr failure;
    std::mutex failure_mutex;
    std::vector<std::jthread> workers;
    workers.reserve(worker_count);
    for (std::size_t i = 0; i < worker_count; ++i) {
        workers.emplace_back([&] {
            while (!failed.load(std::memory_order_relaxed)) {
                const std::size_t row = next_row.fetch_add(1, std::memory_order_relaxed);
                if (row >= n_queries) return;
                try {
                    results[row] = search(queries + row * dimension_, top_k, filter);
                } catch (...) {
                    if (!failed.exchange(true, std::memory_order_relaxed)) {
                        std::lock_guard lock(failure_mutex);
                        failure = std::current_exception();
                    }
                    return;
                }
            }
        });
    }
    for (auto& worker : workers) worker.join();
    if (failure) std::rethrow_exception(failure);
    return results;
}

void IndexFlat::save(const std::filesystem::path& path) const {
    if (path.empty()) throw std::invalid_argument("snapshot path must not be empty");
    std::vector<std::uint8_t> bytes(kFileMagic.begin(), kFileMagic.end());
    append_u32(bytes, kFileVersion);
    append_u64(bytes, static_cast<std::uint64_t>(dimension_));
    append_u32(bytes, static_cast<std::uint32_t>(metric_));
    append_u64(bytes, static_cast<std::uint64_t>(store_.size()));

    for (std::size_t i = 0; i < store_.size(); ++i) {
        append_u8(bytes, active_[i]);
        const float* vector = store_.get_vector(static_cast<VectorId>(i));
        for (std::size_t d = 0; d < dimension_; ++d) {
            append_u32(bytes, std::bit_cast<std::uint32_t>(vector[d]));
        }
        const auto& item = metadata_[i];
        append_u8(bytes, static_cast<std::uint8_t>(item.data_kind));
        append_u64(bytes, item.revision);
        append_string(bytes, item.document_id);
        append_string(bytes, item.chunk_id);
        append_string(bytes, item.content_hash);
        append_string(bytes, item.embedding_model);
    }
    append_u64(bytes, checksum(bytes.data(), bytes.size()));

    std::filesystem::path temporary = path;
    temporary += temporary_suffix();
    try {
        std::ofstream output(temporary, std::ios::binary | std::ios::trunc);
        if (!output) throw std::runtime_error("unable to open temporary index snapshot");
        if (bytes.size() > static_cast<std::size_t>(std::numeric_limits<std::streamsize>::max())) {
            throw std::length_error("index snapshot is too large to write");
        }
        output.write(reinterpret_cast<const char*>(bytes.data()),
                     static_cast<std::streamsize>(bytes.size()));
        output.flush();
        if (!output) throw std::runtime_error("failed while writing index snapshot");
        output.close();
        if (!output) throw std::runtime_error("failed while closing index snapshot");
        replace_file(temporary, path);
    } catch (...) {
        std::error_code ignored;
        std::filesystem::remove(temporary, ignored);
        throw;
    }
}

IndexFlat IndexFlat::load(const std::filesystem::path& path) {
    if (path.empty()) throw std::invalid_argument("snapshot path must not be empty");
    const auto file_size = std::filesystem::file_size(path);
    if (file_size > std::numeric_limits<std::size_t>::max() ||
        file_size > static_cast<std::uintmax_t>(std::numeric_limits<std::streamsize>::max())) {
        throw std::length_error("index snapshot is too large to load");
    }
    std::vector<std::uint8_t> bytes(static_cast<std::size_t>(file_size));
    std::ifstream input(path, std::ios::binary);
    if (!input) throw std::runtime_error("unable to open index snapshot");
    if (!bytes.empty()) {
        input.read(reinterpret_cast<char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
        if (!input) throw std::runtime_error("failed while reading index snapshot");
    }
    if (bytes.size() < kFileMagic.size() + 4 + 8 + 4 + 8 + 8) {
        throw std::runtime_error("index snapshot is too short");
    }

    // The stored checksum is the final little-endian uint64.
    const std::size_t checksum_position = bytes.size() - 8;
    std::uint64_t saved_checksum = 0;
    for (unsigned shift = 0; shift < 64; shift += 8) {
        saved_checksum |= static_cast<std::uint64_t>(bytes[checksum_position + shift / 8]) << shift;
    }
    if (checksum(bytes.data(), checksum_position) != saved_checksum) {
        throw std::runtime_error("index snapshot checksum mismatch");
    }

    Reader reader(bytes, checksum_position);
    for (std::uint8_t expected : kFileMagic) {
        if (reader.u8() != expected) throw std::runtime_error("invalid index snapshot magic");
    }
    if (reader.u32() != kFileVersion) throw std::runtime_error("unsupported index snapshot version");
    const std::uint64_t dimension_u64 = reader.u64();
    const std::uint32_t metric_u32 = reader.u32();
    const std::uint64_t slots_u64 = reader.u64();
    if (dimension_u64 == 0 || dimension_u64 > std::numeric_limits<std::size_t>::max() ||
        slots_u64 > std::numeric_limits<std::size_t>::max() ||
        slots_u64 > maximum_slots() ||
        metric_u32 > static_cast<std::uint32_t>(MetricType::InnerProduct)) {
        throw std::runtime_error("invalid index snapshot dimensions, count, or metric");
    }
    const auto dimension = static_cast<std::size_t>(dimension_u64);
    const auto slot_count = static_cast<std::size_t>(slots_u64);
    if (slot_count > reader.remaining()) throw std::runtime_error("invalid index snapshot record count");

    IndexFlat index(dimension, static_cast<MetricType>(metric_u32));
    index.metadata_.reserve(slot_count);
    index.active_.reserve(slot_count);
    index.identity_to_id_.reserve(slot_count);
    for (std::size_t slot = 0; slot < slot_count; ++slot) {
        const std::uint8_t active = reader.u8();
        if (active > 1) throw std::runtime_error("invalid active flag in index snapshot");
        if (dimension > reader.remaining() / sizeof(std::uint32_t)) {
            throw std::runtime_error("truncated vector in index snapshot");
        }
        std::vector<float> vector(dimension);
        for (float& value : vector) value = std::bit_cast<float>(reader.u32());

        VectorMetadata item;
        const std::uint8_t kind = reader.u8();
        if (kind > static_cast<std::uint8_t>(DataKind::Cleaned)) {
            throw std::runtime_error("invalid data kind in index snapshot");
        }
        item.data_kind = static_cast<DataKind>(kind);
        item.revision = reader.u64();
        item.document_id = reader.string();
        item.chunk_id = reader.string();
        item.content_hash = reader.string();
        item.embedding_model = reader.string();
        index.validate_metadata(item);
        const std::string key = index.identity_key(item);
        if (active != 0 && !key.empty() && !index.identity_to_id_.emplace(key, static_cast<VectorId>(slot)).second) {
            throw std::runtime_error("duplicate active metadata identity in index snapshot");
        }
        index.store_.add_vector(vector);
        index.metadata_.push_back(std::move(item));
        index.active_.push_back(active);
        if (active != 0) ++index.live_count_;
    }
    if (reader.position() != checksum_position) {
        throw std::runtime_error("unexpected trailing data in index snapshot");
    }
    return index;
}

} // namespace cve
