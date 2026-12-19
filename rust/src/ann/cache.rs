// =============================================================================
// 파일명: cache.rs
// 경로: rust/src/ann/cache.rs
// 목적: 로컬 전용 HNSW 색인에서 같은 벡터를 다시 넣지 않고 변경된 행만 교체함
// 작성자: AI전략팀
// 작성일: 2026-12-17
// 수정일: 2026-12-17
// =============================================================================

use super::CandidateIndex;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fs,
    io::Write,
    path::Path,
};
use tempfile::NamedTempFile;
use usearch::{Index, MetricKind, ScalarKind};

type Fingerprint = [u8; 32];
type Slots = BTreeMap<u32, Fingerprint>;
const VERSION: &str = "cve-hnsw-v1-2.26.6";

// 문서 ID와 원문은 저장하지 않음 정렬 순서가 바뀌어도 내용이 같은 벡터는 다시 쓸 수 있음
fn fingerprint(id: &str, row: &[f32]) -> Fingerprint {
    let mut sha = Sha256::new();
    sha.update(id.as_bytes());
    for v in row {
        sha.update(v.to_le_bytes());
    }
    sha.finalize().into()
}

fn restore(path: &Path, dim: usize, int8: bool) -> Option<(CandidateIndex, Slots)> {
    let stat = path.symlink_metadata().ok()?;
    if !stat.is_file() || stat.len() > 64 * 1024 * 1024 {
        return None;
    }
    let data = fs::read(path).ok()?;
    let (checksum, payload) = data.split_at_checked(32)?;
    if checksum != &Sha256::digest(payload)[..] {
        return None;
    }
    let split = payload.iter().position(|b| *b == b'\n')?;
    let (version, slots): (String, Slots) = serde_json::from_slice(&payload[..split]).ok()?;
    if version != VERSION || slots.is_empty() || slots.len() > 100 {
        return None;
    }
    let graph = &payload[split + 1..];
    let info = Index::metadata_from_buffer(graph).ok()?;
    let precision = if int8 {
        ScalarKind::I8
    } else {
        ScalarKind::F32
    };
    if info.dimensions != dim as u64
        || info.metric != MetricKind::Cos
        || info.quantization != precision
        || info.count_present != slots.len() as u64
        || info.count_deleted > 100
        || info.multi
    {
        return None;
    }
    let index = Index::restore_from_buffer(graph).ok()?;
    if !slots.keys().all(|id| index.contains(u64::from(*id))) {
        return None;
    }
    Some((
        CandidateIndex {
            index,
            dimension: dim,
        },
        slots,
    ))
}

fn publish(path: &Path, graph: &CandidateIndex, slots: &Slots) -> Option<()> {
    let mut data = serde_json::to_vec(&(VERSION, slots)).ok()?;
    data.push(b'\n');
    let offset = data.len();
    data.resize(offset + graph.index.serialized_length(), 0);
    graph.index.save_to_buffer(&mut data[offset..]).ok()?;
    let mut file = NamedTempFile::new_in(path.parent()?).ok()?;
    file.write_all(&Sha256::digest(&data)).ok()?;
    file.write_all(&data).ok()?;
    file.as_file().sync_all().ok()?;
    file.persist(path).ok()?;
    Some(())
}

/// 모델·범위별 전용 경로에서 최대 100행을 동기화하고 후보의 입력 위치와 이번에 삽입한 행 수를 반환함
/// 캐시에는 앱이 소유한 비공개 디렉터리 안의 파일만 지정함 손상되었거나 버전이 다르면 재생성함
pub fn cached_candidates(
    path: &Path,
    rows: &[(&str, Vec<f32>)],
    query: &[f32],
    limit: usize,
    int8: bool,
) -> Result<(Vec<u32>, usize), &'static str> {
    if rows.is_empty() || rows.len() > 100 || query.is_empty() || query.len() > 65536 {
        return Err("invalid_cached_index_size");
    }
    let dir = path
        .parent()
        .and_then(|p| p.symlink_metadata().ok())
        .ok_or("bad_cache_dir")?;
    if !dir.is_dir() || path.is_symlink() || path.extension().is_none_or(|x| x != "hnsw") {
        return Err("bad_cache_path");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if dir.permissions().mode() & 0o077 != 0 {
            return Err("public_cache_dir");
        }
    }
    let keys: Vec<_> = rows.iter().map(|(id, v)| fingerprint(id, v)).collect();
    let wanted: HashSet<_> = keys.iter().copied().collect();
    if wanted.len() != rows.len() {
        return Err("duplicate_cached_id");
    }
    let (mut graph, mut slots) = match restore(path, query.len(), int8) {
        Some(pair) => pair,
        None => (
            CandidateIndex::new(query.len(), rows.len(), int8)?,
            Slots::new(),
        ),
    };
    let stale: Vec<_> = slots
        .iter()
        .filter(|(_, key)| !wanted.contains(*key))
        .map(|(id, _)| *id)
        .collect();
    for key in &stale {
        if !graph.remove(*key)? {
            return Err("ann_stale");
        }
        slots.remove(key);
    }
    graph.index.reserve(rows.len()).map_err(|_| "ann_reserve")?;
    let known: HashMap<_, _> = slots.iter().map(|(i, key)| (*key, *i)).collect();
    let mut positions = HashMap::new();
    let mut inserted = 0;
    for (pos, key) in keys.iter().enumerate() {
        let slot = if let Some(&id) = known.get(key) {
            id
        } else {
            let id = (0u32..100)
                .find(|i| !slots.contains_key(i))
                .ok_or("ann_capacity")?;
            graph.add(id, &rows[pos].1)?;
            slots.insert(id, *key);
            inserted += 1;
            id
        };
        positions.insert(slot, pos as u32);
    }
    let hits = graph
        .candidates(query, limit)?
        .into_iter()
        .map(|k| positions.get(&k).copied().ok_or("ann_position"))
        .collect::<Result<Vec<_>, _>>()?;
    if inserted != 0 || !stale.is_empty() {
        publish(path, &graph, &slots).ok_or("ann_cache_write")?;
    }
    Ok((hits, inserted))
}
