// =============================================================================
// 파일명: ann.rs
// 경로: rust/src/ann.rs
// 목적: 자주 검색하는 벡터를 USearch 그래프에 보관하고 비교할 후보를 좁힘
// 작성자: AI전략팀
// 작성일: 2026-12-17
// 수정일: 2026-12-17
// =============================================================================

use usearch::{Index, IndexOptions, MetricKind, ScalarKind};
mod cache;
pub use cache::cached_candidates;

/// 같은 권한 범위의 후보만 담는 코사인 근사 검색 색인임
/// 여러 질의에서 한 색인을 재사용하고 변경된 항목만 삭제하거나 추가할 수 있음
pub struct CandidateIndex {
    index: Index,
    dimension: usize,
}

impl CandidateIndex {
    /// 차원과 예상 행 수를 지정함 int8을 켜면 좌표당 1바이트로 후보 그래프를 구성함
    pub fn new(dimension: usize, capacity: usize, int8: bool) -> Result<Self, &'static str> {
        if dimension == 0 || dimension > 65536 || capacity > u32::MAX as usize {
            return Err("invalid_index_size");
        }
        let index = Index::new(&IndexOptions {
            dimensions: dimension,
            metric: MetricKind::Cos,
            quantization: if int8 {
                ScalarKind::I8
            } else {
                ScalarKind::F32
            },
            connectivity: 16,
            expansion_add: 96,
            expansion_search: 64,
            ..Default::default()
        })
        .map_err(|_| "ann_create")?;
        index.reserve(capacity.max(1)).map_err(|_| "ann_reserve")?;
        Ok(Self { index, dimension })
    }

    fn validate(&self, row: &[f32]) -> Result<(), &'static str> {
        if row.len() != self.dimension || !row.iter().all(|v| v.is_finite()) {
            return Err("invalid_vector");
        }
        Ok(())
    }

    /// 입력 행을 고유 ID에 연결함 차원 불일치와 중복 ID를 거부함
    pub fn add(&mut self, id: u32, row: &[f32]) -> Result<(), &'static str> {
        self.validate(row)?;
        self.index.add(u64::from(id), row).map_err(|_| "ann_add")
    }

    /// 기존 ID를 제외하며 실제로 한 행이 삭제된 경우에만 참을 반환함
    pub fn remove(&mut self, id: u32) -> Result<bool, &'static str> {
        self.index
            .remove(u64::from(id))
            .map(|count| count > 0)
            .map_err(|_| "ann_remove")
    }

    /// 가까울 것으로 예상되는 ID를 최대 limit개 반환함 실제 점수는 원래 벡터로 다시 계산함
    pub fn candidates(&self, query: &[f32], limit: usize) -> Result<Vec<u32>, &'static str> {
        self.validate(query)?;
        let count = limit.min(self.index.size());
        if count == 0 {
            return Ok(Vec::new());
        }
        let hits = self.index.search(query, count).map_err(|_| "ann_search")?;
        hits.keys
            .into_iter()
            .map(|k| u32::try_from(k).map_err(|_| "ann_key"))
            .collect()
    }
}
