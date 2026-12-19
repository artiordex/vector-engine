// =============================================================================
// 파일명: catalog.rs
// 경로: rust/src/bin/embedding-rank/catalog.rs
// 목적: 같은 문서 대장의 벡터를 한 번 색인하고 사업별 근거와 완전 연결 군집을 반환함
// 작성자: AI전략팀
// 작성일: 2026-12-17
// 수정일: 2026-12-18
// =============================================================================

use super::{valid_label, Object, Result};
use serde::{Deserialize, Serialize};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap};
use std::io::{self, Read, Write};

const SCHEMA: &str = "kproject-catalog-vectors-v1";
const MAX_BYTES: u64 = 128 << 20;
const EXACT_LIMIT: usize = 200;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    id: String,
    // 0은 추천 대상임 1 이상은 이 요청 안에서만 쓰는 사업 구분 번호임
    class: u8,
    vector: Vec<f32>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Batch {
    schema_version: String,
    cluster_threshold: f32,
    rows: Vec<Object<Document>>,
    #[serde(default)]
    metrics: bool,
}

#[derive(Serialize)]
struct Group<'a> {
    ids: Vec<&'a str>,
    minimum: f32,
}

#[derive(Serialize)]
struct Response<'a> {
    schema_version: &'static str,
    nearest: std::collections::BTreeMap<&'a str, Vec<(&'a str, f32)>>,
    groups: Vec<Group<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    metrics: Option<Metrics>,
}

#[derive(Serialize)]
struct Metrics {
    backend: &'static str,
    candidate_pairs: usize,
    pairs_evaluated: usize,
}

// i < j인 점수만 저장함 양방향 후보와 분류 근거 및 병합 검증이 같은 칸을 사용함
struct Scores<'a> {
    rows: &'a [Document],
    values: Vec<f32>,
    evaluated: usize,
}

impl<'a> Scores<'a> {
    fn new(rows: &'a mut [Document]) -> Result<Self> {
        let dim = rows[0].vector.len();
        if !(1..=4096).contains(&dim) {
            return Err("invalid_dimension");
        }
        let mut previous = None;
        for row in rows.iter_mut() {
            if !valid_label(&row.id)
                || row.id.len() > 128
                || row.class > 128
                || previous == Some(&row.id)
                || row.vector.len() != dim
            {
                return Err("invalid_catalog_row");
            }
            previous = Some(&row.id);
            // f32의 최솟값과 최댓값도 제곱할 수 있도록 정규화에 f64를 사용함
            let norm = row
                .vector
                .iter()
                .map(|&x| f64::from(x).powi(2))
                .sum::<f64>()
                .sqrt();
            if !norm.is_finite() || norm == 0.0 {
                return Err("invalid_catalog_row");
            }
            for x in &mut row.vector {
                *x = (f64::from(*x) / norm) as f32;
            }
        }
        Ok(Self {
            values: vec![f32::NAN; rows.len() * (rows.len() - 1) / 2],
            rows,
            evaluated: 0,
        })
    }

    fn get(&mut self, i: usize, j: usize) -> f32 {
        debug_assert_ne!(i, j);
        let b = i.max(j);
        let value = &mut self.values[b * (b - 1) / 2 + i.min(j)];
        if value.is_nan() {
            *value = self.rows[i]
                .vector
                .iter()
                .zip(&self.rows[j].vector)
                .map(|(&x, &y)| f64::from(x) * f64::from(y))
                .sum::<f64>()
                .clamp(-1., 1.) as f32;
            self.evaluated += 1;
        }
        *value
    }
}

fn candidates(rows: &[Document]) -> Result<Vec<(usize, usize)>> {
    let n = rows.len();
    if n <= EXACT_LIMIT {
        return Ok((0..n)
            .flat_map(|i| (i + 1..n).map(move |j| (i, j)))
            .collect());
    }
    #[cfg(not(feature = "ann"))]
    return Err("catalog_ann_unavailable");
    #[cfg(feature = "ann")]
    {
        let mut index = vector_engine::ann::CandidateIndex::new(rows[0].vector.len(), n, false)?;
        for (i, row) in rows.iter().enumerate() {
            index.add(i as u32, &row.vector)?;
        }
        let mut pairs = Vec::new();
        for (i, row) in rows.iter().enumerate() {
            for id in index.candidates(&row.vector, 33)? {
                let j = id as usize;
                if j >= n {
                    return Err("invalid_candidate");
                }
                if i != j {
                    pairs.push((i.min(j), i.max(j)));
                }
            }
        }
        pairs.sort_unstable();
        pairs.dedup();
        Ok(pairs)
    }
}

fn cluster<'a>(
    scores: &mut Scores<'a>,
    pairs: Vec<(usize, usize)>,
    threshold: f32,
) -> Vec<Group<'a>> {
    let rows = scores.rows;
    let mut owner: Vec<_> = (0..rows.len()).collect();
    let mut groups: Vec<_> = (0..rows.len()).map(|i| (vec![i], 1f32)).collect();
    let mut queue = BinaryHeap::new();
    for (i, j) in pairs {
        let score = scores.get(i, j);
        if score >= threshold {
            // 비음수 유사도는 비트 순서가 값 순서와 같음 동점이면 먼저 온 ID를 우선함
            queue.push((score.max(0.).to_bits(), Reverse((i, j))));
        }
    }
    while let Some((upper, Reverse((x, y)))) = queue.pop() {
        let (i, j) = (owner[x].min(owner[y]), owner[x].max(owner[y]));
        if i == j {
            continue;
        }
        // 근사 후보라도 서로 다른 두 묶음의 모든 문서 쌍이 기준을 통과해야 병합함
        let mut minimum = 1f32;
        'check: for &a in &groups[i].0 {
            for &b in &groups[j].0 {
                minimum = minimum.min(scores.get(a, b));
                if minimum < threshold {
                    break 'check;
                }
            }
        }
        if minimum < threshold {
            continue;
        }
        // 병합으로 상한이 낮아졌으면 새 점수로 우선순위를 다시 정함
        if minimum < f32::from_bits(upper) {
            queue.push((minimum.max(0.).to_bits(), Reverse((i, j))));
            continue;
        }
        let other = std::mem::take(&mut groups[j].0);
        for &k in &other {
            owner[k] = i;
        }
        groups[i].0.extend(other);
        groups[i].1 = minimum.min(groups[j].1).min(groups[i].1);
    }
    groups
        .into_iter()
        .filter(|(ids, _)| ids.len() > 1)
        .map(|(mut ids, minimum)| {
            ids.sort_unstable();
            Group {
                ids: ids.iter().map(|&i| rows[i].id.as_str()).collect(),
                minimum,
            }
        })
        .collect()
}

/// 제품 한 곳의 최대 4096행을 받아 사업별 근거와 완전 연결 군집을 반환함
/// 원문과 경로는 받지 않으며 검색용 파일을 저장하거나 불러오지 않음
pub(super) fn run() -> Result<()> {
    let mut input = vec![];
    io::stdin()
        .lock()
        .take(MAX_BYTES + 1)
        .read_to_end(&mut input)
        .map_err(|_| "input_read")?;
    if input.len() as u64 > MAX_BYTES {
        return Err("catalog_too_large");
    }
    let Object(batch): Object<Batch> =
        serde_json::from_slice(&input).map_err(|_| "invalid_catalog_input")?;
    if batch.schema_version != SCHEMA
        || !(1..=4096).contains(&batch.rows.len())
        || !(0.0..=1.0).contains(&batch.cluster_threshold)
    {
        return Err("invalid_catalog_batch");
    }
    let mut rows: Vec<_> = batch.rows.into_iter().map(|r| r.0).collect();
    // 동점일 때 디렉터리 순회 순서가 달라도 같은 근거와 묶음을 선택함
    rows.sort_unstable_by(|a, b| a.id.cmp(&b.id));
    drop(input);
    let mut scores = Scores::new(&mut rows)?;
    let rows = scores.rows;
    let pairs = candidates(rows)?;
    let candidate_pairs = pairs.len();
    let groups = cluster(&mut scores, pairs, batch.cluster_threshold);
    let mut nearest = BTreeMap::new();
    let references: Vec<_> = rows
        .iter()
        .enumerate()
        .filter(|(_, r)| r.class != 0)
        .collect();
    for (i, row) in rows.iter().enumerate().filter(|(_, r)| r.class == 0) {
        // 사업 근거는 근사 후보에서 빠졌더라도 반드시 원래 벡터로 전수 비교함
        let mut best = BTreeMap::new();
        for &(j, anchor) in &references {
            let score = scores.get(i, j);
            let current = best
                .entry(anchor.class)
                .or_insert((anchor.id.as_str(), score));
            if score > current.1 {
                *current = (anchor.id.as_str(), score);
            }
        }
        let mut matches: Vec<_> = best.into_values().collect();
        matches.sort_unstable_by(|a, b| b.1.total_cmp(&a.1).then(a.0.cmp(b.0)));
        matches.truncate(2);
        nearest.insert(row.id.as_str(), matches);
    }
    let result = Response {
        schema_version: SCHEMA,
        nearest,
        groups,
        metrics: batch.metrics.then_some(Metrics {
            backend: if rows.len() > EXACT_LIMIT {
                "hnsw"
            } else {
                "exact"
            },
            candidate_pairs,
            pairs_evaluated: scores.evaluated,
        }),
    };
    let mut output = serde_json::to_vec(&result).map_err(|_| "output_encode")?;
    output.push(b'\n');
    io::stdout()
        .lock()
        .write_all(&output)
        .map_err(|_| "output_write")
}
