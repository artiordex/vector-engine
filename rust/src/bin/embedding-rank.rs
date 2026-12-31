// =============================================================================
// 파일명: embedding-rank.rs
// 경로: rust/src/bin/embedding-rank.rs
// 목적: 실수 벡터와 메타데이터를 검증하고 조건에 맞는 후보의 ID와 선택한 코사인 유사도를 반환함
// 작성자: AI전략팀
// 작성일: 2026-12-17
// 수정일: 2026-12-20
// =============================================================================
use chrono::NaiveDate;
use serde::{
    de::{value::MapAccessDeserializer, MapAccess, Visitor},
    Deserialize, Deserializer, Serialize,
};
use sha2::{Digest, Sha256};
use std::{
    cmp::Ordering,
    collections::{BinaryHeap, HashSet},
    env, fs,
    io::{self, Write},
    path::Path,
};
use tempfile::NamedTempFile;
use vector_engine::cosine_similarity;

#[path = "embedding-rank/catalog.rs"]
mod catalog;

const SCHEMA: &str = "kproject-embeddings-v1";
type Result<T> = std::result::Result<T, &'static str>;

// 필드 순서가 바뀌어도 뜻이 섞이지 않도록 이름이 있는 JSON 객체만 받음
#[derive(Serialize)]
struct Object<T>(T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Object<T> {
    fn deserialize<D: Deserializer<'de>>(input: D) -> std::result::Result<Self, D::Error> {
        struct ObjectVisitor<T>(std::marker::PhantomData<T>);
        impl<'de, T: Deserialize<'de>> Visitor<'de> for ObjectVisitor<T> {
            type Value = Object<T>;

            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                formatter.write_str("JSON 객체")
            }

            fn visit_map<A: MapAccess<'de>>(
                self,
                map: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                T::deserialize(MapAccessDeserializer::new(map)).map(Object)
            }
        }
        input.deserialize_map(ObjectVisitor(std::marker::PhantomData))
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Record {
    id: String,
    scope: String,
    status: String,
    date: String,
    vector: Vec<f32>,
}

// 생략한 필드와 명시적으로 null을 전달한 필드를 구분함
fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    input: D,
) -> std::result::Result<Option<T>, D::Error> {
    T::deserialize(input).map(Some)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    schema_version: String,
    scope: String,
    query: Vec<f32>,
    limit: usize,
    #[serde(default, deserialize_with = "present")]
    since: Option<String>,
    #[serde(default, deserialize_with = "present")]
    until: Option<String>,
    #[serde(default, deserialize_with = "present")]
    records: Option<Vec<Object<Record>>>,
}

#[derive(Serialize)]
struct Response<'a> {
    schema_version: &'static str,
    ids: Vec<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    similarities: Option<Vec<f32>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    indexed: Option<usize>,
}

// 검색어나 필터는 저장하지 않음 후보가 없어도 다음 검색에서 길이를 검사할 수 있게 차원은 저장함
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    schema_version: String,
    dimension: usize,
    records: Vec<Object<Record>>,
}

impl Snapshot {
    fn save(&self, path: &Path) -> Result<()> {
        let data = serde_json::to_vec(self).map_err(|_| "snapshot_encode")?;
        // 임시 파일에 끝까지 쓴 후 옮김 다른 작업이 먼저 만든 파일은 덮어쓰지 않음
        let mut file = NamedTempFile::new_in(path.parent().ok_or("invalid_path")?)
            .map_err(|_| "snapshot_create")?;
        file.write_all(&Sha256::digest(&data))
            .and_then(|_| file.write_all(&data))
            .and_then(|_| file.as_file().sync_all())
            .map_err(|_| "snapshot_write")?;
        file.persist_noclobber(path)
            .map_err(|_| "snapshot_publish")?;
        Ok(())
    }

    fn load(path: &Path) -> Result<Self> {
        let data = fs::read(path).map_err(|_| "snapshot_read")?;
        let (digest, body) = data.split_at_checked(32).ok_or("invalid_snapshot")?;
        if digest != &Sha256::digest(body)[..] {
            return Err("invalid_snapshot");
        }
        let Object(snapshot) = serde_json::from_slice(body).map_err(|_| "invalid_snapshot")?;
        Ok(snapshot)
    }
}

fn valid_date(date: &str) -> bool {
    // 달력 검증과 고정 너비를 함께 보장해야 문자열 순서로 날짜를 비교할 수 있음
    date.len() == 10
        && !date.starts_with("0000")
        && date.bytes().enumerate().all(|(i, b)| match i {
            4 | 7 => b == b'-',
            _ => b.is_ascii_digit(),
        })
        && NaiveDate::parse_from_str(date, "%Y-%m-%d").is_ok()
}

fn valid_label(value: &str) -> bool {
    !value.trim().is_empty() && !value.contains(char::is_control)
}

fn validate(request: &Request, snapshot: &Snapshot) -> Result<()> {
    let dim = snapshot.dimension;
    if request.schema_version != SCHEMA || snapshot.schema_version != SCHEMA {
        return Err("invalid_schema");
    }
    if !valid_label(&request.scope)
        || dim == 0
        || request.query.len() != dim
        || !request.query.iter().all(|v| v.is_finite())
    {
        return Err("invalid_query");
    }
    if request
        .since
        .iter()
        .chain(&request.until)
        .any(|d| !valid_date(d))
        || matches!((&request.since, &request.until), (Some(start), Some(end)) if start > end)
    {
        return Err("invalid_dates");
    }
    // 필터로 제외되는 레코드도 저장 및 재검색 대상이므로 전부 검증함
    let mut ids = HashSet::new();
    for Object(row) in &snapshot.records {
        if !valid_label(&row.id)
            || !valid_label(&row.scope)
            || !valid_label(&row.status)
            || !ids.insert(&row.id)
            || !valid_date(&row.date)
            || row.vector.len() != dim
            || !row.vector.iter().all(|v| v.is_finite())
        {
            return Err("invalid_record");
        }
    }
    Ok(())
}

#[cfg(feature = "ann")]
fn scaled(vector: &[f32]) -> impl Iterator<Item = f32> + '_ {
    // 가장 큰 절댓값으로 나누면 방향은 유지되고 제곱할 때 값이 너무 커지거나 작아질 위험이 줄어듦
    let max = vector.iter().map(|v| v.abs()).fold(0.0, f32::max);
    let scale = if max == 0.0 { 1.0 } else { max };
    vector.iter().map(move |v| v / scale)
}

#[derive(Default)]
struct Options {
    scored: bool,
    hnsw: bool,
    int8: bool,
    threshold: Option<f32>,
    save: Option<std::path::PathBuf>,
    load: Option<std::path::PathBuf>,
}

fn options() -> Result<Options> {
    let mut opt = Options::default();
    let mut args = env::args_os().skip(1);
    while let Some(flag) = args.next() {
        match flag.to_str() {
            Some("--scored") if !opt.scored => opt.scored = true,
            Some("--hnsw") if !opt.hnsw && cfg!(feature = "ann") => opt.hnsw = true,
            Some("--int8") if !opt.int8 => opt.int8 = true,
            Some("--min-similarity") if opt.threshold.is_none() => {
                opt.threshold = Some(
                    args.next()
                        .and_then(|v| v.to_str()?.parse::<f64>().ok())
                        .filter(|v| (-1.0..=1.0).contains(v))
                        .ok_or("invalid_threshold")? as f32,
                );
            }
            Some("--save" | "--load") if opt.save.is_none() && opt.load.is_none() => {
                let path = args
                    .next()
                    .filter(|p| !p.is_empty())
                    .ok_or("missing_path")?
                    .into();
                if flag == "--save" {
                    opt.save = Some(path);
                } else {
                    opt.load = Some(path);
                }
            }
            _ => return Err("invalid_arguments"),
        }
    }
    if opt.int8 && !opt.hnsw {
        return Err("int8_requires_hnsw");
    }
    Ok(opt)
}

// 가장 낮은 유사도가 힙의 맨 위임 동점이면 입력 순서가 늦은 후보부터 교체함
#[derive(PartialEq)]
struct Hit {
    score: f32,
    position: usize,
}

// 엔진에서 유한한 점수만 받고 부호가 다른 영을 하나로 통일함
impl Eq for Hit {}

impl Ord for Hit {
    fn cmp(&self, other: &Self) -> Ordering {
        other
            .score
            .total_cmp(&self.score)
            .then(self.position.cmp(&other.position))
    }
}

impl PartialOrd for Hit {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

fn rank<'a>(request: &Request, snapshot: &'a Snapshot, opt: &Options) -> Result<Response<'a>> {
    validate(request, snapshot)?;
    let mut response = Response {
        schema_version: SCHEMA,
        ids: Vec::new(),
        similarities: opt.scored.then(Vec::new),
        indexed: None,
    };
    // 접근 범위와 상태, 기간을 먼저 검사해 다른 제품의 항목이 후보 수를 차지하지 않도록 함
    let rows: Vec<_> = snapshot
        .records
        .iter()
        .map(|Object(row)| row)
        .filter(|row| {
            row.scope == request.scope
                && row.status == "active"
                && request
                    .since
                    .as_ref()
                    .is_none_or(|start| &row.date >= start)
                && request.until.as_ref().is_none_or(|end| &row.date <= end)
        })
        .collect();
    if rows.is_empty() || request.limit == 0 {
        return Ok(response);
    }
    #[cfg(feature = "ann")]
    let rows = if opt.hnsw {
        // 근사 검색은 비교할 후보만 고름 정밀 순위와 기준값은 원래 정밀도로 계산함
        let query: Vec<_> = scaled(&request.query).collect();
        let pool_limit = request.limit.saturating_mul(4).max(32);
        let mut positions = if let Some(file) =
            env::var_os("KPROJECT_HNSW_CACHE").filter(|_| opt.scored)
        {
            let entries: Vec<_> = rows
                .iter()
                .map(|r| (r.id.as_str(), scaled(&r.vector).collect()))
                .collect();
            let (selected, changed) = vector_engine::ann::cached_candidates(
                Path::new(&file),
                &entries,
                &query,
                pool_limit,
                opt.int8,
            )?;
            response.indexed = Some(changed);
            selected
        } else {
            let mut graph =
                vector_engine::ann::CandidateIndex::new(snapshot.dimension, rows.len(), opt.int8)?;
            let mut vector = Vec::with_capacity(snapshot.dimension);
            for (i, row) in rows.iter().enumerate() {
                vector.clear();
                vector.extend(scaled(&row.vector));
                graph.add(i as u32, &vector)?;
            }
            graph.candidates(&query, pool_limit)?
        };
        // 점수가 같을 때는 원래 입력 순서가 우선함
        positions.sort_unstable();
        positions
            .into_iter()
            .map(|i| rows.get(i as usize).copied().ok_or("ann_position"))
            .collect::<Result<Vec<_>>>()?
    } else {
        rows
    };
    // 한 번만 비교하는 후보 벡터는 복사하지 않고 원본을 읽음 통과한 상위 limit개만 유지함
    let mut hits = BinaryHeap::new();
    for (position, row) in rows.iter().enumerate() {
        let score =
            cosine_similarity(&request.query, &row.vector).map_err(|_| "invalid_distance")?;
        if opt.threshold.is_some_and(|min| score < min) {
            continue;
        }
        let hit = Hit { position, score };
        if hits.len() < request.limit {
            hits.push(hit);
        } else if let Some(mut worst) = hits.peek_mut() {
            if hit < *worst {
                *worst = hit;
            }
        }
    }
    for hit in hits.into_sorted_vec() {
        response.ids.push(&rows[hit.position].id);
        if let Some(values) = response.similarities.as_mut() {
            values.push(hit.score);
        }
    }
    Ok(response)
}

fn main() -> Result<()> {
    if env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("--catalog")) {
        if env::args_os().len() != 2 {
            return Err("invalid_arguments");
        }
        return catalog::run();
    }
    let opt = options()?;
    // 파서 오류에 포함될 수 있는 입력 원문과 경로는 출력하지 않음
    let Object(mut request): Object<Request> =
        serde_json::from_reader(io::stdin().lock()).map_err(|_| "invalid_input")?;
    let snapshot = match (opt.load.as_deref(), request.records.take()) {
        (Some(path), None) => Snapshot::load(path)?,
        (None, Some(records)) => Snapshot {
            schema_version: SCHEMA.into(),
            dimension: request.query.len(),
            records,
        },
        _ => return Err("invalid_records_argument"),
    };
    let result = rank(&request, &snapshot, &opt)?;
    let mut output = serde_json::to_vec(&result).map_err(|_| "output_encode")?;
    output.push(b'\n');
    if let Some(path) = opt.save.as_deref() {
        snapshot.save(path)?;
    }
    io::stdout()
        .lock()
        .write_all(&output)
        .map_err(|_| "output_write")
}
