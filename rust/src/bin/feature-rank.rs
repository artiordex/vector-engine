// =============================================================================
// 파일명: feature-rank.rs
// 경로: rust/src/bin/feature-rank.rs
// 목적: 원문 없이 받은 특성 번호 집합을 기존 C++ 코사인 색인으로 검색함
// 작성자: AI전략팀
// 작성일: 2026-12-17
// 수정일: 2026-12-20
// =============================================================================
use std::collections::BTreeMap;
use std::io::{self, Read};
use vector_engine::{Index, Metric};

const MAX_BYTES: u64 = 4 * 1024 * 1024;

// 첫 줄은 찾을 특성, 이후 한 줄은 후보 한 개임 각 줄에 양의 정수를 중복 없이 오름차순으로 입력함
fn features(line: &str, limit: usize) -> Result<Vec<u32>, &'static str> {
    let mut values = Vec::new();
    for word in line.split_ascii_whitespace() {
        let id = word.parse::<u32>().map_err(|_| "invalid_id")?;
        if id == 0 || values.len() == limit || values.last().is_some_and(|v| *v >= id) {
            return Err("invalid_features");
        }
        values.push(id);
    }
    if values.is_empty() {
        return Err("empty_features");
    }
    Ok(values)
}

fn rank(input: &str) -> Result<Vec<(u32, f32)>, &'static str> {
    let mut lines = input.lines();
    let query = features(lines.next().ok_or("missing_query")?, 512)?;
    let docs: Vec<_> = lines
        .take(101)
        .map(|line| features(line, 4096))
        .collect::<Result<_, _>>()?;
    if !(1..=100).contains(&docs.len()) {
        return Err("invalid_count");
    }
    let mut frequency = BTreeMap::new();
    for term in docs.iter().flatten() {
        *frequency.entry(*term).or_insert(0u32) += 1;
    }
    // 여러 문서에 흔히 나오는 특성보다 드물게 나오는 특성이 순위에 더 큰 영향을 주도록 함
    let weight = |id: &u32| {
        let count = *frequency.get(id).unwrap_or(&0) as f32;
        ((docs.len() as f32 + 1.) / (count + 1.)).ln() + 1.
    };
    let mut q: Vec<f32> = query.iter().map(weight).collect();
    q.push(0.);
    let mut matrix = vec![0f32; q.len() * docs.len()];
    for (doc, row) in docs.iter().zip(matrix.chunks_exact_mut(q.len())) {
        let mut remainder = 0.;
        for term in doc {
            let w = weight(term);
            match query.binary_search(term) {
                Ok(i) => row[i] = w,
                Err(_) => remainder += w * w,
            }
        }
        // 질의에 없는 특성도 문서 벡터의 길이에 영향을 줌 마지막 칸에 모으면 길이를 유지하면서 칸 수를 줄일 수 있음
        row[query.len()] = remainder.sqrt();
    }
    let mut index = Index::new(q.len(), Metric::Cosine).map_err(|_| "index")?;
    index.add_batch(&matrix, q.len()).map_err(|_| "add")?;
    // 엔진이 거리와 입력 위치 순서로 반환하므로 상위 10개만 받음
    let mut hits = index.search(&q, 10).map_err(|_| "search")?;
    // 특성이 하나도 겹치지 않으면 코사인 거리가 1이므로 결과에서 제외함
    hits.retain(|(_, distance)| distance.is_finite() && *distance < 1.);
    Ok(hits)
}

fn main() -> Result<(), &'static str> {
    let scored = match std::env::args_os().skip(1).collect::<Vec<_>>().as_slice() {
        [] => false,
        [flag] if flag == "--scored" => true,
        _ => return Err("invalid_arguments"),
    };
    let mut input = String::new();
    io::stdin()
        .take(MAX_BYTES + 1)
        .read_to_string(&mut input)
        .map_err(|_| "invalid_input")?;
    if input.len() as u64 > MAX_BYTES {
        return Err("too_large");
    }
    // 기본 출력은 후보 위치만 유지함 점수 요청 시 코사인 거리를 유사도로 바꿔 함께 전달함
    for (id, distance) in rank(&input)? {
        if scored {
            println!("{id}\t{}", 1. - distance);
        } else {
            println!("{id}");
        }
    }
    Ok(())
}

#[test]
fn cosine_preserves_non_query_length_and_excludes_unrelated_rows() {
    let hits = rank("1 2\n1 2 3\n1 2\n4 5\n1 2\n").unwrap();
    assert_eq!(hits.iter().map(|r| r.0).collect::<Vec<_>>(), [1, 3, 0]);
    assert!(hits[0].1.abs() < 1e-5 && hits[2].1 > 0.);
    for bad in ["1\n", "1\n0\n", "1\n1 1\n", "1\n3 2\n", "1\ntext\n"] {
        assert!(rank(bad).is_err());
    }
}

#[test]
fn top_ten_uses_input_order_when_scores_are_tied() {
    let hits = rank(&format!("1\n2\n{}3\n", "1\n".repeat(12))).unwrap();
    assert_eq!(hits, (1..=10).map(|id| (id, 0.)).collect::<Vec<_>>());
}
