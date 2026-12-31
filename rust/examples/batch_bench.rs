// =============================================================================
// 파일명: batch_bench.rs
// 경로: rust/examples/batch_bench.rs
// 목적: 동일한 색인과 요청 묶음에서 단건·일괄 검색 결과와 지연을 비교함
// 작성자: AI전략팀
// 작성일: 2026-12-20
// 수정일: 2026-12-20
// =============================================================================

//! 동시에 들어오는 8건씩 48회 측정함 시간은 호출자가 묶음을 제출하기 시작한 시점 기준임
use std::time::{Duration, Instant};
use vector_engine::{
    batch::{bounded, Hits},
    Index, Metric,
};

const DIM: usize = 96;
const ROWS: usize = 16_384;
const K: usize = 8;
const BURST: usize = 8;
const REPEATS: usize = 48;

fn run(index: &Index, data: &[f32], batch_size: usize) -> (Vec<Hits>, Vec<f64>, f64) {
    let (tx, mut batches) = bounded(BURST, batch_size, Duration::from_micros(250)).unwrap();
    let mut results = Vec::new();
    let mut us = Vec::new();
    let start = Instant::now();
    for burst in 0..REPEATS {
        let at = Instant::now();
        for j in 0..BURST {
            let offset = (burst * BURST + j) * DIM;
            tx.submit(&data[offset..offset + DIM]).unwrap();
        }
        let mut received = 0;
        while received < BURST {
            let queries = batches.next().unwrap();
            let rows = if queries.len() == 1 {
                vec![index.search(queries[0], K).unwrap()]
            } else {
                index.search_batch(&queries.concat(), DIM, K).unwrap()
            };
            let elapsed = at.elapsed().as_secs_f64() * 1e6;
            received += rows.len();
            for row in rows {
                results.push(row);
                us.push(elapsed);
            }
        }
    }
    let seconds = start.elapsed().as_secs_f64();
    (results, us, seconds)
}

fn main() {
    let mut seed = 7_u32;
    let data: Vec<f32> = (0..ROWS * DIM)
        .map(|_| {
            seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
            (seed >> 8) as f32 / (1_u32 << 24) as f32 - 0.5
        })
        .collect();
    let mut idx = Index::new(DIM, Metric::Cosine).unwrap();
    idx.add_batch(&data, DIM).unwrap();
    let (reference, _, _) = run(&idx, &data, 1);
    let mut samples = [Vec::new(), Vec::new()];
    let mut elapsed = [0.0, 0.0];
    for round in 0..4 {
        for strategy in [round % 2, 1 - round % 2] {
            let (hits, us, seconds) = run(&idx, &data, [1, BURST][strategy]);
            assert_eq!(hits, reference);
            samples[strategy].extend(us);
            elapsed[strategy] += seconds;
        }
    }
    for (i, values) in samples.iter_mut().enumerate() {
        values.sort_by(f64::total_cmp);
        let n = values.len();
        println!(
            "max_batch={} n={} qps={:.1} p50_us={:.0} p95_us={:.0}",
            [1, BURST][i],
            n,
            n as f64 / elapsed[i],
            values[n / 2],
            values[(95 * n).div_ceil(100) - 1]
        );
    }
}
