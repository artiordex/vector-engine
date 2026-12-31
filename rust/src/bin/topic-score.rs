// =============================================================================
// 파일명: topic-score.rs
// 경로: rust/src/bin/topic-score.rs
// 목적: 주제별 점수 요청을 표준 입력에서 읽고 JSON으로 반환함
// 작성자: AI전략팀
// 작성일: 2026-12-20
// 수정일: 2026-12-20
// =============================================================================

use std::io::{self, Read};

fn main() -> Result<(), &'static str> {
    let mut data = Vec::new();
    io::stdin()
        .take(4_194_305)
        .read_to_end(&mut data)
        .map_err(|_| "read")?;
    if data.len() > 4_194_304 {
        return Err("request_too_large");
    }
    let request = serde_json::from_slice(&data).map_err(|_| "invalid_json")?;
    let rows = vector_engine::topics::score(request)?;
    serde_json::to_writer(
        io::stdout().lock(),
        &serde_json::json!({"schema":"topic-score-v1","rows":rows}),
    )
    .map_err(|_| "write")
}
