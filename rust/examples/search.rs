// 파일명: search.rs
// 경로: rust/examples/search.rs
// 목적: 독립 실행 및 C++ 색인 파일 왕복 검증에 사용함
// 작성자: AI전략팀
// 작성일: 2026-12-15
// 수정일: 2026-12-17
use vector_engine::{Index, Metric};
fn main() -> Result<(), vector_engine::Error> {
    let mut args = std::env::args().skip(1);
    let index = if let Some(file) = args.next() {
        Index::load(&file)?
    } else {
        let mut index = Index::new(2, Metric::SquaredL2)?;
        // 앞의 두 숫자가 첫 행이고 뒤의 두 숫자가 둘째 행임
        index.add_batch(&[1., 0., 0., 1.], 2)?;
        index
    };
    // 기본 예제에서 첫 행은 질의와 같아 0이고 둘째 행은 두 좌표가 각각 1만큼 달라 제곱합이 2임
    for (id, score) in index.search(&[1., 0.], 2)? {
        println!("{id} {score}")
    }
    if let Some(file) = args.next() {
        index.save(&file)?
    }
    Ok(())
}
