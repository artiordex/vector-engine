<!--
=============================================================================
파일명: README.md
경로: rust/README.md
목적: Rust 벡터 검색과 순위 계산 명령의 입력과 검증 방법을 안내함
작성자: AI전략팀
작성일: 2026-12-15
수정일: 2026-12-20
=============================================================================
-->

# Rust에서 벡터 검색하기

Rust 앱은 [Index](src/lib.rs)로 벡터를 넣고 검색함
실제 거리 계산은 [C++ 엔진](../README.md)이 담당함
빌드에는 저장소 전체와 CMake 3.20 이상, C11 및 C++20 컴파일러, Rust와 Cargo가 필요함

## 첫 실행

아래 명령은 `vector-engine/rust` 폴더에서 실행함

```bash
cargo test --locked
cargo run --locked --example search
```

[기본 예제](examples/search.rs)는 `[1, 0]`과 `[0, 1]`을 저장하고 `[1, 0]`에서 얼마나 떨어졌는지 계산함
첫 숫자는 ID이고 둘째 숫자는 좌표 차이의 제곱합임

```text
0 0
1 2
```

첫 벡터는 질의와 같아 점수가 0임
둘째 점수는 `(1-0)² + (0-1)² = 2`임
예제에 첫 번째 인자로 기존 2차원 색인 파일을 지정하면 해당 파일을 읽고 두 번째 경로까지 지정하면 거기에 다시 저장함

## 주제 점수와 일괄 검색

`topic-score`는 승인된 후보의 코사인 점수와 희소 주제 가중치를 한 번에 받아 입력 순서로 반환함
주제 점수는 `(1−alpha) × dense + alpha × 주제 코사인`임 주제 벡터가 비면 기존 점수를 유지함
`matched_clusters`의 두 번째 값은 혼합 전 주제 코사인에 대한 기여도임
요청 ≤4 MiB · 후보 ≤2,048개 · 벡터당 주제 ≤256개 · 중복 ID 또는 범위 오류는 일괄 거절함

```bash
cargo build --release --locked --bin topic-score
install -Dm755 "${CARGO_TARGET_DIR:-target}/release/topic-score" ../build/cli/topic-score
printf '%s\n' '{"schema":"topic-score-v1","alpha":0.25,"query":{"통계":1},"rows":[{"id":"1","dense":0.6,"clusters":{"통계":1}}]}' | ../build/cli/topic-score
cargo run --release --locked --example batch_bench
```

예제 기댓값은 `score ≈ 0.7`과 `matched_clusters = [["통계",1]]`임
호스트에서는 `PATH` 또는 `ARTIORDEX_TOPIC_SCORE`로 실행 파일을 지정함
[batch::bounded](src/batch.rs)는 색인·접근 범위·모델별로 분리함 포화 시 `Full`을 반환함
`Index::search_batch`는 같은 차원 질의를 최대 64개 받아 기존 C++ 검색을 호출함
수집 기한에는 앞선 묶음의 처리 시간과 실제 연산 시간이 포함되지 않음

## 내 앱에 연결하기

앱과 `vector-engine`이 같은 상위 폴더에 있다면 앱의 `Cargo.toml`에 아래 의존성을 설정함
이미 `[dependencies]`가 있다면 그 아래에 한 줄만 추가함

```toml
[dependencies]
vector-engine = { path = "../vector-engine/rust" }
```

아래 코드는 [C++ 예제](../README.md)와 같은 세 벡터를 코사인 거리로 비교함

```rust
use vector_engine::{Index, Metric};

fn main() -> Result<(), vector_engine::Error> {
    let mut index = Index::new(2, Metric::Cosine)?;
    index.add_batch(&[1., 0., 0., 1., -1., 0.], 2)?;
    let hits = index.search(&[1., 0.], 2)?;
    assert_eq!(hits, vec![(0, 0.), (1, 1.)]);
    Ok(())
}
```

`add_batch`의 마지막 숫자 2는 한 행에 담기는 숫자 개수이고 `search`의 마지막 숫자 2는 받을 결과의 최대 개수임
`Index`는 C++ 색인을 소유하고 사용이 끝나면 자동으로 해제함
문서 정보로 필터링하거나 같은 조각을 갱신하는 함수는 [C++](../include/cve/index_flat.hpp)과 [C](../include/cve/c_api.h)에서 제공함

## 공통 순위 도구

`rust` 폴더에서 [읽기 전용 검사](../scripts/kproject_rankers.py)로 빌드 입력과 실행 파일의 내용·상위 10건·동점·제품 범위·유사도 0.57 경계를 확인함

```bash
python3 -IB ../scripts/kproject_rankers.py check
```

정상 시 종료 0이며 누락·변경·실패 시 종료 1과 JSON의 `issues`·`prepare`를 확인함
최초 준비나 변경 반영 시에만 `python3 -IB ../scripts/kproject_rankers.py prepare`를 실행함
Cargo 1.91 이상과 `Cargo.lock`에 맞는 로컬 의존성이 필요함 격리 빌드 검사에 성공하면 Cargo로 `build/kproject/release`에 두 도구만 반영함
지문은 `build/kproject/rankers.json`에만 기록함 경로 이동·수정 시각 변경만으로 재빌드하지 않으며 일반 검색에서는 준비나 검사를 호출하지 않음

## 명령으로 후보 순위 구하기

### 특성 번호만 있다면 `feature-rank`

[feature-rank](src/bin/feature-rank.rs)는 첫 줄을 질의로, 다음 줄부터는 한 줄을 후보 하나로 읽음
같은 특징에는 같은 번호를 부여하고 각 줄에는 중복 없이 작은 양의 정수부터 적어야 함

```bash
printf '1 2\n1 2\n3\n2\n' | cargo run --quiet --locked --bin feature-rank
```

출력은 한 줄에 한 번호씩 `0` 다음에 `2`임
후보 0은 특성이 모두 겹치고 후보 2는 일부만 겹침 후보 1은 공통 특성이 없어 제외함
질의는 특성 512개까지, 후보는 1~100행이고 한 행에 특성 4,096개까지 허용함
입력은 최대 4 MiB이며 결과는 최대 10개임

### 벡터가 있다면 `embedding-rank`

[embedding-rank](src/bin/embedding-rank.rs)는 이미 계산된 벡터와 문서 정보를 JSON으로 받음
`scope`가 같은 `active` 항목 중에서 `since`와 `until`을 포함한 기간에 맞는 항목만 먼저 고름
원래 벡터에서 코사인 유사도를 바로 계산해 높은 순으로 최대 `limit`개만 유지함 동점이면 입력 순서를 따름
날짜 제한이 없으면 두 필드를 생략함

```bash
cargo run --quiet --locked --bin embedding-rank <<'JSON'
{
  "schema_version": "kproject-embeddings-v1",
  "scope": "project:doc-craft",
  "query": [1, 0],
  "limit": 2,
  "since": "2026-12-01",
  "until": "2026-12-17",
  "records": [
    {"id":"a","scope":"project:doc-craft","status":"active","date":"2026-12-01","vector":[0,1]},
    {"id":"b","scope":"project:doc-craft","status":"active","date":"2026-12-17","vector":[1,0]}
  ]
}
JSON
```

예상 결과는 `{"schema_version":"kproject-embeddings-v1","ids":["b","a"]}`임
`feature-rank`가 반환하는 위치 번호와 달리 각 항목에 적은 ID로 결과를 확인함

## 문서 관리대장 비교

[공통 순위 도구](#공통-순위-도구)를 준비한 뒤 `rust` 폴더에서 실행함

```bash
../build/kproject/release/embedding-rank --catalog <<'JSON'
{
  "schema_version": "kproject-catalog-vectors-v1",
  "cluster_threshold": 0.78,
  "rows": [
    {"id":"a","class":1,"vector":[1,0]},
    {"id":"b","class":0,"vector":[4,3]},
    {"id":"c","class":2,"vector":[0,1]}
  ]
}
JSON
```

한 요청에 한 제품의 현재 대장만 전달함 원문·사업명·경로가 필요하지 않음 전체 입력 128 MiB 이내 최대 4,096건, 같은 차원의 1~4096개 유한한 좌표를 사용하며 영벡터를 거부함

`class`가 1~128인 문서는 해당 사업의 비교 기준임 0인 문서는 `nearest`에서 서로 다른 최대 두 사업의 근거 ID와 코사인 유사도를 확인함 예제의 b는 a와 약 0.8, c와 약 0.6임

`groups`는 모든 쌍의 유사도가 기준 이상인 묶음을 완전 연결 방식으로 계산함 예제에서는 a와 b가 한 묶음임 기준은 0~1이며 단독 문서는 생략함 기존 검색·파일 저장 옵션과 함께 사용하지 않음

200건까지 전수 비교함 201건부터 기본 빌드의 HNSW로 군집 후보를 좁힌 뒤 묶음 사이의 모든 쌍을 확인함 후보에서 빠진 군집은 찾지 못할 수 있음 분류용 기준 문서는 HNSW와 관계없이 전부 대조함 `--no-default-features` 빌드는 200건 초과 시 오류를 반환함

요청에 `"metrics":true`를 추가하면 `metrics.backend`와 후보 쌍 수 `candidate_pairs`, 고유한 코사인 점수 계산 횟수 `pairs_evaluated`를 반환함 HNSW 내부 탐색 연산은 제외함 문서 두 건의 점수는 삼각 배열의 한 칸에 저장해 양방향 조회와 분류·군집에서 공유함 최대 행 수일 때 배열은 약 32 MiB임

## 점수와 근사 검색

- `feature-rank --scored`는 줄마다 입력 위치와 코사인 유사도를 탭으로 구분함
- 위 예제에서 `cargo run --quiet --locked --bin embedding-rank -- --scored --min-similarity 0.57`을 사용하면 `ids`는 `["b"]`, `similarities`는 `[1.0]`임 기준값은 -1부터 1까지이며 같은 점수도 포함함
- `--hnsw`는 [USearch](https://github.com/unum-cloud/USearch)의 근사 검색으로 권한과 날짜 조건을 통과한 자료 중 최대 `max(요청 수 × 4, 32)`건을 고름 `--int8`을 추가하면 후보 그래프에 한 좌표당 1바이트를 사용함 최종 점수와 동점 순서는 입력 벡터로 다시 계산함 후보에 포함되지 않은 항목은 누락될 수 있음
- 기본 빌드에는 `ann` 기능이 포함됨 그래프가 필요 없는 배포에서는 `cargo build --locked --release --no-default-features`를 사용함
- Toolkit은 전체 후보를 확인한 경우에만 `--scored --hnsw`와 전용 `KPROJECT_HNSW_CACHE` 경로를 함께 전달함 `indexed`는 추가·변경으로 삽입한 행 수임 같은 범위의 행만 재사용하고 손상된 그래프는 다시 만듦 수동 지정 시 로컬 사용자 전용 폴더에 별도 `.hnsw` 파일을 사용함

## 저장과 배포

| 저장 방법 | 파일에 남는 내용 | 다시 읽는 방법 |
|---|---|---|
| `Index::save` | C++ 색인의 벡터, 문서 정보, ID, 삭제 표시까지 저장함 기존 파일을 교체함 | `Index::load`로 복원함 |
| `embedding-rank --save 파일` | SHA-256 검사값 뒤에 차원과 입력 레코드 전체를 JSON으로 저장함 기존 파일은 덮어쓰지 않음 | `embedding-rank --load 파일`에 `records`를 뺀 새 요청을 전달함 |

두 파일의 형식이 달라 서로 바꿔 읽을 수 없음
`--save`는 검색 조건에서 제외된 레코드도 저장함 질의와 필터는 저장하지 않음

[빌드 스크립트](build.rs)가 C++ 엔진을 앱에 포함하므로 배포할 때 별도 `cve_shared` 파일이나 엔진 저장소가 필요하지 않음
엔진을 바꾸면 앱을 다시 빌드하고 대상 운영체제의 C++ 런타임을 확인함
색인과 임베딩 모델은 업데이트해도 보존되는 데이터 폴더에서 관리하고, 검색할 때도 저장할 때와 같은 모델과 전처리 규칙을 사용함
