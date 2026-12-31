// =============================================================================
// 파일명: embedding_rank.rs
// 경로: rust/tests/embedding_rank.rs
// 목적: 별도 프로세스에서 임베딩 검색과 스냅샷 재시작 및 실패 계약을 검증함
// 작성자: AI전략팀
// 작성일: 2026-12-17
// 수정일: 2026-12-20
// =============================================================================
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{ErrorKind, Write},
    process::{Command, Output, Stdio},
};
use tempfile::tempdir;

const SCHEMA: &str = "kproject-embeddings-v1";

fn row(id: &str, date: &str, vector: [f64; 2]) -> Value {
    json!({"id":id, "scope":"project:doc-craft", "status":"active", "date":date, "vector":vector})
}

fn request() -> Value {
    let mut data = json!({
        "schema_version": SCHEMA, "scope":"project:doc-craft", "query":[1,0],
        "since":"2026-12-01", "until":"2026-12-17", "limit":2,
        "records":[
            row("elsewhere", "2026-12-05", [1.,0.]),
            row("inactive", "2026-12-05", [1.,0.]),
            row("early", "2026-11-30", [1.,0.]),
            row("late", "2026-12-18", [1.,0.]),
            row("start", "2026-12-01", [0.2,0.8]),
            row("end", "2026-12-17", [0.8,0.2]),
            row("opposite", "2026-12-12", [-1.,0.])
        ]
    });
    data["records"][0]["scope"] = json!("project:dq-diag");
    data["records"][1]["status"] = json!("inactive");
    data
}

fn invoke(input: &str, args: &[&str]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_embedding-rank"))
        .env_remove("KPROJECT_HNSW_CACHE")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let write = child.stdin.take().unwrap().write_all(input.as_bytes());
    let output = child.wait_with_output().unwrap();
    if let Err(error) = write {
        // 잘못된 옵션은 표준 입력을 열기 전에 거절할 수 있음 종료 상태와 오류 출력은 호출부에서 확인함
        assert_eq!(error.kind(), ErrorKind::BrokenPipe);
        assert!(!output.status.success());
    }
    output
}

fn search(input: &Value, args: &[&str], expected: &[&str]) {
    let output = invoke(&input.to_string(), args);
    assert!(output.status.success());
    assert!(output.stderr.is_empty());
    assert_eq!(
        serde_json::from_slice::<Value>(&output.stdout).unwrap(),
        json!({"schema_version":SCHEMA, "ids":expected})
    );
}

fn rejected(input: &str, args: &[&str]) {
    let output = invoke(input, args);
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert!(!String::from_utf8_lossy(&output.stderr).contains("PRIVATE_INPUT"));
}

#[test]
#[cfg(feature = "ann")]
fn catalog_large_batch_keeps_reference_scores_and_checks_each_pair_once() {
    let mut rows: Vec<_> = (0..257)
        .map(|i| {
            let x = (i as f32) * 0.017;
            json!({"id":format!("row{i:03}"),"class":if i<2 {i+1} else {0},
            "vector":[x.cos(),x.sin(),1.0]})
        })
        .collect();
    rows[256]["vector"] = rows[0]["vector"].clone();
    let data = json!({"schema_version":"kproject-catalog-vectors-v1",
        "rows":rows,"metrics":true,"cluster_threshold":0.99999});
    let result = invoke(&data.to_string(), &["--catalog"]);
    assert!(result.status.success());
    let r: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(r["metrics"]["backend"], "hnsw");
    assert_eq!(r["nearest"]["row256"][0][0], "row000");
    assert_eq!(r["nearest"]["row256"][1][0], "row001");
    assert_eq!(r["groups"][0]["ids"], json!(["row000", "row256"]));
    assert!(r["metrics"]["pairs_evaluated"].as_u64().unwrap() < 257 * 256 / 2);
}

#[test]
fn catalog_is_stable_selects_distinct_classes_and_rejects_chaining() {
    let mut data = json!({
        "schema_version":"kproject-catalog-vectors-v1", "cluster_threshold":0.59,
        "rows":[
            {"id":"a","class":1,"vector":[1,0]},
            {"id":"a2","class":1,"vector":[1,0]},
            {"id":"b","class":0,"vector":[4,3]},
            {"id":"c","class":2,"vector":[0,1]}
        ]
    });
    let options = ["--catalog"];
    let original = invoke(&data.to_string(), &options);
    assert!(original.status.success());
    let reply: Value = serde_json::from_slice(&original.stdout).unwrap();
    assert_eq!(reply["nearest"]["b"][0][0], "a");
    assert_eq!(reply["nearest"]["b"][1][0], "c");
    // b와 c의 유사도는 0.6이지만 a와 c는 직교하므로 같은 묶음에 들어갈 수 없음
    assert_eq!(reply["groups"].as_array().unwrap().len(), 1);
    assert_eq!(reply["groups"][0]["ids"], json!(["a", "a2", "b"]));
    assert!((reply["groups"][0]["minimum"].as_f64().unwrap() - 0.8).abs() < 1e-6);
    data["rows"].as_array_mut().unwrap().reverse();
    assert_eq!(invoke(&data.to_string(), &options).stdout, original.stdout);
    rejected(&data.to_string(), &["--catalog", "--scored"]);
    for (pointer, value) in [
        ("/rows/0/vector", json!([0, 0])),
        ("/rows/1/vector", json!([1])),
        ("/rows/1/id", json!("a")),
        ("/cluster_threshold", json!(1.2)),
        ("/cluster_threshold", json!(1.00000001)),
        ("/schema_version", json!("PRIVATE_INPUT")),
    ] {
        let mut bad = data.clone();
        *bad.pointer_mut(pointer).unwrap() = value;
        rejected(&bad.to_string(), &options);
    }
}

#[test]
fn filters_precede_top_k_and_survive_restart() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("records.snapshot");
    let save = ["--save", path.to_str().unwrap()];
    let load = ["--load", path.to_str().unwrap()];
    let mut input = request();
    search(&input, &[], &["end", "start"]);
    search(&input, &save, &["end", "start"]);
    rejected(&input.to_string(), &load);
    input.as_object_mut().unwrap().remove("records");
    rejected(&input.to_string(), &[]);
    search(&input, &load, &["end", "start"]);

    input["limit"] = json!(10);
    input.as_object_mut().unwrap().remove("since");
    search(&input, &load, &["early", "end", "start", "opposite"]);
    input.as_object_mut().unwrap().remove("until");
    search(
        &input,
        &load,
        &["early", "late", "end", "start", "opposite"],
    );
    input["scope"] = json!("project:dq-diag");
    search(&input, &load, &["elsewhere"]);
    input["scope"] = json!("project:missing");
    search(&input, &load, &[]);
    input["query"] = json!([1]);
    rejected(&input.to_string(), &load);
}

#[test]
fn inactive_and_other_scopes_never_fill_a_result() {
    let mut data = request();
    data["records"].as_array_mut().unwrap().truncate(2);
    search(&data, &[], &[]);
    data["records"] = json!([]);
    search(&data, &[], &[]);
}

#[test]
fn empty_snapshot_still_checks_dimension_and_calendar() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("empty");
    let file = path.to_str().unwrap();
    let mut data = request();
    data["records"] = json!([]);
    data["since"] = json!("2024-02-29");
    search(&data, &["--save", file], &[]);
    data.as_object_mut().unwrap().remove("records");
    search(&data, &["--load", file], &[]);
    data["query"] = json!([1]);
    rejected(&data.to_string(), &["--load", file]);
}

#[test]
fn rejects_invalid_input_before_saving_even_for_filtered_rows() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("invalid.snapshot");
    let args = ["--save", path.to_str().unwrap()];
    for (field, value) in [
        ("/schema_version", json!("v0")),
        ("/query", json!([])),
        ("/query", json!([1e100, 0])),
        ("/limit", json!(-1)),
        ("/scope", json!(" ")),
        ("/since", json!("2026-12-18")),
        ("/since", json!("2026-2-01")),
        ("/until", json!("2026-02-29")),
        ("/until", Value::Null),
        ("/records/0/id", json!("end")),
        ("/records/0/id", json!("")),
        (
            "/records/0",
            json!(["a", "s", "active", "2026-12-01", [1, 0]]),
        ),
        ("/records/0/vector", json!([1])),
        ("/records/0/vector", json!([1e100, 0])),
        ("/records/1/date", json!("2026-11-31")),
        ("/records/0/date", json!("2026-01-01T00:00:00")),
    ] {
        let mut input = request();
        *input.pointer_mut(field).unwrap() = value;
        rejected(&input.to_string(), &args);
    }
    let mut input = request();
    input["records"][0]["text"] = json!("PRIVATE_INPUT");
    rejected(&input.to_string(), &args);
    rejected(
        &json!([SCHEMA, "s", [1, 0], 1, "2026-01-01", "2026-12-31", []]).to_string(),
        &args,
    );
    for value in ["NaN", "Infinity", "-Infinity"] {
        rejected(
            &request()
                .to_string()
                .replace("[1,0]", &format!("[{value},0]")),
            &args,
        );
    }
    assert!(!path.exists());
}

#[test]
fn snapshot_is_exclusive_and_detects_corruption() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("index");
    let save = ["--save", path.to_str().unwrap()];
    let load = ["--load", path.to_str().unwrap()];
    let mut input = request();
    search(&input, &save, &["end", "start"]);
    let original = fs::read(&path).unwrap();
    let payload: Value = serde_json::from_slice(&original[32..]).unwrap();
    assert_eq!(
        payload,
        json!({"schema_version":SCHEMA,"dimension":2,"records":input["records"]})
    );
    input["records"] = json!([]);
    rejected(&input.to_string(), &save);
    assert_eq!(fs::read(&path).unwrap(), original);
    input.as_object_mut().unwrap().remove("records");
    let query = input.to_string();
    for position in [0, original.len() - 1] {
        let mut damaged = original.clone();
        damaged[position] ^= 1;
        fs::write(&path, damaged).unwrap();
        rejected(&query, &load);
    }
    fs::write(&path, &original[..10]).unwrap();
    rejected(&query, &load);
    // 정상 체크섬을 가진 파일도 레코드 검증을 생략할 수 없음
    let mut invalid = payload;
    invalid["records"][0]["id"] = json!("start");
    let bytes = serde_json::to_vec(&invalid).unwrap();
    fs::write(&path, [&Sha256::digest(&bytes)[..], &bytes].concat()).unwrap();
    rejected(&query, &load);
    rejected(
        &query,
        &["--load", path.to_str().unwrap(), "--save", "unused"],
    );
}

#[test]
fn real_vectors_keep_cosine_order_at_extreme_scales() {
    let mut data = request();
    data["query"] = json!([1e30, 0]);
    data["records"] = json!([
        row("near", "2026-12-12", [1e30, 1e30]),
        row("first", "2026-12-12", [1e-30, 0.]),
        row("second", "2026-12-12", [1e30, 0.])
    ]);
    search(&data, &[], &["first", "second"]);
}

#[test]
fn cosine_threshold_distinguishes_small_signs_and_keeps_first_tie() {
    let mut data = request();
    data["records"] = json!([
        row("negative", "2026-12-01", [-1e-9, 1.]),
        row("zero", "2026-12-12", [0., 1.]),
        row("positive", "2026-12-17", [1e-9, 1.]),
        row("tie", "2026-12-17", [1e-9, 1.])
    ]);
    data["limit"] = json!(1);
    search(&data, &[], &["positive"]);
    data["limit"] = json!(4);
    search(&data, &["--min-similarity", "1e-10"], &["positive", "tie"]);
    let options = ["--scored", "--min-similarity", "0"];
    let result = invoke(&data.to_string(), &options);
    assert!(result.status.success());
    let reply: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(reply["ids"], json!(["positive", "tie", "zero"]));
    assert_eq!(reply["similarities"], json!([1e-9, 1e-9, 0.0]));
    #[cfg(feature = "ann")]
    {
        let args = ["--scored", "--min-similarity", "0", "--hnsw", "--int8"];
        assert_eq!(invoke(&data.to_string(), &args).stdout, result.stdout);
    }
}

#[test]
fn threshold_one_includes_identical_vectors_in_search_and_catalog() {
    let mut data = request();
    data["records"] = json!([row("same", "2026-12-12", [1., 0.])]);
    data["query"] = json!([1, 2, 3, 4, 5]);
    data["records"][0]["vector"] = data["query"].clone();
    search(&data, &["--min-similarity", "1"], &["same"]);

    let batch = json!({
        "schema_version":"kproject-catalog-vectors-v1", "cluster_threshold":1,
        "rows":[
            {"id":"a", "class":1, "vector":[1,1]},
            {"id":"b", "class":0, "vector":[1,1]}
        ]
    });
    let output = invoke(&batch.to_string(), &["--catalog"]);
    assert!(output.status.success());
    let reply: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(reply["nearest"]["b"], json!([["a", 1.0]]));
    assert_eq!(reply["groups"], json!([{"ids":["a","b"],"minimum":1.0}]));
}

#[test]
fn threshold_and_evidence_follow_filters() {
    let input = request().to_string();
    let check = |options: &[&str]| {
        let out = invoke(&input, options);
        assert!(out.status.success());
        let value: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(value["ids"], json!(["end"]));
        assert!((value["similarities"][0].as_f64().unwrap() - 0.9701425).abs() < 1e-5);
    };
    check(&["--scored", "--min-similarity", "0.57"]);
    #[cfg(feature = "ann")]
    check(&["--scored", "--min-similarity", "0.57", "--hnsw", "--int8"]);
    search(&request(), &["--min-similarity", "1"], &[]);
    for bad in ["NaN", "-2", "1.1", "-1.00000001", "1.00000001", "inf"] {
        rejected(&input, &["--min-similarity", bad]);
    }
    rejected(&input, &["--int8"]);
}

#[cfg(feature = "ann")]
#[test]
fn graph_updates_and_original_scores() {
    use vector_engine::ann::CandidateIndex;
    let mut graph = CandidateIndex::new(3, 8, true).unwrap();
    assert!(graph.add(1, &[1., 0.]).is_err());
    assert!(graph.add(1, &[1., f32::NAN, 0.]).is_err());
    graph.add(1, &[1., 0., 0.]).unwrap();
    graph.add(2, &[0., 1., 0.]).unwrap();
    assert!(graph.add(1, &[1., 0., 0.]).is_err());
    assert_eq!(graph.candidates(&[1., 0., 0.], 1).unwrap(), [1]);
    assert!(graph.remove(1).unwrap());
    assert_eq!(graph.candidates(&[1., 0., 0.], 10).unwrap(), [2]);
    graph.add(1, &[0., 0., 1.]).unwrap();
    assert_eq!(graph.candidates(&[0., 0., 1.], 1).unwrap(), [1]);
    let mut data = request();
    let records: Vec<_> = (0..160)
        .map(|i| {
            let angle = (i as f64 - 83.) * 0.015;
            row(&i.to_string(), "2026-12-12", [angle.cos(), angle.sin()])
        })
        .collect();
    data["records"] = json!(records);
    let text = data.to_string();
    let full = invoke(&text, &["--scored"]);
    assert!(full.status.success());
    for args in [
        vec!["--hnsw", "--scored"],
        vec!["--hnsw", "--int8", "--scored"],
    ] {
        let approx = invoke(&text, &args);
        assert!(approx.status.success());
        assert_eq!(approx.stdout, full.stdout);
    }
}
