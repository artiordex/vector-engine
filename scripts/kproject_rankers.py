# =============================================================================
# 파일명: kproject_rankers.py
# 경로: scripts/kproject_rankers.py
# 목적: 공통 순위 도구 두 개의 빌드 입력·실행 파일·입출력 계약을 오프라인에서 확인함
# 작성자: AI전략팀
# 작성일: 2026-12-20
# 수정일: 2026-12-20
# =============================================================================

"""check는 읽기 전용임 prepare만 Cargo로 두 도구를 함께 준비함"""

import argparse
import hashlib
import json
import os
import shlex
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TARGET = ROOT / "build/kproject"
STAMP = TARGET / "rankers.json"
BINS = ("feature-rank", "embedding-rank")
SCHEMA = "kproject-embeddings-v1"


def source_digest():
    """체크아웃 경로·수정 시각과 무관하게 실제 빌드 입력의 상대 경로와 내용을 비교함"""
    files = [
        ROOT / path
        for path in (
            "CMakeLists.txt",
            "rust/CMakeLists.txt",
            "rust/build.rs",
            "rust/Cargo.toml",
            "rust/Cargo.lock",
        )
    ]
    # 독립 실행 예제와 별도 topic-score 명령은 두 도구에 링크되지 않음
    excluded = {ROOT / "src/main.cpp", ROOT / "rust/src/bin/topic-score.rs"}
    for directory in ("include", "src", "rust/src"):
        files.extend(
            path
            for path in (ROOT / directory).rglob("*")
            if path.suffix in {".rs", ".h", ".hpp", ".cpp"} and path not in excluded
        )
    digest = hashlib.sha256()
    for path in sorted(files):
        digest.update(path.relative_to(ROOT).as_posix().encode() + b"\0")
        digest.update(hashlib.sha256(path.read_bytes()).digest())
    return digest.hexdigest()


def binary_hashes(target):
    """공통 실행 경로에 있는 일반 파일만 확인하고 실행할 수 없는 파일은 누락으로 분류함"""
    return {
        name: hashlib.sha256(path.read_bytes()).hexdigest()
        for name in BINS
        if (path := target / "release" / name).is_file()
        and not path.is_symlink()
        and os.access(path, os.X_OK)
    }


def contract(target):
    """실제 호출 방식으로 특성 상위 10건·동점 순서·제품 범위·유사도 경계를 대조함"""

    def invoke(name, payload, *flags):
        return subprocess.run(
            [target / "release" / name, "--scored", *flags],
            input=payload,
            env={"PATH": os.defpath, "LANG": "C.UTF-8"},
            encoding="utf-8",
            check=True,
            capture_output=True,
            timeout=5,
        ).stdout

    try:
        output = invoke(BINS[0], "1 3\n2\n" + "1 3\n" * 12)
        pairs = (line.split("\t") for line in output.splitlines())
        if [(int(n), float(v)) for n, v in pairs] != [(i, 1.0) for i in range(1, 11)]:
            return ["feature-rank_contract"]
    except (OSError, ValueError, subprocess.SubprocessError):
        return ["feature-rank_contract"]

    def row(name, vector, scope="project:sample"):
        return {
            "id": name,
            "scope": scope,
            "status": "active",
            "date": "2024-02-29",
            "vector": vector,
        }

    # 단정밀도 거리에서 점수를 역산하던 구버전은 기준값 0.57에 걸친 후보를 놓쳤음
    request = json.dumps(
        {
            "schema_version": SCHEMA,
            "scope": "project:sample",
            "query": [7, 13],
            "limit": 4,
            "records": [
                row("타제품", [7, 13], "project:other"),
                row("미달", [-6.6913824, 13.161512]),
                row("경계", [-6.691381, 13.161512]),
                row("하", [7, 13]),
                row("가", [14, 26]),
            ],
        }
    )
    expected = {"schema_version": SCHEMA, "ids": ["하", "가", "경계"], "similarities": [1, 1, 0.57]}
    try:
        for extra in ((), ("--hnsw", "--int8")):
            output = invoke(BINS[1], request, "--min-similarity", "0.57", *extra)
            if json.loads(output) != expected:
                return ["embedding-rank_contract"]
    except (OSError, ValueError, subprocess.SubprocessError):
        return ["embedding-rank_contract"]
    return []


def check():
    """기록되지 않았거나 판본이 달라진 파일은 실행하지 않음"""
    try:
        saved = json.loads(STAMP.read_text(encoding="utf-8"))
    except FileNotFoundError:
        saved = None
    except ValueError:
        saved = {}
    current = binary_hashes(TARGET)
    issues = [f"{name}_missing" for name in BINS if name not in current]
    if saved is None:
        return issues + ["stamp_missing"]
    if (
        not isinstance(saved, dict)
        or saved.get("version") != 1
        or not isinstance(saved.get("bins"), dict)
    ):
        return issues + ["stamp_invalid"]
    if saved.get("source") != source_digest():
        issues.append("source_changed")
    issues.extend(f"{name}_changed" for name in current if current[name] != saved["bins"].get(name))
    return issues or contract(TARGET)


def prepare():
    """새 빌드를 검증한 뒤 Cargo로 게시하고 성공한 한 쌍의 지문만 원자적으로 기록함"""
    source = source_digest()
    TARGET.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=TARGET) as temporary:
        stage = Path(temporary)
        # 과거 시각으로 복원한 소스와 손상된 Cargo 하드링크도 다시 컴파일하도록 중간 파일을 격리함
        cache = stage / "cache"

        def build(target):
            subprocess.run(
                [
                    "cargo",
                    "build",
                    "--locked",
                    "--offline",
                    "--release",
                    "-j",
                    "2",
                    "--target-dir",
                    target,
                    "--bin",
                    BINS[0],
                    "--bin",
                    BINS[1],
                ],
                cwd=ROOT / "rust",
                stdout=sys.stderr,
                check=True,
                env={
                    **os.environ,
                    "CARGO_BUILD_BUILD_DIR": str(cache),
                    "CMAKE_BUILD_PARALLEL_LEVEL": "2",
                },
            )

        build(stage)
        if not (cache / "release").is_dir():
            return ["cargo_1.91_required"]
        issues = contract(stage)
        if issues:
            return issues
        verified = binary_hashes(stage)
        if len(verified) != len(BINS) or source != source_digest():
            return ["source_changed_during_build"]
        if binary_hashes(TARGET) != verified:
            build(TARGET)
        if source != source_digest() or binary_hashes(TARGET) != verified:
            return ["build_changed"]
        issues = contract(TARGET)
        if issues:
            return issues
        stamp = stage / STAMP.name
        stamp.write_text(
            json.dumps({"version": 1, "source": source, "bins": verified}) + "\n", encoding="utf-8"
        )
        stamp.replace(STAMP)
    return []


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("check", "prepare"))
    args = parser.parse_args()
    try:
        if any(path.is_symlink() for path in (TARGET.parent, TARGET, TARGET / "release", STAMP)):
            issues = ["invalid_build_path"]
        else:
            issues = check()
            if args.action == "prepare" and issues:
                issues = prepare()
    except subprocess.CalledProcessError:
        issues = ["cargo_build_failed"]
    except OSError as exc:
        issues = ["cargo_missing" if exc.filename == "cargo" else "file_error"]
    result = {"status": "error" if issues else "ok", "issues": issues}
    if issues:
        result["prepare"] = shlex.join(["python3", "-IB", os.path.relpath(__file__), "prepare"])
    print(json.dumps(result, ensure_ascii=False))
    return int(bool(issues))


if __name__ == "__main__":
    raise SystemExit(main())
