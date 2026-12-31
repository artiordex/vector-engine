# =============================================================================
# 파일명: test_kproject_rankers.py
# 경로: tests/test_kproject_rankers.py
# 목적: 설치 상태 변경과 준비 실패를 격리된 공통 순위 도구로 재현함
# 작성자: AI전략팀
# 작성일: 2026-12-20
# 수정일: 2026-12-20
# =============================================================================

import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/kproject_rankers.py"

# 실제 Cargo와 모델 없이 별도 폴더에 실행 파일 두 개만 생성함
CARGO = """\
import os, shutil, sys
from pathlib import Path
args = sys.argv[1:]
assert args[:1] == ["build"] and "--locked" in args and "--offline" in args
assert "--release" in args and args[args.index("-j")+1] == "2"
names = [args[i+1] for i, a in enumerate(args) if a == "--bin"]
assert names == ["feature-rank", "embedding-rank"] and "--bins" not in args
(Path(os.environ["CARGO_BUILD_BUILD_DIR"]) / "release").mkdir(parents=True, exist_ok=True)
folder = Path(args[args.index("--target-dir")+1]) / "release"
folder.mkdir(exist_ok=True, parents=True)
for name in names:
    shutil.copy("src/bin/" + name + ".rs", folder / name)
"""
FEATURES = 'for i in range(1, 11): print(f"{i}\\t1.0")'
EMBEDDINGS = """\
import json,sys
req=json.load(sys.stdin)
assert "--min-similarity" in sys.argv and "--scored" in sys.argv
print(json.dumps(dict(schema_version=req["schema_version"],ids=["하","가","경계"],similarities=[1,1,.57])))
"""


class RankerCheck(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name)
        self.repo = self.base / "별도 체크아웃"
        self.rust = self.repo / "rust"
        self.bins = self.rust / "src/bin"
        self.bins.mkdir(parents=True)
        self.script = self.repo / "scripts" / SCRIPT.name
        self.script.parent.mkdir()
        shutil.copy(SCRIPT, self.script)
        self.target = self.repo / "build/kproject"
        self.feature = self.target / "release/feature-rank"
        self.embedding = self.feature.with_name("embedding-rank")
        self.stamp = self.target / "rankers.json"
        for name in (
            "CMakeLists.txt",
            "rust/CMakeLists.txt",
            "rust/Cargo.toml",
            "rust/Cargo.lock",
            "rust/build.rs",
        ):
            (self.repo / name).write_text("fixture\n")
        for path, code in (
            (self.base / "cargo", CARGO),
            (self.bins / "feature-rank.rs", FEATURES),
            (self.bins / "embedding-rank.rs", EMBEDDINGS),
        ):
            path.write_text("#!" + sys.executable + "\n" + code, encoding="utf-8")
            path.chmod(0o700)

    def invoke(self, action, *issues, cargo=False):
        result = subprocess.run(
            [sys.executable, "-IB", self.script, action],
            cwd=self.base,
            check=False,
            capture_output=True,
            env={"PATH": str(self.base) if cargo else ""},
            encoding="utf-8",
            timeout=10,
        )
        self.assertEqual(result.returncode, int(bool(issues)), result.stderr or result.stdout)
        reply = json.loads(result.stdout)
        self.assertEqual(reply["issues"], list(issues))
        self.assertEqual(reply["status"], "error" if issues else "ok")
        if issues:
            self.assertEqual(
                shlex.split(reply["prepare"]),
                ["python3", "-IB", str(self.script.relative_to(self.base)), "prepare"],
            )

    def test_check_never_builds_and_relocation_and_mtime_alone_are_safe(self):
        self.invoke("check", "feature-rank_missing", "embedding-rank_missing", "stamp_missing")
        self.assertFalse(self.target.exists())
        self.invoke("prepare", cargo=True)
        before = self.stamp.read_bytes()
        for path in (self.embedding, self.feature, self.rust / "Cargo.lock"):
            os.utime(path, (1, 1))
        self.invoke("prepare")
        self.assertEqual(self.stamp.read_bytes(), before)
        moved = self.base / "다른경로"
        shutil.copytree(self.repo, moved)
        self.script = moved / self.script.relative_to(self.repo)
        self.invoke("check")

    def test_one_changed_binary_or_missing_peer_requires_explicit_prepare(self):
        self.invoke("prepare", cargo=True)
        self.embedding.write_text("다른 판본", encoding="utf-8")
        self.invoke("check", "embedding-rank_changed")
        self.feature.rename(self.feature.with_suffix(".old"))
        self.invoke("check", "feature-rank_missing", "embedding-rank_changed")
        self.assertFalse(self.feature.exists())
        self.invoke("prepare", cargo=True)
        self.invoke("check")
        self.stamp.write_text("{")
        self.invoke("check", "stamp_invalid")

    def test_backdated_change_and_failed_contract_leave_previous_pair_intact(self):
        self.invoke("prepare", cargo=True)
        previous = {p: p.read_bytes() for p in (self.embedding, self.feature, self.stamp)}
        source = self.bins / "embedding-rank.rs"
        source.write_text("#!" + sys.executable + '\nprint("{}")')
        os.utime(source, (1, 1))
        self.invoke("check", "source_changed")
        self.invoke("prepare", "embedding-rank_contract", cargo=True)
        self.assertEqual({p: p.read_bytes() for p in previous}, previous)
