"""Decide whether a fix really works. Anything unproven is rejected.

A project can include old_data.py to let the proof check data as well as tests:

    SECRET = b"..."          # something that must never be readable on disk
    def make(folder): ...    # use the program to save SECRET in folder
    def check(folder): ...   # use the program to read it back, or raise
"""

from __future__ import annotations

import ast
import json
import os
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from .find import scan
from .fix import HELPER, _is_test

HERE = str(Path(__file__).resolve().parent.parent)


@dataclass
class Proof:
    passed: list[str] = field(default_factory=list)
    failed: list[str] = field(default_factory=list)
    unchecked: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.failed

    def add(self, good: bool, promise: str, detail: str = "") -> None:
        (self.passed if good else self.failed).append(promise + (f": {detail}" if detail and not good else ""))


def _run(project: Path, *task: str) -> tuple[bool, list, str]:
    with tempfile.TemporaryDirectory() as folder:
        out = Path(folder) / "seen.json"
        env = os.environ | {"PYTHONPATH": HERE, "PYTHONDONTWRITEBYTECODE": "1"}
        try:
            done = subprocess.run(
                [sys.executable, "-m", "qsfix.record", str(out), *task],
                cwd=project, env=env, capture_output=True, text=True, timeout=120,
            )
        except subprocess.TimeoutExpired:
            return False, [], "took longer than two minutes"
        seen = json.loads(out.read_text()) if out.exists() else []
        last = (done.stdout + done.stderr).strip().splitlines()[-1:] or [""]
        return done.returncode == 0, seen, last[0][:200]


def prove(original: Path, fixed: Path) -> Proof:
    """Compare the project before and after. This runs the project's own code."""
    proof = Proof()
    good, seen, detail = _run(fixed, "tests")
    proof.add(good, "the project's own tests pass", detail)

    helpers = [p for p in fixed.rglob(HELPER.name)]
    same = bool(helpers) and all(p.read_bytes() == HELPER.read_bytes() for p in helpers)
    proof.add(same, "the quantum-safe helper is unchanged")

    left, unreadable = scan(fixed)
    left = [f for f in left if not _is_test(f.file) and Path(f.file).name != HELPER.name and f.action not in ("decrypt", "verify")]
    detail = ", ".join([f"{f.file}:{f.line} {f.action}" for f in left] + unreadable)
    proof.add(not left and not unreadable, "no old encryption is left in the code", detail)

    if (fixed / "old_data.py").exists():
        with tempfile.TemporaryDirectory() as folder:
            before, after = Path(folder) / "before", Path(folder) / "after"
            before.mkdir()
            after.mkdir()
            made, _, detail = _run(original, "make", str(before))
            if not made:
                proof.add(False, "the original program can save data", detail)
            good, _, detail = _run(fixed, "check", str(before))
            proof.add(good, "data saved before the fix still opens", detail)
            good, more, detail = _run(fixed, "make", str(after))
            seen += more
            proof.add(good, "the fixed program can save new data", detail)
            good, _, detail = _run(fixed, "check", str(after))
            proof.add(good, "new data opens again", detail)
            secret = _secret(fixed / "old_data.py")
            files = b"".join(p.read_bytes() for p in after.rglob("*") if p.is_file())
            proof.add(bool(files), "new data was really saved")
            proof.add(secret not in files, "the secret isn't readable in the saved files")
    else:
        proof.unchecked.append("old data (add old_data.py to check it)")

    seen = [s for s in seen if not _is_test(s[1].rpartition(":")[0])]
    proof.add(not seen, "no old-style key is made or used to protect data while running",
              ", ".join(f"{what} at {Path(where).name}" for what, where in seen))
    return proof


def _secret(path: Path) -> bytes:
    for node in ast.parse(path.read_text()).body:
        if isinstance(node, ast.Assign) and getattr(node.targets[0], "id", "") == "SECRET":
            return ast.literal_eval(node.value)
    raise ValueError("old_data.py needs a SECRET")
