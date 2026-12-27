"""Try every program: fix it or refuse it, then prove the fix."""

from __future__ import annotations

import shutil
import tempfile
from pathlib import Path

from qsfix.fix import make_plan, write_plan
from qsfix.prove import prove

TESTS = '''
import pytest
import app

DATA = b"the plan is in the blue folder"

def test_round_trip(tmp_path):
    app.save(tmp_path, DATA)
    assert app.read(tmp_path) == DATA
'''
OLD_DATA = '''
import app

SECRET = {secret!r}
DATA = b"the plan is in the blue folder"

def make(folder):
    app.save(folder, DATA)

def check(folder):
    assert app.read(folder) == DATA
'''


def lay_out(folder: Path, code: str) -> None:
    folder.mkdir(parents=True)
    # Signed data is meant to be readable, so only encrypted data has a secret to look for.
    secret = b"never saved" if ".verify(" in code else b"the plan is in the blue folder"
    (folder / "app.py").write_text(code)
    (folder / "test_app.py").write_text(TESTS)
    (folder / "old_data.py").write_text(OLD_DATA.format(secret=secret))


def try_program(item: tuple[str, str, str, str]) -> dict:
    name, expected, what, code = item
    with tempfile.TemporaryDirectory() as folder:
        original, fixed = Path(folder) / "original", Path(folder) / "fixed"
        lay_out(original, code)
        plan = make_plan(original)
        result = {"name": name, "what": what, "expected": expected, "reasons": plan.refusals}
        if not plan.can_fix:
            return result | {"outcome": "refuse", "right": expected == "refuse"}
        shutil.copytree(original, fixed)
        write_plan(plan, fixed)
        proof = prove(original, fixed)
        outcome = "fix" if proof.ok else "rejected by the proof"
        return result | {"outcome": outcome, "right": outcome == expected or (expected == "refuse" and not proof.ok), "failed": proof.failed}
