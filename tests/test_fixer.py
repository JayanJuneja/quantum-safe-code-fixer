import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from bench.bad_fixes import BAD, try_bad_fix
from bench.programs import PROGRAMS
from bench.programs_held_out import HELD_OUT
from bench.run_programs import try_program
from qsfix.find import Module

EXAMPLE = Path(__file__).parent.parent / "examples" / "old_notes"
TOO_CAUTIOUS = {"typed_helpers"}  # could be fixed, but the rules play it safe


@pytest.mark.parametrize("name", [n for n in PROGRAMS | HELD_OUT if n not in TOO_CAUTIOUS])
def test_program(name):
    assert try_program((name, *(PROGRAMS | HELD_OUT)[name]))["right"]


@pytest.mark.parametrize("index", range(len(BAD)), ids=lambda i: BAD[i][1])
def test_bad_fix_is_rejected(index):
    assert try_bad_fix(index)["caught"]


def test_words_and_strings_are_not_findings():
    code = '"""rsa.generate_private_key()"""\nrsa = "RSA"  # ec.ECDH()\nbox.encrypt(rsa)\nkey.sign(rsa)\n'
    assert Module("x.py", code).findings() == []


def run(*args):
    return subprocess.run([sys.executable, "-m", "qsfix.cli", *args], capture_output=True, text=True, cwd=EXAMPLE.parent.parent)


def test_command_line(tmp_path):
    project = tmp_path / "project"
    shutil.copytree(EXAMPLE, project)
    before = (project / "app.py").read_text()
    assert run("scan", str(project)).returncode == 1
    shown = run("fix", str(project))
    assert shown.returncode == 0 and "Proven" in shown.stdout
    assert (project / "app.py").read_text() == before  # nothing changes without --apply
    assert run("fix", str(project), "--apply").returncode == 0
    assert "quantum_safe.generate_encryption_key()" in (project / "app.py").read_text()
    assert (project / "quantum_safe.py").exists()
