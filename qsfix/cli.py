"""Quantum-Safe Code Fixer.

    python -m qsfix.cli scan PROJECT          list encryption quantum computers could break
    python -m qsfix.cli fix PROJECT           show a fix, and whether it was proven to work
    python -m qsfix.cli fix PROJECT --apply   change the files, only if it was

`fix` runs the project's own tests, so only use it on code you trust.
"""

from __future__ import annotations

import argparse
import difflib
import shutil
import sys
import tempfile
from pathlib import Path

from .find import SKIP, scan
from .fix import make_plan, write_plan
from .prove import prove


def show_scan(root: Path) -> int:
    findings, unreadable = scan(root)
    for f in findings:
        print(f"{f.file}:{f.line}  {f.action} ({f.family})  {f.risk}")
    for name in unreadable:
        print(f"{name}  could not be read as Python 3")
    print(f"\n{len(findings)} found.")
    return 1 if findings else 0


def show_fix(root: Path, apply: bool) -> int:
    plan = make_plan(root)
    if not plan.findings:
        print("Nothing to fix.")
        return 0
    if not plan.can_fix:
        print("Not safe to fix automatically. To do by hand:\n")
        for reason in plan.refusals:
            print(f"- {reason}")
        return 1
    with tempfile.TemporaryDirectory() as folder:
        original, fixed = Path(folder) / "original", Path(folder) / "fixed"
        for copy in (original, fixed):
            shutil.copytree(root, copy, ignore=shutil.ignore_patterns(*SKIP))
        write_plan(plan, fixed)
        for name, new in plan.new_files.items():
            old = (root / name).read_text(encoding="utf-8")
            sys.stdout.writelines(difflib.unified_diff(old.splitlines(True), new.splitlines(True), name, name))
        proof = prove(original, fixed)
    print()
    for line in proof.passed:
        print(f"  ok       {line}")
    for line in proof.failed:
        print(f"  FAILED   {line}")
    for line in proof.unchecked:
        print(f"  skipped  {line}")
    if not proof.ok:
        print("\nThe fix was not proven, so nothing was changed.")
        return 1
    if apply:
        write_plan(plan, root)
        print("\nFixed. Old keys can still open old data. Make new keys to protect new data.")
    else:
        print("\nProven. Run again with --apply to change the files.")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("command", choices=["scan", "fix"])
    parser.add_argument("project", type=Path)
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args()
    if not args.project.is_dir():
        parser.error("PROJECT must be a folder")
    return show_scan(args.project) if args.command == "scan" else show_fix(args.project, args.apply)


if __name__ == "__main__":
    sys.exit(main())
