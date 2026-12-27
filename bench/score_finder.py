"""Score the finder against the hand labels.   python -m bench.score_finder"""

from __future__ import annotations

import ast
import subprocess
from pathlib import Path

from qsfix.find import Module

from .real_labels import HELD_OUT, PROJECTS

DOWNLOADS = Path(__file__).parent / "downloads"


def fetch(repo: str, commit: str) -> Path:
    """Get the project's code. It is only read, never run."""
    folder = DOWNLOADS / repo.replace("/", "__")
    if not folder.exists():
        subprocess.run(["git", "clone", "-q", f"https://github.com/{repo}", str(folder)], check=True)
        subprocess.run(["git", "-C", str(folder), "checkout", "-q", commit], check=True)
    return folder


def spans(source: str, lines: list[int]) -> list[tuple[int, int]]:
    """The smallest statement around each labelled line."""
    statements = [
        (n.lineno, n.end_lineno) for n in ast.walk(ast.parse(source))
        if isinstance(n, ast.stmt) and not isinstance(n, (ast.FunctionDef, ast.ClassDef, ast.With, ast.If, ast.Try, ast.For))
    ]
    return [min((s for s in statements if s[0] <= line <= s[1]), key=lambda s: s[1] - s[0]) for line in lines]


def score(projects: list) -> dict:
    rows, missed, wrong = [], [], []
    for repo, commit, files in projects:
        folder = fetch(repo, commit)
        hit = labelled = extra = 0
        for name, lines in files.items():
            source = (folder / name).read_text(encoding="utf-8")
            try:
                want, got = spans(source, lines), Module(name, source).findings()
            except SyntaxError:  # Python 2: the tool can't read it, so every label is a miss
                want, got = [(line, line) for line in lines], []
            labelled += len(want)
            for span in want:
                if any(span[0] <= f.line <= span[1] for f in got):
                    hit += 1
                else:
                    missed.append(f"{repo}/{name}:{span[0]}")
            for f in got:
                if not any(a <= f.line <= b for a, b in want):
                    extra += 1
                    wrong.append(f"{repo}/{name}:{f.line} ({f.action} {f.family})")
        rows.append({"project": repo, "commit": commit, "labelled": labelled, "found": hit, "wrong": extra})
    return {
        "projects": rows, "labelled": sum(r["labelled"] for r in rows),
        "found": sum(r["found"] for r in rows), "wrong": len(wrong), "missed_at": missed, "wrong_at": wrong,
    }


if __name__ == "__main__":
    for title, projects in (("First ten projects", PROJECTS), ("Held-out projects", HELD_OUT)):
        result = score(projects)
        print(title)
        for r in result["projects"]:
            print(f"  {r['found']}/{r['labelled']} found, {r['wrong']} wrong  {r['project']}")
        print(f"  TOTAL {result['found']}/{result['labelled']}, {result['wrong']} wrong")
        print(f"  missed: {result['missed_at']}\n  wrong: {result['wrong_at']}")
