"""Run something and write down every old-style key operation that really happens.

Reading code can miss things. This watches the running program instead.
    python -m qsfix.record OUT.json tests
    python -m qsfix.record OUT.json make FOLDER
"""

from __future__ import annotations

import importlib
import json
import sys
import threading

OLD_KEYS = ("RSAP", "ECP", "EllipticCurve", "X25519", "X448", "Ed25519", "Ed448", "DHP", "DSAP")
CREATES = {
    "encrypt", "sign", "exchange", "generate", "generate_private_key", "generate_parameters", "generate_key",
}
OLD_MODULES = ("rsa", "ec", "x25519", "x448", "ed25519", "ed448", "dh", "dsa")
seen: set[tuple[str, str]] = set()


def watch(frame, event, arg) -> None:
    if event != "c_call" or arg.__name__ not in CREATES:
        return
    owner = getattr(arg, "__self__", None)
    kind = type(owner).__name__ if type(owner).__name__ != "module" else owner.__name__.rpartition(".")[2]
    if not (kind.startswith(OLD_KEYS) or kind in OLD_MODULES):
        return
    while frame and "/cryptography/" in frame.f_code.co_filename:
        frame = frame.f_back
    where = frame.f_code.co_filename if frame else "?"
    if not where.endswith("/quantum_safe.py"):  # X25519 beside ML-KEM is fine, and that file is checked separately
        seen.add((f"{kind}.{arg.__name__}", f"{where}:{frame.f_lineno if frame else 0}"))


def main() -> int:
    out, task, *rest = sys.argv[1:]
    sys.path.insert(0, ".")
    threading.setprofile(watch)
    sys.setprofile(watch)
    try:
        if task == "tests":
            import pytest

            code = int(pytest.main(["-q", "-x", "-p", "no:cacheprovider"]))
        else:
            getattr(importlib.import_module("old_data"), task)(*rest)
            code = 0
    finally:
        sys.setprofile(None)
        with open(out, "w") as file:
            json.dump(sorted(seen), file)
    return code


if __name__ == "__main__":
    sys.exit(main())
