"""Run every measurement and save the results.   python -m bench.run"""

from __future__ import annotations

import json
import os
import platform
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from qsfix import quantum_safe

from .attacker import attack
from .bad_fixes import BAD, try_bad_fix
from .programs import PROGRAMS
from .programs_held_out import HELD_OUT
from .real_labels import HELD_OUT as REAL_HELD_OUT
from .real_labels import PROJECTS
from .run_programs import try_program
from .score_finder import score

RESULTS = Path(__file__).parent.parent / "results"


def attack_messages(count: int = 100) -> dict:
    key = quantum_safe.generate_encryption_key()
    texts = [os.urandom(1 + i) for i in range(count)]
    messages = [key.public_key().encrypt(t) for t in texts]
    return {
        "messages": count,
        "opened": sum(attack(m, key) is not None for m in messages),
        "opened_with_mlkem_key_too": sum(attack(m, key, has_mlkem_key=True) == t for m, t in zip(messages, texts)),
    }


def sizes() -> dict:
    pem, form = serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    old, secret = rsa.generate_private_key(65537, 2048), os.urandom(32)
    oaep = padding.OAEP(padding.MGF1(hashes.SHA256()), hashes.SHA256(), None)
    locker, signer = quantum_safe.generate_encryption_key(), quantum_safe.generate_signing_key()
    return {
        "old": {"locked_key": len(old.public_key().encrypt(secret, oaep)),
                "signature": len(old.sign(secret, padding.PKCS1v15(), hashes.SHA256())),
                "public_key_file": len(old.public_key().public_bytes(pem, form))},
        "new": {"locked_key": len(locker.public_key().encrypt(secret)), "signature": len(signer.sign(secret)),
                "public_key_file": len(locker.public_key().public_bytes(pem, form))},
    }


def report(r: dict) -> str:
    a, b, f = r["finder"], r["finder_held_out"], r["first_round"]
    p, h, bad = r["programs"], r["programs_held_out"], r["bad_fixes"]
    right = lambda rows: sum(x["right"] for x in rows)  # noqa: E731
    lines = [
        "# Results", "", f"Made by `python -m bench.run` on {r['machine']}. The raw numbers are in `results.json`.", "",
        "## Does it find the right things?", "",
        "Public projects, labelled by hand.", "",
        "| Code | Labelled | Found | Wrong findings |", "| --- | --- | --- | --- |",
        f"| First ten projects | {a['labelled']} | {a['found']} | {a['wrong']} |",
        f"| Three more, labelled after the finder was finished | {b['labelled']} | {b['found']} | {b['wrong']} |", "",
        "Seven of the misses are one Python 2 file, which it can't read and says so. The other two sign certificate requests.",
        "Only files known to use encryption were labelled, so this says little about how it does on other files.", "",
        "## Are the fixes right?", "",
        "Right means fixed and proven when a fix is possible, and refused when it isn't.", "",
        "| Programs | Right on the first try | Now |", "| --- | --- | --- |",
        f"| First ten | {f['first_programs_right']} of {f['first_programs_total']} | {right(p)} of {len(p)} |",
        f"| Ten more, written after the rules were frozen | {f['held_out_programs_right']} of {f['held_out_programs_total']} | {right(h)} of {len(h)} |", "",
        "The one still wrong is refused when it could have been fixed. No program was left broken. "
        "Three of the refusals came from the proof, not the rules: the rules tried a fix and the proof threw it out.", "",
        "| Program | Should be | Was |", "| --- | --- | --- |",
        *[f"| {x['what']} | {x['expected']} | {x['outcome']} |" for x in p + h], "",
        "## Does the proof reject bad fixes?", "",
        f"- **First try: {f['bad_fixes_caught']} of {f['bad_fixes_total']}.** Running a fixed program shows that it works, not that it is still safe.",
        f"- **After adding one rule: {sum(x['caught'] for x in bad)} of {len(bad)}.** The rule is that nothing but the key calls may change. It was added with the misses in view, so this number is less impressive.", "",
        "| Mistake | First try | Now |", "| --- | --- | --- |",
        *[f"| {x['mistake']} | {'missed' if x['mistake'] in f['bad_fixes_missed'] else 'caught'} | {'caught' if x['caught'] else 'missed'} |" for x in bad], "",
        "## Does the new encryption hold?", "",
        f"An attacker handed the X25519 private key opened {r['attack']['opened']} of {r['attack']['messages']} messages. "
        f"Handed the ML-KEM key too, the same code opened {r['attack']['opened_with_mlkem_key_too']}, which shows the attack works.", "",
        "## What gets bigger?", "", "| Bytes | RSA-2048 | New |", "| --- | --- | --- |",
        *[f"| {name.replace('_', ' ').capitalize()} | {r['sizes']['old'][name]:,} | {r['sizes']['new'][name]:,} |" for name in r["sizes"]["old"]], "",
    ]
    return "\n".join(lines)


def main() -> None:
    with ThreadPoolExecutor(min(4, os.cpu_count() or 1)) as pool:
        programs = list(pool.map(try_program, [(n, *v) for n, v in PROGRAMS.items()]))
        held_out = list(pool.map(try_program, [(n, *v) for n, v in HELD_OUT.items()]))
        bad = list(pool.map(try_bad_fix, range(len(BAD))))
    results = {
        "machine": f"{platform.system()} {platform.machine()}, Python {platform.python_version()}",
        "finder": score(PROJECTS), "finder_held_out": score(REAL_HELD_OUT), "programs": programs, "programs_held_out": held_out,
        "bad_fixes": bad, "attack": attack_messages(), "sizes": sizes(),
        "first_round": json.loads((RESULTS / "first_round.json").read_text()),
    }
    (RESULTS / "results.json").write_text(json.dumps(results, indent=2) + "\n")
    (RESULTS / "RESULTS.md").write_text(report(results))
    print(report(results))


if __name__ == "__main__":
    main()
