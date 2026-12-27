# Quantum-Safe Code Fixer

A command-line tool that finds encryption in Python code that quantum computers could break, replaces it, and changes your files only if it can prove the fix works.

| Test | Result |
| --- | --- |
| Old encryption found in 13 public projects | 89 of 98 places, with 0 wrong findings |
| Small programs handled correctly on the first try | 18 of 20 |
| Fixes broken on purpose that the proof rejected | 9 of 16 at first, 16 of 16 after one new rule |

Every miss is listed in [results/RESULTS.md](results/RESULTS.md).

## Try it

You need Python 3.12 or newer.

```
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python -m qsfix.cli scan examples/old_notes          # what's weak
.venv/bin/python -m qsfix.cli fix examples/old_notes           # show a fix and its proof
.venv/bin/python -m qsfix.cli fix examples/old_notes --apply   # change the files
```

`fix` runs the project's own tests, so only use it on code you trust.

```
.venv/bin/python -m pytest -q     # the tests
.venv/bin/python -m bench.run     # every measurement again (downloads 13 public projects to read, not run)
```

## What it does

- **Find.** Reads the structure of the code, so comments and names don't confuse it.
- **Fix.** Uses fixed rules, not AI. New encryption keys use X25519 and ML-KEM-768 together. New signatures use ML-DSA-65. If a new key or a longer signature might not fit, it refuses and lists what a person needs to do.
- **Prove.** Tries the fix on a copy. Old data must still open, no old-style key may be used while the program runs, and nothing but the key calls may change.

After a fix, old keys can open old data but can't protect anything new. **You have to make new keys.**

## Limits

- It covers Python 3 code that uses the `cryptography` library. Nothing else.
- It refuses key exchanges, certificates, web tokens, raw key formats, and keys used for both encryption and signing.
- New keys are saved in this tool's own format, so other programs can't read them.
- A fix can't protect data someone has already copied.
- The proof is a set of checks, not a mathematical proof. Review the changes before you use them.
- It is a learning project with no outside security review.
