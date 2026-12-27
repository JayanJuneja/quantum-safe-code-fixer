# How it works

Read these with the code open, in this order.

## 1. `qsfix/find.py`: finding old encryption

Python can turn code into a tree (`ast.parse`). Searching the tree beats searching text: a comment that says "RSA" isn't a call.

`Module` first learns what each name means, so `p.OAEP` is recognised after `import padding as p`. Then it learns which variables hold keys. `classify` looks at one call and says what it does: make, load, encrypt, decrypt, sign, verify or exchange.

Often the settings give the answer away. `key.encrypt(data, padding.OAEP(...))` must be RSA, even if nobody says what `key` is.

**Why is encryption more urgent than signing?** Someone can copy locked data today and open it when quantum computers arrive. A signature can only be forged once they exist.

## 2. `qsfix/quantum_safe.py`: the replacement

This file is copied into the fixed project. Its keys have the same methods as the old ones, so little else has to change.

Old keys still load, but as `OldPrivateKey`, which opens old data and refuses to protect new data. That is how old files keep working without leaving a way back to old encryption.

## 3. `qsfix/fix.py`: the rules

`_reasons_to_refuse` matters more than the rewriting. New keys and signatures are bigger: a signature goes from 256 bytes to 3,309. Code that reads "the first 256 bytes" would break, so the tool looks for signs of that and refuses.

`_rewrite` changes four kinds of call. Settings are dropped from `encrypt` and `sign`, but kept on `decrypt` and `verify`, because old data still needs them.

## 4. `qsfix/prove.py` and `qsfix/record.py`: the proof

Everything happens on a copy. `prove` runs the project's tests, opens old data with the new code, and scans again.

`record.py` watches the program run and notes every old-style key operation. That catches things hidden from the scanner, like a function picked by name.

`other_changes` was added after the first round of bad fixes. It compares the code before and after with the key calls blanked out. Anything else that changed means a rejection.

## 5. `bench/`: testing the tool

- `real_labels.py`: places in 13 public projects, labelled by hand.
- `programs.py` and `programs_held_out.py`: 20 small programs. Half were written after the rules were frozen, so the rules couldn't be shaped to fit them.
- `bad_fixes.py`: 16 fixes with one mistake each.

The proof caught only 9 of 16 at first. A fix that stopped checking signatures passed every test, because the tests never tried a bad signature. **Working and safe are different things**, and that is the main lesson of this project.
