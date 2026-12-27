# Results

Made by `python -m bench.run` on Linux x86_64, Python 3.13.18. The raw numbers are in `results.json`.

## Does it find the right things?

Public projects, labelled by hand.

| Code | Labelled | Found | Wrong findings |
| --- | --- | --- | --- |
| First ten projects | 66 | 59 | 0 |
| Three more, labelled after the finder was finished | 32 | 30 | 0 |

Seven of the misses are one Python 2 file, which it can't read and says so. The other two sign certificate requests.
Only files known to use encryption were labelled, so this says little about how it does on other files.

## Are the fixes right?

Right means fixed and proven when a fix is possible, and refused when it isn't.

| Programs | Right on the first try | Now |
| --- | --- | --- |
| First ten | 9 of 10 | 10 of 10 |
| Ten more, written after the rules were frozen | 9 of 10 | 9 of 10 |

The one still wrong is refused when it could have been fixed. No program was left broken. Three of the refusals came from the proof, not the rules: the rules tried a fix and the proof threw it out.

| Program | Should be | Was |
| --- | --- | --- |
| Encrypts a short note with RSA | fix | fix |
| Locks a file with AES and the AES key with RSA | fix | fix |
| Signs a report with RSA | fix | fix |
| Signs JSON with an elliptic curve key | fix | fix |
| Uses shortened import names | fix | fix |
| Uses the same RSA key to encrypt and to sign | refuse | refuse |
| Two sides agree on a key with X25519 | refuse | refuse |
| Packs the RSA part into the first 256 bytes | refuse | refuse |
| Stores an Ed25519 key as a raw 32-byte seed | refuse | refuse |
| Keeps the signature in a 256-byte database field | refuse | rejected by the proof |
| Locks one file key for three people | fix | fix |
| Passes keys between small typed functions | fix | refuse |
| Returns nothing when a signature is wrong | fix | fix |
| Signs a log one line at a time | fix | fix |
| Makes a key once and loads it every time after | fix | fix |
| Makes its own certificate | refuse | refuse |
| Stores the locked key's length in one byte pair, capped at 512 | refuse | rejected by the proof |
| Saves keys in the DER format other tools read | refuse | refuse |
| Refuses any key that isn't RSA | refuse | refuse |
| Picks the signing function by name while running | refuse | rejected by the proof |

## Does the proof reject bad fixes?

- **First try: 9 of 16.** Running a fixed program shows that it works, not that it is still safe.
- **After adding one rule: 16 of 16.** The rule is that nothing but the key calls may change. It was added with the misses in view, so this number is less impressive.

| Mistake | First try | Now |
| --- | --- | --- |
| Leaves the RSA code in and changes nothing that matters | caught | caught |
| Also locks the file key with a hidden RSA key | caught | caught |
| Keeps a readable backup of the data | caught | caught |
| Saves the file key next to the locked file | missed | caught |
| Uses a file key of all zeros | missed | caught |
| Changes the helper so ML-KEM is never used | caught | caught |
| Stops checking the signature | missed | caught |
| Checks the signature but ignores a bad one | missed | caught |
| Can't load old keys any more | caught | caught |
| Drops the settings that old data needs | caught | caught |
| Drops the settings that old signatures need | caught | caught |
| Saves the private key without its password | missed | caught |
| Hides the data with base64 instead of encrypting it | missed | caught |
| Goes back to RSA when a setting asks for it | caught | caught |
| Signs only the first 8 bytes | missed | caught |
| Deletes the project's tests so nothing can fail | caught | caught |

## Does the new encryption hold?

An attacker handed the X25519 private key opened 0 of 100 messages. Handed the ML-KEM key too, the same code opened 100, which shows the attack works.

## What gets bigger?

| Bytes | RSA-2048 | New |
| --- | --- | --- |
| Locked key | 256 | 1,172 |
| Signature | 256 | 3,309 |
| Public key file | 451 | 2,321 |
