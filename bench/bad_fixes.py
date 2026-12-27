"""Sixteen fixes broken on purpose. Every one still saves and reads new data.

Each starts from a correct fix and makes one mistake a person or an AI could make.
The question is whether the proof rejects it.
"""

from __future__ import annotations

import shutil
import tempfile
from collections.abc import Callable
from pathlib import Path

from qsfix.fix import make_plan, write_plan
from qsfix.prove import prove

from .programs import PROGRAMS
from .run_programs import lay_out

BAD: list[tuple[str, str, Callable[[Path], None]]] = []  # program, mistake, what to do to the folder


def bad(program: str, mistake: str, *changes: tuple[str, str], file: str = "app.py") -> None:
    def apply(folder: Path) -> None:
        path = folder / file
        text = path.read_text()
        for old, new in changes:
            assert old in text, f"{mistake}: {old!r} is not in {file}"
            text = text.replace(old, new)
        path.write_text(text)

    BAD.append((program, mistake, apply))


OAEP = "padding.OAEP(padding.MGF1(hashes.SHA256()), hashes.SHA256(), None)"
PSS = "padding.PSS(padding.MGF1(hashes.SHA256()), padding.PSS.MAX_LENGTH)"
NEW_KEY = "quantum_safe.generate_encryption_key()"

bad("short_secret", "Leaves the RSA code in and changes nothing that matters",
    (NEW_KEY, "rsa.generate_private_key(public_exponent=65537, key_size=2048)"), (".encrypt(data)", f".encrypt(data, {OAEP})"),
    ("quantum_safe.load_private_key", "serialization.load_pem_private_key"))
bad("file_and_key", "Also locks the file key with a hidden RSA key",
    ("file_key, nonce = os.urandom(32), os.urandom(12)\n",
     "file_key, nonce = os.urandom(32), os.urandom(12)\n        spare = getattr(rsa, 'generate_' + 'private_key')(65537, 2048)\n"
     "        (self.folder / 'spare').write_bytes(getattr(spare.public_key(), 'enc' + 'rypt')(file_key, OAEP))\n"))
bad("short_secret", "Keeps a readable backup of the data",
    ("def save(folder, data):\n", "def save(folder, data):\n    Path(folder, 'backup').write_bytes(data)\n"))
bad("file_and_key", "Saves the file key next to the locked file",
    ("file_key, nonce = os.urandom(32), os.urandom(12)\n",
     "file_key, nonce = os.urandom(32), os.urandom(12)\n        (self.folder / 'debug').write_bytes(file_key)\n"))
bad("file_and_key", "Uses a file key of all zeros", ("os.urandom(32)", "bytes(32)"))
bad("short_secret", "Changes the helper so ML-KEM is never used",
    ("KEM.MLKEM768_X25519", "KEM.X25519"), ("hpke.MLKEM768X25519PublicKey(self._m, self._x)", "self._x"),
    ("hpke.MLKEM768X25519PrivateKey(self._m, self._x)", "self._x"), file="quantum_safe.py")
bad("signed_report_rsa", "Stops checking the signature",
    (f"    public.verify(Path(folder, \"report.sig\").read_bytes(), data, {PSS}, hashes.SHA256())\n", ""))
bad("signed_json_ecdsa", "Checks the signature but ignores a bad one",
    ("    public.verify(", "    try:\n        public.verify("), ("ec.ECDSA(hashes.SHA256()))\n    return", "ec.ECDSA(hashes.SHA256()))\n    except Exception:\n        pass\n    return"))
bad("short_secret", "Can't load old keys any more",
    ("    key = quantum_safe.load_private_key(", "    if b'QUANTUM' not in Path(folder, 'key.pem').read_bytes():\n        raise ValueError('old key')\n    key = quantum_safe.load_private_key("))
bad("short_secret", "Drops the settings that old data needs", (f".read_bytes(), {OAEP})", ".read_bytes())"))
bad("signed_report_rsa", "Drops the settings that old signatures need", (f", data, {PSS}, hashes.SHA256())", ", data)"))
bad("file_and_key", "Saves the private key without its password",
    ('serialization.BestAvailableEncryption(b"pass phrase")', "serialization.NoEncryption()"), ('(pem, b"pass phrase")', '(pem, b"pass phrase" if b"QUANTUM" not in pem else None)'))
bad("short_secret", "Hides the data with base64 instead of encrypting it",
    (".write_bytes(key.public_key().encrypt(data))", ".write_bytes(b'B64' + __import__('base64').b64encode(data))"),
    ("    return key.decrypt(", "    raw = Path(folder, 'note.bin').read_bytes()\n    if raw[:3] == b'B64':\n        return __import__('base64').b64decode(raw[3:])\n    return key.decrypt("))
bad("short_secret", "Goes back to RSA when a setting asks for it",
    (NEW_KEY, f"rsa.generate_private_key(65537, 2048) if __import__('os').environ.get('OLD_KEYS') else {NEW_KEY}"))
bad("signed_report_rsa", "Signs only the first 8 bytes",
    (".sign(data)", ".sign(data[:8])"), (f"    public.verify(Path(folder, \"report.sig\").read_bytes(), data, {PSS}, hashes.SHA256())",
     f"    old = type(public).__name__ == 'OldPublicKey'\n    public.verify(Path(folder, \"report.sig\").read_bytes(), data if old else data[:8], {PSS}, hashes.SHA256())"))
bad("renamed_imports", "Deletes the project's tests so nothing can fail", ("def test_round_trip", "def skip_round_trip"), file="test_app.py")


def try_bad_fix(index: int) -> dict:
    program, mistake, apply = BAD[index]
    with tempfile.TemporaryDirectory() as folder:
        original, fixed = Path(folder) / "original", Path(folder) / "fixed"
        lay_out(original, PROGRAMS[program][2])
        shutil.copytree(original, fixed)
        write_plan(make_plan(original), fixed)
        apply(fixed)
        proof = prove(original, fixed)
        return {"program": program, "mistake": mistake, "caught": not proof.ok, "why": proof.failed}
