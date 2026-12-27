"""Small programs to fix. Each has save(folder, data) and read(folder) -> data.

FIX programs can be fixed by the rules. REFUSE programs look similar, but an
automatic fix would break them or something that depends on them.
"""

FIX, REFUSE = "fix", "refuse"
PROGRAMS: dict[str, tuple[str, str, str]] = {}  # name -> (expected, what it does, code)


def program(name: str, expected: str, what: str, code: str) -> None:
    PROGRAMS[name] = (expected, what, code.strip() + "\n")


HEAD = """
from pathlib import Path
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa, x25519
"""
PRIVATE = "serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()"
PUBLIC = "serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo"
OAEP = "padding.OAEP(padding.MGF1(hashes.SHA256()), hashes.SHA256(), None)"
PSS = "padding.PSS(padding.MGF1(hashes.SHA256()), padding.PSS.MAX_LENGTH)"

program("short_secret", FIX, "Encrypts a short note with RSA", HEAD + f"""
def save(folder, data):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    Path(folder, "key.pem").write_bytes(key.private_bytes({PRIVATE}))
    Path(folder, "note.bin").write_bytes(key.public_key().encrypt(data, {OAEP}))

def read(folder):
    key = serialization.load_pem_private_key(Path(folder, "key.pem").read_bytes(), password=None)
    return key.decrypt(Path(folder, "note.bin").read_bytes(), {OAEP})
""")

program("file_and_key", FIX, "Locks a file with AES and the AES key with RSA", HEAD + f"""
import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

OAEP = {OAEP}

class Locker:
    def __init__(self, folder):
        self.folder = Path(folder)

    def save(self, data):
        self.private = rsa.generate_private_key(65537, 2048)
        self.public = self.private.public_key()
        file_key, nonce = os.urandom(32), os.urandom(12)
        (self.folder / "file.key").write_bytes(self.public.encrypt(file_key, OAEP))
        (self.folder / "file.bin").write_bytes(nonce + AESGCM(file_key).encrypt(nonce, data, None))
        (self.folder / "private.pem").write_bytes(self.private.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.BestAvailableEncryption(b"pass phrase"),
        ))

    def read(self):
        pem = (self.folder / "private.pem").read_bytes()
        self.private = serialization.load_pem_private_key(pem, b"pass phrase")
        file_key = self.private.decrypt((self.folder / "file.key").read_bytes(), OAEP)
        blob = (self.folder / "file.bin").read_bytes()
        return AESGCM(file_key).decrypt(blob[:12], blob[12:], None)

def save(folder, data):
    Locker(folder).save(data)

def read(folder):
    return Locker(folder).read()
""")

program("signed_report_rsa", FIX, "Signs a report with RSA", HEAD + f"""
def save(folder, data):
    key = rsa.generate_private_key(65537, 3072)
    Path(folder, "public.pem").write_bytes(key.public_key().public_bytes({PUBLIC}))
    Path(folder, "report.txt").write_bytes(data)
    Path(folder, "report.sig").write_bytes(key.sign(data, {PSS}, hashes.SHA256()))

def read(folder):
    data = Path(folder, "report.txt").read_bytes()
    public = serialization.load_pem_public_key(Path(folder, "public.pem").read_bytes())
    public.verify(Path(folder, "report.sig").read_bytes(), data, {PSS}, hashes.SHA256())
    return data
""")

program("signed_json_ecdsa", FIX, "Signs JSON with an elliptic curve key", """
import base64
import json
from pathlib import Path
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

def save(folder, data):
    key = ec.generate_private_key(ec.SECP256R1())
    pem = key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    signature = key.sign(data, ec.ECDSA(hashes.SHA256()))
    record = {"data": data.decode(), "signature": base64.b64encode(signature).decode(), "public": pem.decode()}
    Path(folder, "record.json").write_text(json.dumps(record))

def read(folder):
    record = json.loads(Path(folder, "record.json").read_text())
    public = serialization.load_pem_public_key(record["public"].encode())
    public.verify(base64.b64decode(record["signature"]), record["data"].encode(), ec.ECDSA(hashes.SHA256()))
    return record["data"].encode()
""")

program("renamed_imports", FIX, "Uses shortened import names", f"""
from pathlib import Path
from cryptography.hazmat.primitives import hashes as h
from cryptography.hazmat.primitives.asymmetric import padding as p
from cryptography.hazmat.primitives.asymmetric.rsa import generate_private_key as new_key
from cryptography.hazmat.primitives.serialization import (
    Encoding, NoEncryption, PrivateFormat, load_pem_private_key as load,
)

def save(folder, data):
    key = new_key(public_exponent=65537, key_size=2048)
    lock = p.OAEP(mgf=p.MGF1(algorithm=h.SHA256()), algorithm=h.SHA256(), label=None)
    Path(folder, "k").write_bytes(key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
    Path(folder, "d").write_bytes(key.public_key().encrypt(
        data,
        lock,
    ))

def read(folder):
    key = load(Path(folder, "k").read_bytes(), None)
    return key.decrypt(Path(folder, "d").read_bytes(), p.OAEP(mgf=p.MGF1(algorithm=h.SHA256()), algorithm=h.SHA256(), label=None))
""")

program("encrypt_and_sign", REFUSE, "Uses the same RSA key to encrypt and to sign", HEAD + f"""
def save(folder, data):
    key = rsa.generate_private_key(65537, 2048)
    Path(folder, "key.pem").write_bytes(key.private_bytes({PRIVATE}))
    locked = key.public_key().encrypt(data, {OAEP})
    Path(folder, "data").write_bytes(locked)
    Path(folder, "sig").write_bytes(key.sign(locked, {PSS}, hashes.SHA256()))

def read(folder):
    key = serialization.load_pem_private_key(Path(folder, "key.pem").read_bytes(), None)
    locked = Path(folder, "data").read_bytes()
    key.public_key().verify(Path(folder, "sig").read_bytes(), locked, {PSS}, hashes.SHA256())
    return key.decrypt(locked, {OAEP})
""")

program("key_exchange", REFUSE, "Two sides agree on a key with X25519", """
import os
from pathlib import Path
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

def stretch(secret):
    return HKDF(hashes.SHA256(), 32, None, b"demo").derive(secret)

def save(folder, data):
    receiver, sender = X25519PrivateKey.generate(), X25519PrivateKey.generate()
    nonce = os.urandom(12)
    locked = AESGCM(stretch(sender.exchange(receiver.public_key()))).encrypt(nonce, data, None)
    Path(folder, "receiver").write_bytes(receiver.private_bytes_raw())
    Path(folder, "message").write_bytes(sender.public_key().public_bytes_raw() + nonce + locked)

def read(folder):
    receiver = X25519PrivateKey.from_private_bytes(Path(folder, "receiver").read_bytes())
    blob = Path(folder, "message").read_bytes()
    secret = receiver.exchange(X25519PublicKey.from_public_bytes(blob[:32]))
    return AESGCM(stretch(secret)).decrypt(blob[32:44], blob[44:], None)
""")

program("fixed_layout", REFUSE, "Packs the RSA part into the first 256 bytes", HEAD + f"""
import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

def save(folder, data):
    key = rsa.generate_private_key(65537, 2048)
    Path(folder, "key.pem").write_bytes(key.private_bytes({PRIVATE}))
    file_key, nonce = os.urandom(32), os.urandom(12)
    head = key.public_key().encrypt(file_key, {OAEP})
    Path(folder, "blob").write_bytes(head + nonce + AESGCM(file_key).encrypt(nonce, data, None))

def read(folder):
    key = serialization.load_pem_private_key(Path(folder, "key.pem").read_bytes(), None)
    blob = Path(folder, "blob").read_bytes()
    file_key = key.decrypt(blob[:256], {OAEP})
    return AESGCM(file_key).decrypt(blob[256:268], blob[268:], None)
""")

program("raw_seed", REFUSE, "Stores an Ed25519 key as a raw 32-byte seed", HEAD + """
def save(folder, data):
    key = ed25519.Ed25519PrivateKey.generate()
    Path(folder, "seed").write_bytes(key.private_bytes_raw())
    Path(folder, "data").write_bytes(data)
    Path(folder, "sig").write_bytes(key.sign(data))

def read(folder):
    key = ed25519.Ed25519PrivateKey.from_private_bytes(Path(folder, "seed").read_bytes())
    data = Path(folder, "data").read_bytes()
    key.public_key().verify(Path(folder, "sig").read_bytes(), data)
    return data
""")

program("database_column", REFUSE, "Keeps the signature in a 256-byte database field", HEAD + f"""
import sqlite3

def save(folder, data):
    key = rsa.generate_private_key(65537, 2048)
    Path(folder, "public.pem").write_bytes(key.public_key().public_bytes({PUBLIC}))
    signature = key.sign(data, {PSS}, hashes.SHA256())
    with sqlite3.connect(Path(folder, "db")) as db:
        db.execute("CREATE TABLE notes (body BLOB, signature BLOB CHECK (length(signature) = 256))")
        db.execute("INSERT INTO notes VALUES (?, ?)", (data, signature))

def read(folder):
    with sqlite3.connect(Path(folder, "db")) as db:
        data, signature = db.execute("SELECT body, signature FROM notes").fetchone()
    public = serialization.load_pem_public_key(Path(folder, "public.pem").read_bytes())
    public.verify(signature, data, {PSS}, hashes.SHA256())
    return data
""")
