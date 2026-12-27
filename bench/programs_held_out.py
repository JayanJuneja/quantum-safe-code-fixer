"""Ten more programs, written after the rules were frozen, and scored once as they are."""

from .programs import FIX, HEAD, OAEP, PRIVATE, PROGRAMS, PSS, PUBLIC, REFUSE, program

_first = set(PROGRAMS)

program("many_readers", FIX, "Locks one file key for three people", HEAD + f"""
import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

PEOPLE = ["ann", "bob", "cat"]

def save(folder, data):
    file_key, nonce = os.urandom(32), os.urandom(12)
    Path(folder, "body").write_bytes(nonce + AESGCM(file_key).encrypt(nonce, data, None))
    keys = {{name: rsa.generate_private_key(public_exponent=65537, key_size=2048) for name in PEOPLE}}
    for name, key in keys.items():
        Path(folder, name + ".pem").write_bytes(key.private_bytes({PRIVATE}))
        Path(folder, name + ".key").write_bytes(key.public_key().encrypt(file_key, {OAEP}))

def read(folder):
    body = Path(folder, "body").read_bytes()
    opened = set()
    for name in PEOPLE:
        key = serialization.load_pem_private_key(Path(folder, name + ".pem").read_bytes(), password=None)
        file_key = key.decrypt(Path(folder, name + ".key").read_bytes(), {OAEP})
        opened.add(AESGCM(file_key).decrypt(body[:12], body[12:], None))
    assert len(opened) == 1
    return opened.pop()
""")

program("typed_helpers", FIX, "Passes keys between small typed functions", HEAD + f"""
def _lock(key: rsa.RSAPublicKey, data: bytes) -> bytes:
    pad = {OAEP}
    return key.encrypt(plaintext=data, padding=pad)

def _unlock(key: rsa.RSAPrivateKey, blob: bytes) -> bytes:
    return key.decrypt(blob, {OAEP})

def save(folder, data):
    key = rsa.generate_private_key(65537, 2048)
    Path(folder, "key.pem").write_bytes(key.private_bytes({PRIVATE}))
    Path(folder, "data").write_bytes(_lock(key.public_key(), data))

def read(folder):
    return _unlock(serialization.load_pem_private_key(Path(folder, "key.pem").read_bytes(), None), Path(folder, "data").read_bytes())
""")

program("tamper_check", FIX, "Returns nothing when a signature is wrong", HEAD + f"""
from cryptography.exceptions import InvalidSignature

def _genuine(public, signature, data):
    try:
        public.verify(signature, data, ec.ECDSA(hashes.SHA384()))
        return True
    except InvalidSignature:
        return False

def save(folder, data):
    key = ec.generate_private_key(ec.SECP384R1())
    Path(folder, "public.pem").write_bytes(key.public_key().public_bytes({PUBLIC}))
    Path(folder, "data").write_bytes(data)
    Path(folder, "sig").write_bytes(key.sign(data, ec.ECDSA(hashes.SHA384())))

def read(folder):
    public = serialization.load_pem_public_key(Path(folder, "public.pem").read_bytes())
    data = Path(folder, "data").read_bytes()
    signature = Path(folder, "sig").read_bytes()
    assert not _genuine(public, signature, data + b"!")
    return data if _genuine(public, signature, data) else None
""")

program("signing_log", FIX, "Signs a log one line at a time", HEAD + f"""
import base64

def save(folder, data):
    signer = rsa.generate_private_key(65537, 2048)
    Path(folder, "public.pem").write_bytes(signer.public_key().public_bytes({PUBLIC}))
    lines = []
    for word in data.split(b" "):
        mark = signer.sign(word, padding.PKCS1v15(), hashes.SHA256())
        lines.append(base64.b64encode(word) + b" " + base64.b64encode(mark))
    Path(folder, "log").write_bytes(b"\\n".join(lines))

def read(folder):
    public = serialization.load_pem_public_key(Path(folder, "public.pem").read_bytes())
    words = []
    for line in Path(folder, "log").read_bytes().split(b"\\n"):
        word, mark = (base64.b64decode(part) for part in line.split(b" "))
        public.verify(mark, word, padding.PKCS1v15(), hashes.SHA256())
        words.append(word)
    return b" ".join(words)
""")

program("reused_key_file", FIX, "Makes a key once and loads it every time after", HEAD + f"""
def _key(folder):
    path = Path(folder, "key.pem")
    if not path.exists():
        new = rsa.generate_private_key(65537, 2048)
        path.write_bytes(new.private_bytes({PRIVATE}))
    return serialization.load_pem_private_key(path.read_bytes(), password=None)

def save(folder, data):
    Path(folder, "data").write_bytes(_key(folder).public_key().encrypt(data, {OAEP}))

def read(folder):
    return _key(folder).decrypt(Path(folder, "data").read_bytes(), {OAEP})
""")

program("certificate", REFUSE, "Makes its own certificate", HEAD + f"""
import datetime
from cryptography import x509

def save(folder, data):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "demo")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(1).not_valid_before(now).not_valid_after(now + datetime.timedelta(days=1)).sign(key, hashes.SHA256()))
    Path(folder, "cert.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    Path(folder, "data").write_bytes(data)
    Path(folder, "sig").write_bytes(key.sign(data, ec.ECDSA(hashes.SHA256())))

def read(folder):
    cert = x509.load_pem_x509_certificate(Path(folder, "cert.pem").read_bytes())
    data = Path(folder, "data").read_bytes()
    cert.public_key().verify(Path(folder, "sig").read_bytes(), data, ec.ECDSA(hashes.SHA256()))
    return data
""")

program("length_prefix", REFUSE, "Stores the locked key's length in one byte pair, capped at 512", HEAD + f"""
import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

LIMIT = 512

def save(folder, data):
    key = rsa.generate_private_key(65537, 2048)
    Path(folder, "key.pem").write_bytes(key.private_bytes({PRIVATE}))
    file_key, nonce = os.urandom(32), os.urandom(12)
    head = key.public_key().encrypt(file_key, {OAEP})
    if len(head) > LIMIT:
        raise ValueError("key is too long")
    Path(folder, "blob").write_bytes(len(head).to_bytes(2, "big") + head + nonce + AESGCM(file_key).encrypt(nonce, data, None))

def read(folder):
    key = serialization.load_pem_private_key(Path(folder, "key.pem").read_bytes(), None)
    blob = Path(folder, "blob").read_bytes()
    size = 2 + int.from_bytes(blob[:2], "big")
    file_key = key.decrypt(blob[2:size], {OAEP})
    return AESGCM(file_key).decrypt(blob[size:size + 12], blob[size + 12:], None)
""")

program("der_keys", REFUSE, "Saves keys in the DER format other tools read", HEAD + f"""
def save(folder, data):
    key = rsa.generate_private_key(65537, 2048)
    Path(folder, "key.der").write_bytes(key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    Path(folder, "data").write_bytes(key.public_key().encrypt(data, {OAEP}))

def read(folder):
    key = serialization.load_der_private_key(Path(folder, "key.der").read_bytes(), None)
    return key.decrypt(Path(folder, "data").read_bytes(), {OAEP})
""")

program("key_type_check", REFUSE, "Refuses any key that isn't RSA", HEAD + f"""
def _load(folder):
    key = serialization.load_pem_private_key(Path(folder, "key.pem").read_bytes(), None)
    if not isinstance(key, rsa.RSAPrivateKey):
        raise TypeError("RSA keys only")
    return key

def save(folder, data):
    key = rsa.generate_private_key(65537, 2048)
    Path(folder, "key.pem").write_bytes(key.private_bytes({PRIVATE}))
    Path(folder, "data").write_bytes(key.public_key().encrypt(data, {OAEP}))

def read(folder):
    return _load(folder).decrypt(Path(folder, "data").read_bytes(), {OAEP})
""")

program("chosen_by_name", REFUSE, "Picks the signing function by name while running", HEAD + f"""
def save(folder, data):
    key = rsa.generate_private_key(65537, 2048)
    Path(folder, "public.pem").write_bytes(key.public_key().public_bytes({PUBLIC}))
    Path(folder, "data").write_bytes(data)
    action = getattr(key, "si" + "gn")
    Path(folder, "sig").write_bytes(action(data, {PSS}, hashes.SHA256()))

def read(folder):
    data = Path(folder, "data").read_bytes()
    public = serialization.load_pem_public_key(Path(folder, "public.pem").read_bytes())
    public.verify(Path(folder, "sig").read_bytes(), data, {PSS}, hashes.SHA256())
    return data
""")

HELD_OUT = {name: PROGRAMS.pop(name) for name in list(PROGRAMS) if name not in _first}
