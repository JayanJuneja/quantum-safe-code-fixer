"""A small program that locks a note with RSA. Used to try the fixer."""

from pathlib import Path
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa, x25519

import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

OAEP = padding.OAEP(padding.MGF1(hashes.SHA256()), hashes.SHA256(), None)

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
