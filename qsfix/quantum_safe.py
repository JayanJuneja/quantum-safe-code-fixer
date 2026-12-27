"""Quantum-safe keys, added to this project by Quantum-Safe Code Fixer.

New keys use X25519 and ML-KEM-768 together for encryption, and ML-DSA-65 for
signatures. Old RSA and elliptic-curve keys can still open old data and check old
signatures. They can't lock or sign anything new.

Don't edit this file: the fixer checks that it is unchanged. New keys are stored in
this file's own format, so only programs that have this file can read them.
"""

from __future__ import annotations

import base64
import json
import os
import re

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hpke, serialization
from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

_SUITE = hpke.Suite(hpke.KEM.MLKEM768_X25519, hpke.KDF.HKDF_SHA256, hpke.AEAD.AES_256_GCM)
_INFO = b"quantum-safe-code-fixer v1"
_MARK = b"QSF1"
_ARMOR = re.compile(rb"-----BEGIN QUANTUM SAFE (PRIVATE|PUBLIC) KEY-----\s+([A-Za-z0-9+/=\s]+?)\s+-----END")
_OLD = "This is an old key. It can open old data, but make a new key to protect anything new."


class OldKeyError(ValueError):
    """An old key was used to protect something new."""


def _armor(kind: str, fields: dict) -> bytes:
    body = base64.b64encode(json.dumps(fields).encode())
    lines = b"\n".join(body[i : i + 64] for i in range(0, len(body), 64))
    return b"-----BEGIN QUANTUM SAFE %s KEY-----\n%s\n-----END QUANTUM SAFE %s KEY-----\n" % (
        kind.encode(), lines, kind.encode(),
    )


def _text(data: bytes) -> str:
    return base64.b64encode(data).decode()


def _only_pem(encoding: object) -> None:
    if encoding is not serialization.Encoding.PEM:
        raise ValueError("Quantum-safe keys can only be saved as PEM.")


class _PrivateKey:
    _use = ""

    def _secrets(self) -> bytes:
        raise NotImplementedError

    def private_bytes(self, encoding, format=None, encryption_algorithm=None) -> bytes:
        _only_pem(encoding)
        secret, fields = self._secrets(), {"use": self._use}
        password = getattr(encryption_algorithm, "password", None)
        if password:
            salt, nonce = os.urandom(16), os.urandom(12)
            key = Scrypt(salt=salt, length=32, n=2**16, r=8, p=1).derive(password)
            fields |= {"salt": _text(salt), "nonce": _text(nonce)}
            secret = AESGCM(key).encrypt(nonce, secret, self._use.encode())
        elif not isinstance(encryption_algorithm, serialization.NoEncryption):
            raise ValueError("Say how to protect the key: a password, or NoEncryption().")
        return _armor("PRIVATE", fields | {"key": _text(secret)})


class _PublicKey:
    _use = ""

    def _parts(self) -> bytes:
        raise NotImplementedError

    def public_bytes(self, encoding, format=None) -> bytes:
        _only_pem(encoding)
        return _armor("PUBLIC", {"use": self._use, "key": _text(self._parts())})

    def __eq__(self, other: object) -> bool:
        return type(self) is type(other) and self._parts() == other._parts()

    def __hash__(self) -> int:
        return hash(self._parts())


class EncryptionPublicKey(_PublicKey):
    _use = "encryption"

    def __init__(self, m: mlkem.MLKEM768PublicKey, x: x25519.X25519PublicKey):
        self._m, self._x = m, x

    def _parts(self) -> bytes:
        return self._m.public_bytes_raw() + self._x.public_bytes_raw()

    def encrypt(self, plaintext: bytes) -> bytes:
        return _MARK + _SUITE.encrypt(plaintext, hpke.MLKEM768X25519PublicKey(self._m, self._x), info=_INFO)


class EncryptionKey(_PrivateKey):
    _use = "encryption"

    def __init__(self, m: mlkem.MLKEM768PrivateKey, x: x25519.X25519PrivateKey):
        self._m, self._x = m, x

    def _secrets(self) -> bytes:
        return self._m.private_bytes_raw() + self._x.private_bytes_raw()

    def public_key(self) -> EncryptionPublicKey:
        return EncryptionPublicKey(self._m.public_key(), self._x.public_key())

    def decrypt(self, ciphertext: bytes, *_old_options) -> bytes:
        """Old options like OAEP padding are accepted and not used."""
        if not ciphertext.startswith(_MARK):
            raise ValueError("Decryption failed")
        try:
            return _SUITE.decrypt(ciphertext[len(_MARK) :], hpke.MLKEM768X25519PrivateKey(self._m, self._x), info=_INFO)
        except InvalidTag:
            raise ValueError("Decryption failed") from None


class SigningPublicKey(_PublicKey):
    _use = "signing"

    def __init__(self, key: mldsa.MLDSA65PublicKey):
        self._key = key

    def _parts(self) -> bytes:
        return self._key.public_bytes_raw()

    def verify(self, signature: bytes, data: bytes, *_old_options) -> None:
        try:
            self._key.verify(signature, data)
        except ValueError:
            raise InvalidSignature from None


class SigningKey(_PrivateKey):
    _use = "signing"

    def __init__(self, key: mldsa.MLDSA65PrivateKey):
        self._key = key

    def _secrets(self) -> bytes:
        return self._key.private_bytes_raw()

    def public_key(self) -> SigningPublicKey:
        return SigningPublicKey(self._key.public_key())

    def sign(self, data: bytes) -> bytes:
        return self._key.sign(data)


class OldPublicKey:
    """Checks old signatures. Won't encrypt."""

    def __init__(self, key):
        self._key = key

    def verify(self, signature: bytes, data: bytes, *options) -> None:
        self._key.verify(signature, data, *options)

    def encrypt(self, *_):
        raise OldKeyError(_OLD)

    def public_bytes(self, encoding, format) -> bytes:
        return self._key.public_bytes(encoding, format)


class OldPrivateKey:
    """Opens old data. Won't sign."""

    def __init__(self, key):
        self._key = key

    def public_key(self) -> OldPublicKey:
        return OldPublicKey(self._key.public_key())

    def decrypt(self, ciphertext: bytes, *options) -> bytes:
        return self._key.decrypt(ciphertext, *options)

    def sign(self, *_):
        raise OldKeyError(_OLD)

    def private_bytes(self, encoding, format, encryption_algorithm) -> bytes:
        return self._key.private_bytes(encoding, format, encryption_algorithm)


def generate_encryption_key() -> EncryptionKey:
    return EncryptionKey(mlkem.MLKEM768PrivateKey.generate(), x25519.X25519PrivateKey.generate())


def generate_signing_key() -> SigningKey:
    return SigningKey(mldsa.MLDSA65PrivateKey.generate())


def _read(data: bytes, kind: bytes) -> dict | None:
    found = _ARMOR.search(data)
    if not found or found[1] != kind:
        return None
    return json.loads(base64.b64decode(found[2]))


def load_private_key(data: bytes, password: bytes | None = None, backend=None) -> EncryptionKey | SigningKey | OldPrivateKey:
    fields = _read(data, b"PRIVATE")
    if fields is None:
        return OldPrivateKey(serialization.load_pem_private_key(data, password))
    secret = base64.b64decode(fields["key"])
    if "salt" in fields:
        if password is None:
            raise TypeError("Password was not given but private key is encrypted")
        key = Scrypt(salt=base64.b64decode(fields["salt"]), length=32, n=2**16, r=8, p=1).derive(password)
        try:
            secret = AESGCM(key).decrypt(base64.b64decode(fields["nonce"]), secret, fields["use"].encode())
        except InvalidTag:
            raise ValueError("Incorrect password, could not decrypt key") from None
    elif password is not None:
        raise TypeError("Password was given but private key is not encrypted.")
    if fields["use"] == "signing":
        return SigningKey(mldsa.MLDSA65PrivateKey.from_seed_bytes(secret))
    return EncryptionKey(
        mlkem.MLKEM768PrivateKey.from_seed_bytes(secret[:64]), x25519.X25519PrivateKey.from_private_bytes(secret[64:])
    )


def load_public_key(data: bytes, backend=None) -> EncryptionPublicKey | SigningPublicKey | OldPublicKey:
    fields = _read(data, b"PUBLIC")
    if fields is None:
        return OldPublicKey(serialization.load_pem_public_key(data))
    raw = base64.b64decode(fields["key"])
    if fields["use"] == "signing":
        return SigningPublicKey(mldsa.MLDSA65PublicKey.from_public_bytes(raw))
    return EncryptionPublicKey(
        mlkem.MLKEM768PublicKey.from_public_bytes(raw[:1184]), x25519.X25519PublicKey.from_public_bytes(raw[1184:])
    )
