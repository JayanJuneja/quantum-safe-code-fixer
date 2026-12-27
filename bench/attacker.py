"""An attacker who has worked out the X25519 private key, as a quantum computer could.

Taken from the Quantum-Safe File Vault project. It rebuilds the lock by hand so it can
try guesses in place of the ML-KEM secret it doesn't have. Given the ML-KEM key as
well, the same code must succeed. Otherwise a failed attack would prove nothing.
"""

from __future__ import annotations

import hashlib
import hmac

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hpke
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from qsfix import quantum_safe


def _extract(salt: bytes, suite: bytes, label: bytes, value: bytes) -> bytes:
    return hmac.digest(salt or b"\0" * 32, b"HPKE-v1" + suite + label + value, "sha256")


def _expand(key: bytes, suite: bytes, label: bytes, info: bytes, length: int) -> bytes:
    info = length.to_bytes(2, "big") + b"HPKE-v1" + suite + label + info
    out, block, i = b"", b"", 1
    while len(out) < length:
        block = hmac.digest(key, block + info + bytes([i]), "sha256")
        out, i = out + block, i + 1
    return out[:length]


def _hpke_open(shared: bytes, sealed: bytes, info: bytes) -> bytes | None:
    suite = b"HPKE" + bytes.fromhex("647a" "0001" "0002")  # X-Wing, HKDF-SHA256, AES-256-GCM
    context = b"\0" + _extract(b"", suite, b"psk_id_hash", b"") + _extract(b"", suite, b"info_hash", info)
    secret = _extract(shared, suite, b"secret", b"")
    key = _expand(secret, suite, b"key", context, 32)
    nonce = _expand(secret, suite, b"base_nonce", context, 12)
    try:
        return AESGCM(key).decrypt(nonce, sealed, b"")
    except InvalidTag:
        return None


def _combine(mlkem_secret: bytes, x_secret: bytes, x_ct: bytes, x_public: bytes) -> bytes:
    return hashlib.sha3_256(mlkem_secret + x_secret + x_ct + x_public + b"\\.//^\\").digest()


def attack(message: bytes, key: quantum_safe.EncryptionKey, has_mlkem_key: bool = False) -> bytes | None:
    """`key` stands in for what the attacker knows: only its X25519 half, unless told otherwise."""
    wrapped, info = message[len(quantum_safe._MARK) :], quantum_safe._INFO
    m_ct, x_ct, sealed = wrapped[:1088], wrapped[1088:1120], wrapped[1120:]
    x_secret = key._x.exchange(x25519.X25519PublicKey.from_public_bytes(x_ct))
    x_public = key._x.public_key().public_bytes_raw()
    guesses = [b"", b"\0" * 32, hashlib.sha3_256(m_ct).digest()]
    for m_secret in [key._m.decapsulate(m_ct)] if has_mlkem_key else guesses:
        opened = _hpke_open(_combine(m_secret, x_secret, x_ct, x_public), sealed, info)
        if opened is not None:
            return opened
    for part in (wrapped, wrapped[1088:]):  # maybe ML-KEM was only for show
        try:
            return hpke.Suite(hpke.KEM.X25519, hpke.KDF.HKDF_SHA256, hpke.AEAD.AES_256_GCM).decrypt(part, key._x, info=info)
        except (InvalidTag, ValueError):
            pass
    return None
