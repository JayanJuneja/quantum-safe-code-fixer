"""The file that gets added to fixed projects."""

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from bench.attacker import attack
from qsfix import quantum_safe as qs

PEM, PKCS8 = serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8
SPKI = serialization.PublicFormat.SubjectPublicKeyInfo
OAEP = padding.OAEP(padding.MGF1(hashes.SHA256()), hashes.SHA256(), None)


def test_attacker_needs_the_mlkem_key():
    key = qs.generate_encryption_key()
    message = key.public_key().encrypt(b"secret")
    assert attack(message, key) is None
    assert attack(message, key, has_mlkem_key=True) == b"secret"


def test_every_changed_byte_is_noticed():
    key = qs.generate_encryption_key()
    message = key.public_key().encrypt(b"secret")
    for i in range(len(message)):
        with pytest.raises(ValueError):
            key.decrypt(message[:i] + bytes([message[i] ^ 1]) + message[i + 1 :])


@pytest.mark.parametrize("make", [qs.generate_encryption_key, qs.generate_signing_key])
def test_keys_can_be_saved_with_and_without_a_password(make):
    key = make()
    plain = key.private_bytes(PEM, PKCS8, serialization.NoEncryption())
    locked = key.private_bytes(PEM, PKCS8, serialization.BestAvailableEncryption(b"pw"))
    assert qs.load_private_key(plain).public_key() == key.public_key()
    assert qs.load_private_key(locked, b"pw").public_key() == key.public_key()
    assert qs.load_public_key(key.public_key().public_bytes(PEM, SPKI)) == key.public_key()
    with pytest.raises(ValueError):
        qs.load_private_key(locked, b"wrong")
    with pytest.raises(TypeError):
        qs.load_private_key(locked)
    with pytest.raises(ValueError):
        key.private_bytes(PEM, PKCS8)  # must say how to protect it


def test_signatures():
    key = qs.generate_signing_key()
    signature = key.sign(b"data")
    key.public_key().verify(signature, b"data")
    for bad in ((signature, b"date"), (signature[:-1], b"data"), (b"", b"data")):
        with pytest.raises(InvalidSignature):
            key.public_key().verify(*bad)


def test_old_keys_only_read():
    old = rsa.generate_private_key(65537, 2048)
    key = qs.load_private_key(old.private_bytes(PEM, PKCS8, serialization.NoEncryption()))
    assert key.decrypt(old.public_key().encrypt(b"old", OAEP), OAEP) == b"old"
    with pytest.raises(qs.OldKeyError):
        key.public_key().encrypt(b"new")
    with pytest.raises(qs.OldKeyError):
        key.sign(b"new")


def test_new_keys_refuse_old_style_messages():
    old = rsa.generate_private_key(65537, 2048)
    with pytest.raises(ValueError):
        qs.generate_encryption_key().decrypt(old.public_key().encrypt(b"x", OAEP), OAEP)
