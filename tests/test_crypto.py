"""Tests for the AES encryption layer."""

import pytest

from pixelveil.crypto import CryptoError, decrypt, encrypt


def test_encrypt_decrypt_roundtrip():
    plaintext = b"the eagle lands at midnight"
    blob = encrypt(plaintext, "correct horse battery staple")
    assert blob != plaintext
    assert decrypt(blob, "correct horse battery staple") == plaintext


def test_wrong_password_raises():
    blob = encrypt(b"secret", "password1")
    with pytest.raises(CryptoError):
        decrypt(blob, "password2")


def test_tampered_ciphertext_raises():
    blob = bytearray(encrypt(b"secret data here", "pw"))
    blob[-1] ^= 0xFF  # flip the last byte of the GCM tag
    with pytest.raises(CryptoError):
        decrypt(bytes(blob), "pw")


def test_unique_salt_and_nonce_per_call():
    a = encrypt(b"same", "pw")
    b = encrypt(b"same", "pw")
    assert a != b  # random salt + nonce => different ciphertext each time


def test_empty_password_rejected():
    with pytest.raises(CryptoError):
        encrypt(b"data", "")
    with pytest.raises(CryptoError):
        decrypt(b"x" * 40, "")


def test_short_blob_rejected():
    with pytest.raises(CryptoError):
        decrypt(b"tooshort", "pw")


def test_binary_payload_roundtrip():
    data = bytes(range(256)) * 4
    blob = encrypt(data, "pw")
    assert decrypt(blob, "pw") == data
