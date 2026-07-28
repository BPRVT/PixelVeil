"""Optional AES encryption layer for PixelVeil payloads.

We use AES-256-GCM (authenticated encryption) with a key derived from the
user's password via scrypt. The on-disk / in-image blob is laid out as:

    +----------------+----------------+------------------------------+
    | salt (16 bytes)| nonce (12 b)   | ciphertext + GCM tag (n b)   |
    +----------------+----------------+------------------------------+

GCM gives us both confidentiality and integrity: if the password is wrong
(or the bytes were tampered with), decryption raises instead of returning
garbage. That is exactly the behaviour we want for "password protected".
"""

from __future__ import annotations

import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

# --- Tunable parameters -----------------------------------------------------
SALT_SIZE = 16          # bytes of random salt per message
NONCE_SIZE = 12         # AES-GCM standard nonce length
KEY_SIZE = 32           # 32 bytes => AES-256

# scrypt cost parameters. n must be a power of two; these values give a good
# balance of security and speed for an interactive tool.
_SCRYPT_N = 2 ** 15     # CPU/memory cost
_SCRYPT_R = 8
_SCRYPT_P = 1


class CryptoError(Exception):
    """Raised when decryption fails (wrong password or corrupted data)."""


def _derive_key(password: str, salt: bytes) -> bytes:
    """Derive a 32-byte AES key from a password and salt using scrypt."""
    kdf = Scrypt(salt=salt, length=KEY_SIZE, n=_SCRYPT_N, r=_SCRYPT_R, p=_SCRYPT_P)
    return kdf.derive(password.encode("utf-8"))


def encrypt(plaintext: bytes, password: str) -> bytes:
    """Encrypt ``plaintext`` with ``password``. Returns salt + nonce + ct."""
    if not password:
        raise CryptoError("A non-empty password is required for encryption.")
    salt = os.urandom(SALT_SIZE)
    nonce = os.urandom(NONCE_SIZE)
    key = _derive_key(password, salt)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, None)
    return salt + nonce + ciphertext


def decrypt(blob: bytes, password: str) -> bytes:
    """Reverse :func:`encrypt`. Raises :class:`CryptoError` on any failure."""
    if not password:
        raise CryptoError("A non-empty password is required for decryption.")
    if len(blob) < SALT_SIZE + NONCE_SIZE:
        raise CryptoError("Encrypted payload is too short / corrupted.")
    salt = blob[:SALT_SIZE]
    nonce = blob[SALT_SIZE:SALT_SIZE + NONCE_SIZE]
    ciphertext = blob[SALT_SIZE + NONCE_SIZE:]
    key = _derive_key(password, salt)
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, None)
    except InvalidTag as exc:
        raise CryptoError("Wrong password or corrupted data.") from exc
