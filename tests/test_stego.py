"""Round-trip and edge-case tests for the LSB steganography engine."""

import numpy as np
import pytest
from PIL import Image

from pixelveil.stego import (
    CapacityError,
    StegoError,
    capacity_bytes,
    decode,
    encode,
    encode_file,
    encode_message,
)


# --------------------------------------------------------------------------- #
# Core round-trip integrity
# --------------------------------------------------------------------------- #
def test_message_roundtrip(cover_image, tmp_path):
    out = tmp_path / "out.png"
    encode_message(cover_image, out, "hello, hidden world")
    payload = decode(out)
    assert payload.text() == "hello, hidden world"
    assert payload.is_file is False
    assert payload.was_encrypted is False


def test_unicode_message_roundtrip(cover_image, tmp_path):
    out = tmp_path / "out.png"
    secret = "café ☕ — 日本語 — 🕵️‍♀️"
    encode_message(cover_image, out, secret)
    assert decode(out).text() == secret


def test_encrypted_message_roundtrip(cover_image, tmp_path):
    out = tmp_path / "out.png"
    encode_message(cover_image, out, "top secret", password="hunter2")
    payload = decode(out, password="hunter2")
    assert payload.text() == "top secret"
    assert payload.was_encrypted is True


def test_encrypted_wrong_password_fails(cover_image, tmp_path):
    out = tmp_path / "out.png"
    encode_message(cover_image, out, "top secret", password="hunter2")
    with pytest.raises(StegoError):
        decode(out)  # no password supplied
    from pixelveil.crypto import CryptoError
    with pytest.raises(CryptoError):
        decode(out, password="wrong")


def test_file_roundtrip(cover_image, tmp_path):
    payload_file = tmp_path / "secret.bin"
    original = bytes(range(256)) * 3
    payload_file.write_bytes(original)

    out = tmp_path / "out.png"
    encode_file(cover_image, out, payload_file)

    payload = decode(out)
    assert payload.is_file is True
    assert payload.filename == "secret.bin"
    assert payload.data == original


def test_encrypted_file_roundtrip(cover_image, tmp_path):
    payload_file = tmp_path / "report.txt"
    payload_file.write_text("quarterly numbers")
    out = tmp_path / "out.png"
    encode_file(cover_image, out, payload_file, password="pw")

    payload = decode(out, password="pw")
    assert payload.filename == "report.txt"
    assert payload.data == b"quarterly numbers"


# --------------------------------------------------------------------------- #
# Visual fidelity — the whole point of LSB
# --------------------------------------------------------------------------- #
def test_output_is_visually_near_identical(cover_image, tmp_path):
    out = tmp_path / "out.png"
    encode_message(cover_image, out, "x" * 200)

    before = np.array(Image.open(cover_image).convert("RGB")).astype(int)
    after = np.array(Image.open(out).convert("RGB")).astype(int)

    diff = np.abs(before - after)
    # Only the least-significant bit may ever change => max delta of 1.
    assert diff.max() <= 1
    # And only a small fraction of channels actually change.
    assert (diff > 0).mean() < 0.5


def test_output_is_png_and_reloadable(cover_image, tmp_path):
    out = tmp_path / "out.png"
    encode_message(cover_image, out, "hi")
    with Image.open(out) as img:
        assert img.format == "PNG"


# --------------------------------------------------------------------------- #
# Alpha handling
# --------------------------------------------------------------------------- #
def test_rgba_alpha_preserved(rgba_cover_image, tmp_path):
    out = tmp_path / "out.png"
    encode_message(rgba_cover_image, out, "透明 preserved")

    before = np.array(Image.open(rgba_cover_image).convert("RGBA"))
    after = np.array(Image.open(out).convert("RGBA"))
    # Alpha channel must be untouched.
    assert np.array_equal(before[..., 3], after[..., 3])
    assert decode(out).text() == "透明 preserved"


# --------------------------------------------------------------------------- #
# Capacity + error handling
# --------------------------------------------------------------------------- #
def test_capacity_matches_formula(cover_image):
    cap = capacity_bytes(cover_image)
    # 128*128 pixels * 3 channels / 8 bits - 12 byte header
    assert cap == (128 * 128 * 3) // 8 - 12


def test_payload_too_large_raises(tiny_image, tmp_path):
    out = tmp_path / "out.png"
    with pytest.raises(CapacityError):
        encode_message(tiny_image, out, "this message is way too big for 4x4")


def test_fill_to_capacity_roundtrip(cover_image, tmp_path):
    out = tmp_path / "out.png"
    cap = capacity_bytes(cover_image)
    message = "A" * cap
    encode_message(cover_image, out, message)
    assert decode(out).text() == message


def test_decode_image_without_payload_raises(cover_image):
    with pytest.raises(StegoError):
        decode(cover_image)  # a plain cover image has no magic header


def test_encode_accepts_pil_image(tmp_path):
    img = Image.new("RGB", (64, 64), color=(120, 120, 120))
    out = tmp_path / "out.png"
    encode(img, out, b"raw bytes payload")
    assert decode(out).data == b"raw bytes payload"
