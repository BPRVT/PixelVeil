"""LSB steganography core for PixelVeil.

We embed data in the least-significant bit of every R, G and B channel of a
PNG image (the alpha channel, if present, is left untouched so transparency
is preserved). Because we only ever flip the lowest bit, each channel value
changes by at most 1 — visually imperceptible.

Payload framing
---------------
Before hiding, the raw payload bytes are wrapped in a self-describing header
so the decoder knows exactly how many bits to read back and how to interpret
them:

    magic      4 bytes   b"PXVL"
    version    1 byte    format version (currently 1)
    flags      1 byte    bit0 = AES encrypted, bit1 = payload is a file
    name_len   2 bytes   big-endian length of the filename field
    data_len   4 bytes   big-endian length of the payload field
    name       name_len  original filename (utf-8), empty for raw messages
    data       data_len  the actual payload (possibly encrypted)

The header itself is embedded bit-for-bit alongside the payload, so a single
contiguous LSB stream carries everything. The magic bytes let ``decode`` fail
fast and clearly when an image contains no PixelVeil payload.
"""

from __future__ import annotations

import io
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Union

import numpy as np
from PIL import Image

from .crypto import decrypt, encrypt

MAGIC = b"PXVL"
VERSION = 1

# Header layout (see module docstring): magic|version|flags|name_len|data_len
_HEADER_STRUCT = struct.Struct(">4sBBHI")
HEADER_SIZE = _HEADER_STRUCT.size  # 12 bytes

FLAG_ENCRYPTED = 0b0000_0001
FLAG_IS_FILE = 0b0000_0010


class StegoError(Exception):
    """Base class for steganography errors."""


class CapacityError(StegoError):
    """Raised when the payload does not fit in the carrier image."""


@dataclass
class Payload:
    """A decoded payload and its metadata."""

    data: bytes
    filename: str = ""
    is_file: bool = False
    was_encrypted: bool = False

    def text(self, encoding: str = "utf-8") -> str:
        """Decode the payload bytes as text."""
        return self.data.decode(encoding)


# --------------------------------------------------------------------------- #
# Capacity helpers
# --------------------------------------------------------------------------- #
def _load_rgb_array(image: Union[str, Path, Image.Image]):
    """Return (full_pil_image, rgb_channels_view, has_alpha).

    The returned RGB array is a *view*/copy of just the R,G,B channels that we
    are free to mutate; alpha is carried separately so we can re-attach it.
    """
    img = image if isinstance(image, Image.Image) else Image.open(image)
    has_alpha = img.mode in ("RGBA", "LA") or "transparency" in img.info
    img = img.convert("RGBA" if has_alpha else "RGB")
    arr = np.array(img)
    return img, arr, has_alpha


def capacity_bytes(image: Union[str, Path, Image.Image]) -> int:
    """Maximum number of *payload* bytes that fit in ``image``.

    Accounts for the fixed header. Only R, G and B channels are used.
    """
    _, arr, _ = _load_rgb_array(image)
    height, width = arr.shape[0], arr.shape[1]
    total_channels = height * width * 3  # 1 bit per RGB channel
    usable_bytes = total_channels // 8
    return max(0, usable_bytes - HEADER_SIZE)


# --------------------------------------------------------------------------- #
# Bit helpers
# --------------------------------------------------------------------------- #
def _bytes_to_bits(data: bytes) -> np.ndarray:
    """Expand a byte string into a flat array of bits (MSB first)."""
    return np.unpackbits(np.frombuffer(data, dtype=np.uint8))


def _bits_to_bytes(bits: np.ndarray) -> bytes:
    """Pack a flat bit array (length multiple of 8) back into bytes."""
    return np.packbits(bits).tobytes()


def _build_frame(data: bytes, *, filename: str, is_file: bool, encrypted: bool) -> bytes:
    """Assemble the header + payload byte frame."""
    name_bytes = filename.encode("utf-8")
    if len(name_bytes) > 0xFFFF:
        raise StegoError("Filename is too long to embed.")
    flags = 0
    if encrypted:
        flags |= FLAG_ENCRYPTED
    if is_file:
        flags |= FLAG_IS_FILE
    header = _HEADER_STRUCT.pack(MAGIC, VERSION, flags, len(name_bytes), len(data))
    return header + name_bytes + data


# --------------------------------------------------------------------------- #
# Core encode / decode
# --------------------------------------------------------------------------- #
def encode(
    image: Union[str, Path, Image.Image],
    output: Union[str, Path, "io.BytesIO"],
    data: bytes,
    *,
    filename: str = "",
    is_file: bool = False,
    password: str | None = None,
):
    """Embed ``data`` into ``image`` and save the result to ``output``.

    Parameters
    ----------
    image:
        Path to the carrier PNG (or a PIL Image).
    output:
        Where to write the stego image: a filesystem path or any writable
        binary file-like object (e.g. an ``io.BytesIO``). Always saved as PNG
        (lossless); a lossy format such as JPEG would destroy the hidden bits.
    data:
        Raw payload bytes.
    filename:
        Original filename, stored so file payloads can be restored by name.
    is_file:
        Marks the payload as a file rather than a text message.
    password:
        If given, the payload is AES-256-GCM encrypted before embedding.
    """
    encrypted = bool(password)
    if encrypted:
        data = encrypt(data, password)

    frame = _build_frame(data, filename=filename, is_file=is_file, encrypted=encrypted)
    frame_bits = _bytes_to_bits(frame)

    pil_img, arr, has_alpha = _load_rgb_array(image)
    rgb = arr[..., :3]
    flat = rgb.reshape(-1)

    if frame_bits.size > flat.size:
        needed = frame_bits.size
        raise CapacityError(
            f"Payload needs {needed} bits but image only holds {flat.size}. "
            f"Use a larger image or a smaller payload."
        )

    # Clear the LSB of the channels we touch, then OR in our bits.
    flat[: frame_bits.size] = (flat[: frame_bits.size] & 0xFE) | frame_bits.astype(np.uint8)

    arr[..., :3] = flat.reshape(rgb.shape)
    out_img = Image.fromarray(arr, mode="RGBA" if has_alpha else "RGB")

    # ``output`` may be a filesystem path or a writable binary stream.
    if isinstance(output, (str, Path)):
        output = Path(output)
    out_img.save(output, format="PNG")
    return output


def decode(
    image: Union[str, Path, Image.Image],
    *,
    password: str | None = None,
) -> Payload:
    """Extract a :class:`Payload` previously embedded with :func:`encode`."""
    _, arr, _ = _load_rgb_array(image)
    flat = arr[..., :3].reshape(-1)

    # 1. Read the fixed-size header first so we know how much more to read.
    header_bits = flat[: HEADER_SIZE * 8] & 1
    header = _bits_to_bytes(header_bits.astype(np.uint8))
    magic, version, flags, name_len, data_len = _HEADER_STRUCT.unpack(header)

    if magic != MAGIC:
        raise StegoError("No PixelVeil payload found in this image.")
    if version != VERSION:
        raise StegoError(f"Unsupported PixelVeil version: {version}.")

    encrypted = bool(flags & FLAG_ENCRYPTED)
    is_file = bool(flags & FLAG_IS_FILE)

    total_bytes = HEADER_SIZE + name_len + data_len
    total_bits = total_bytes * 8
    if total_bits > flat.size:
        raise StegoError("Declared payload size exceeds image capacity — image is corrupted.")

    body_bits = flat[HEADER_SIZE * 8: total_bits] & 1
    body = _bits_to_bytes(body_bits.astype(np.uint8))

    name_bytes = body[:name_len]
    data = body[name_len:name_len + data_len]
    filename = name_bytes.decode("utf-8", errors="replace")

    if encrypted:
        if not password:
            raise StegoError("This payload is encrypted — a password is required.")
        data = decrypt(data, password)

    return Payload(data=data, filename=filename, is_file=is_file, was_encrypted=encrypted)


# --------------------------------------------------------------------------- #
# Convenience wrappers
# --------------------------------------------------------------------------- #
def encode_message(
    image: Union[str, Path, Image.Image],
    output_path: Union[str, Path],
    message: str,
    *,
    password: str | None = None,
    encoding: str = "utf-8",
) -> Path:
    """Hide a text ``message`` inside ``image``."""
    return encode(
        image,
        output_path,
        message.encode(encoding),
        is_file=False,
        password=password,
    )


def encode_file(
    image: Union[str, Path, Image.Image],
    output_path: Union[str, Path],
    file_path: Union[str, Path],
    *,
    password: str | None = None,
) -> Path:
    """Hide the contents of ``file_path`` inside ``image``."""
    file_path = Path(file_path)
    data = file_path.read_bytes()
    return encode(
        image,
        output_path,
        data,
        filename=file_path.name,
        is_file=True,
        password=password,
    )


def decode_payload(
    image: Union[str, Path, Image.Image],
    *,
    password: str | None = None,
) -> Payload:
    """Alias for :func:`decode`, exported for a friendlier public API."""
    return decode(image, password=password)
