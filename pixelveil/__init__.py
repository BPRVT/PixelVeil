"""PixelVeil — hide text or files inside PNG images using LSB steganography.

Public API:
    from pixelveil import encode_message, decode_message, encode_file, decode_payload
"""

from .stego import (
    Payload,
    StegoError,
    CapacityError,
    capacity_bytes,
    encode,
    decode,
    encode_message,
    encode_file,
    decode_payload,
)
from .crypto import encrypt, decrypt, CryptoError

__version__ = "1.0.0"

__all__ = [
    "Payload",
    "StegoError",
    "CapacityError",
    "CryptoError",
    "capacity_bytes",
    "encode",
    "decode",
    "encode_message",
    "encode_file",
    "decode_payload",
    "encrypt",
    "decrypt",
    "__version__",
]
