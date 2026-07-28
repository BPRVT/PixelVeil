"""Command-line interface for PixelVeil.

Usage examples
--------------
    # Hide a message
    pixelveil encode -i cover.png -o secret.png -m "meet at noon"

    # Hide a message, password protected
    pixelveil encode -i cover.png -o secret.png -m "launch codes" -p hunter2

    # Hide a file
    pixelveil encode -i cover.png -o secret.png -f report.pdf -p hunter2

    # Reveal a message
    pixelveil decode -i secret.png -p hunter2

    # Reveal a file (writes it back to disk)
    pixelveil decode -i secret.png -p hunter2 -o ./out/

    # Check how much you can hide
    pixelveil capacity -i cover.png
"""

from __future__ import annotations

import argparse
import getpass
import sys
from pathlib import Path

from . import __version__
from .crypto import CryptoError
from .stego import (
    CapacityError,
    StegoError,
    capacity_bytes,
    decode,
    encode_file,
    encode_message,
)


def _resolve_password(args) -> str | None:
    """Return a password from --password, an interactive prompt, or None."""
    if args.password is not None:
        return args.password
    if getattr(args, "ask_password", False):
        return getpass.getpass("Password: ")
    return None


def _cmd_encode(args) -> int:
    password = _resolve_password(args)
    if bool(args.message) == bool(args.file):
        print("error: provide exactly one of --message or --file", file=sys.stderr)
        return 2
    try:
        if args.message:
            out = encode_message(args.input, args.output, args.message, password=password)
        else:
            out = encode_file(args.input, args.output, args.file, password=password)
    except CapacityError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except (StegoError, CryptoError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    lock = " (encrypted)" if password else ""
    print(f"Hidden payload written to {out}{lock}")
    return 0


def _cmd_decode(args) -> int:
    password = _resolve_password(args)
    try:
        payload = decode(args.input, password=password)
    except (StegoError, CryptoError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    if payload.is_file:
        dest = Path(args.output) if args.output else Path(payload.filename or "payload.bin")
        if dest.is_dir():
            dest = dest / (payload.filename or "payload.bin")
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(payload.data)
        print(f"Extracted file written to {dest}")
    else:
        text = payload.data.decode("utf-8", errors="replace")
        if args.output:
            Path(args.output).write_text(text, encoding="utf-8")
            print(f"Extracted message written to {args.output}")
        else:
            print(text)
    return 0


def _cmd_capacity(args) -> int:
    try:
        cap = capacity_bytes(args.input)
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(f"{args.input}: can hide up to {cap:,} bytes (~{cap / 1024:.1f} KiB)")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pixelveil",
        description="Hide text or files inside PNG images using LSB steganography.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    # --- encode -----------------------------------------------------------
    enc = sub.add_parser("encode", help="hide a message or file inside an image")
    enc.add_argument("-i", "--input", required=True, help="carrier PNG image")
    enc.add_argument("-o", "--output", required=True, help="output PNG image")
    enc.add_argument("-m", "--message", help="text message to hide")
    enc.add_argument("-f", "--file", help="path to a file to hide")
    enc.add_argument("-p", "--password", help="encrypt the payload with this password")
    enc.add_argument(
        "-P", "--ask-password", action="store_true",
        help="prompt for the password instead of passing it on the command line",
    )
    enc.set_defaults(func=_cmd_encode)

    # --- decode -----------------------------------------------------------
    dec = sub.add_parser("decode", help="reveal a hidden message or file")
    dec.add_argument("-i", "--input", required=True, help="stego PNG image")
    dec.add_argument(
        "-o", "--output",
        help="write output here (a directory or filename); prints message if omitted",
    )
    dec.add_argument("-p", "--password", help="password for an encrypted payload")
    dec.add_argument(
        "-P", "--ask-password", action="store_true",
        help="prompt for the password instead of passing it on the command line",
    )
    dec.set_defaults(func=_cmd_decode)

    # --- capacity ---------------------------------------------------------
    cap = sub.add_parser("capacity", help="show how many bytes an image can hide")
    cap.add_argument("-i", "--input", required=True, help="carrier PNG image")
    cap.set_defaults(func=_cmd_capacity)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
