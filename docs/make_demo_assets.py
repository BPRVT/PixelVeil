"""Generate the before/after demo images used in the README.

Run from the project root:

    python docs/make_demo_assets.py

Produces, under docs/:
    cover_before.png    a colourful generated cover image
    cover_after.png     the same image with a hidden encrypted message
    diff_amplified.png  the LSB differences, amplified 200x so they're visible
"""

from __future__ import annotations

from pathlib import Path

import numpy as np
from PIL import Image

from pixelveil.stego import encode_message

DOCS = Path(__file__).resolve().parent

SECRET = (
    "PixelVeil demo — this entire paragraph is hidden inside the image you are "
    "looking at, tucked into the least-significant bits of the pixels and locked "
    "with AES-256-GCM. Can you spot the difference? Neither can we."
)


def make_cover(width: int = 480, height: int = 320) -> Image.Image:
    """Create a smooth, photo-like gradient so LSB tweaks are truly invisible."""
    y, x = np.mgrid[0:height, 0:width].astype(np.float32)
    r = 128 + 110 * np.sin(x / 55.0) * np.cos(y / 90.0)
    g = 128 + 110 * np.sin((x + y) / 70.0)
    b = 128 + 110 * np.cos(x / 40.0 + y / 120.0)
    arr = np.clip(np.dstack([r, g, b]), 0, 255).astype(np.uint8)
    return Image.fromarray(arr, mode="RGB")


def main() -> None:
    DOCS.mkdir(exist_ok=True)

    before_path = DOCS / "cover_before.png"
    after_path = DOCS / "cover_after.png"
    diff_path = DOCS / "diff_amplified.png"

    cover = make_cover()
    cover.save(before_path)

    encode_message(before_path, after_path, SECRET, password="demo-password")

    before = np.array(Image.open(before_path)).astype(int)
    after = np.array(Image.open(after_path)).astype(int)
    diff = np.abs(before - after).astype(np.uint8)
    amplified = np.clip(diff * 200, 0, 255).astype(np.uint8)
    Image.fromarray(amplified, mode="RGB").save(diff_path)

    max_delta = int(np.abs(before - after).max())
    changed = float((np.abs(before - after) > 0).mean()) * 100
    print(f"Wrote {before_path.name}, {after_path.name}, {diff_path.name}")
    print(f"Max per-channel change: {max_delta} (LSB only)")
    print(f"Channels changed: {changed:.1f}%")


if __name__ == "__main__":
    main()
