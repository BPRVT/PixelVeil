"""Shared pytest fixtures for PixelVeil tests."""

import numpy as np
import pytest
from PIL import Image


@pytest.fixture
def cover_image(tmp_path):
    """A deterministic 128x128 RGB cover image saved as PNG."""
    rng = np.random.default_rng(seed=42)
    arr = rng.integers(0, 256, size=(128, 128, 3), dtype=np.uint8)
    path = tmp_path / "cover.png"
    Image.fromarray(arr, mode="RGB").save(path)
    return path


@pytest.fixture
def rgba_cover_image(tmp_path):
    """A cover image with an alpha channel, to test transparency handling."""
    rng = np.random.default_rng(seed=7)
    arr = rng.integers(0, 256, size=(96, 96, 4), dtype=np.uint8)
    path = tmp_path / "cover_rgba.png"
    Image.fromarray(arr, mode="RGBA").save(path)
    return path


@pytest.fixture
def tiny_image(tmp_path):
    """A 4x4 image — far too small for meaningful payloads."""
    arr = np.zeros((4, 4, 3), dtype=np.uint8)
    path = tmp_path / "tiny.png"
    Image.fromarray(arr, mode="RGB").save(path)
    return path
