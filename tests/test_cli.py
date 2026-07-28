"""End-to-end tests for the CLI, exercised through main()."""

import pytest

from pixelveil.cli import main


def test_cli_encode_decode_message(cover_image, tmp_path, capsys):
    out = tmp_path / "out.png"
    rc = main(["encode", "-i", str(cover_image), "-o", str(out), "-m", "cli secret"])
    assert rc == 0
    assert out.exists()

    rc = main(["decode", "-i", str(out)])
    assert rc == 0
    assert "cli secret" in capsys.readouterr().out


def test_cli_encrypted_roundtrip(cover_image, tmp_path, capsys):
    out = tmp_path / "out.png"
    main(["encode", "-i", str(cover_image), "-o", str(out), "-m", "locked", "-p", "pw"])
    rc = main(["decode", "-i", str(out), "-p", "pw"])
    assert rc == 0
    assert "locked" in capsys.readouterr().out


def test_cli_requires_exactly_one_source(cover_image, tmp_path):
    out = tmp_path / "out.png"
    # Neither -m nor -f => error code 2.
    rc = main(["encode", "-i", str(cover_image), "-o", str(out)])
    assert rc == 2


def test_cli_file_roundtrip(cover_image, tmp_path):
    secret = tmp_path / "data.bin"
    secret.write_bytes(b"\x00\x01\x02payload")
    out = tmp_path / "out.png"
    main(["encode", "-i", str(cover_image), "-o", str(out), "-f", str(secret)])

    dest = tmp_path / "recovered"
    dest.mkdir()
    rc = main(["decode", "-i", str(out), "-o", str(dest)])
    assert rc == 0
    assert (dest / "data.bin").read_bytes() == b"\x00\x01\x02payload"


def test_cli_capacity(cover_image, capsys):
    rc = main(["capacity", "-i", str(cover_image)])
    assert rc == 0
    assert "can hide" in capsys.readouterr().out


def test_cli_decode_no_payload_returns_error(cover_image):
    rc = main(["decode", "-i", str(cover_image)])
    assert rc == 1
