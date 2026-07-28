# PixelVeil

PixelVeil conceals text or arbitrary files inside PNG images using least-significant-bit (LSB) steganography, with an optional AES-256 encryption layer so hidden data is password-protected even if its presence is suspected.

It ships with two front ends — a command-line interface and a Flask web application — and a Python API.

## Features

- **LSB steganography** — data is embedded in the least-significant bit of every R, G and B channel.
- **Hide text or files** — a short message or an arbitrary binary file (PDF, zip, key, and so on).
- **AES-256-GCM encryption** — opt-in password protection using authenticated encryption; a wrong password fails cleanly rather than returning corrupted output.
- **Self-describing payloads** — an embedded header stores the payload length, original filename and flags, so extraction is exact.
- **Alpha-safe** — the alpha (transparency) channel is preserved untouched.
- **CLI and web front ends** — a scriptable command-line tool and a drag-and-drop Flask application.
- **Tested** — 27 unit tests covering round-trip integrity, encryption, capacity limits and visual fidelity.

## Demonstration

The image on the right hides an entire encrypted paragraph. The two are visually indistinguishable because only the least-significant bits change, so each channel differs by at most 1 out of 255.

| Before (plain cover) | After (message hidden) | LSB difference, amplified 200x |
| :---: | :---: | :---: |
| ![before](docs/cover_before.png) | ![after](docs/cover_after.png) | ![diff](docs/diff_amplified.png) |

The third image amplifies the pixel differences 200 times to make them visible; in reality the change is imperceptible. Regenerate these assets at any time with `python docs/make_demo_assets.py`.

## How LSB steganography works

A pixel in an RGB image is three numbers from 0–255, for example `(147, 202, 89)`. In binary:

```
147 = 1001001 1   <- least-significant bit
202 = 1100101 0
 89 = 0101100 1
```

Flipping the final bit changes a value by at most 1 — a shade of color that is imperceptible. PixelVeil uses exactly those bits: one payload bit per color channel, three payload bits per pixel.

To hide a message:

1. Wrap the payload in a frame: a 12-byte header (`magic`, `version`, `flags`, `name length`, `data length`) followed by the optional filename and the payload bytes.
2. Expand the frame into a stream of bits.
3. Walk the image's RGB channels in order, overwriting each channel's least-significant bit with the next payload bit.
4. Save as PNG. A lossless format is required — JPEG recompression would destroy the hidden bits.

Decoding reverses the process: read the least-significant bits of the first 12 bytes to recover the header, determine exactly how many more bits to read, reassemble the payload, and, if the encrypted flag is set, decrypt it with the supplied password.

### Capacity

Each pixel stores 3 bits, so an image holds approximately `width x height x 3 / 8` bytes. A 480x320 image hides roughly 56 KB — enough for a long message or a small file. Query any image directly:

```bash
pixelveil capacity -i cover.png
```

### Encryption layer

When a password is supplied, the payload is encrypted before it is embedded, using AES-256-GCM with a key derived from the password via scrypt. The blob written into the image is laid out as:

```
[ salt: 16 bytes ][ nonce: 12 bytes ][ ciphertext + GCM authentication tag ]
```

GCM is authenticated encryption, so tampering or a wrong password is detected and rejected rather than silently producing incorrect output.

## Installation

```bash
git clone https://github.com/yourname/pixelveil.git
cd pixelveil

python -m venv .venv
# Windows:
.venv\Scripts\activate
# macOS / Linux:
source .venv/bin/activate

pip install -r requirements.txt
pip install -e .          # installs the `pixelveil` command
```

Requires Python 3.10 or later. Core dependencies: Pillow, NumPy, cryptography, Flask.

## Command-line usage

The `pixelveil` command has three subcommands: `encode`, `decode` and `capacity`.

Hide a text message:

```bash
pixelveil encode -i cover.png -o secret.png -m "meet at the docks, midnight"
```

Hide a message with AES password protection:

```bash
pixelveil encode -i cover.png -o secret.png -m "launch codes: 0000" -p "my-strong-pass"
```

To avoid leaving the password in shell history, use `-P` to be prompted for it:

```bash
pixelveil encode -i cover.png -o secret.png -m "confidential" -P
```

Hide an entire file:

```bash
pixelveil encode -i cover.png -o secret.png -f report.pdf -p "my-strong-pass"
```

Reveal a message:

```bash
pixelveil decode -i secret.png -p "my-strong-pass"
```

Reveal a hidden file, restored under its original name:

```bash
pixelveil decode -i secret.png -p "my-strong-pass" -o ./extracted/
```

Check capacity:

```bash
pixelveil capacity -i cover.png
# cover.png: can hide up to 57,588 bytes (~56.2 KiB)
```

The tool can also be run without installing: `python -m pixelveil encode ...`.

## Web application

A drag-and-drop front end built with Flask.

```bash
python -m pixelveil.web
# then open http://127.0.0.1:5000
```

- **Hide a secret** — provide a PNG, enter a message, optionally set a password, and download the encoded image.
- **Reveal a secret** — provide an encoded PNG, supply the password if needed, and the hidden message or file is returned.

All processing happens in memory; nothing is written to the server's disk. Uploads are capped at 16 MB.

## Python API

```python
from pixelveil import encode_message, encode_file, decode_payload

# Hide an encrypted message
encode_message("cover.png", "secret.png", "hello world", password="pw")

# Read it back
payload = decode_payload("secret.png", password="pw")
print(payload.text())          # "hello world"
print(payload.was_encrypted)   # True

# Hide and recover a file
encode_file("cover.png", "secret.png", "data.zip", password="pw")
recovered = decode_payload("secret.png", password="pw")
open(recovered.filename, "wb").write(recovered.data)
```

## Tests

The suite verifies round-trip integrity (payloads come out byte-for-byte identical), confirms the output image differs from the original by at most one least-significant bit, checks that the alpha channel is preserved, that oversized payloads are rejected, and that wrong passwords fail.

```bash
pytest
# 27 passed
```

## Project structure

```
pixelveil/
├── pixelveil/
│   ├── __init__.py          # public API
│   ├── __main__.py          # `python -m pixelveil`
│   ├── stego.py             # LSB encode/decode engine and payload framing
│   ├── crypto.py            # AES-256-GCM encryption layer (scrypt KDF)
│   ├── cli.py               # argparse command-line interface
│   └── web/
│       ├── app.py           # Flask application factory
│       ├── __main__.py      # `python -m pixelveil.web`
│       ├── templates/index.html
│       └── static/style.css
├── tests/
│   ├── conftest.py          # image fixtures
│   ├── test_stego.py        # round-trip, capacity and fidelity
│   ├── test_crypto.py       # encryption layer
│   └── test_cli.py          # end-to-end CLI
├── docs/
│   ├── make_demo_assets.py  # regenerates the before/after images
│   └── cover_before.png, cover_after.png, diff_amplified.png
├── requirements.txt
├── pyproject.toml
├── .gitignore
├── LICENSE
└── README.md
```

## Notes and limitations

- Always save as PNG or another lossless format. Re-encoding a stego image as JPEG will destroy the hidden data.
- LSB steganography hides the presence of data from casual inspection; it is not a defense against statistical steganalysis. For confidentiality, use the password option — the AES layer is what protects the contents.
- Editing, resizing or re-compressing a stego image will corrupt the payload.
- This project is intended for education, CTFs and portfolio demonstration. Use it lawfully and responsibly.

## License

Released under the [MIT License](LICENSE).
