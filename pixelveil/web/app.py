"""A small Flask app that wraps the PixelVeil engine in a friendly UI.

Run it with::

    python -m pixelveil.web            # then open http://127.0.0.1:5000
    # or
    flask --app pixelveil.web:create_app run

The app keeps nothing on disk: uploads are processed in memory and the
encoded image (or extracted payload) is streamed straight back to the browser.
"""

from __future__ import annotations

import io

from flask import (
    Flask,
    flash,
    redirect,
    render_template,
    request,
    send_file,
    url_for,
)
from PIL import Image

from ..crypto import CryptoError
from ..stego import (
    CapacityError,
    StegoError,
    decode,
    encode,
)

# 16 MB cap keeps a stray huge upload from exhausting memory.
MAX_CONTENT_LENGTH = 16 * 1024 * 1024


def create_app() -> Flask:
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = MAX_CONTENT_LENGTH
    # Flash messages need a secret key; this is not security-sensitive here.
    app.secret_key = "pixelveil-dev-secret-change-me"

    @app.get("/")
    def index():
        return render_template("index.html")

    @app.post("/encode")
    def encode_route():
        image_file = request.files.get("image")
        message = request.form.get("message", "")
        password = request.form.get("password") or None

        if not image_file or image_file.filename == "":
            flash("Please choose a carrier PNG image.", "error")
            return redirect(url_for("index"))
        if not message:
            flash("Please enter a secret message to hide.", "error")
            return redirect(url_for("index"))

        try:
            carrier = Image.open(image_file.stream)
            buffer = io.BytesIO()
            encode(
                carrier,
                buffer,
                message.encode("utf-8"),
                is_file=False,
                password=password,
            )
        except CapacityError as exc:
            flash(str(exc), "error")
            return redirect(url_for("index"))
        except (StegoError, CryptoError, OSError) as exc:
            flash(f"Could not encode image: {exc}", "error")
            return redirect(url_for("index"))

        buffer.seek(0)
        return send_file(
            buffer,
            mimetype="image/png",
            as_attachment=True,
            download_name="pixelveil-encoded.png",
        )

    @app.post("/decode")
    def decode_route():
        image_file = request.files.get("image")
        password = request.form.get("password") or None

        if not image_file or image_file.filename == "":
            flash("Please choose an encoded PNG image.", "error")
            return redirect(url_for("index"))

        try:
            payload = decode(Image.open(image_file.stream), password=password)
        except (StegoError, CryptoError, OSError) as exc:
            flash(f"Could not decode image: {exc}", "error")
            return redirect(url_for("index"))

        if payload.is_file:
            return send_file(
                io.BytesIO(payload.data),
                mimetype="application/octet-stream",
                as_attachment=True,
                download_name=payload.filename or "payload.bin",
            )

        message = payload.data.decode("utf-8", errors="replace")
        return render_template(
            "index.html",
            revealed_message=message,
            was_encrypted=payload.was_encrypted,
        )

    return app


# Allow `python -m pixelveil.web`
app = create_app()

if __name__ == "__main__":  # pragma: no cover
    app.run(debug=True)
