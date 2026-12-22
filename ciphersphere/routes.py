"""Pages. Nothing a visitor submits is written to a database, disk, or log."""

from __future__ import annotations

import base64
import json
from typing import Any

from flask import Flask, current_app, redirect, render_template, session, url_for
from flask_wtf.csrf import CSRFError
from werkzeug.exceptions import HTTPException, SecurityError
from werkzeug.utils import secure_filename

from .forms import DecryptForm, EncryptForm, LoginForm
from .security import (
    access_code_matches,
    crypto_slot,
    demo_required,
    demo_session,
    limit_login,
    start_demo_session,
)

ERROR_TITLES = {
    400: "That didn’t go through.",
    401: "Your session has ended.",
    403: "You can’t open this.",
    404: "This page doesn’t exist.",
    405: "That didn’t go through.",
    413: "That’s too big for the demo.",
    429: "Slow down a little.",
    503: "Not available right now.",
}
ERROR_BODIES = {
    400: "Something in the request wasn’t right. Go back and try again.",
    404: "The address may be wrong, or the page may have moved.",
    405: "Something in the request wasn’t right. Go back and try again.",
}


def _manager():  # type: ignore[no-untyped-def]
    return current_app.extensions["encryption_manager"]


def _file_payload(data: bytes, filename: str, algorithm: str) -> bytes:
    """Prefix a file with its name and size, inside the authenticated payload."""
    metadata = json.dumps(
        {"original_filename": filename, "file_size": len(data), "algorithm": algorithm},
        separators=(",", ":"),
    ).encode()
    return b"CSMD" + bytes([1]) + len(metadata).to_bytes(4, "big") + metadata + data


def _error_page(code: int, message: str | None = None):  # type: ignore[no-untyped-def]
    body = message or ERROR_BODIES.get(code) or "Something went wrong on our side. Try again in a moment."
    return render_template("error.html", code=code, title=ERROR_TITLES.get(code, "Something broke."), message=body), code


def register_routes(app: Flask) -> None:
    @app.context_processor
    def shared() -> dict[str, Any]:
        return {"demo": demo_session()}

    @app.errorhandler(HTTPException)
    def http_error(error: HTTPException):  # type: ignore[no-untyped-def]
        if isinstance(error, SecurityError):  # untrusted host: no page, no links built from it
            return "Bad request", 400, {"Content-Type": "text/plain"}
        code = error.code or 500
        if code < 400:
            return error
        # Show our own wording, and hide the framework's defaults.
        custom = error.description if error.description != type(error).description else None
        if code == 413:
            custom = f"The demo takes files up to {app.config['DEMO_MAX_FILE_BYTES'] // 1048576} MB."
        page, status = _error_page(code, custom if code != 400 else None)
        headers = {"Retry-After": str(error.retry_after)} if getattr(error, "retry_after", None) else {}
        return page, status, headers

    @app.errorhandler(CSRFError)
    def csrf_error(_error: CSRFError):  # type: ignore[no-untyped-def]
        return _error_page(400, "This page was open too long. Reload it and try again.")

    @app.errorhandler(Exception)
    def crash(error: Exception):  # type: ignore[no-untyped-def]
        # The type only: a message or traceback could carry someone's text or key.
        app.logger.error("Unhandled %s", type(error).__name__)
        if app.debug or app.testing:
            raise error
        return _error_page(500)

    @app.get("/healthz", endpoint="healthz")
    def healthz():  # type: ignore[no-untyped-def]
        return "ok", {"Content-Type": "text/plain"}

    @app.get("/", endpoint="index")
    def index():  # type: ignore[no-untyped-def]
        return render_template("index.html")

    @app.route("/login", methods=["GET", "POST"], endpoint="login")
    def login():  # type: ignore[no-untyped-def]
        if not app.config["DEMO_ENABLED"]:
            return _error_page(503, "The demo is closed right now. Please come back later.")
        if demo_session():
            return redirect(url_for("encrypt"))
        form = LoginForm()
        if form.is_submitted():
            limit_login()
            if form.validate() and access_code_matches(form.code.data):
                start_demo_session()
                return redirect(url_for("encrypt"))
            form.code.errors = ["That code isn’t right."]
            return render_template("login.html", form=form), 422
        return render_template("login.html", form=form)

    @app.post("/logout", endpoint="logout")
    def logout():  # type: ignore[no-untyped-def]
        session.clear()
        return redirect(url_for("index"))

    @app.route("/encrypt", methods=["GET", "POST"], endpoint="encrypt")
    @demo_required
    def encrypt():  # type: ignore[no-untyped-def]
        form = EncryptForm()
        if not form.is_submitted():
            return render_template("encrypt.html", form=form)
        if form.validate():
            try:
                algorithm, key = form.algorithm.data, (form.key.data or "").strip() or None
                name = None
                if form.upload:
                    name = secure_filename(form.upload.filename)[-120:] or "file.bin"
                    raw = form.read_upload(app.config["DEMO_MAX_FILE_BYTES"])
                    payload = _file_payload(raw, name, algorithm)
                else:
                    payload = form.text.data.encode()
                with crypto_slot():
                    result = _manager()._operate("encrypt", payload, key, algorithm)
                return render_template(
                    "encrypt_result.html",
                    data=base64.b64encode(result["data"]).decode(),
                    size=len(result["data"]),
                    key=result["key"],
                    algorithm=algorithm,
                    name=name,
                )
            except ValueError as error:
                form.text.errors = [*form.text.errors, str(error)]
        return render_template("encrypt.html", form=form), 422

    @app.route("/decrypt", methods=["GET", "POST"], endpoint="decrypt")
    @demo_required
    def decrypt():  # type: ignore[no-untyped-def]
        form = DecryptForm()
        if not form.is_submitted():
            return render_template("decrypt.html", form=form)
        if form.validate():
            try:
                source = (
                    form.read_upload(app.config["MAX_CONTENT_LENGTH"])
                    if form.upload
                    else "".join(form.text.data.split())
                )
                envelope, algorithm = _manager().inspect_envelope(source)
            except ValueError as error:
                form.text.errors = [str(error)]
                return render_template("decrypt.html", form=form), 422
            try:
                with crypto_slot():
                    result = _manager().decrypt_data_with_metadata(envelope, form.key.data.strip(), algorithm)
            except ValueError:
                # One message for a wrong key and for altered data: neither is revealed.
                form.key.errors = ["Wrong key, or the locked data was changed. Nothing was released. Check that you copied the whole key."]
                return render_template("decrypt.html", form=form), 422
            text = None
            if not result["has_metadata"]:
                try:
                    text = result["data"].decode("utf-8")
                except UnicodeDecodeError:
                    pass
            name = None
            if text is None:
                name = secure_filename(str((result["metadata"] or {}).get("original_filename", "")))[-120:] or "unlocked.bin"
            return render_template(
                "decrypt_result.html",
                text=text,
                name=name,
                size=len(result["data"]),
                data=base64.b64encode(result["data"]).decode() if text is None else None,
                algorithm=algorithm,
            )
        return render_template("decrypt.html", form=form), 422

    @app.get("/vault", endpoint="vault")
    @demo_required
    def vault():  # type: ignore[no-untyped-def]
        return render_template("vault.html")

    @app.get("/dashboard", endpoint="dashboard")
    def dashboard():  # type: ignore[no-untyped-def]
        return redirect(url_for("encrypt"))
