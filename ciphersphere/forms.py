"""Server-side form validation."""

from __future__ import annotations

from flask import current_app
from flask_wtf import FlaskForm
from flask_wtf.file import FileField
from wtforms import PasswordField, RadioField, TextAreaField
from wtforms.validators import Length, Optional, ValidationError

KEY_MAX = 10_000
KEY_MIN = 12


class LoginForm(FlaskForm):
    code = PasswordField("Access code", validators=[Optional(), Length(max=200)])


class PayloadForm(FlaskForm):
    """Exactly one of text or file, within the demo's size limits."""

    text = TextAreaField("Text", validators=[Optional()])
    file = FileField("File", validators=[Optional()])
    text_limit_factor = 1
    empty_message = "Write something or choose a file first."

    @property
    def upload(self):  # type: ignore[no-untyped-def]
        return self.file.data if self.file.data and self.file.data.filename else None

    def validate(self, extra_validators=None) -> bool:  # type: ignore[no-untyped-def]
        valid = super().validate(extra_validators)
        text = self.text.data or ""
        problem = None
        if self.upload and text.strip():
            problem = "Send text or a file, not both at once."
        elif not self.upload and not text.strip():
            problem = self.empty_message
        elif len(text) > current_app.config["DEMO_MAX_TEXT_CHARS"] * self.text_limit_factor:
            problem = f"The demo takes up to {current_app.config['DEMO_MAX_TEXT_CHARS']:,} characters of text."
        if problem:
            self.text.errors = [*self.text.errors, problem]
        return valid and not problem

    def read_upload(self, limit: int) -> bytes:
        data = self.upload.stream.read(limit + 1)
        if not data:
            raise ValueError("That file is empty.")
        if len(data) > limit:
            raise ValueError(f"The demo takes files up to {current_app.config['DEMO_MAX_FILE_BYTES'] // 1048576} MB.")
        return data


class EncryptForm(PayloadForm):
    algorithm = RadioField("Lock type", choices=[(x, x) for x in ("AES", "Fernet", "RSA")], default="AES")
    key = TextAreaField("Your own key", validators=[Optional(), Length(max=KEY_MAX)])

    def validate_key(self, field) -> None:  # type: ignore[no-untyped-def]
        if len(field.data.strip()) < KEY_MIN:
            raise ValidationError(f"Use at least {KEY_MIN} characters, or leave it blank and we’ll make a strong one.")


class DecryptForm(PayloadForm):
    # Locked text is longer than the original, because it is written in base64.
    text_limit_factor = 6
    empty_message = "Paste the locked text or choose a locked file first."
    key = TextAreaField("Key", validators=[Length(max=KEY_MAX)])

    def validate_key(self, field) -> None:  # type: ignore[no-untyped-def]
        if not (field.data or "").strip():
            raise ValidationError("Paste the key that was made when this was locked.")
