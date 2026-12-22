"""Environment-backed application settings."""

from __future__ import annotations

import os
import secrets
from datetime import timedelta
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parent.parent
PLACEHOLDER_SECRET = "replace-with-a-long-random-value"


def _bool(name: str, default: bool) -> bool:
    value = os.getenv(name, "").strip().lower()
    return value in {"1", "true", "yes", "on"} if value else default


def _int(name: str, default: int) -> int:
    return int(os.getenv(name, "").strip() or default)


def _is_production() -> bool:
    environment = os.getenv("CIPHERSPHERE_ENV", os.getenv("FLASK_ENV", "development"))
    return environment.strip().lower() == "production" or bool(os.getenv("VERCEL"))


def _trusted_hosts() -> list[str] | None:
    hosts = [item.strip() for item in os.getenv("TRUSTED_HOSTS", "").split(",") if item.strip()]
    if os.getenv("VERCEL"):
        for name in ("VERCEL_PROJECT_PRODUCTION_URL", "VERCEL_URL", "VERCEL_BRANCH_URL"):
            host = os.getenv(name, "").strip().removeprefix("https://").split("/", 1)[0]
            if host and host not in hosts:
                hosts.append(host)
    return hosts or None


def _secret_key() -> str:
    configured = os.getenv("SECRET_KEY", "").strip()
    if configured and configured != PLACEHOLDER_SECRET:
        return configured
    if _is_production():
        return ""  # validate_runtime_security reports the actionable error
    path = PROJECT_ROOT / "instance" / ".secret_key"
    path.parent.mkdir(parents=True, exist_ok=True)
    if not path.exists():
        path.write_text(secrets.token_urlsafe(64), encoding="utf-8")
        path.chmod(0o600)
    return path.read_text(encoding="utf-8").strip()


class Config:
    PRODUCTION = _is_production()
    SECRET_KEY = _secret_key()
    TRUSTED_HOSTS = _trusted_hosts()
    # Vercel overwrites X-Forwarded-For at its edge, so it is safe to read there.
    # Elsewhere, enable this only behind a proxy that does the same.
    TRUST_PROXY_HEADERS = _bool("TRUST_PROXY_HEADERS", bool(os.getenv("VERCEL")))

    # The demo
    DEMO_ENABLED = _bool("DEMO_ENABLED", True)  # off switch: closes sign-in and every tool
    DEMO_ACCESS_CODE = os.getenv("DEMO_ACCESS_CODE", "").strip()  # optional shared code
    DEMO_SESSION_MINUTES = _int("DEMO_SESSION_MINUTES", 30)
    DEMO_MAX_FILE_BYTES = _int("DEMO_MAX_FILE_BYTES", 2 * 1024 * 1024)
    DEMO_MAX_TEXT_CHARS = _int("DEMO_MAX_TEXT_CHARS", 20_000)

    # Limits: (requests, window in seconds). Counted in memory, per server process.
    LIMIT_LOGIN_PER_ADDRESS = (10, 600)
    LIMIT_CRYPTO_PER_SESSION = (20, 300)
    LIMIT_CRYPTO_PER_ADDRESS = (60, 900)
    LIMIT_CRYPTO_TOTAL = (_int("DEMO_MAX_OPERATIONS_PER_HOUR", 1500), 3600)
    CRYPTO_CONCURRENCY = 4
    CRYPTO_QUEUE_SECONDS = 6

    # Vercel accepts 4.5 MB bodies; stay under it in both directions.
    MAX_CONTENT_LENGTH = 4 * 1024 * 1024
    MAX_FORM_MEMORY_SIZE = 400_000
    MAX_FORM_PARTS = 12

    SESSION_COOKIE_NAME = "__Host-ciphersphere" if PRODUCTION else "ciphersphere"
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = PRODUCTION
    SESSION_COOKIE_PATH = "/"
    SESSION_REFRESH_EACH_REQUEST = False
    PERMANENT_SESSION_LIFETIME = timedelta(minutes=DEMO_SESSION_MINUTES)
    PREFERRED_URL_SCHEME = "https" if PRODUCTION else "http"
    WTF_CSRF_TIME_LIMIT = 3600
    WTF_CSRF_SSL_STRICT = PRODUCTION
