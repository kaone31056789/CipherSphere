"""The perimeter: demo sessions, abuse limits, request checks, and browser headers."""

from __future__ import annotations

import hmac
import secrets
from collections import OrderedDict, deque
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from functools import wraps
from ipaddress import IPv6Address, ip_address
from math import ceil
from threading import BoundedSemaphore, Lock
from time import monotonic, time
from typing import Any

from flask import Flask, Response, abort, current_app, redirect, request, session, url_for
from werkzeug.exceptions import ServiceUnavailable, TooManyRequests


# --- Who is asking -----------------------------------------------------------

def client_address() -> str:
    """The visitor's address, grouped by /64 for IPv6 so one network is one visitor."""
    candidate = request.remote_addr or ""
    header = current_app.config["CLIENT_IP_HEADER"]
    if header:
        candidate = request.headers.get(header, "").split(",", 1)[0].strip() or candidate
    try:
        address = ip_address(candidate)
    except ValueError:
        return "unknown"
    if isinstance(address, IPv6Address):
        if address.ipv4_mapped:
            return str(address.ipv4_mapped)
        return f"{address.exploded[:19]}::/64"
    return str(address)


def start_demo_session() -> None:
    """Begin a fresh signed session. It holds a random id and an end time, nothing else."""
    session.clear()
    session.permanent = True
    session["demo"] = {
        "id": secrets.token_urlsafe(16),
        "until": int(time()) + current_app.config["DEMO_SESSION_MINUTES"] * 60,
    }


def demo_session() -> dict[str, Any] | None:
    """The current demo session, checked against the server's own clock."""
    demo = session.get("demo")
    if not isinstance(demo, dict) or not current_app.config["DEMO_ENABLED"]:
        return None
    if not isinstance(demo.get("until"), int) or demo["until"] <= time():
        session.clear()
        return None
    return demo


def access_code_matches(supplied: str | None) -> bool:
    expected = current_app.config["DEMO_ACCESS_CODE"]
    return not expected or hmac.compare_digest((supplied or "").strip().encode(), expected.encode())


def demo_required(view: Callable[..., Any]) -> Callable[..., Any]:
    @wraps(view)
    def wrapped(*args: Any, **kwargs: Any) -> Any:
        if not current_app.config["DEMO_ENABLED"]:
            raise ServiceUnavailable("The demo is closed right now. Please come back later.")
        if demo_session() is None:
            if request.method != "GET":
                abort(401, "Your demo session has ended. Start a new one to continue.")
            return redirect(url_for("login"))
        return view(*args, **kwargs)

    return wrapped


# --- How often ---------------------------------------------------------------

class RateLimiter:
    """A bounded sliding-window counter held in this process's memory.

    The container runs one process, so these limits cover the whole site. If you
    run more, move the counters to something shared.
    """

    MAX_KEYS = 10_000

    def __init__(self) -> None:
        self._entries: OrderedDict[tuple[str, str], deque[float]] = OrderedDict()
        self._lock = Lock()

    def check(self, *rules: tuple[str, str, tuple[int, int]]) -> int:
        """Count one request against every (scope, actor, (limit, window)) rule.

        Returns 0 when allowed, or the seconds to wait. A refused request is not
        counted, so waiting always works.
        """
        now = monotonic()
        with self._lock:
            wait = 0
            for scope, actor, (limit, window) in rules:
                seen = self._entries.get((scope, actor))
                while seen and seen[0] <= now - window:
                    seen.popleft()
                if seen and len(seen) >= limit:
                    wait = max(wait, ceil(window - (now - seen[0])), 1)
            if wait:
                return wait
            for scope, actor, _ in rules:
                self._entries.setdefault((scope, actor), deque()).append(now)
                self._entries.move_to_end((scope, actor))
            while len(self._entries) > self.MAX_KEYS:
                self._entries.popitem(last=False)
        return 0


def _enforce(*rules: tuple[str, str, tuple[int, int]]) -> None:
    wait = current_app.extensions["rate_limiter"].check(*rules)
    if wait:
        current_app.logger.warning("Rate limit reached: %s", rules[0][0])
        minutes = ceil(wait / 60)
        raise TooManyRequests(
            f"That’s a lot of requests. Try again in {minutes} minute{'s' if minutes > 1 else ''}.",
            retry_after=wait,
        )


def limit_login() -> None:
    _enforce(("login.address", client_address(), current_app.config["LIMIT_LOGIN_PER_ADDRESS"]))


@contextmanager
def crypto_slot() -> Iterator[None]:
    """Admit one encryption or decryption. Key stretching is deliberately slow, so
    this is the expensive thing an attacker would aim at."""
    config = current_app.config
    demo = demo_session() or {}
    _enforce(
        ("crypto.session", str(demo.get("id")), config["LIMIT_CRYPTO_PER_SESSION"]),
        ("crypto.address", client_address(), config["LIMIT_CRYPTO_PER_ADDRESS"]),
        ("crypto.total", "all", config["LIMIT_CRYPTO_TOTAL"]),
    )
    slots: BoundedSemaphore = current_app.extensions["crypto_slots"]
    if not slots.acquire(timeout=config["CRYPTO_QUEUE_SECONDS"]):
        raise ServiceUnavailable("The demo is busy. Try again in a few seconds.")
    try:
        yield
    finally:
        slots.release()


# --- What gets through -------------------------------------------------------

CONTENT_SECURITY_POLICY = "; ".join(
    (
        "default-src 'none'",
        "base-uri 'none'",
        "connect-src 'self'",
        "font-src 'self'",
        "form-action 'self'",
        "frame-ancestors 'none'",
        "img-src 'self' data:",
        "script-src 'self'",
        "style-src 'self'",
    )
)


def init_perimeter(app: Flask) -> None:
    app.extensions["crypto_slots"] = BoundedSemaphore(app.config["CRYPTO_CONCURRENCY"])
    policy = CONTENT_SECURITY_POLICY
    if app.config["PRODUCTION"]:
        policy += "; upgrade-insecure-requests"

    @app.before_request
    def refuse_cross_site_writes() -> None:
        # Backs up the CSRF token: browsers state where a request came from.
        if request.method not in {"GET", "HEAD", "OPTIONS"}:
            if request.headers.get("Sec-Fetch-Site", "same-origin") not in {"same-origin", "none"}:
                abort(403, "That request came from another site, so it was blocked.")

    @app.after_request
    def apply_headers(response: Response) -> Response:
        headers = response.headers
        headers["Content-Security-Policy"] = policy
        headers["Cross-Origin-Opener-Policy"] = "same-origin"
        headers["Cross-Origin-Resource-Policy"] = "same-origin"
        headers["Permissions-Policy"] = "camera=(), geolocation=(), microphone=(), payment=(), usb=()"
        headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        headers["X-Content-Type-Options"] = "nosniff"
        headers["X-Frame-Options"] = "DENY"
        if app.config["PRODUCTION"]:
            headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        if request.endpoint != "static":
            headers["Cache-Control"] = "private, no-store"
            if request.endpoint != "index":
                headers["X-Robots-Tag"] = "noindex"
        return response


def validate_runtime_security(app: Flask) -> None:
    """Refuse to start with an insecure production configuration."""
    if not app.config["PRODUCTION"]:
        return
    if len(str(app.config["SECRET_KEY"] or "")) < 32:
        raise RuntimeError("Production requires a stable SECRET_KEY of at least 32 characters.")
    if app.debug or app.config.get("TESTING"):
        raise RuntimeError("Debug and testing modes must be disabled in production.")
    if not app.config["SESSION_COOKIE_SECURE"]:
        raise RuntimeError("Production session cookies must be Secure.")
    if not app.config["TRUSTED_HOSTS"]:
        raise RuntimeError("Production requires TRUSTED_HOSTS, the hostnames this site answers to.")
