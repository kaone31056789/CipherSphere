"""CipherSphere Flask application factory."""

from __future__ import annotations

from typing import Any

from dotenv import load_dotenv
from flask import Flask
from flask_wtf.csrf import CSRFProtect

load_dotenv()

from .encryption import EncryptionManager
from .routes import register_routes
from .security import RateLimiter, init_perimeter, validate_runtime_security
from .settings import Config

csrf = CSRFProtect()


def create_app(config: dict[str, Any] | None = None) -> Flask:
    app = Flask(__name__, instance_relative_config=False)
    app.config.from_object(Config)
    app.config.update(config or {})
    validate_runtime_security(app)
    init_perimeter(app)
    csrf.init_app(app)
    app.extensions["encryption_manager"] = EncryptionManager()
    app.extensions["rate_limiter"] = RateLimiter()
    register_routes(app)
    return app
