"""Application configuration for the Cybersecurity Toolkit."""

import os
import secrets


class Config:
    """Base configuration."""

    # Ephemeral secret key generated per process if not provided via environment.
    SECRET_KEY = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
    # Limit incoming request body size to 16 KB to prevent abuse.
    MAX_CONTENT_LENGTH = 16 * 1024
    JSON_SORT_KEYS = False
    WTF_CSRF_TIME_LIMIT = 3600
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = os.environ.get("FLASK_ENV") == "production"
    # Never run debug mode by default.
    DEBUG = os.environ.get("FLASK_DEBUG", "0") == "1"


class TestingConfig(Config):
    """Configuration used during automated testing."""

    TESTING = True
    DEBUG = False
    WTF_CSRF_ENABLED = True
