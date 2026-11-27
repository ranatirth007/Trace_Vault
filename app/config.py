"""Application configuration classes for TraceVault.

Separates development, testing, and production settings so secrets and
debug modes are never hardcoded or leaked in production.
"""

import os
from datetime import timedelta


BASE_DIR = os.path.abspath(os.path.dirname(os.path.dirname(__file__)))


class Config:
    """Shared base configuration across all environments."""

    SECRET_KEY = os.environ.get("SECRET_KEY") or "dev-only-fallback-key-change-in-prod"
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    SQLALCHEMY_ENGINE_OPTIONS = {"connect_args": {"timeout": 15}}

    # Session & Cookie Security
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = False  # Overridden to True in ProductionConfig
    PERMANENT_SESSION_LIFETIME = timedelta(minutes=30)

    # Evidence File Upload Security (stored outside app/static/)
    UPLOAD_FOLDER = os.environ.get(
        "EVIDENCE_UPLOAD_DIR",
        os.path.join(BASE_DIR, "instance", "uploads"),
    )
    MAX_CONTENT_LENGTH = 10 * 1024 * 1024  # 10 MB max upload size
    ALLOWED_EVIDENCE_EXTENSIONS = {
        "txt", "log", "csv", "json", "xml", "pdf", "png", "jpg", "jpeg", "pcap", "zip"
    }

    # Application-level defaults
    MAX_FAILED_LOGIN_ATTEMPTS = 5
    LOCKOUT_MINUTES = 15


class DevelopmentConfig(Config):
    """Local development configuration using file-based SQLite."""

    DEBUG = True
    SQLALCHEMY_DATABASE_URI = os.environ.get(
        "DATABASE_URL",
        f"sqlite:///{os.path.join(BASE_DIR, 'instance', 'tracevault.db')}",
    )


class TestingConfig(Config):
    """Isolated testing configuration using in-memory SQLite."""

    TESTING = True
    DEBUG = False
    SQLALCHEMY_DATABASE_URI = "sqlite:///:memory:"
    WTF_CSRF_ENABLED = True  # Keep CSRF testable; tests can disable or fetch tokens explicitly
    SESSION_COOKIE_SECURE = False


class ProductionConfig(Config):
    """Hardened production configuration."""

    DEBUG = False
    TESTING = False
    SESSION_COOKIE_SECURE = True

    def __init__(self):
        if not os.environ.get("SECRET_KEY"):
            raise RuntimeError("SECRET_KEY environment variable must be set in production.")

    SQLALCHEMY_DATABASE_URI = os.environ.get(
        "DATABASE_URL",
        f"sqlite:///{os.path.join(BASE_DIR, 'instance', 'tracevault.db')}",
    )


config_by_name = {
    "development": DevelopmentConfig,
    "testing": TestingConfig,
    "production": ProductionConfig,
}
