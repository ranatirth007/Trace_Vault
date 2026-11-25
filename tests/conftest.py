"""Shared Pytest fixtures and helpers for TraceVault tests."""

import re
import shutil
import tempfile
import pytest

from app import create_app
from app.extensions import db


def extract_csrf_token(html_bytes: bytes) -> str:
    """Extract the Flask-WTF CSRF token value from a rendered HTML form."""
    html = html_bytes.decode("utf-8", errors="ignore")
    match = re.search(
        r'name=["\']csrf_token["\'][^>]*value=["\']([^"\']+)["\']',
        html,
    )
    if not match:
        match = re.search(
            r'value=["\']([^"\']+)["\'][^>]*name=["\']csrf_token["\']',
            html,
        )
    if not match:
        raise AssertionError("CSRF token not found in HTML response")
    return match.group(1)


@pytest.fixture()
def app():
    """Create and configure a fresh isolated TraceVault app per test."""
    upload_dir = tempfile.mkdtemp(prefix="tracevault_test_uploads_")
    application = create_app("testing")
    application.config["UPLOAD_FOLDER"] = upload_dir

    with application.app_context():
        db.create_all()

    yield application

    with application.app_context():
        db.session.remove()
        db.drop_all()

    shutil.rmtree(upload_dir, ignore_errors=True)


@pytest.fixture()
def client(app):
    """Flask test client for sending HTTP requests."""
    return app.test_client()
