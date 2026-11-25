"""Shared Pytest fixtures for TraceVault tests."""

import tempfile
import shutil
import pytest

from app import create_app
from app.extensions import db


@pytest.fixture()
def app():
    """Create and configure a fresh isolated TraceVault app per test."""
    upload_dir = tempfile.mkdtemp(prefix="tracevault_test_uploads_")
    application = create_app("testing")
    application.config["UPLOAD_FOLDER"] = upload_dir

    with application.app_context():
        db.create_all()
        yield application
        db.session.remove()
        db.drop_all()

    shutil.rmtree(upload_dir, ignore_errors=True)


@pytest.fixture()
def client(app):
    """Flask test client for sending HTTP requests."""
    return app.test_client()
