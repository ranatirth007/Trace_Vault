"""Tests for Milestone 4: Flask application structure, DB schema, and headers."""

from sqlalchemy import inspect, text

from app.extensions import db


def test_app_creates_all_six_tables(app):
    """Verify all six core tables exist in the isolated test database."""
    with app.app_context():
        inspector = inspect(db.engine)
        tables = set(inspector.get_table_names())
        expected = {
            "users",
            "investigations",
            "evidence",
            "chain_of_custody",
            "evidence_reviews",
            "audit_logs",
        }
        assert expected.issubset(tables)


def test_sqlite_foreign_keys_enabled(app):
    """Verify PRAGMA foreign_keys is ON for referential integrity."""
    with app.app_context():
        result = db.session.execute(text("PRAGMA foreign_keys")).scalar()
        assert result == 1


def test_index_route_and_security_headers(client):
    """Verify the landing page loads and sets baseline security headers."""
    response = client.get("/")
    assert response.status_code == 200
    assert b"TraceVault" in response.data
    assert response.headers.get("X-Content-Type-Options") == "nosniff"
    assert response.headers.get("X-Frame-Options") == "DENY"
    assert response.headers.get("Referrer-Policy") == "strict-origin-when-cross-origin"
    assert "default-src 'self'" in response.headers.get("Content-Security-Policy", "")


def test_generic_404_handler(client):
    """Verify unknown URLs return a clean 404 page without internal details."""
    response = client.get("/nonexistent-route-xyz")
    assert response.status_code == 404
    assert b"404" in response.data
    assert b"Traceback" not in response.data
