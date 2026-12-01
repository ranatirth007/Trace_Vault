"""Tests for Milestones 11-13: Audit logs, XSS escaping, unauthenticated access, and dashboards."""

from app.extensions import db
from app.models import User
from tests.conftest import extract_csrf_token


STRONG_PASSWORD = "VaultUser!2026"


def _create_user(name: str, email: str, role: str) -> User:
    user = User(name=name, email=email, role=role, is_active=True)
    user.set_password(STRONG_PASSWORD)
    db.session.add(user)
    db.session.commit()
    return user


def _login(client, email: str) -> None:
    page = client.get("/auth/login")
    token = extract_csrf_token(page.data)
    resp = client.post(
        "/auth/login",
        data={"csrf_token": token, "email": email, "password": STRONG_PASSWORD},
        follow_redirects=False,
    )
    assert resp.status_code == 302


def test_unauthenticated_access_blocked_everywhere(client):
    """All protected endpoints redirect unauthenticated users to /auth/login."""
    protected_paths = [
        "/dashboard",
        "/investigations/",
        "/investigations/create",
        "/evidence/",
        "/evidence/create",
        "/evidence/custody",
        "/admin/users",
        "/admin/audit-logs",
        "/admin/settings",
    ]
    for path in protected_paths:
        resp = client.get(path, follow_redirects=False)
        assert resp.status_code == 302, f"Expected 302 for {path}, got {resp.status_code}"
        assert "/auth/login" in resp.headers["Location"]


def test_xss_payload_escaped_in_templates(app):
    """Script tags entered in investigation titles are HTML-escaped on output."""
    with app.app_context():
        _create_user("Alice", "alice@example.com", "investigator")

    c = app.test_client()
    _login(c, "alice@example.com")

    xss_payload = "<script>alert('xss')</script>"
    create_page = c.get("/investigations/create")
    resp = c.post(
        "/investigations/create",
        data={
            "csrf_token": extract_csrf_token(create_page.data),
            "title": xss_payload,
            "description": "Testing XSS escaping.",
            "severity": "medium",
            "status": "open",
            "assigned_reviewer_id": "0",
        },
        follow_redirects=True,
    )
    assert resp.status_code == 200
    assert b"<script>alert('xss')</script>" not in resp.data
    assert b"&lt;script&gt;alert(&#39;xss&#39;)&lt;/script&gt;" in resp.data


def test_audit_logs_admin_only_and_cache_control_header(app):
    """Only administrators can view /admin/audit-logs; authenticated pages set Cache-Control: no-store."""
    with app.app_context():
        _create_user("Admin", "admin@example.com", "administrator")
        _create_user("Inv", "inv@example.com", "investigator")
        _create_user("Rev", "rev@example.com", "reviewer")

    for email in ("inv@example.com", "rev@example.com"):
        c = app.test_client()
        _login(c, email)
        assert c.get("/admin/audit-logs").status_code == 403
        dash = c.get("/dashboard")
        assert dash.status_code == 200
        assert "no-store" in dash.headers.get("Cache-Control", "")

    admin_c = app.test_client()
    _login(admin_c, "admin@example.com")
    dash = admin_c.get("/dashboard")
    assert dash.status_code == 200
    assert b"Total Users" in dash.data

    logs_resp = admin_c.get("/admin/audit-logs?action=login_success")
    assert logs_resp.status_code == 200
    assert b"login_success" in logs_resp.data


def test_admin_audit_log_csv_export_and_rbac(app):
    """Only administrators can export audit logs as CSV; non-admins get 403."""
    with app.app_context():
        _create_user("Admin", "admin@example.com", "administrator")
        _create_user("Inv", "inv@example.com", "investigator")

    inv_c = app.test_client()
    _login(inv_c, "inv@example.com")
    assert inv_c.get("/admin/audit-logs/export.csv").status_code == 403

    admin_c = app.test_client()
    _login(admin_c, "admin@example.com")
    csv_resp = admin_c.get("/admin/audit-logs/export.csv?action=login_success")
    assert csv_resp.status_code == 200
    assert "text/csv" in csv_resp.content_type
    assert b"login_success" in csv_resp.data


def test_csv_export_neutralises_formula_injection(app):
    """Spreadsheet formula payloads in exported CSV cells are prefixed with a single quote."""
    with app.app_context():
        _create_user("Admin", "admin@example.com", "administrator")
        from app.models import AuditLog

        db.session.add(
            AuditLog(
                actor_email="=CMD|' /C calc'!A0",
                action="test_formula",
                details="+1+1",
            )
        )
        db.session.commit()

    admin_c = app.test_client()
    _login(admin_c, "admin@example.com")
    csv_resp = admin_c.get("/admin/audit-logs/export.csv?action=test_formula")
    assert csv_resp.status_code == 200
    assert b"'=CMD|" in csv_resp.data
    assert b"'+1+1" in csv_resp.data


def test_custody_append_only_no_edit_or_delete_routes(app):
    """Hypothetical custody edit/delete endpoints are rejected with 404 or 405."""
    with app.app_context():
        _create_user("Inv", "inv@example.com", "investigator")

    c = app.test_client()
    _login(c, "inv@example.com")
    for method in ("get", "post", "put", "patch", "delete"):
        resp = getattr(c, method)("/evidence/custody/1/delete")
        assert resp.status_code in (400, 404, 405)


def test_deactivated_user_blocked_immediately(app):
    """Deactivating a user immediately blocks their access on protected routes."""
    with app.app_context():
        user = _create_user("Temp", "temp@example.com", "investigator")
        user_id = user.id

    c = app.test_client()
    _login(c, "temp@example.com")
    assert c.get("/dashboard").status_code == 200

    with app.app_context():
        u = db.session.get(User, user_id)
        u.is_active = False
        db.session.commit()

    blocked = c.get("/dashboard", follow_redirects=False)
    assert blocked.status_code == 302
    assert "/auth/login" in blocked.headers["Location"]
