"""Tests for Milestone 6: RBAC, Admin user management, and access-denied logging."""

from app.extensions import db
from app.models import AuditLog, User
from tests.conftest import extract_csrf_token


STRONG_PASSWORD = "VaultUser!2026"


def _create_user(name: str, email: str, role: str) -> User:
    user = User(name=name, email=email, role=role, is_active=True)
    user.set_password(STRONG_PASSWORD)
    db.session.add(user)
    db.session.commit()
    return user


def _login(client, email: str, password: str = STRONG_PASSWORD) -> None:
    page = client.get("/auth/login")
    token = extract_csrf_token(page.data)
    resp = client.post(
        "/auth/login",
        data={"csrf_token": token, "email": email, "password": password},
        follow_redirects=False,
    )
    assert resp.status_code == 302, resp.data.decode("utf-8", errors="ignore")


def test_non_admin_blocked_from_admin_routes_and_logged(app):
    """Investigator and Reviewer receive 403 on admin routes, and access_denied is audited."""
    with app.app_context():
        _create_user("Inv", "inv@example.com", "investigator")
        _create_user("Rev", "rev@example.com", "reviewer")

    for email in ("inv@example.com", "rev@example.com"):
        user_client = app.test_client()
        _login(user_client, email)
        for path in ("/admin/users", "/admin/users/create", "/admin/settings"):
            resp = user_client.get(path)
            assert resp.status_code == 403

    with app.app_context():
        denied_count = AuditLog.query.filter_by(action="access_denied").count()
        assert denied_count == 6


def test_admin_can_create_edit_role_and_toggle_user(app, client):
    """Admin can create users, change roles, and deactivate accounts."""
    with app.app_context():
        admin = _create_user("Admin", "admin@example.com", "administrator")
        admin_id = admin.id

    _login(client, "admin@example.com")

    # Create a reviewer
    create_page = client.get("/admin/users/create")
    assert create_page.status_code == 200
    token = extract_csrf_token(create_page.data)
    resp_create = client.post(
        "/admin/users/create",
        data={
            "csrf_token": token,
            "name": "Rita Reviewer",
            "email": "rita@example.com",
            "role": "reviewer",
            "password": STRONG_PASSWORD,
        },
        follow_redirects=False,
    )
    assert resp_create.status_code == 302

    with app.app_context():
        rita = User.query.filter_by(email="rita@example.com").first()
        assert rita is not None
        assert rita.role == "reviewer"
        rita_id = rita.id

    # Change role to investigator
    edit_page = client.get(f"/admin/users/{rita_id}/edit")
    token = extract_csrf_token(edit_page.data)
    resp_edit = client.post(
        f"/admin/users/{rita_id}/edit",
        data={
            "csrf_token": token,
            "name": "Rita Reviewer",
            "email": "rita@example.com",
            "role": "investigator",
        },
        follow_redirects=False,
    )
    assert resp_edit.status_code == 302

    with app.app_context():
        rita = db.session.get(User, rita_id)
        assert rita.role == "investigator"
        assert AuditLog.query.filter_by(action="user_role_changed", target_id=rita_id).first() is not None

    # Deactivate Rita
    users_page = client.get("/admin/users")
    token = extract_csrf_token(users_page.data)
    resp_toggle = client.post(
        f"/admin/users/{rita_id}/toggle-active",
        data={"csrf_token": token},
        follow_redirects=False,
    )
    assert resp_toggle.status_code == 302

    with app.app_context():
        rita = db.session.get(User, rita_id)
        assert rita.is_active is False

    # Admin cannot deactivate or demote themselves
    resp_self_toggle = client.post(
        f"/admin/users/{admin_id}/toggle-active",
        data={"csrf_token": token},
        follow_redirects=True,
    )
    assert b"cannot deactivate your own account" in resp_self_toggle.data.lower()
