"""Tests for Milestone 5: Authentication, password hashing, CSRF, lockout, and sessions."""

from app.extensions import db
from app.models import AuditLog, User
from tests.conftest import extract_csrf_token


STRONG_PASSWORD = "VaultUser!2026"


def test_register_hashes_password_and_enforces_investigator_role(app, client):
    """Registration hashes password and ignores any injected privilege escalation role."""
    page = client.get("/auth/register")
    csrf_token = extract_csrf_token(page.data)

    response = client.post(
        "/auth/register",
        data={
            "csrf_token": csrf_token,
            "name": "Alice Investigator",
            "email": "Alice@Example.com",
            "password": STRONG_PASSWORD,
            "confirm_password": STRONG_PASSWORD,
            "role": "administrator",  # Attempted privilege escalation
        },
        follow_redirects=False,
    )
    assert response.status_code == 302
    assert "/auth/login" in response.headers["Location"]

    with app.app_context():
        user = User.query.filter_by(email="alice@example.com").first()
        assert user is not None
        assert user.role == "investigator"
        assert user.password_hash != STRONG_PASSWORD
        assert user.check_password(STRONG_PASSWORD)
        audit = AuditLog.query.filter_by(action="user_registered", target_id=user.id).first()
        assert audit is not None


def test_login_generic_error_and_cookie_flags(app, client):
    """Invalid email and wrong password return identical generic errors; valid login sets secure cookie flags."""
    with app.app_context():
        user = User(name="Bob", email="bob@example.com", role="investigator", is_active=True)
        user.set_password(STRONG_PASSWORD)
        db.session.add(user)
        db.session.commit()

    # Non-existent email
    page = client.get("/auth/login")
    token = extract_csrf_token(page.data)
    resp_unknown = client.post(
        "/auth/login",
        data={"csrf_token": token, "email": "nobody@example.com", "password": "wrong"},
    )
    assert resp_unknown.status_code == 401
    assert b"Invalid email or password." in resp_unknown.data

    # Valid email, wrong password -> identical message
    token = extract_csrf_token(resp_unknown.data)
    resp_wrong_pw = client.post(
        "/auth/login",
        data={"csrf_token": token, "email": "bob@example.com", "password": "wrong"},
    )
    assert resp_wrong_pw.status_code == 401
    assert b"Invalid email or password." in resp_wrong_pw.data

    # Valid login
    token = extract_csrf_token(resp_wrong_pw.data)
    resp_ok = client.post(
        "/auth/login",
        data={"csrf_token": token, "email": "bob@example.com", "password": STRONG_PASSWORD},
        follow_redirects=False,
    )
    assert resp_ok.status_code == 302
    assert "/dashboard" in resp_ok.headers["Location"]

    cookies = resp_ok.headers.getlist("Set-Cookie")
    session_cookie = next((c for c in cookies if c.startswith("session=")), "")
    assert "HttpOnly" in session_cookie
    assert "SameSite=Lax" in session_cookie


def test_deactivated_user_cannot_login(app, client):
    """Deactivated accounts are blocked even with valid credentials."""
    with app.app_context():
        user = User(name="Disabled", email="disabled@example.com", role="investigator", is_active=False)
        user.set_password(STRONG_PASSWORD)
        db.session.add(user)
        db.session.commit()

    page = client.get("/auth/login")
    token = extract_csrf_token(page.data)
    resp = client.post(
        "/auth/login",
        data={"csrf_token": token, "email": "disabled@example.com", "password": STRONG_PASSWORD},
    )
    assert resp.status_code == 403
    assert b"deactivated" in resp.data.lower()


def test_brute_force_lockout_after_five_failures(app, client):
    """Account locks temporarily after 5 consecutive failed login attempts."""
    with app.app_context():
        user = User(name="Target", email="target@example.com", role="investigator", is_active=True)
        user.set_password(STRONG_PASSWORD)
        db.session.add(user)
        db.session.commit()

    page = client.get("/auth/login")
    token = extract_csrf_token(page.data)
    for _ in range(5):
        resp = client.post(
            "/auth/login",
            data={"csrf_token": token, "email": "target@example.com", "password": "WrongPassword!1"},
        )
        token = extract_csrf_token(resp.data)

    # 6th attempt even with correct password should be locked (429)
    resp_locked = client.post(
        "/auth/login",
        data={"csrf_token": token, "email": "target@example.com", "password": STRONG_PASSWORD},
    )
    assert resp_locked.status_code == 429
    assert b"temporarily locked" in resp_locked.data.lower()


def test_csrf_required_and_logout_clears_session(app, client):
    """POST without CSRF is rejected (400), and POST logout clears access to /dashboard."""
    with app.app_context():
        user = User(name="Carol", email="carol@example.com", role="investigator", is_active=True)
        user.set_password(STRONG_PASSWORD)
        db.session.add(user)
        db.session.commit()

    # Missing CSRF token on login
    resp_no_csrf = client.post(
        "/auth/login",
        data={"email": "carol@example.com", "password": STRONG_PASSWORD},
    )
    assert resp_no_csrf.status_code == 400

    # Valid login
    page = client.get("/auth/login")
    token = extract_csrf_token(page.data)
    client.post(
        "/auth/login",
        data={"csrf_token": token, "email": "carol@example.com", "password": STRONG_PASSWORD},
    )
    dash = client.get("/dashboard")
    assert dash.status_code == 200
    logout_token = extract_csrf_token(dash.data)

    # Logout via POST
    resp_logout = client.post("/auth/logout", data={"csrf_token": logout_token}, follow_redirects=False)
    assert resp_logout.status_code == 302

    # Protected route should redirect to login
    dash_after = client.get("/dashboard", follow_redirects=False)
    assert dash_after.status_code == 302
    assert "/auth/login" in dash_after.headers["Location"]


def test_open_redirect_prevented_on_login(app, client):
    """External ?next= URLs are ignored after login."""
    with app.app_context():
        user = User(name="Dan", email="dan@example.com", role="investigator", is_active=True)
        user.set_password(STRONG_PASSWORD)
        db.session.add(user)
        db.session.commit()

    page = client.get("/auth/login?next=https://evil.example.com")
    token = extract_csrf_token(page.data)
    resp = client.post(
        "/auth/login?next=https://evil.example.com",
        data={"csrf_token": token, "email": "dan@example.com", "password": STRONG_PASSWORD},
        follow_redirects=False,
    )
    assert resp.status_code == 302
    assert resp.headers["Location"].endswith("/dashboard")
