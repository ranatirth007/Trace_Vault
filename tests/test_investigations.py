"""Tests for Milestone 7: Investigation CRUD, IDOR protection, search, and filtering."""

from app.extensions import db
from app.models import AuditLog, Evidence, Investigation, User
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


def test_investigator_crud_and_search_filter(app):
    """Investigator can create, view, edit, search, filter, and delete an empty investigation."""
    with app.app_context():
        _create_user("Alice", "alice@example.com", "investigator")
        rev = _create_user("Rita", "rita@example.com", "reviewer")
        rev_id = rev.id

    c = app.test_client()
    _login(c, "alice@example.com")

    # Create
    create_page = c.get("/investigations/create")
    token = extract_csrf_token(create_page.data)
    resp = c.post(
        "/investigations/create",
        data={
            "csrf_token": token,
            "title": "Ransomware Triage 2026",
            "description": "Investigating suspicious SMB lateral movement.",
            "severity": "critical",
            "status": "open",
            "assigned_reviewer_id": str(rev_id),
        },
        follow_redirects=False,
    )
    assert resp.status_code == 302

    with app.app_context():
        inv = Investigation.query.filter_by(title="Ransomware Triage 2026").first()
        assert inv is not None
        assert inv.assigned_reviewer_id == rev_id
        inv_id = inv.id

    # Edit
    edit_page = c.get(f"/investigations/{inv_id}/edit")
    token = extract_csrf_token(edit_page.data)
    resp_edit = c.post(
        f"/investigations/{inv_id}/edit",
        data={
            "csrf_token": token,
            "title": "Ransomware Triage 2026 Updated",
            "description": "Updated scope.",
            "severity": "high",
            "status": "in_progress",
            "assigned_reviewer_id": str(rev_id),
        },
        follow_redirects=False,
    )
    assert resp_edit.status_code == 302

    # Search & SQL injection payload safety
    resp_search = c.get("/investigations/?q=Ransomware&status=in_progress&severity=high")
    assert resp_search.status_code == 200
    assert b"Ransomware Triage 2026 Updated" in resp_search.data

    resp_sqli = c.get("/investigations/?q=' OR '1'='1")
    assert resp_sqli.status_code == 200
    assert b"Ransomware Triage 2026 Updated" not in resp_sqli.data

    # Delete empty investigation
    detail_page = c.get(f"/investigations/{inv_id}")
    token = extract_csrf_token(detail_page.data)
    resp_del = c.post(
        f"/investigations/{inv_id}/delete",
        data={"csrf_token": token},
        follow_redirects=False,
    )
    assert resp_del.status_code == 302
    with app.app_context():
        assert db.session.get(Investigation, inv_id) is None


def test_idor_prevented_between_investigators(app):
    """Investigator B cannot view, edit, or delete Investigator A's investigation."""
    with app.app_context():
        alice = _create_user("Alice", "alice@example.com", "investigator")
        _create_user("Bob", "bob@example.com", "investigator")
        inv = Investigation(
            title="Alice Confidential Case",
            description="Private case details.",
            severity="high",
            status="open",
            created_by=alice.id,
        )
        db.session.add(inv)
        db.session.commit()
        inv_id = inv.id

    bob_client = app.test_client()
    _login(bob_client, "bob@example.com")

    assert bob_client.get(f"/investigations/{inv_id}").status_code == 403
    assert bob_client.get(f"/investigations/{inv_id}/edit").status_code == 403

    # Also grab a valid CSRF token from Bob's list page to verify server-side auth on POST delete
    list_page = bob_client.get("/investigations/")
    token = extract_csrf_token(list_page.data)
    resp_del = bob_client.post(f"/investigations/{inv_id}/delete", data={"csrf_token": token})
    assert resp_del.status_code == 403

    with app.app_context():
        assert db.session.get(Investigation, inv_id) is not None
        assert AuditLog.query.filter_by(action="access_denied", target_id=inv_id).count() >= 2


def test_reviewer_and_admin_scoping_and_non_empty_delete_blocked(app):
    """Reviewer only sees assigned cases; non-empty investigation cannot be deleted."""
    with app.app_context():
        alice = _create_user("Alice", "alice@example.com", "investigator")
        rev = _create_user("Rita", "rita@example.com", "reviewer")
        _create_user("Admin", "admin@example.com", "administrator")

        assigned = Investigation(
            title="Assigned Case",
            description="Visible to Rita.",
            severity="medium",
            status="open",
            created_by=alice.id,
            assigned_reviewer_id=rev.id,
        )
        unassigned = Investigation(
            title="Unassigned Case",
            description="Hidden from Rita.",
            severity="low",
            status="open",
            created_by=alice.id,
        )
        db.session.add_all([assigned, unassigned])
        db.session.commit()

        ev = Evidence(
            investigation_id=assigned.id,
            evidence_name="auth.log",
            evidence_type="log_file",
            description="SSH log",
            sha256_hash="a" * 64,
            collected_by=alice.id,
        )
        db.session.add(ev)
        db.session.commit()
        assigned_id, unassigned_id = assigned.id, unassigned.id

    # Reviewer sees assigned only, cannot create/edit
    rev_client = app.test_client()
    _login(rev_client, "rita@example.com")
    list_resp = rev_client.get("/investigations/")
    assert b"Assigned Case" in list_resp.data
    assert b"Unassigned Case" not in list_resp.data
    assert rev_client.get(f"/investigations/{assigned_id}").status_code == 200
    assert rev_client.get(f"/investigations/{unassigned_id}").status_code == 403
    assert rev_client.get("/investigations/create").status_code == 403

    # Admin sees all
    admin_client = app.test_client()
    _login(admin_client, "admin@example.com")
    admin_list = admin_client.get("/investigations/")
    assert b"Assigned Case" in admin_list.data
    assert b"Unassigned Case" in admin_list.data

    # Investigator cannot delete investigation that has evidence
    alice_client = app.test_client()
    _login(alice_client, "alice@example.com")
    detail = alice_client.get(f"/investigations/{assigned_id}")
    token = extract_csrf_token(detail.data)
    resp_del = alice_client.post(
        f"/investigations/{assigned_id}/delete",
        data={"csrf_token": token},
        follow_redirects=True,
    )
    assert b"cannot delete an investigation that contains registered evidence" in resp_del.data.lower()
    with app.app_context():
        assert db.session.get(Investigation, assigned_id) is not None
