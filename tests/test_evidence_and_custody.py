"""Tests for Milestones 8, 9, and 10: Evidence CRUD, file upload security, CoC, and verification."""

import hashlib
import io
import os
from sqlalchemy import text

from app.extensions import db
from app.models import AuditLog, ChainOfCustody, Evidence, EvidenceReview, Investigation, User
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


def test_evidence_upload_hash_custody_and_verification_match(app):
    """Uploading evidence calculates SHA-256, logs CoC, and reviewer verifies matching bytes."""
    with app.app_context():
        alice = _create_user("Alice", "alice@example.com", "investigator")
        rev = _create_user("Rita", "rita@example.com", "reviewer")
        inv = Investigation(
            title="Malware Dropper Case",
            description="Analysing dropped log.",
            severity="high",
            status="open",
            created_by=alice.id,
            assigned_reviewer_id=rev.id,
        )
        db.session.add(inv)
        db.session.commit()
        inv_id = inv.id

    alice_c = app.test_client()
    _login(alice_c, "alice@example.com")

    sample_bytes = b"2026-11-25 SSH failed login from 198.51.100.42\n"
    expected_sha256 = hashlib.sha256(sample_bytes).hexdigest()

    create_page = alice_c.get(f"/evidence/create?investigation_id={inv_id}")
    token = extract_csrf_token(create_page.data)
    resp = alice_c.post(
        "/evidence/create",
        data={
            "csrf_token": token,
            "investigation_id": str(inv_id),
            "evidence_name": "sshd_auth.log",
            "evidence_type": "log_file",
            "description": "Collected from bastion host.",
            "sha256_hash": "",
            "evidence_file": (io.BytesIO(sample_bytes), "sshd_auth.log"),
        },
        content_type="multipart/form-data",
        follow_redirects=False,
    )
    assert resp.status_code == 302

    with app.app_context():
        ev = Evidence.query.filter_by(evidence_name="sshd_auth.log").first()
        assert ev is not None
        assert ev.sha256_hash == expected_sha256
        assert ev.stored_filename is not None
        ev_id = ev.id
        coc = ChainOfCustody.query.filter_by(evidence_id=ev_id).all()
        assert len(coc) == 1
        assert coc[0].action == "Evidence Created"

    # Update metadata -> appends second CoC entry
    edit_page = alice_c.get(f"/evidence/{ev_id}/edit")
    token = extract_csrf_token(edit_page.data)
    alice_c.post(
        f"/evidence/{ev_id}/edit",
        data={
            "csrf_token": token,
            "investigation_id": str(inv_id),
            "evidence_name": "sshd_auth_primary.log",
            "evidence_type": "log_file",
            "description": "Collected from bastion host (/var/log/auth.log).",
            "sha256_hash": expected_sha256,
        },
        follow_redirects=False,
    )

    # Request verification -> appends third CoC entry
    detail_page = alice_c.get(f"/evidence/{ev_id}")
    token = extract_csrf_token(detail_page.data)
    alice_c.post(f"/evidence/{ev_id}/request-verification", data={"csrf_token": token})

    # Assigned reviewer verifies
    rev_c = app.test_client()
    _login(rev_c, "rita@example.com")
    rev_detail = rev_c.get(f"/evidence/{ev_id}")
    rev_token = extract_csrf_token(rev_detail.data)
    rev_resp = rev_c.post(
        f"/evidence/{ev_id}/review",
        data={
            "csrf_token": rev_token,
            "decision": "verified",
            "notes": "Hash and metadata verified.",
        },
        follow_redirects=False,
    )
    assert rev_resp.status_code == 302

    with app.app_context():
        ev = db.session.get(Evidence, ev_id)
        assert ev.verification_status == "verified"
        review = EvidenceReview.query.filter_by(evidence_id=ev_id).first()
        assert review is not None
        assert review.hash_matched is True
        assert review.calculated_hash == expected_sha256
        actions = [c.action for c in ev.custody_records.all()]
        assert actions == [
            "Evidence Created",
            "Evidence Updated",
            "Verification Requested",
            "Evidence Verified",
        ]


def test_tampered_file_detected_as_mismatch_and_disallowed_extension_rejected(app):
    """Disallowed upload extension is rejected; tampered file on disk triggers mismatch."""
    with app.app_context():
        alice = _create_user("Alice", "alice@example.com", "investigator")
        rev = _create_user("Rita", "rita@example.com", "reviewer")
        _create_user("OtherRev", "other@example.com", "reviewer")
        inv = Investigation(
            title="Tamper Test Case",
            description="Testing integrity detection.",
            severity="critical",
            status="open",
            created_by=alice.id,
            assigned_reviewer_id=rev.id,
        )
        db.session.add(inv)
        db.session.commit()
        inv_id = inv.id

    alice_c = app.test_client()
    _login(alice_c, "alice@example.com")

    # Disallowed extension (.exe)
    page = alice_c.get(f"/evidence/create?investigation_id={inv_id}")
    token = extract_csrf_token(page.data)
    bad_resp = alice_c.post(
        "/evidence/create",
        data={
            "csrf_token": token,
            "investigation_id": str(inv_id),
            "evidence_name": "payload.exe",
            "evidence_type": "other",
            "description": "Should be rejected.",
            "sha256_hash": "",
            "evidence_file": (io.BytesIO(b"MZ..."), "payload.exe"),
        },
        content_type="multipart/form-data",
    )
    assert b"not permitted" in bad_resp.data.lower()

    # Valid upload, then simulate file tampering on disk
    good_resp = alice_c.post(
        "/evidence/create",
        data={
            "csrf_token": extract_csrf_token(bad_resp.data),
            "investigation_id": str(inv_id),
            "evidence_name": "capture.txt",
            "evidence_type": "log_file",
            "description": "Original bytes.",
            "sha256_hash": "",
            "evidence_file": (io.BytesIO(b"original content"), "capture.txt"),
        },
        content_type="multipart/form-data",
        follow_redirects=False,
    )
    assert good_resp.status_code == 302

    with app.app_context():
        ev = Evidence.query.filter_by(evidence_name="capture.txt").first()
        ev_id = ev.id
        path = os.path.join(app.config["UPLOAD_FOLDER"], ev.stored_filename)
        with open(path, "wb") as f:
            f.write(b"TAMPERED CONTENT")

    # Unassigned reviewer blocked with 403
    other_c = app.test_client()
    _login(other_c, "other@example.com")
    assert other_c.get(f"/evidence/{ev_id}").status_code == 403

    # Assigned reviewer detects mismatch even if submitting 'verified'
    rev_c = app.test_client()
    _login(rev_c, "rita@example.com")
    rev_detail = rev_c.get(f"/evidence/{ev_id}")
    rev_c.post(
        f"/evidence/{ev_id}/review",
        data={
            "csrf_token": extract_csrf_token(rev_detail.data),
            "decision": "verified",
            "notes": "Checking integrity.",
        },
    )
    with app.app_context():
        ev = db.session.get(Evidence, ev_id)
        assert ev.verification_status == "mismatch"
        review = EvidenceReview.query.filter_by(evidence_id=ev_id).first()
        assert review.hash_matched is False


def test_metadata_only_verification_does_not_claim_hash_match_and_pending_delete(app):
    """Metadata-only evidence records hash_matched=None; pending evidence can be deleted."""
    with app.app_context():
        alice = _create_user("Alice", "alice@example.com", "investigator")
        rev = _create_user("Rita", "rita@example.com", "reviewer")
        inv = Investigation(
            title="Metadata Case",
            description="No file uploaded.",
            severity="low",
            status="open",
            created_by=alice.id,
            assigned_reviewer_id=rev.id,
        )
        db.session.add(inv)
        db.session.commit()
        inv_id = inv.id

    alice_c = app.test_client()
    _login(alice_c, "alice@example.com")
    page = alice_c.get(f"/evidence/create?investigation_id={inv_id}")
    alice_c.post(
        "/evidence/create",
        data={
            "csrf_token": extract_csrf_token(page.data),
            "investigation_id": str(inv_id),
            "evidence_name": "Offline Disk Hash",
            "evidence_type": "disk_image",
            "description": "External disk image kept offline.",
            "sha256_hash": "b" * 64,
        },
        content_type="multipart/form-data",
    )

    with app.app_context():
        ev = Evidence.query.filter_by(evidence_name="Offline Disk Hash").first()
        ev_id = ev.id

    rev_c = app.test_client()
    _login(rev_c, "rita@example.com")
    rev_detail = rev_c.get(f"/evidence/{ev_id}")
    rev_c.post(
        f"/evidence/{ev_id}/review",
        data={
            "csrf_token": extract_csrf_token(rev_detail.data),
            "decision": "verified",
            "notes": "Metadata reviewed.",
        },
    )
    with app.app_context():
        review = EvidenceReview.query.filter_by(evidence_id=ev_id).first()
        assert review.hash_matched is None
        assert review.calculated_hash is None

    # Create a second pending evidence and delete it
    page2 = alice_c.get(f"/evidence/create?investigation_id={inv_id}")
    alice_c.post(
        "/evidence/create",
        data={
            "csrf_token": extract_csrf_token(page2.data),
            "investigation_id": str(inv_id),
            "evidence_name": "Temp Log",
            "evidence_type": "log_file",
            "description": "Registered by mistake.",
            "sha256_hash": "c" * 64,
        },
        content_type="multipart/form-data",
    )
    with app.app_context():
        ev2_id = Evidence.query.filter_by(evidence_name="Temp Log").first().id

    detail2 = alice_c.get(f"/evidence/{ev2_id}")
    alice_c.post(
        f"/evidence/{ev2_id}/delete",
        data={"csrf_token": extract_csrf_token(detail2.data)},
    )
    with app.app_context():
        assert db.session.get(Evidence, ev2_id) is None
        assert AuditLog.query.filter_by(action="evidence_deleted", target_id=ev2_id).first() is not None


def test_custody_hash_chain_valid_and_detects_direct_db_tampering(app):
    """Custody entries form a linked SHA-256 chain and detect direct SQL modification."""
    with app.app_context():
        alice = _create_user("Alice", "alice@example.com", "investigator")
        inv = Investigation(
            title="Hash Chain Case",
            description="Testing custody hash chain.",
            severity="high",
            status="open",
            created_by=alice.id,
        )
        db.session.add(inv)
        db.session.commit()
        inv_id = inv.id

    alice_c = app.test_client()
    _login(alice_c, "alice@example.com")
    page = alice_c.get(f"/evidence/create?investigation_id={inv_id}")
    alice_c.post(
        "/evidence/create",
        data={
            "csrf_token": extract_csrf_token(page.data),
            "investigation_id": str(inv_id),
            "evidence_name": "router.pcap",
            "evidence_type": "network_capture",
            "description": "Packet capture.",
            "sha256_hash": "d" * 64,
        },
        content_type="multipart/form-data",
    )

    with app.app_context():
        ev = Evidence.query.filter_by(evidence_name="router.pcap").first()
        ev_id = ev.id

    edit_page = alice_c.get(f"/evidence/{ev_id}/edit")
    alice_c.post(
        f"/evidence/{ev_id}/edit",
        data={
            "csrf_token": extract_csrf_token(edit_page.data),
            "investigation_id": str(inv_id),
            "evidence_name": "router_v2.pcap",
            "evidence_type": "network_capture",
            "description": "Updated capture metadata.",
            "sha256_hash": "d" * 64,
        },
    )

    with app.app_context():
        rows = ChainOfCustody.query.filter_by(evidence_id=ev_id).order_by(ChainOfCustody.id.asc()).all()
        assert len(rows) == 2
        assert rows[0].previous_hash == ChainOfCustody.GENESIS_HASH
        assert rows[1].previous_hash == rows[0].entry_hash
        first_id = rows[0].id

    ok_detail = alice_c.get(f"/evidence/{ev_id}")
    assert b"Chain Integrity Verified (2 entries)" in ok_detail.data

    # Simulate direct database tampering bypassing the application
    with app.app_context():
        db.session.execute(
            text("UPDATE chain_of_custody SET notes = 'Silently altered' WHERE id = :id"),
            {"id": first_id},
        )
        db.session.commit()

    tampered_detail = alice_c.get(f"/evidence/{ev_id}")
    assert b"Tampering Detected" in tampered_detail.data
    assert b"Chain Integrity Verified" not in tampered_detail.data


def test_custody_report_and_csv_export_auth_and_content(app):
    """Authorised users can view printable custody report and export CSV; others get 403."""
    with app.app_context():
        alice = _create_user("Alice", "alice@example.com", "investigator")
        _create_user("Bob", "bob@example.com", "investigator")
        inv = Investigation(
            title="Export Case",
            description="Testing exports.",
            severity="medium",
            status="open",
            created_by=alice.id,
        )
        db.session.add(inv)
        db.session.commit()
        inv_id = inv.id

    alice_c = app.test_client()
    _login(alice_c, "alice@example.com")
    page = alice_c.get(f"/evidence/create?investigation_id={inv_id}")
    alice_c.post(
        "/evidence/create",
        data={
            "csrf_token": extract_csrf_token(page.data),
            "investigation_id": str(inv_id),
            "evidence_name": "export_test.log",
            "evidence_type": "log_file",
            "description": "=FORMULA_TEST",
            "sha256_hash": "e" * 64,
        },
        content_type="multipart/form-data",
    )

    with app.app_context():
        ev_id = Evidence.query.filter_by(evidence_name="export_test.log").first().id

    report_resp = alice_c.get(f"/evidence/{ev_id}/custody-report")
    assert report_resp.status_code == 200
    assert b"Chain-of-Custody Certificate" in report_resp.data

    csv_resp = alice_c.get(f"/evidence/{ev_id}/custody-export.csv")
    assert csv_resp.status_code == 200
    assert "text/csv" in csv_resp.content_type
    assert b"Evidence Created" in csv_resp.data

    # Unauthorised investigator blocked
    bob_c = app.test_client()
    _login(bob_c, "bob@example.com")
    assert bob_c.get(f"/evidence/{ev_id}/custody-report").status_code == 403
    assert bob_c.get(f"/evidence/{ev_id}/custody-export.csv").status_code == 403

    with app.app_context():
        assert AuditLog.query.filter_by(action="custody_exported", target_id=ev_id).first() is not None
