"""Routes for evidence CRUD, SHA-256 integrity checks, chain of custody, and reviews."""

import csv
import hashlib
import io
import os
import uuid
from flask import Response, abort, current_app, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required
from werkzeug.utils import secure_filename

from app.evidence import evidence_bp
from app.evidence.forms import EvidenceForm, EvidenceReviewForm
from app.extensions import db
from app.models import ChainOfCustody, Evidence, EvidenceReview, Investigation, utcnow
from app.security import (
    can_modify_evidence,
    can_review_evidence,
    can_view_evidence,
    can_view_investigation,
    log_audit_event,
    role_required,
)


def _allowed_file(filename: str) -> bool:
    """Check whether filename has an allowed extension."""
    if "." not in filename:
        return False
    ext = filename.rsplit(".", 1)[1].lower()
    return ext in current_app.config["ALLOWED_EVIDENCE_EXTENSIONS"]


def _compute_file_sha256(file_path: str) -> str:
    """Calculate SHA-256 digest of a file on disk in chunks."""
    digest = hashlib.sha256()
    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _record_custody(
    evidence: Evidence,
    action: str,
    previous_status: str | None = None,
    new_status: str | None = None,
    notes: str | None = None,
) -> ChainOfCustody:
    """Append a hash-chained entry to CHAIN_OF_CUSTODY."""
    last_entry = (
        ChainOfCustody.query.filter_by(evidence_id=evidence.id)
        .order_by(ChainOfCustody.id.desc())
        .first()
    )
    prev_hash = (
        last_entry.entry_hash
        if (last_entry and last_entry.entry_hash)
        else ChainOfCustody.GENESIS_HASH
    )
    ts = utcnow().replace(microsecond=0)
    entry_hash = ChainOfCustody.compute_entry_hash(
        evidence_id=evidence.id,
        performed_by=current_user.id,
        action=action,
        previous_status=previous_status,
        new_status=new_status,
        notes=notes,
        timestamp=ts,
        previous_hash=prev_hash,
    )
    entry = ChainOfCustody(
        evidence_id=evidence.id,
        performed_by=current_user.id,
        action=action,
        previous_status=previous_status,
        new_status=new_status,
        notes=notes,
        timestamp=ts,
        previous_hash=prev_hash,
        entry_hash=entry_hash,
    )
    db.session.add(entry)
    return entry


def verify_custody_chain(custody_records: list[ChainOfCustody]) -> dict:
    """Verify cryptographic hash links across all custody entries for an evidence item."""
    expected_prev = ChainOfCustody.GENESIS_HASH
    ordered = sorted(custody_records, key=lambda r: r.id)
    for rec in ordered:
        if rec.previous_hash != expected_prev:
            return {
                "valid": False,
                "checked_count": len(ordered),
                "broken_entry_id": rec.id,
                "reason": f"Previous-hash link mismatch at entry #{rec.id}.",
            }
        recalculated = ChainOfCustody.compute_entry_hash(
            evidence_id=rec.evidence_id,
            performed_by=rec.performed_by,
            action=rec.action,
            previous_status=rec.previous_status,
            new_status=rec.new_status,
            notes=rec.notes,
            timestamp=rec.timestamp,
            previous_hash=rec.previous_hash or "",
        )
        if rec.entry_hash != recalculated:
            return {
                "valid": False,
                "checked_count": len(ordered),
                "broken_entry_id": rec.id,
                "reason": f"Entry digest mismatch at entry #{rec.id} (possible direct tampering).",
            }
        expected_prev = rec.entry_hash
    return {
        "valid": True,
        "checked_count": len(ordered),
        "broken_entry_id": None,
        "reason": "All custody entries match their SHA-256 chain links.",
    }


@evidence_bp.route("/")
@login_required
def list_evidence():
    """List evidence records scoped to the user's role with search and filters."""
    q = request.args.get("q", "").strip()
    type_filter = request.args.get("evidence_type", "").strip()
    status_filter = request.args.get("status", "").strip()

    query = Evidence.query.join(Investigation)
    if current_user.role == "investigator":
        query = query.filter(Investigation.created_by == current_user.id)
    elif current_user.role == "reviewer":
        query = query.filter(Investigation.assigned_reviewer_id == current_user.id)

    if q:
        like_term = f"%{q}%"
        query = query.filter(
            db.or_(
                Evidence.evidence_name.ilike(like_term),
                Evidence.description.ilike(like_term),
                Evidence.sha256_hash.ilike(like_term),
            )
        )
    if type_filter in Evidence.VALID_TYPES:
        query = query.filter(Evidence.evidence_type == type_filter)
    if status_filter in Evidence.VALID_STATUSES:
        query = query.filter(Evidence.verification_status == status_filter)

    items = query.order_by(Evidence.created_at.desc(), Evidence.id.desc()).all()
    return render_template(
        "evidence/list.html",
        evidence_list=items,
        q=q,
        type_filter=type_filter,
        status_filter=status_filter,
    )


@evidence_bp.route("/custody")
@login_required
def custody_history():
    """View chronological chain-of-custody entries scoped to permitted cases."""
    query = ChainOfCustody.query.join(Evidence).join(Investigation)
    if current_user.role == "investigator":
        query = query.filter(Investigation.created_by == current_user.id)
    elif current_user.role == "reviewer":
        query = query.filter(Investigation.assigned_reviewer_id == current_user.id)

    records = query.order_by(ChainOfCustody.timestamp.desc(), ChainOfCustody.id.desc()).limit(100).all()
    return render_template("evidence/custody.html", records=records)


@evidence_bp.route("/create", methods=["GET", "POST"])
@role_required("investigator")
def create_evidence():
    """Register new digital evidence within an investigation owned by the investigator."""
    owned_investigations = (
        Investigation.query.filter_by(created_by=current_user.id)
        .order_by(Investigation.created_at.desc())
        .all()
    )
    if not owned_investigations:
        flash("Create an investigation before registering evidence.", "warning")
        return redirect(url_for("investigations.create_investigation"))

    form = EvidenceForm()
    form.investigation_id.choices = [
        (inv.id, f"#{inv.id} — {inv.title}") for inv in owned_investigations
    ]
    preselected = request.args.get("investigation_id", type=int)
    if request.method == "GET" and preselected:
        form.investigation_id.data = preselected

    if form.validate_on_submit():
        inv = db.session.get(Investigation, form.investigation_id.data)
        if inv is None or not can_view_investigation(current_user, inv) or inv.created_by != current_user.id:
            log_audit_event(
                action="access_denied",
                actor=current_user,
                target_type="investigation",
                target_id=form.investigation_id.data,
                details="Attempted to register evidence on unowned investigation.",
            )
            abort(403)

        manual_hash = (form.sha256_hash.data or "").strip().lower()
        uploaded = form.evidence_file.data
        stored_filename = None
        original_filename = None
        final_hash = manual_hash

        if uploaded and uploaded.filename:
            safe_name = secure_filename(uploaded.filename)
            if not safe_name or not _allowed_file(safe_name):
                flash("Uploaded file type is not permitted.", "danger")
                return render_template("evidence/form.html", form=form, is_edit=False)

            file_bytes = uploaded.read()
            if not file_bytes:
                flash("Uploaded evidence file cannot be empty.", "danger")
                return render_template("evidence/form.html", form=form, is_edit=False)

            calculated_hash = hashlib.sha256(file_bytes).hexdigest()
            if manual_hash and manual_hash != calculated_hash:
                flash(
                    "Provided SHA-256 hash does not match the uploaded file's calculated hash.",
                    "danger",
                )
                return render_template("evidence/form.html", form=form, is_edit=False)

            final_hash = calculated_hash
            stored_filename = f"{uuid.uuid4().hex}_{safe_name}"
            original_filename = safe_name
            save_path = os.path.join(current_app.config["UPLOAD_FOLDER"], stored_filename)
            with open(save_path, "wb") as f:
                f.write(file_bytes)
        elif not manual_hash:
            flash("Provide a 64-character SHA-256 hash or upload an evidence file.", "danger")
            return render_template("evidence/form.html", form=form, is_edit=False)

        ev = Evidence(
            investigation_id=inv.id,
            evidence_name=form.evidence_name.data.strip(),
            evidence_type=form.evidence_type.data,
            description=form.description.data.strip(),
            sha256_hash=final_hash,
            stored_filename=stored_filename,
            original_filename=original_filename,
            collected_by=current_user.id,
            verification_status="pending",
        )
        db.session.add(ev)
        db.session.flush()

        _record_custody(
            ev,
            action="Evidence Created",
            previous_status=None,
            new_status="pending",
            notes="Initial evidence registration.",
        )
        db.session.commit()

        log_audit_event(
            action="evidence_created",
            actor=current_user,
            target_type="evidence",
            target_id=ev.id,
            details=f"Registered evidence '{ev.evidence_name}' for investigation #{inv.id}.",
        )
        flash(f"Evidence '{ev.evidence_name}' registered with SHA-256 {ev.sha256_hash[:12]}...", "success")
        return redirect(url_for("evidence.detail", ev_id=ev.id))

    return render_template("evidence/form.html", form=form, is_edit=False)


@evidence_bp.route("/<int:ev_id>")
@login_required
def detail(ev_id: int):
    """Display evidence details, SHA-256 hash, reviews, and chronological chain of custody."""
    ev = db.get_or_404(Evidence, ev_id)
    if not can_view_evidence(current_user, ev):
        log_audit_event(
            action="access_denied",
            actor=current_user,
            target_type="evidence",
            target_id=ev.id,
            details="Unauthorised attempt to view evidence.",
        )
        abort(403)

    file_available = bool(
        ev.stored_filename
        and os.path.isfile(os.path.join(current_app.config["UPLOAD_FOLDER"], ev.stored_filename))
    )
    custody_records = ev.custody_records.all()
    chain_status = verify_custody_chain(custody_records)
    reviews = ev.reviews.all()
    review_form = EvidenceReviewForm() if can_review_evidence(current_user, ev) else None

    return render_template(
        "evidence/detail.html",
        evidence=ev,
        file_available=file_available,
        custody_records=custody_records,
        chain_status=chain_status,
        reviews=reviews,
        review_form=review_form,
        can_modify=can_modify_evidence(current_user, ev),
        can_review=can_review_evidence(current_user, ev),
    )


@evidence_bp.route("/<int:ev_id>/edit", methods=["GET", "POST"])
@role_required("investigator")
def edit_evidence(ev_id: int):
    """Update permitted evidence metadata and append a chain-of-custody entry."""
    ev = db.get_or_404(Evidence, ev_id)
    if not can_modify_evidence(current_user, ev):
        log_audit_event(
            action="access_denied",
            actor=current_user,
            target_type="evidence",
            target_id=ev.id,
            details="Unauthorised attempt to edit evidence.",
        )
        abort(403)

    if ev.verification_status == "verified":
        flash("Verified evidence metadata cannot be modified.", "warning")
        return redirect(url_for("evidence.detail", ev_id=ev.id))

    form = EvidenceForm(obj=ev)
    form.investigation_id.choices = [
        (ev.investigation.id, f"#{ev.investigation.id} — {ev.investigation.title}")
    ]
    if request.method == "GET":
        form.investigation_id.data = ev.investigation_id

    if form.validate_on_submit():
        ev.evidence_name = form.evidence_name.data.strip()
        ev.evidence_type = form.evidence_type.data
        ev.description = form.description.data.strip()

        manual_hash = (form.sha256_hash.data or "").strip().lower()
        if manual_hash and not ev.stored_filename:
            ev.sha256_hash = manual_hash

        _record_custody(
            ev,
            action="Evidence Updated",
            previous_status=ev.verification_status,
            new_status=ev.verification_status,
            notes="Evidence metadata updated by investigator.",
        )
        db.session.commit()

        log_audit_event(
            action="evidence_updated",
            actor=current_user,
            target_type="evidence",
            target_id=ev.id,
            details=f"Updated metadata for evidence '{ev.evidence_name}'.",
        )
        flash("Evidence metadata updated.", "success")
        return redirect(url_for("evidence.detail", ev_id=ev.id))

    return render_template("evidence/form.html", form=form, is_edit=True, evidence=ev)


@evidence_bp.route("/<int:ev_id>/request-verification", methods=["POST"])
@role_required("investigator")
def request_verification(ev_id: int):
    """Mark evidence as ready for reviewer verification."""
    ev = db.get_or_404(Evidence, ev_id)
    if not can_modify_evidence(current_user, ev):
        log_audit_event(
            action="access_denied",
            actor=current_user,
            target_type="evidence",
            target_id=ev.id,
            details="Unauthorised attempt to request verification.",
        )
        abort(403)

    if ev.verification_status not in ("pending", "reviewed"):
        flash("Verification cannot be requested from the current status.", "warning")
        return redirect(url_for("evidence.detail", ev_id=ev.id))

    prev_status = ev.verification_status
    ev.verification_status = "verification_requested"
    _record_custody(
        ev,
        action="Verification Requested",
        previous_status=prev_status,
        new_status="verification_requested",
        notes="Investigator submitted evidence for reviewer verification.",
    )
    db.session.commit()

    log_audit_event(
        action="evidence_verification_requested",
        actor=current_user,
        target_type="evidence",
        target_id=ev.id,
        details=f"Requested verification for evidence '{ev.evidence_name}'.",
    )
    flash("Verification requested.", "success")
    return redirect(url_for("evidence.detail", ev_id=ev.id))


@evidence_bp.route("/<int:ev_id>/review", methods=["POST"])
@role_required("reviewer")
def review_evidence(ev_id: int):
    """Verify evidence integrity (if file bytes exist) and record reviewer decision."""
    ev = db.get_or_404(Evidence, ev_id)
    if not can_review_evidence(current_user, ev):
        log_audit_event(
            action="access_denied",
            actor=current_user,
            target_type="evidence",
            target_id=ev.id,
            details="Unauthorised attempt to review evidence.",
        )
        abort(403)

    form = EvidenceReviewForm()
    if not form.validate_on_submit():
        flash("Please provide a valid verification decision and review notes.", "danger")
        return redirect(url_for("evidence.detail", ev_id=ev.id))

    calculated_hash = None
    hash_matched = None
    if ev.stored_filename:
        file_path = os.path.join(current_app.config["UPLOAD_FOLDER"], ev.stored_filename)
        if os.path.isfile(file_path):
            calculated_hash = _compute_file_sha256(file_path)
            hash_matched = calculated_hash == ev.sha256_hash.lower()

    prev_status = ev.verification_status
    decision = form.decision.data
    if hash_matched is False:
        new_status = "mismatch"
    elif decision == "verified":
        new_status = "verified"
    else:
        new_status = "reviewed"

    review = EvidenceReview(
        evidence_id=ev.id,
        reviewer_id=current_user.id,
        decision=decision,
        calculated_hash=calculated_hash,
        hash_matched=hash_matched,
        notes=form.notes.data.strip(),
    )
    ev.verification_status = new_status
    db.session.add(review)

    action_label = "Evidence Verified" if new_status == "verified" else "Evidence Reviewed"
    if hash_matched is False:
        action_label = "Integrity Mismatch Detected"

    _record_custody(
        ev,
        action=action_label,
        previous_status=prev_status,
        new_status=new_status,
        notes=form.notes.data.strip(),
    )
    db.session.commit()

    log_audit_event(
        action="evidence_verified" if new_status == "verified" else "evidence_reviewed",
        actor=current_user,
        target_type="evidence",
        target_id=ev.id,
        details=f"Decision='{decision}', hash_matched={hash_matched}, new_status='{new_status}'.",
    )

    if hash_matched is False:
        flash("SHA-256 mismatch detected! Evidence marked as mismatch.", "danger")
    elif hash_matched is None and decision == "verified":
        flash(
            "Review recorded. Note: original file bytes are unavailable, so file-byte hash recalculation was not performed.",
            "warning",
        )
    else:
        flash("Evidence review and verification recorded.", "success")

    return redirect(url_for("evidence.detail", ev_id=ev.id))


def _csv_safe(value) -> str:
    """Neutralise spreadsheet formula injection in exported CSV cells."""
    text = "" if value is None else str(value)
    if text and text[0] in ("=", "+", "-", "@"):
        return "'" + text
    return text


@evidence_bp.route("/<int:ev_id>/custody-report")
@login_required
def custody_report(ev_id: int):
    """Render a printable Chain-of-Custody report for an authorised user."""
    ev = db.get_or_404(Evidence, ev_id)
    if not can_view_evidence(current_user, ev):
        log_audit_event(
            action="access_denied",
            actor=current_user,
            target_type="evidence",
            target_id=ev.id,
            details="Unauthorised attempt to view custody report.",
        )
        abort(403)

    custody_records = ev.custody_records.all()
    chain_status = verify_custody_chain(custody_records)
    reviews = ev.reviews.all()
    log_audit_event(
        action="custody_report_viewed",
        actor=current_user,
        target_type="evidence",
        target_id=ev.id,
        details=f"Viewed printable custody report for evidence #{ev.id}.",
    )
    return render_template(
        "evidence/custody_report.html",
        evidence=ev,
        custody_records=custody_records,
        chain_status=chain_status,
        reviews=reviews,
        generated_at=utcnow(),
    )


@evidence_bp.route("/<int:ev_id>/custody-export.csv")
@login_required
def custody_export_csv(ev_id: int):
    """Export chronological Chain-of-Custody history as a CSV file."""
    ev = db.get_or_404(Evidence, ev_id)
    if not can_view_evidence(current_user, ev):
        log_audit_event(
            action="access_denied",
            actor=current_user,
            target_type="evidence",
            target_id=ev.id,
            details="Unauthorised attempt to export custody CSV.",
        )
        abort(403)

    custody_records = ev.custody_records.all()
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "Entry ID",
            "Evidence ID",
            "Timestamp (UTC)",
            "Action",
            "Performed By",
            "Role",
            "Previous Status",
            "New Status",
            "Notes",
            "Previous Hash",
            "Entry Hash",
        ]
    )
    for c in custody_records:
        writer.writerow(
            [
                c.id,
                c.evidence_id,
                c.timestamp.strftime("%Y-%m-%d %H:%M:%S"),
                _csv_safe(c.action),
                _csv_safe(c.actor.name),
                _csv_safe(c.actor.role),
                _csv_safe(c.previous_status or ""),
                _csv_safe(c.new_status or ""),
                _csv_safe(c.notes or ""),
                c.previous_hash or "",
                c.entry_hash or "",
            ]
        )

    log_audit_event(
        action="custody_exported",
        actor=current_user,
        target_type="evidence",
        target_id=ev.id,
        details=f"Exported {len(custody_records)} custody entries as CSV.",
    )
    return Response(
        buf.getvalue(),
        mimetype="text/csv",
        headers={
            "Content-Disposition": f"attachment; filename=custody_evidence_{ev.id}.csv"
        },
    )


@evidence_bp.route("/<int:ev_id>/delete", methods=["POST"])
@role_required("investigator")
def delete_evidence(ev_id: int):
    """Delete evidence only if owned by investigator and still in 'pending' status."""
    ev = db.get_or_404(Evidence, ev_id)
    if not can_modify_evidence(current_user, ev):
        log_audit_event(
            action="access_denied",
            actor=current_user,
            target_type="evidence",
            target_id=ev.id,
            details="Unauthorised attempt to delete evidence.",
        )
        abort(403)

    if ev.verification_status != "pending" or ev.reviews.count() > 0:
        flash(
            "Evidence can only be deleted while in 'Pending' status with no formal reviews.",
            "danger",
        )
        return redirect(url_for("evidence.detail", ev_id=ev.id))

    inv_id = ev.investigation_id
    ev_name = ev.evidence_name
    stored_filename = ev.stored_filename

    # Clean up initial pending custody rows before deleting unverified evidence
    ChainOfCustody.query.filter_by(evidence_id=ev.id).delete()
    db.session.delete(ev)
    db.session.commit()

    if stored_filename:
        file_path = os.path.join(current_app.config["UPLOAD_FOLDER"], stored_filename)
        if os.path.isfile(file_path):
            os.remove(file_path)

    log_audit_event(
        action="evidence_deleted",
        actor=current_user,
        target_type="evidence",
        target_id=ev_id,
        details=f"Deleted pending evidence '{ev_name}' from investigation #{inv_id}.",
    )
    flash(f"Pending evidence '{ev_name}' deleted.", "info")
    return redirect(url_for("investigations.detail", inv_id=inv_id))
