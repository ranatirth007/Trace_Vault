"""Routes for investigation CRUD, search, and filtering."""

from flask import abort, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required

from app.extensions import db
from app.investigations import investigations_bp
from app.investigations.forms import InvestigationForm
from app.models import Investigation, User
from app.security import (
    can_modify_investigation,
    can_view_investigation,
    log_audit_event,
    role_required,
)


def _populate_reviewer_choices(form: InvestigationForm) -> None:
    """Populate the reviewer dropdown with active reviewer accounts."""
    reviewers = (
        User.query.filter_by(role="reviewer", is_active=True)
        .order_by(User.name.asc())
        .all()
    )
    form.assigned_reviewer_id.choices = [(0, "— Unassigned —")] + [
        (r.id, f"{r.name} ({r.email})") for r in reviewers
    ]


@investigations_bp.route("/")
@login_required
def list_investigations():
    """List investigations scoped to the user's role, with search and filters."""
    q = request.args.get("q", "").strip()
    status_filter = request.args.get("status", "").strip()
    severity_filter = request.args.get("severity", "").strip()

    query = Investigation.query
    if current_user.role == "investigator":
        query = query.filter(Investigation.created_by == current_user.id)
    elif current_user.role == "reviewer":
        query = query.filter(Investigation.assigned_reviewer_id == current_user.id)
    # Administrators see all investigations

    if q:
        like_term = f"%{q}%"
        query = query.filter(
            db.or_(
                Investigation.title.ilike(like_term),
                Investigation.description.ilike(like_term),
            )
        )
    if status_filter in Investigation.VALID_STATUSES:
        query = query.filter(Investigation.status == status_filter)
    if severity_filter in Investigation.VALID_SEVERITIES:
        query = query.filter(Investigation.severity == severity_filter)

    items = query.order_by(Investigation.updated_at.desc(), Investigation.id.desc()).all()
    return render_template(
        "investigations/list.html",
        investigations=items,
        q=q,
        status_filter=status_filter,
        severity_filter=severity_filter,
    )


@investigations_bp.route("/create", methods=["GET", "POST"])
@role_required("investigator")
def create_investigation():
    """Create a new investigation owned by the current investigator."""
    form = InvestigationForm()
    _populate_reviewer_choices(form)

    if form.validate_on_submit():
        reviewer_id = form.assigned_reviewer_id.data or None
        if reviewer_id is not None:
            reviewer = User.query.filter_by(
                id=reviewer_id, role="reviewer", is_active=True
            ).first()
            if reviewer is None:
                flash("Selected reviewer is invalid or inactive.", "danger")
                return render_template("investigations/form.html", form=form, is_edit=False)

        inv = Investigation(
            title=form.title.data.strip(),
            description=form.description.data.strip(),
            severity=form.severity.data,
            status=form.status.data,
            created_by=current_user.id,
            assigned_reviewer_id=reviewer_id,
        )
        db.session.add(inv)
        db.session.commit()

        log_audit_event(
            action="investigation_created",
            actor=current_user,
            target_type="investigation",
            target_id=inv.id,
            details=f"Created investigation '{inv.title}' (severity: {inv.severity}).",
        )
        flash(f"Investigation '{inv.title}' created.", "success")
        return redirect(url_for("investigations.detail", inv_id=inv.id))

    return render_template("investigations/form.html", form=form, is_edit=False)


@investigations_bp.route("/<int:inv_id>")
@login_required
def detail(inv_id: int):
    """Display investigation details and associated evidence if authorised."""
    inv = db.get_or_404(Investigation, inv_id)
    if not can_view_investigation(current_user, inv):
        log_audit_event(
            action="access_denied",
            actor=current_user,
            target_type="investigation",
            target_id=inv.id,
            details="Unauthorised attempt to view investigation.",
        )
        abort(403)

    evidence_list = inv.evidence_items.order_by(db.text("created_at DESC")).all()
    return render_template(
        "investigations/detail.html",
        investigation=inv,
        evidence_list=evidence_list,
        can_modify=can_modify_investigation(current_user, inv),
    )


@investigations_bp.route("/<int:inv_id>/edit", methods=["GET", "POST"])
@role_required("investigator")
def edit_investigation(inv_id: int):
    """Update an investigation owned by the current investigator."""
    inv = db.get_or_404(Investigation, inv_id)
    if not can_modify_investigation(current_user, inv):
        log_audit_event(
            action="access_denied",
            actor=current_user,
            target_type="investigation",
            target_id=inv.id,
            details="Unauthorised attempt to edit investigation.",
        )
        abort(403)

    form = InvestigationForm(obj=inv)
    _populate_reviewer_choices(form)
    if request.method == "GET":
        form.assigned_reviewer_id.data = inv.assigned_reviewer_id or 0

    if form.validate_on_submit():
        reviewer_id = form.assigned_reviewer_id.data or None
        if reviewer_id is not None:
            reviewer = User.query.filter_by(
                id=reviewer_id, role="reviewer", is_active=True
            ).first()
            if reviewer is None:
                flash("Selected reviewer is invalid or inactive.", "danger")
                return render_template(
                    "investigations/form.html", form=form, is_edit=True, investigation=inv
                )

        inv.title = form.title.data.strip()
        inv.description = form.description.data.strip()
        inv.severity = form.severity.data
        inv.status = form.status.data
        inv.assigned_reviewer_id = reviewer_id
        db.session.commit()

        log_audit_event(
            action="investigation_updated",
            actor=current_user,
            target_type="investigation",
            target_id=inv.id,
            details=f"Updated investigation '{inv.title}' (status: {inv.status}).",
        )
        flash("Investigation updated.", "success")
        return redirect(url_for("investigations.detail", inv_id=inv.id))

    return render_template(
        "investigations/form.html", form=form, is_edit=True, investigation=inv
    )


@investigations_bp.route("/<int:inv_id>/delete", methods=["POST"])
@role_required("investigator")
def delete_investigation(inv_id: int):
    """Delete an investigation only if owned by the investigator and empty of evidence."""
    inv = db.get_or_404(Investigation, inv_id)
    if not can_modify_investigation(current_user, inv):
        log_audit_event(
            action="access_denied",
            actor=current_user,
            target_type="investigation",
            target_id=inv.id,
            details="Unauthorised attempt to delete investigation.",
        )
        abort(403)

    if inv.evidence_items.count() > 0:
        flash(
            "Cannot delete an investigation that contains registered evidence records.",
            "danger",
        )
        return redirect(url_for("investigations.detail", inv_id=inv.id))

    title = inv.title
    target_id = inv.id
    db.session.delete(inv)
    db.session.commit()

    log_audit_event(
        action="investigation_deleted",
        actor=current_user,
        target_type="investigation",
        target_id=target_id,
        details=f"Deleted empty investigation '{title}'.",
    )
    flash(f"Investigation '{title}' deleted.", "info")
    return redirect(url_for("investigations.list_investigations"))
