"""Administrator routes: user management and application settings."""

import csv
import io
from flask import Response, current_app, flash, redirect, render_template, request, url_for
from flask_login import current_user

from app.admin import admin_bp
from app.admin.forms import AdminCreateUserForm, AdminEditUserForm
from app.extensions import db
from app.models import AuditLog, User
from app.security import log_audit_event, role_required


@admin_bp.route("/users")
@role_required("administrator")
def users():
    """List all users with optional search and role/status filtering."""
    query_text = request.args.get("q", "").strip()
    role_filter = request.args.get("role", "").strip()
    status_filter = request.args.get("status", "").strip()

    query = User.query
    if query_text:
        like_term = f"%{query_text}%"
        query = query.filter(
            db.or_(User.name.ilike(like_term), User.email.ilike(like_term))
        )
    if role_filter in User.VALID_ROLES:
        query = query.filter(User.role == role_filter)
    if status_filter == "active":
        query = query.filter(User.is_active.is_(True))
    elif status_filter == "inactive":
        query = query.filter(User.is_active.is_(False))

    user_list = query.order_by(User.created_at.desc(), User.id.desc()).all()
    return render_template(
        "admin/users.html",
        users=user_list,
        q=query_text,
        role_filter=role_filter,
        status_filter=status_filter,
    )


@admin_bp.route("/users/create", methods=["GET", "POST"])
@role_required("administrator")
def create_user():
    """Create a new user account with a specified role."""
    form = AdminCreateUserForm()
    if form.validate_on_submit():
        normalised_email = form.email.data.strip().lower()
        if User.query.filter_by(email=normalised_email).first():
            flash("A user with that email address already exists.", "danger")
            return render_template("admin/user_form.html", form=form, is_edit=False)

        user = User(
            name=form.name.data.strip(),
            email=normalised_email,
            role=form.role.data,
            is_active=True,
        )
        user.set_password(form.password.data)
        db.session.add(user)
        db.session.commit()

        log_audit_event(
            action="user_created",
            actor=current_user,
            target_type="user",
            target_id=user.id,
            details=f"Created user {user.email} with role '{user.role}'.",
        )
        flash(f"User '{user.name}' created with role {user.role}.", "success")
        return redirect(url_for("admin.users"))

    return render_template("admin/user_form.html", form=form, is_edit=False)


@admin_bp.route("/users/<int:user_id>/edit", methods=["GET", "POST"])
@role_required("administrator")
def edit_user(user_id: int):
    """Edit a user's name, email, or role."""
    user = db.get_or_404(User, user_id)
    form = AdminEditUserForm(obj=user)

    if form.validate_on_submit():
        normalised_email = form.email.data.strip().lower()
        conflict = User.query.filter(
            User.email == normalised_email, User.id != user.id
        ).first()
        if conflict:
            flash("Another user already uses that email address.", "danger")
            return render_template("admin/user_form.html", form=form, is_edit=True, target_user=user)

        if user.id == current_user.id and form.role.data != "administrator":
            flash("You cannot demote your own administrator account.", "danger")
            return render_template("admin/user_form.html", form=form, is_edit=True, target_user=user)

        old_role = user.role
        user.name = form.name.data.strip()
        user.email = normalised_email
        user.role = form.role.data
        db.session.commit()

        if old_role != user.role:
            log_audit_event(
                action="user_role_changed",
                actor=current_user,
                target_type="user",
                target_id=user.id,
                details=f"Role changed from '{old_role}' to '{user.role}'.",
            )
        else:
            log_audit_event(
                action="user_updated",
                actor=current_user,
                target_type="user",
                target_id=user.id,
                details=f"Updated profile details for {user.email}.",
            )

        flash(f"Updated user '{user.name}'.", "success")
        return redirect(url_for("admin.users"))

    return render_template("admin/user_form.html", form=form, is_edit=True, target_user=user)


@admin_bp.route("/users/<int:user_id>/toggle-active", methods=["POST"])
@role_required("administrator")
def toggle_user_active(user_id: int):
    """Activate or deactivate a user account."""
    user = db.get_or_404(User, user_id)
    if user.id == current_user.id:
        flash("You cannot deactivate your own account.", "danger")
        return redirect(url_for("admin.users"))

    user.is_active = not user.is_active
    db.session.commit()

    action = "user_activated" if user.is_active else "user_deactivated"
    log_audit_event(
        action=action,
        actor=current_user,
        target_type="user",
        target_id=user.id,
        details=f"Account {'activated' if user.is_active else 'deactivated'} for {user.email}.",
    )
    flash(
        f"Account for '{user.name}' has been {'activated' if user.is_active else 'deactivated'}.",
        "success",
    )
    return redirect(url_for("admin.users"))


@admin_bp.route("/settings")
@role_required("administrator")
def settings():
    """Display active security and operational configuration settings."""
    config_snapshot = {
        "session_timeout_minutes": int(
            current_app.config["PERMANENT_SESSION_LIFETIME"].total_seconds() // 60
        ),
        "session_httponly": current_app.config["SESSION_COOKIE_HTTPONLY"],
        "session_samesite": current_app.config["SESSION_COOKIE_SAMESITE"],
        "session_secure": current_app.config["SESSION_COOKIE_SECURE"],
        "max_failed_logins": current_app.config["MAX_FAILED_LOGIN_ATTEMPTS"],
        "lockout_minutes": current_app.config["LOCKOUT_MINUTES"],
        "max_upload_mb": current_app.config["MAX_CONTENT_LENGTH"] // (1024 * 1024),
        "allowed_extensions": sorted(current_app.config["ALLOWED_EVIDENCE_EXTENSIONS"]),
        "csrf_enabled": current_app.config.get("WTF_CSRF_ENABLED", True),
    }
    return render_template("admin/settings.html", settings=config_snapshot)


@admin_bp.route("/audit-logs")
@role_required("administrator")
def audit_logs():
    """Display chronological system-wide audit logs with filtering."""
    q = request.args.get("q", "").strip()
    action_filter = request.args.get("action", "").strip()

    query = AuditLog.query
    if q:
        like_term = f"%{q}%"
        query = query.filter(
            db.or_(
                AuditLog.actor_email.ilike(like_term),
                AuditLog.details.ilike(like_term),
                AuditLog.action.ilike(like_term),
            )
        )
    if action_filter:
        query = query.filter(AuditLog.action == action_filter)

    logs = query.order_by(AuditLog.timestamp.desc(), AuditLog.id.desc()).limit(200).all()
    distinct_actions = [
        row[0]
        for row in db.session.query(AuditLog.action).distinct().order_by(AuditLog.action.asc()).all()
    ]
    return render_template(
        "admin/audit_logs.html",
        logs=logs,
        q=q,
        action_filter=action_filter,
        distinct_actions=distinct_actions,
    )


def _csv_safe(value) -> str:
    """Neutralise spreadsheet formula injection in exported CSV cells."""
    text = "" if value is None else str(value)
    if text and text[0] in ("=", "+", "-", "@"):
        return "'" + text
    return text


@admin_bp.route("/audit-logs/export.csv")
@role_required("administrator")
def export_audit_logs_csv():
    """Export filtered system audit logs as CSV for administrator review."""
    q = request.args.get("q", "").strip()
    action_filter = request.args.get("action", "").strip()

    query = AuditLog.query
    if q:
        like_term = f"%{q}%"
        query = query.filter(
            db.or_(
                AuditLog.actor_email.ilike(like_term),
                AuditLog.details.ilike(like_term),
                AuditLog.action.ilike(like_term),
            )
        )
    if action_filter:
        query = query.filter(AuditLog.action == action_filter)

    logs = query.order_by(AuditLog.timestamp.desc(), AuditLog.id.desc()).limit(1000).all()
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["ID", "Timestamp (UTC)", "Actor Email", "Action", "Target Type", "Target ID", "Details"])
    for entry in logs:
        writer.writerow(
            [
                entry.id,
                entry.timestamp.strftime("%Y-%m-%d %H:%M:%S"),
                _csv_safe(entry.actor_email or "System/Anonymous"),
                _csv_safe(entry.action),
                _csv_safe(entry.target_type or ""),
                entry.target_id if entry.target_id is not None else "",
                _csv_safe(entry.details or ""),
            ]
        )

    log_audit_event(
        action="audit_logs_exported",
        actor=current_user,
        details=f"Exported {len(logs)} audit log entries as CSV.",
    )
    return Response(
        buf.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=tracevault_audit_logs.csv"},
    )
