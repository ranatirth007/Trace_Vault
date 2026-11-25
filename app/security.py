"""Shared security utilities: audit logging, RBAC, object-level auth, and validation."""

from functools import wraps
import re
from urllib.parse import urlparse
from flask import abort
from flask_login import current_user, login_required
from wtforms.validators import ValidationError

from app.extensions import db
from app.models import AuditLog


def log_audit_event(
    action: str,
    actor=None,
    actor_email: str | None = None,
    target_type: str | None = None,
    target_id: int | None = None,
    details: str | None = None,
    commit: bool = True,
) -> AuditLog:
    """Record a security-relevant event in the AUDIT_LOGS table."""
    resolved_email = actor_email
    actor_id = None
    if actor is not None and getattr(actor, "is_authenticated", True) and getattr(actor, "id", None) is not None:
        actor_id = actor.id
        if resolved_email is None:
            resolved_email = actor.email

    entry = AuditLog(
        actor_id=actor_id,
        actor_email=resolved_email,
        action=action,
        target_type=target_type,
        target_id=target_id,
        details=details,
    )
    db.session.add(entry)
    if commit:
        db.session.commit()
    return entry


def validate_password_complexity(form, field) -> None:
    """WTForms validator enforcing strong password requirements."""
    password = field.data or ""
    if len(password) < 10:
        raise ValidationError("Password must be at least 10 characters long.")
    if not re.search(r"[A-Z]", password):
        raise ValidationError("Password must include at least one uppercase letter.")
    if not re.search(r"[a-z]", password):
        raise ValidationError("Password must include at least one lowercase letter.")
    if not re.search(r"\d", password):
        raise ValidationError("Password must include at least one digit.")
    if not re.search(r"[^A-Za-z0-9]", password):
        raise ValidationError("Password must include at least one special character.")


def is_safe_redirect_url(target: str | None) -> bool:
    """Ensure a redirect target is a relative path on the same host."""
    if not target:
        return False
    parsed = urlparse(target)
    return not parsed.scheme and not parsed.netloc and target.startswith("/")


def role_required(*allowed_roles: str):
    """Server-side RBAC decorator enforcing role membership and active status."""

    def decorator(view_func):
        @wraps(view_func)
        @login_required
        def wrapped(*args, **kwargs):
            if not current_user.is_active or current_user.role not in allowed_roles:
                log_audit_event(
                    action="access_denied",
                    actor=current_user,
                    details=(
                        f"Role '{getattr(current_user, 'role', 'unknown')}' attempted "
                        f"to access {view_func.__name__} (requires {allowed_roles})."
                    ),
                )
                abort(403)
            return view_func(*args, **kwargs)

        return wrapped

    return decorator


def can_view_investigation(user, investigation) -> bool:
    """Object-level check: who may view a specific investigation."""
    if not user or not user.is_authenticated or not user.is_active:
        return False
    if user.role == "administrator":
        return True
    if user.role == "investigator":
        return investigation.created_by == user.id
    if user.role == "reviewer":
        return investigation.assigned_reviewer_id == user.id
    return False


def can_modify_investigation(user, investigation) -> bool:
    """Object-level check: only the owning investigator may edit/delete."""
    if not user or not user.is_authenticated or not user.is_active:
        return False
    return user.role == "investigator" and investigation.created_by == user.id


def can_view_evidence(user, evidence) -> bool:
    """Object-level check: mirrors permission on the parent investigation."""
    return can_view_investigation(user, evidence.investigation)


def can_modify_evidence(user, evidence) -> bool:
    """Object-level check: only the collecting investigator may update/delete."""
    if not user or not user.is_authenticated or not user.is_active:
        return False
    return (
        user.role == "investigator"
        and evidence.collected_by == user.id
        and evidence.investigation.created_by == user.id
    )


def can_review_evidence(user, evidence) -> bool:
    """Object-level check: only the reviewer assigned to the investigation may review."""
    if not user or not user.is_authenticated or not user.is_active:
        return False
    return (
        user.role == "reviewer"
        and evidence.investigation.assigned_reviewer_id == user.id
    )
