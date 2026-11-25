"""Shared security utilities: audit logging, password policy, and safe redirects."""

import re
from urllib.parse import urlparse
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
