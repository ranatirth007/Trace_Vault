"""Database models for TraceVault using SQLAlchemy ORM.

Defines the six core entities:
1. User (USERS)
2. Investigation (INVESTIGATIONS)
3. Evidence (EVIDENCE)
4. ChainOfCustody (CHAIN_OF_CUSTODY) - append-only at the application layer
5. EvidenceReview (EVIDENCE_REVIEWS)
6. AuditLog (AUDIT_LOGS)
"""

from datetime import datetime, timezone
import hashlib
import json
from flask_login import UserMixin
from werkzeug.security import check_password_hash, generate_password_hash

from app.extensions import db, login_manager


def utcnow():
    """Return current naive UTC datetime for SQLite storage."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


class User(UserMixin, db.Model):
    """Registered system user with role-based access control."""

    __tablename__ = "users"

    VALID_ROLES = ("administrator", "investigator", "reviewer")

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    name = db.Column(db.String(120), nullable=False)
    email = db.Column(db.String(255), nullable=False, unique=True, index=True)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(32), nullable=False, default="investigator")
    is_active = db.Column(db.Boolean, nullable=False, default=True)
    failed_login_attempts = db.Column(db.Integer, nullable=False, default=0)
    locked_until = db.Column(db.DateTime, nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)

    __table_args__ = (
        db.CheckConstraint(
            "role IN ('administrator', 'investigator', 'reviewer')",
            name="ck_users_role",
        ),
    )

    # Relationships
    created_investigations = db.relationship(
        "Investigation",
        foreign_keys="Investigation.created_by",
        back_populates="creator",
        lazy="dynamic",
    )
    assigned_investigations = db.relationship(
        "Investigation",
        foreign_keys="Investigation.assigned_reviewer_id",
        back_populates="assigned_reviewer",
        lazy="dynamic",
    )
    collected_evidence = db.relationship(
        "Evidence",
        foreign_keys="Evidence.collected_by",
        back_populates="collector",
        lazy="dynamic",
    )
    custody_actions = db.relationship(
        "ChainOfCustody",
        foreign_keys="ChainOfCustody.performed_by",
        back_populates="actor",
        lazy="dynamic",
    )
    evidence_reviews = db.relationship(
        "EvidenceReview",
        foreign_keys="EvidenceReview.reviewer_id",
        back_populates="reviewer",
        lazy="dynamic",
    )
    audit_logs = db.relationship(
        "AuditLog",
        foreign_keys="AuditLog.actor_id",
        back_populates="actor",
        lazy="dynamic",
    )

    def set_password(self, raw_password: str) -> None:
        """Hash and store a plaintext password securely."""
        self.password_hash = generate_password_hash(raw_password)

    def check_password(self, raw_password: str) -> bool:
        """Verify a candidate password against the stored hash."""
        return check_password_hash(self.password_hash, raw_password)

    def __repr__(self) -> str:
        return f"<User {self.id}: {self.email} ({self.role})>"


@login_manager.user_loader
def load_user(user_id: str):
    """Flask-Login callback to reload a user from the session."""
    try:
        return db.session.get(User, int(user_id))
    except (TypeError, ValueError):
        return None


class Investigation(db.Model):
    """Cybersecurity investigation / case record."""

    __tablename__ = "investigations"

    VALID_SEVERITIES = ("low", "medium", "high", "critical")
    VALID_STATUSES = ("open", "in_progress", "closed")

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    title = db.Column(db.String(200), nullable=False)
    description = db.Column(db.Text, nullable=False)
    severity = db.Column(db.String(20), nullable=False, default="medium")
    status = db.Column(db.String(20), nullable=False, default="open")
    created_by = db.Column(
        db.Integer,
        db.ForeignKey("users.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    assigned_reviewer_id = db.Column(
        db.Integer,
        db.ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)
    updated_at = db.Column(db.DateTime, nullable=False, default=utcnow, onupdate=utcnow)

    __table_args__ = (
        db.CheckConstraint(
            "severity IN ('low', 'medium', 'high', 'critical')",
            name="ck_investigations_severity",
        ),
        db.CheckConstraint(
            "status IN ('open', 'in_progress', 'closed')",
            name="ck_investigations_status",
        ),
    )

    creator = db.relationship(
        "User",
        foreign_keys=[created_by],
        back_populates="created_investigations",
    )
    assigned_reviewer = db.relationship(
        "User",
        foreign_keys=[assigned_reviewer_id],
        back_populates="assigned_investigations",
    )
    evidence_items = db.relationship(
        "Evidence",
        back_populates="investigation",
        lazy="dynamic",
    )

    def __repr__(self) -> str:
        return f"<Investigation {self.id}: {self.title}>"


class Evidence(db.Model):
    """Digital evidence metadata and integrity hash record."""

    __tablename__ = "evidence"

    VALID_TYPES = (
        "disk_image",
        "log_file",
        "memory_dump",
        "network_capture",
        "document",
        "other",
    )
    VALID_STATUSES = (
        "pending",
        "verification_requested",
        "reviewed",
        "verified",
        "mismatch",
    )

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    investigation_id = db.Column(
        db.Integer,
        db.ForeignKey("investigations.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    evidence_name = db.Column(db.String(200), nullable=False)
    evidence_type = db.Column(db.String(40), nullable=False)
    description = db.Column(db.Text, nullable=False)
    sha256_hash = db.Column(db.String(64), nullable=False)
    stored_filename = db.Column(db.String(255), nullable=True)
    original_filename = db.Column(db.String(255), nullable=True)
    collected_by = db.Column(
        db.Integer,
        db.ForeignKey("users.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    collection_date = db.Column(db.DateTime, nullable=False, default=utcnow)
    verification_status = db.Column(db.String(32), nullable=False, default="pending")
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)
    updated_at = db.Column(db.DateTime, nullable=False, default=utcnow, onupdate=utcnow)

    __table_args__ = (
        db.CheckConstraint(
            "evidence_type IN ('disk_image', 'log_file', 'memory_dump', 'network_capture', 'document', 'other')",
            name="ck_evidence_type",
        ),
        db.CheckConstraint(
            "verification_status IN ('pending', 'verification_requested', 'reviewed', 'verified', 'mismatch')",
            name="ck_evidence_verification_status",
        ),
    )

    investigation = db.relationship("Investigation", back_populates="evidence_items")
    collector = db.relationship(
        "User",
        foreign_keys=[collected_by],
        back_populates="collected_evidence",
    )
    custody_records = db.relationship(
        "ChainOfCustody",
        back_populates="evidence",
        order_by="ChainOfCustody.timestamp.asc(), ChainOfCustody.id.asc()",
        lazy="dynamic",
    )
    reviews = db.relationship(
        "EvidenceReview",
        back_populates="evidence",
        order_by="EvidenceReview.reviewed_at.desc(), EvidenceReview.id.desc()",
        lazy="dynamic",
    )

    def __repr__(self) -> str:
        return f"<Evidence {self.id}: {self.evidence_name}>"


class ChainOfCustody(db.Model):
    """Hash-chained, application-layer append-only evidence handling history."""

    __tablename__ = "chain_of_custody"

    GENESIS_HASH = "0" * 64

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    evidence_id = db.Column(
        db.Integer,
        db.ForeignKey("evidence.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    performed_by = db.Column(
        db.Integer,
        db.ForeignKey("users.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    action = db.Column(db.String(100), nullable=False)
    previous_status = db.Column(db.String(32), nullable=True)
    new_status = db.Column(db.String(32), nullable=True)
    notes = db.Column(db.Text, nullable=True)
    timestamp = db.Column(db.DateTime, nullable=False, default=utcnow, index=True)
    previous_hash = db.Column(db.String(64), nullable=True)
    entry_hash = db.Column(db.String(64), nullable=True)

    evidence = db.relationship("Evidence", back_populates="custody_records")
    actor = db.relationship(
        "User",
        foreign_keys=[performed_by],
        back_populates="custody_actions",
    )

    @staticmethod
    def compute_entry_hash(
        evidence_id: int,
        performed_by: int,
        action: str,
        previous_status: str | None,
        new_status: str | None,
        notes: str | None,
        timestamp: datetime,
        previous_hash: str,
    ) -> str:
        """Compute deterministic SHA-256 digest linking this custody entry to the previous one."""
        payload = json.dumps(
            {
                "evidence_id": evidence_id,
                "performed_by": performed_by,
                "action": action,
                "previous_status": previous_status,
                "new_status": new_status,
                "notes": notes,
                "timestamp": timestamp.replace(microsecond=0).isoformat(),
                "previous_hash": previous_hash,
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    def __repr__(self) -> str:
        return f"<ChainOfCustody {self.id}: Evidence {self.evidence_id} - {self.action}>"


class EvidenceReview(db.Model):
    """Formal verification and review decision recorded by a Reviewer."""

    __tablename__ = "evidence_reviews"

    VALID_DECISIONS = ("verified", "rejected", "needs_info")

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    evidence_id = db.Column(
        db.Integer,
        db.ForeignKey("evidence.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    reviewer_id = db.Column(
        db.Integer,
        db.ForeignKey("users.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    decision = db.Column(db.String(32), nullable=False)
    calculated_hash = db.Column(db.String(64), nullable=True)
    hash_matched = db.Column(db.Boolean, nullable=True)
    notes = db.Column(db.Text, nullable=False)
    reviewed_at = db.Column(db.DateTime, nullable=False, default=utcnow, index=True)

    __table_args__ = (
        db.CheckConstraint(
            "decision IN ('verified', 'rejected', 'needs_info')",
            name="ck_evidence_reviews_decision",
        ),
    )

    evidence = db.relationship("Evidence", back_populates="reviews")
    reviewer = db.relationship(
        "User",
        foreign_keys=[reviewer_id],
        back_populates="evidence_reviews",
    )

    def __repr__(self) -> str:
        return f"<EvidenceReview {self.id}: Evidence {self.evidence_id} ({self.decision})>"


class AuditLog(db.Model):
    """System-wide security and operational audit trail."""

    __tablename__ = "audit_logs"

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    actor_id = db.Column(
        db.Integer,
        db.ForeignKey("users.id", ondelete="RESTRICT"),
        nullable=True,
        index=True,
    )
    actor_email = db.Column(db.String(255), nullable=True)
    action = db.Column(db.String(80), nullable=False, index=True)
    target_type = db.Column(db.String(50), nullable=True)
    target_id = db.Column(db.Integer, nullable=True)
    details = db.Column(db.Text, nullable=True)
    timestamp = db.Column(db.DateTime, nullable=False, default=utcnow, index=True)

    actor = db.relationship(
        "User",
        foreign_keys=[actor_id],
        back_populates="audit_logs",
    )

    def __repr__(self) -> str:
        return f"<AuditLog {self.id}: {self.action}>"
