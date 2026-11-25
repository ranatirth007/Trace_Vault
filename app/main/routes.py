"""Routes for the main blueprint and role-based dashboards."""

from flask import redirect, render_template, url_for
from flask_login import current_user, login_required

from app.main import main_bp
from app.models import AuditLog, ChainOfCustody, Evidence, EvidenceReview, Investigation, User


@main_bp.route("/")
def index():
    """Render the TraceVault landing page or redirect signed-in users to dashboard."""
    if current_user.is_authenticated:
        return redirect(url_for("main.dashboard"))
    return render_template("main/index.html")


@main_bp.route("/dashboard")
@login_required
def dashboard():
    """Render role-specific dashboard statistics and recent activity."""
    stats = {}
    recent_items = []

    if current_user.role == "administrator":
        stats = {
            "total_users": User.query.count(),
            "total_investigations": Investigation.query.count(),
            "total_evidence": Evidence.query.count(),
            "pending_reviews": Evidence.query.filter(
                Evidence.verification_status.in_(["pending", "verification_requested"])
            ).count(),
        }
        recent_items = (
            AuditLog.query.order_by(AuditLog.timestamp.desc(), AuditLog.id.desc())
            .limit(8)
            .all()
        )
    elif current_user.role == "investigator":
        my_invs = Investigation.query.filter_by(created_by=current_user.id)
        my_ev = Evidence.query.join(Investigation).filter(
            Investigation.created_by == current_user.id
        )
        stats = {
            "my_investigations": my_invs.count(),
            "evidence_registered": my_ev.count(),
            "pending_verification": my_ev.filter(
                Evidence.verification_status.in_(["pending", "verification_requested"])
            ).count(),
        }
        recent_items = (
            ChainOfCustody.query.join(Evidence)
            .join(Investigation)
            .filter(Investigation.created_by == current_user.id)
            .order_by(ChainOfCustody.timestamp.desc(), ChainOfCustody.id.desc())
            .limit(8)
            .all()
        )
    elif current_user.role == "reviewer":
        assigned_invs = Investigation.query.filter_by(assigned_reviewer_id=current_user.id)
        assigned_ev = Evidence.query.join(Investigation).filter(
            Investigation.assigned_reviewer_id == current_user.id
        )
        stats = {
            "assigned_investigations": assigned_invs.count(),
            "pending_reviews": assigned_ev.filter(
                Evidence.verification_status.in_(["pending", "verification_requested"])
            ).count(),
            "completed_reviews": EvidenceReview.query.filter_by(
                reviewer_id=current_user.id
            ).count(),
        }
        recent_items = (
            EvidenceReview.query.filter_by(reviewer_id=current_user.id)
            .order_by(EvidenceReview.reviewed_at.desc(), EvidenceReview.id.desc())
            .limit(8)
            .all()
        )

    return render_template(
        "main/dashboard.html",
        stats=stats,
        recent_items=recent_items,
    )
