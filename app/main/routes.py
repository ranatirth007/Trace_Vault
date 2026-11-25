"""Routes for the main blueprint."""

from flask import redirect, render_template, url_for
from flask_login import current_user, login_required

from app.main import main_bp


@main_bp.route("/")
def index():
    """Render the TraceVault landing page or redirect signed-in users to dashboard."""
    if current_user.is_authenticated:
        return redirect(url_for("main.dashboard"))
    return render_template("main/index.html")


@main_bp.route("/dashboard")
@login_required
def dashboard():
    """Render the role-appropriate dashboard for the signed-in user."""
    return render_template("main/dashboard.html")
