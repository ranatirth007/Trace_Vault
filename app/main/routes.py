"""Routes for the main blueprint."""

from flask import render_template

from app.main import main_bp


@main_bp.route("/")
def index():
    """Render the TraceVault landing / status page."""
    return render_template("main/index.html")
