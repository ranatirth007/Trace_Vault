"""Main blueprint for landing and role-based dashboard routes."""

from flask import Blueprint

main_bp = Blueprint("main", __name__)

from app.main import routes  # noqa: E402, F401
