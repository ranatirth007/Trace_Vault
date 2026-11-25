"""Investigations blueprint."""

from flask import Blueprint

investigations_bp = Blueprint(
    "investigations", __name__, url_prefix="/investigations"
)

from app.investigations import routes  # noqa: E402, F401
