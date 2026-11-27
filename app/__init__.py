"""TraceVault Flask application factory."""

import os
from flask import Flask, render_template
from sqlalchemy import event
from sqlalchemy.engine import Engine

from app.config import config_by_name
from app.extensions import csrf, db, login_manager


@event.listens_for(Engine, "connect")
def _set_sqlite_pragma(dbapi_connection, connection_record):
    """Enforce SQLite foreign key constraints and concurrency-safe locking."""
    cursor = dbapi_connection.cursor()
    cursor.execute("PRAGMA foreign_keys=ON")
    cursor.execute("PRAGMA busy_timeout=5000")
    cursor.execute("PRAGMA journal_mode=WAL")
    cursor.close()


def create_app(config_name: str | None = None) -> Flask:
    """Create and configure the TraceVault Flask application."""
    if config_name is None:
        config_name = os.environ.get("FLASK_ENV", "development")

    app = Flask(__name__, instance_relative_config=True)
    config_cls = config_by_name.get(config_name, config_by_name["development"])
    if config_name == "production":
        app.config.from_object(config_cls())
    else:
        app.config.from_object(config_cls)

    # Ensure instance and isolated upload directories exist
    os.makedirs(app.instance_path, exist_ok=True)
    os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)

    # Initialise extensions
    db.init_app(app)
    login_manager.init_app(app)
    csrf.init_app(app)

    # Import models so SQLAlchemy registers all tables
    from app import models  # noqa: F401

    # Register blueprints
    from app.admin import admin_bp
    from app.auth import auth_bp
    from app.evidence import evidence_bp
    from app.investigations import investigations_bp
    from app.main import main_bp

    app.register_blueprint(admin_bp)
    app.register_blueprint(auth_bp)
    app.register_blueprint(evidence_bp)
    app.register_blueprint(investigations_bp)
    app.register_blueprint(main_bp)

    # Register CLI commands
    _register_cli(app)

    # Create database tables
    with app.app_context():
        db.create_all()

    # Security headers on every response
    @app.after_request
    def _apply_security_headers(response):
        from flask_login import current_user

        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "style-src 'self' https://cdn.jsdelivr.net 'unsafe-inline'; "
            "script-src 'self' https://cdn.jsdelivr.net; "
            "font-src 'self' https://cdn.jsdelivr.net; "
            "img-src 'self' data:; "
            "frame-ancestors 'none';"
        )
        if current_user.is_authenticated:
            response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
            response.headers["Pragma"] = "no-cache"
        return response

    # Generic error handlers (no stack traces or internal details leaked)
    @app.errorhandler(403)
    def forbidden_error(error):
        return render_template("errors/403.html"), 403

    @app.errorhandler(404)
    def not_found_error(error):
        return render_template("errors/404.html"), 404

    @app.errorhandler(500)
    def internal_error(error):
        db.session.rollback()
        return render_template("errors/500.html"), 500

    return app


def _register_cli(app: Flask) -> None:
    """Register Flask CLI helper commands."""
    import click
    from app.models import User

    @app.cli.command("create-admin")
    @click.option("--name", prompt="Admin full name")
    @click.option("--email", prompt="Admin email")
    @click.option("--password", prompt=True, hide_input=True, confirmation_prompt=True)
    def create_admin_cmd(name: str, email: str, password: str):
        """Bootstrap an administrator account without hardcoding credentials."""
        normalised_email = email.strip().lower()
        if User.query.filter_by(email=normalised_email).first():
            click.echo("Error: A user with that email already exists.")
            return
        admin_user = User(
            name=name.strip(),
            email=normalised_email,
            role="administrator",
            is_active=True,
        )
        admin_user.set_password(password)
        db.session.add(admin_user)
        db.session.commit()
        click.echo(f"Administrator '{admin_user.email}' created successfully.")
