"""Shared Flask extension instances.

Initialised without an app object to prevent circular imports; bound to the
application inside create_app().
"""

from flask_login import LoginManager
from flask_sqlalchemy import SQLAlchemy
from flask_wtf.csrf import CSRFProtect

db = SQLAlchemy()
login_manager = LoginManager()
csrf = CSRFProtect()

# Redirect unauthenticated users to the login route
login_manager.login_view = "auth.login"
login_manager.login_message = "Please sign in to access TraceVault."
login_manager.login_message_category = "warning"
login_manager.session_protection = "strong"
