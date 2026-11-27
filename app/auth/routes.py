"""Authentication routes: register, login, and logout."""

from datetime import timedelta
from flask import current_app, flash, redirect, render_template, request, session, url_for
from flask_login import current_user, login_required, login_user, logout_user

from app.auth import auth_bp
from app.auth.forms import ChangePasswordForm, LoginForm, RegisterForm
from app.extensions import db
from app.models import User, utcnow
from app.security import is_safe_redirect_url, log_audit_event


@auth_bp.route("/register", methods=["GET", "POST"])
def register():
    """Register a new user account with least-privilege default role (investigator)."""
    if current_user.is_authenticated:
        return redirect(url_for("main.dashboard"))

    form = RegisterForm()
    if form.validate_on_submit():
        normalised_email = form.email.data.strip().lower()
        existing = User.query.filter_by(email=normalised_email).first()
        if existing is not None:
            flash("An account with that email address already exists.", "danger")
            return render_template("auth/register.html", form=form)

        # Always assign 'investigator' on the server regardless of any extra POST params
        user = User(
            name=form.name.data.strip(),
            email=normalised_email,
            role="investigator",
            is_active=True,
        )
        user.set_password(form.password.data)
        db.session.add(user)
        db.session.commit()

        log_audit_event(
            action="user_registered",
            actor=user,
            target_type="user",
            target_id=user.id,
            details="Self-registered investigator account.",
        )

        flash("Account created successfully. Please sign in.", "success")
        return redirect(url_for("auth.login"))

    return render_template("auth/register.html", form=form)


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    """Authenticate a user, enforce lockout & active status, and start a timed session."""
    if current_user.is_authenticated:
        return redirect(url_for("main.dashboard"))

    form = LoginForm()
    if form.validate_on_submit():
        normalised_email = form.email.data.strip().lower()
        user = User.query.filter_by(email=normalised_email).first()
        now = utcnow()

        if user is None:
            log_audit_event(
                action="login_failed",
                actor_email=normalised_email,
                details="Invalid credentials (unknown email).",
            )
            flash("Invalid email or password.", "danger")
            return render_template("auth/login.html", form=form), 401

        # Check temporary account lockout
        if user.locked_until and user.locked_until > now:
            log_audit_event(
                action="login_failed",
                actor=user,
                target_type="user",
                target_id=user.id,
                details="Login attempt while account temporarily locked.",
            )
            flash(
                "Account temporarily locked due to multiple failed attempts. Please try again later.",
                "danger",
            )
            return render_template("auth/login.html", form=form), 429

        # Verify password hash
        if not user.check_password(form.password.data):
            user.failed_login_attempts += 1
            max_attempts = current_app.config.get("MAX_FAILED_LOGIN_ATTEMPTS", 5)
            lock_minutes = current_app.config.get("LOCKOUT_MINUTES", 15)
            if user.failed_login_attempts >= max_attempts:
                user.locked_until = now + timedelta(minutes=lock_minutes)
            db.session.commit()

            log_audit_event(
                action="login_failed",
                actor=user,
                target_type="user",
                target_id=user.id,
                details=f"Invalid password (attempt {user.failed_login_attempts}).",
            )
            flash("Invalid email or password.", "danger")
            return render_template("auth/login.html", form=form), 401

        # Verify account is active only after password succeeds (prevents enumeration)
        if not user.is_active:
            log_audit_event(
                action="login_failed",
                actor=user,
                target_type="user",
                target_id=user.id,
                details="Login attempt on deactivated account.",
            )
            flash("Your account has been deactivated. Contact an administrator.", "danger")
            return render_template("auth/login.html", form=form), 403

        # Successful login: reset lockout counters and start permanent timed session
        user.failed_login_attempts = 0
        user.locked_until = None

        login_user(user)
        session.permanent = True

        log_audit_event(
            action="login_success",
            actor=user,
            target_type="user",
            target_id=user.id,
            details="User signed in.",
            commit=False,
        )
        db.session.commit()

        next_page = request.args.get("next")
        if is_safe_redirect_url(next_page):
            return redirect(next_page)
        return redirect(url_for("main.dashboard"))

    return render_template("auth/login.html", form=form)


@auth_bp.route("/logout", methods=["POST"])
@login_required
def logout():
    """Log out the current user and clear session state."""
    log_audit_event(
        action="logout",
        actor=current_user,
        target_type="user",
        target_id=current_user.id,
        details="User signed out.",
    )
    logout_user()
    session.clear()
    flash("You have been signed out.", "info")
    return redirect(url_for("auth.login"))


@auth_bp.route("/change-password", methods=["GET", "POST"])
@login_required
def change_password():
    """Allow an authenticated user to view profile details and update their password."""
    form = ChangePasswordForm()
    if form.validate_on_submit():
        if not current_user.check_password(form.current_password.data):
            log_audit_event(
                action="password_change_failed",
                actor=current_user,
                target_type="user",
                target_id=current_user.id,
                details="Incorrect current password provided.",
            )
            flash("Current password is incorrect.", "danger")
            return render_template("auth/change_password.html", form=form), 400

        if form.current_password.data == form.new_password.data:
            flash("New password must be different from your current password.", "warning")
            return render_template("auth/change_password.html", form=form), 400

        current_user.set_password(form.new_password.data)

        log_audit_event(
            action="password_changed",
            actor=current_user,
            target_type="user",
            target_id=current_user.id,
            details="User updated account password.",
            commit=False,
        )
        db.session.commit()
        flash("Your password has been updated successfully.", "success")
        return redirect(url_for("main.dashboard"))

    return render_template("auth/change_password.html", form=form)
