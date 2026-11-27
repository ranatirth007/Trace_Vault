"""WTForms for user registration and login."""

from flask_wtf import FlaskForm
from wtforms import PasswordField, StringField, SubmitField
from wtforms.validators import DataRequired, Email, EqualTo, Length

from app.security import validate_password_complexity


class LoginForm(FlaskForm):
    """Login form with email and password."""

    email = StringField(
        "Email Address",
        validators=[DataRequired(), Email(), Length(max=255)],
    )
    password = PasswordField(
        "Password",
        validators=[DataRequired(), Length(min=1, max=128)],
    )
    submit = SubmitField("Sign In")


class RegisterForm(FlaskForm):
    """Registration form for new investigator accounts."""

    name = StringField(
        "Full Name",
        validators=[DataRequired(), Length(min=2, max=120)],
    )
    email = StringField(
        "Email Address",
        validators=[DataRequired(), Email(), Length(max=255)],
    )
    password = PasswordField(
        "Password",
        validators=[DataRequired(), Length(min=10, max=128), validate_password_complexity],
    )
    confirm_password = PasswordField(
        "Confirm Password",
        validators=[
            DataRequired(),
            EqualTo("password", message="Passwords must match."),
        ],
    )
    submit = SubmitField("Create Account")


class ChangePasswordForm(FlaskForm):
    """Form for authenticated users to change their password."""

    current_password = PasswordField(
        "Current Password",
        validators=[DataRequired(), Length(min=1, max=128)],
    )
    new_password = PasswordField(
        "New Password",
        validators=[DataRequired(), Length(min=10, max=128), validate_password_complexity],
    )
    confirm_new_password = PasswordField(
        "Confirm New Password",
        validators=[
            DataRequired(),
            EqualTo("new_password", message="New passwords must match."),
        ],
    )
    submit = SubmitField("Update Password")
