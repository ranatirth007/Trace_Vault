"""WTForms for administrator user management."""

from flask_wtf import FlaskForm
from wtforms import PasswordField, SelectField, StringField, SubmitField
from wtforms.validators import DataRequired, Email, Length

from app.security import validate_password_complexity

ROLE_CHOICES = [
    ("investigator", "Investigator"),
    ("reviewer", "Reviewer"),
    ("administrator", "Administrator"),
]


class AdminCreateUserForm(FlaskForm):
    """Form for administrators to create a new user account."""

    name = StringField(
        "Full Name",
        validators=[DataRequired(), Length(min=2, max=120)],
    )
    email = StringField(
        "Email Address",
        validators=[DataRequired(), Email(), Length(max=255)],
    )
    role = SelectField(
        "Role",
        choices=ROLE_CHOICES,
        validators=[DataRequired()],
    )
    password = PasswordField(
        "Initial Password",
        validators=[DataRequired(), Length(min=10, max=128), validate_password_complexity],
    )
    submit = SubmitField("Create User")


class AdminEditUserForm(FlaskForm):
    """Form for administrators to edit user details and role."""

    name = StringField(
        "Full Name",
        validators=[DataRequired(), Length(min=2, max=120)],
    )
    email = StringField(
        "Email Address",
        validators=[DataRequired(), Email(), Length(max=255)],
    )
    role = SelectField(
        "Role",
        choices=ROLE_CHOICES,
        validators=[DataRequired()],
    )
    submit = SubmitField("Save Changes")
