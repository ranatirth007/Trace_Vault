"""WTForms for investigation creation and updates."""

from flask_wtf import FlaskForm
from wtforms import SelectField, StringField, SubmitField, TextAreaField
from wtforms.validators import DataRequired, Length

SEVERITY_CHOICES = [
    ("low", "Low"),
    ("medium", "Medium"),
    ("high", "High"),
    ("critical", "Critical"),
]

STATUS_CHOICES = [
    ("open", "Open"),
    ("in_progress", "In Progress"),
    ("closed", "Closed"),
]


class InvestigationForm(FlaskForm):
    """Form for creating or updating a cybersecurity investigation."""

    title = StringField(
        "Investigation Title",
        validators=[DataRequired(), Length(min=3, max=200)],
    )
    description = TextAreaField(
        "Description",
        validators=[DataRequired(), Length(min=5, max=4000)],
    )
    severity = SelectField(
        "Severity",
        choices=SEVERITY_CHOICES,
        validators=[DataRequired()],
    )
    status = SelectField(
        "Status",
        choices=STATUS_CHOICES,
        validators=[DataRequired()],
    )
    assigned_reviewer_id = SelectField(
        "Assign Reviewer (Optional)",
        coerce=int,
        choices=[(0, "— Unassigned —")],
    )
    submit = SubmitField("Save Investigation")
