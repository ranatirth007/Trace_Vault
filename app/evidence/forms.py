"""WTForms for evidence registration, updates, and reviewer verification."""

import re
from flask_wtf import FlaskForm
from flask_wtf.file import FileField
from wtforms import SelectField, StringField, SubmitField, TextAreaField
from wtforms.validators import DataRequired, Length, Optional, ValidationError


EVIDENCE_TYPE_CHOICES = [
    ("disk_image", "Disk Image"),
    ("log_file", "Log File"),
    ("memory_dump", "Memory Dump"),
    ("network_capture", "Network Capture"),
    ("document", "Document"),
    ("other", "Other"),
]

REVIEW_DECISION_CHOICES = [
    ("verified", "Verified"),
    ("reviewed", "Reviewed (Pending Further Check)"),
    ("needs_info", "Needs More Information"),
    ("rejected", "Rejected"),
]

SHA256_PATTERN = re.compile(r"^[0-9a-fA-F]{64}$")


class EvidenceForm(FlaskForm):
    """Form for registering or updating digital evidence metadata."""

    investigation_id = SelectField(
        "Investigation",
        coerce=int,
        validators=[DataRequired()],
    )
    evidence_name = StringField(
        "Evidence Name",
        validators=[DataRequired(), Length(min=2, max=200)],
    )
    evidence_type = SelectField(
        "Evidence Type",
        choices=EVIDENCE_TYPE_CHOICES,
        validators=[DataRequired()],
    )
    description = TextAreaField(
        "Description & Collection Context",
        validators=[DataRequired(), Length(min=5, max=4000)],
    )
    sha256_hash = StringField(
        "SHA-256 Hash (64 hex characters)",
        validators=[Optional(), Length(min=64, max=64)],
    )
    evidence_file = FileField(
        "Evidence File (Optional — server calculates SHA-256)",
        validators=[Optional()],
    )
    submit = SubmitField("Save Evidence")

    def validate_sha256_hash(self, field) -> None:
        """Ensure provided SHA-256 hash is 64 hexadecimal characters."""
        value = (field.data or "").strip()
        if value and not SHA256_PATTERN.match(value):
            raise ValidationError("SHA-256 hash must be exactly 64 hexadecimal characters.")


class EvidenceReviewForm(FlaskForm):
    """Form for reviewers to record verification decisions and notes."""

    decision = SelectField(
        "Verification Decision",
        choices=[
            ("verified", "Verified"),
            ("needs_info", "Needs More Information"),
            ("rejected", "Rejected"),
        ],
        validators=[DataRequired()],
    )
    notes = TextAreaField(
        "Review Notes",
        validators=[DataRequired(), Length(min=3, max=2000)],
    )
    submit = SubmitField("Submit Review")
