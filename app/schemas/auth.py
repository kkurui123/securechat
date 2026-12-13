from datetime import datetime
from typing import Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    EmailStr,
    Field,
    field_validator,
    model_validator,
)


# =========================================================
# GUARD REGISTRATION
# =========================================================


class Registration(BaseModel):
    model_config = ConfigDict(extra="forbid")

    full_name: str = Field(
        min_length=2,
        max_length=120,
    )

    email: EmailStr

    phone: str = Field(
        pattern=r"^[0-9]{10}$",
    )

    zone: Literal[
        "Gate A",
        "Gate B",
        "Gate C",
        "Gate D",
        "Gate E",
    ]

    password: str = Field(
        min_length=12,
        max_length=128,
    )

    confirm_password: str = Field(
        min_length=12,
        max_length=128,
    )

    @field_validator("full_name", mode="before")
    @classmethod
    def clean_full_name(cls, value):
        if isinstance(value, str):
            return " ".join(value.split())

        return value

    @model_validator(mode="after")
    def passwords_match(self):
        if self.password != self.confirm_password:
            raise ValueError(
                "Passwords do not match"
            )

        return self


# =========================================================
# GUARD / ADMIN LOGIN
# =========================================================


class Login(BaseModel):
    model_config = ConfigDict(extra="forbid")

    identifier: str = Field(
        min_length=1,
        max_length=320,
    )

    password: str = Field(
        min_length=1,
        max_length=128,
    )


# =========================================================
# REGISTRATION STATUS CHECK
# =========================================================


class RegistrationStatusInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: EmailStr

    phone: str = Field(
        pattern=r"^[0-9]{10}$",
    )


# =========================================================
# CREATE OR REOPEN A CONVERSATION
# =========================================================


class ConversationInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    guard_id: str = Field(
        min_length=36,
        max_length=36,
    )


# =========================================================
# ENCRYPTED MESSAGE
# =========================================================


class MessageInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    client_message_id: str = Field(
        pattern=(
            r"^[0-9a-fA-F]{8}-"
            r"[0-9a-fA-F]{4}-"
            r"[0-9a-fA-F]{4}-"
            r"[0-9a-fA-F]{4}-"
            r"[0-9a-fA-F]{12}$"
        ),
    )

    kind: Literal[
        "TEXT",
        "PHOTO",
    ]

    ciphertext: str = Field(
        min_length=1,
        max_length=2800000,
    )


# =========================================================
# GUARD INCIDENT REPORT
# =========================================================


class IncidentInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    report_type: Literal[
        "CONVERSATION",
        "GUARD",
        "SECURITY_INCIDENT",
        "EXAM_SECURITY",
        "OTHER",
    ]

    title: str = Field(
        min_length=3,
        max_length=160,
    )

    description: str = Field(
        min_length=5,
        max_length=4000,
    )

    location: str | None = Field(
        default=None,
        min_length=1,
        max_length=160,
    )

    incident_time: datetime | None = None

    priority: Literal[
        "LOW",
        "MEDIUM",
        "HIGH",
        "CRITICAL",
    ] = "MEDIUM"

    conversation_id: str | None = Field(
        default=None,
        min_length=36,
        max_length=36,
    )

    reported_guard_id: str | None = Field(
        default=None,
        min_length=36,
        max_length=36,
    )


# =========================================================
# SUPERVISOR INCIDENT REVIEW
# =========================================================


class SupervisorReviewInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    decision: Literal[
        "APPROVE",
        "REJECT",
        "CLOSE",
    ]

    notes: str | None = Field(
        default=None,
        min_length=1,
        max_length=4000,
    )

    rejection_reason: str | None = Field(
        default=None,
        min_length=3,
        max_length=1000,
    )

    @model_validator(mode="after")
    def validate_rejection(self):
        if self.decision == "REJECT" and not self.rejection_reason:
            raise ValueError(
                "A rejection reason is required when rejecting "
                "an incident"
            )

        return self


# =========================================================
# SUPERVISOR FORWARD TO FORENSICS
# =========================================================


class ForwardToForensicsInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    forensic_officer_id: str = Field(
        min_length=36,
        max_length=36,
    )

    notes: str | None = Field(
        default=None,
        min_length=1,
        max_length=4000,
    )


# =========================================================
# FORENSIC CLASSIFICATION
# =========================================================


class ForensicClassificationInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    classification: Literal[
        "EXAM_SECURITY_BREACH",
        "GUARD_MISCONDUCT",
        "DATA_BREACH",
        "UNAUTHORIZED_ACCESS",
        "MESSAGE_TAMPERING",
        "FALSE_REPORT",
        "OTHER",
    ]

    notes: str | None = Field(
        default=None,
        min_length=1,
        max_length=4000,
    )


# =========================================================
# FORENSIC REPORT GENERATION
# =========================================================


class ForensicReportInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    summary: str = Field(
        min_length=5,
        max_length=8000,
    )

    findings: str | None = Field(
        default=None,
        min_length=1,
        max_length=8000,
    )

    recommendations: str | None = Field(
        default=None,
        min_length=1,
        max_length=8000,
    )


# =========================================================
# SUPERVISOR MESSAGE TO ADMIN
# =========================================================


class SupervisorAdminMessageInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    incident_id: str | None = Field(
        default=None,
        min_length=36,
        max_length=36,
    )

    subject: str = Field(
        min_length=3,
        max_length=160,
    )

    message: str = Field(
        min_length=5,
        max_length=4000,
    )


# =========================================================
# ADMIN INCIDENT DECISION
# =========================================================


class Decision(BaseModel):
    model_config = ConfigDict(extra="forbid")

    decision: Literal[
        "APPROVED",
        "REJECTED",
    ]


# =========================================================
# ADMIN GUARD ACCOUNT STATUS
# =========================================================


class StatusInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    active: bool


# =========================================================
# ADMIN GUARD APPROVAL
# =========================================================


class GuardApprovalInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    decision: Literal[
        "APPROVE",
        "REJECT",
    ]

    rejection_reason: str | None = Field(
        default=None,
        min_length=3,
        max_length=1000,
    )

    @model_validator(mode="after")
    def validate_rejection(self):
        if self.decision == "REJECT" and not self.rejection_reason:
            raise ValueError(
                "A rejection reason is required when rejecting "
                "a guard registration"
            )

        return self


# =========================================================
# SUPERVISOR GUARD REJECTION
# =========================================================


class GuardRejectionInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    rejection_reason: str = Field(
        min_length=3,
        max_length=1000,
    )


# =========================================================
# SUPERVISOR REQUESTS EVIDENCE FROM GUARD
# =========================================================


class EvidenceRequestInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    request_message: str = Field(
        min_length=5,
        max_length=2000,
    )

    requested_from: str | None = Field(
        default=None,
        min_length=36,
        max_length=36,
    )


# =========================================================
# GUARD UPLOADS EVIDENCE
# =========================================================


class EvidenceUploadInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    request_id: str | None = Field(
        default=None,
        min_length=36,
        max_length=36,
    )

    evidence_type: Literal[
        "PHOTO",
        "DOCUMENT",
        "VIDEO",
        "AUDIO",
        "DEVICE_LOG",
        "CCTV",
        "OTHER",
    ] = "OTHER"

    file_name: str = Field(
        min_length=1,
        max_length=255,
    )

    file_url: str = Field(
        min_length=1,
        max_length=2000,
    )

    file_hash: str | None = Field(
        default=None,
        min_length=16,
        max_length=256,
    )

    description: str | None = Field(
        default=None,
        min_length=1,
        max_length=2000,
    )

    collected_at: datetime | None = None


# =========================================================
# FORENSIC EVIDENCE EXAMINATION
# =========================================================


class EvidenceExaminationInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    examination_type: Literal[
        "FILE_ANALYSIS",
        "METADATA",
        "IMAGE_ANALYSIS",
        "LOG_ANALYSIS",
        "HASH_VERIFICATION",
        "VIDEO_ANALYSIS",
        "AUDIO_ANALYSIS",
        "OTHER",
    ] = "OTHER"

    tool_used: str | None = Field(
        default=None,
        min_length=1,
        max_length=255,
    )

    findings: str = Field(
        min_length=5,
        max_length=8000,
    )

    result_hash: str | None = Field(
        default=None,
        min_length=16,
        max_length=256,
    )

    started_at: datetime | None = None

    completed_at: datetime | None = None

    @model_validator(mode="after")
    def validate_dates(self):
        if (
            self.started_at
            and self.completed_at
            and self.completed_at < self.started_at
        ):
            raise ValueError(
                "Examination completion time cannot be before "
                "the start time"
            )

        return self


# =========================================================
# INCIDENT TIMELINE EVENT
# =========================================================


class TimelineEventInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    event_time: datetime

    title: str = Field(
        min_length=2,
        max_length=200,
    )

    description: str | None = Field(
        default=None,
        min_length=1,
        max_length=4000,
    )

    source_type: Literal[
        "EVIDENCE",
        "WITNESS",
        "CCTV",
        "LOG",
        "SYSTEM",
        "GUARD_REPORT",
        "OTHER",
    ] = "OTHER"

    source_reference: str | None = Field(
        default=None,
        min_length=1,
        max_length=500,
    )


# =========================================================
# FORENSIC DRAFT SAVE
# =========================================================


class ForensicDraftInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    classification: Literal[
        "EXAM_SECURITY_BREACH",
        "GUARD_MISCONDUCT",
        "DATA_BREACH",
        "UNAUTHORIZED_ACCESS",
        "MESSAGE_TAMPERING",
        "FALSE_REPORT",
        "OTHER",
    ] | None = None

    summary: str | None = Field(
        default=None,
        min_length=1,
        max_length=8000,
    )

    notes: str | None = Field(
        default=None,
        min_length=1,
        max_length=8000,
    )

    conclusion: str | None = Field(
        default=None,
        min_length=1,
        max_length=8000,
    )

    recommendations: str | None = Field(
        default=None,
        min_length=1,
        max_length=8000,
    )

    report_text: str | None = Field(
        default=None,
        min_length=1,
        max_length=12000,
    )


# =========================================================
# FORENSIC FINAL REPORT SUBMISSION
# =========================================================


class ForensicSubmitInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    classification: Literal[
        "EXAM_SECURITY_BREACH",
        "GUARD_MISCONDUCT",
        "DATA_BREACH",
        "UNAUTHORIZED_ACCESS",
        "MESSAGE_TAMPERING",
        "FALSE_REPORT",
        "OTHER",
    ]

    summary: str = Field(
        min_length=10,
        max_length=8000,
    )

    notes: str | None = Field(
        default=None,
        min_length=1,
        max_length=8000,
    )

    conclusion: str = Field(
        min_length=10,
        max_length=8000,
    )

    recommendations: str | None = Field(
        default=None,
        min_length=1,
        max_length=8000,
    )

    report_text: str = Field(
        min_length=20,
        max_length=12000,
    )


# =========================================================
# SUPERVISOR FINAL DECISION
# =========================================================


class SupervisorFinalDecisionInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    decision: Literal[
        "CLOSE",
        "REQUEST_FURTHER_INVESTIGATION",
        "ESCALATE",
    ]

    comment: str | None = Field(
        default=None,
        min_length=3,
        max_length=4000,
    )

    @model_validator(mode="after")
    def validate_comment(self):
        if (
            self.decision in {
                "REQUEST_FURTHER_INVESTIGATION",
                "ESCALATE",
            }
            and not self.comment
        ):
            raise ValueError(
                "A comment is required when requesting further "
                "investigation or escalating"
            )

        return self
