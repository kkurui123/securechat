import uuid
from datetime import datetime, timezone

from sqlalchemy import (
    Boolean,
    DateTime,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base


def uid() -> str:
    return str(uuid.uuid4())


def now() -> datetime:
    return datetime.now(timezone.utc)


# =========================================================
# USERS
# =========================================================


class User(Base):
    __tablename__ = "users"

    id: Mapped[str] = mapped_column(
        String(36),
        primary_key=True,
        default=uid,
    )

    full_name: Mapped[str | None] = mapped_column(
        String(120),
        nullable=True,
    )

    email: Mapped[str] = mapped_column(
        String(320),
        unique=True,
        nullable=False,
    )

    phone: Mapped[str | None] = mapped_column(
        String(10),
        unique=True,
        nullable=True,
    )

    zone: Mapped[str | None] = mapped_column(
        String(10),
        nullable=True,
    )

    password_hash: Mapped[str] = mapped_column(
        Text,
        nullable=False,
    )

    role: Mapped[str] = mapped_column(
        String(20),
        default="GUARD",
        nullable=False,
    )

    status: Mapped[str] = mapped_column(
        String(20),
        default="ACTIVE",
        nullable=False,
        server_default=text("'ACTIVE'"),
    )

    active: Mapped[bool] = mapped_column(
        Boolean,
        default=True,
        nullable=False,
    )

    is_suspended: Mapped[bool] = mapped_column(
        Boolean,
        default=False,
        nullable=False,
        server_default=text("false"),
    )

    rejection_reason: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
    )

    encryption_public_key: Mapped[str | None] = mapped_column(
        String(44),
        nullable=True,
    )

    profile_photo_url: Mapped[str | None] = mapped_column(
        String(500),
        nullable=True,
    )


# =========================================================
# CONVERSATIONS
# =========================================================


class Conversation(Base):
    __tablename__ = "conversations"

    __table_args__ = (
        UniqueConstraint(
            "guard_a",
            "guard_b",
            name="uq_conversations_guard_pair",
        ),
    )

    id: Mapped[str] = mapped_column(
        String(36),
        primary_key=True,
        default=uid,
    )

    guard_a: Mapped[str] = mapped_column(
        ForeignKey("users.id"),
        nullable=False,
    )

    guard_b: Mapped[str] = mapped_column(
        ForeignKey("users.id"),
        nullable=False,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=now,
        nullable=False,
    )


# =========================================================
# MESSAGES
# =========================================================


class Message(Base):
    __tablename__ = "messages"

    __table_args__ = (
        UniqueConstraint(
            "sender_id",
            "client_message_id",
            name="uq_messages_sender_client_id",
        ),
    )

    id: Mapped[str] = mapped_column(
        String(36),
        primary_key=True,
        default=uid,
    )

    conversation_id: Mapped[str] = mapped_column(
        ForeignKey("conversations.id"),
        index=True,
        nullable=False,
    )

    sender_id: Mapped[str] = mapped_column(
        ForeignKey("users.id"),
        nullable=False,
    )

    client_message_id: Mapped[str] = mapped_column(
        String(36),
        nullable=False,
    )

    kind: Mapped[str] = mapped_column(
        String(10),
        nullable=False,
    )

    ciphertext: Mapped[str] = mapped_column(
        Text,
        nullable=False,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=now,
        nullable=False,
    )

    delivered_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    read_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )


# =========================================================
# INCIDENTS
# =========================================================


class Incident(Base):
    __tablename__ = "incidents"

    id: Mapped[str] = mapped_column(
        String(36),
        primary_key=True,
        default=uid,
    )

    reported_by: Mapped[str] = mapped_column(
        ForeignKey("users.id"),
        nullable=False,
    )

    report_type: Mapped[str] = mapped_column(
        String(30),
        nullable=False,
    )

    conversation_id: Mapped[str | None] = mapped_column(
        ForeignKey("conversations.id"),
        nullable=True,
    )

    reported_guard_id: Mapped[str | None] = mapped_column(
        ForeignKey("users.id"),
        nullable=True,
    )

    reason: Mapped[str] = mapped_column(
        Text,
        nullable=False,
    )

    status: Mapped[str] = mapped_column(
        String(40),
        default="REPORTED",
        nullable=False,
        server_default=text("'REPORTED'"),
    )

    reviewed_by: Mapped[str | None] = mapped_column(
        ForeignKey("users.id"),
        nullable=True,
    )

    reviewed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    assigned_supervisor_id: Mapped[str | None] = mapped_column(
        ForeignKey("users.id"),
        nullable=True,
    )

    assigned_forensic_officer_id: Mapped[str | None] = mapped_column(
        ForeignKey("users.id"),
        nullable=True,
    )

    forensic_officer_id: Mapped[str | None] = mapped_column(
        ForeignKey("users.id"),
        nullable=True,
    )

    forensic_classification: Mapped[str | None] = mapped_column(
        String(100),
        nullable=True,
    )

    forensic_notes: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
    )

    forensic_report: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
    )

    forwarded_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    closed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    supervisor_decision: Mapped[str | None] = mapped_column(
        String(40),
        nullable=True,
    )

    supervisor_comment: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
    )

    supervisor_reviewed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=now,
        nullable=False,
    )


# =========================================================
# EVIDENCE REQUESTS
# =========================================================


class EvidenceRequest(Base):
    __tablename__ = "evidence_requests"

    id: Mapped[str] = mapped_column(
        String(36),
        primary_key=True,
        default=uid,
    )

    incident_id: Mapped[str] = mapped_column(
        ForeignKey("incidents.id"),
        index=True,
        nullable=False,
    )

    requested_by: Mapped[str] = mapped_column(
        ForeignKey("users.id"),
        nullable=False,
    )

    requested_from: Mapped[str] = mapped_column(
        ForeignKey("users.id"),
        index=True,
        nullable=False,
    )

    request_message: Mapped[str] = mapped_column(
        Text,
        nullable=False,
    )

    status: Mapped[str] = mapped_column(
        String(20),
        default="PENDING",
        nullable=False,
        server_default=text("'PENDING'"),
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=now,
        nullable=False,
    )

    responded_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )


# =========================================================
# INCIDENT EVIDENCE
# =========================================================


class IncidentEvidence(Base):
    __tablename__ = "incident_evidence"

    id: Mapped[str] = mapped_column(
        String(36),
        primary_key=True,
        default=uid,
    )

    incident_id: Mapped[str] = mapped_column(
        ForeignKey("incidents.id"),
        index=True,
        nullable=False,
    )

    request_id: Mapped[str | None] = mapped_column(
        ForeignKey("evidence_requests.id"),
        index=True,
        nullable=True,
    )

    uploaded_by: Mapped[str] = mapped_column(
        ForeignKey("users.id"),
        nullable=False,
    )

    evidence_type: Mapped[str] = mapped_column(
        String(30),
        default="OTHER",
        nullable=False,
        server_default=text("'OTHER'"),
    )

    file_name: Mapped[str] = mapped_column(
        Text,
        nullable=False,
    )

    file_url: Mapped[str] = mapped_column(
        Text,
        nullable=False,
    )

    file_hash: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
    )

    description: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
    )

    collected_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    uploaded_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=now,
        nullable=False,
    )

    custody_status: Mapped[str] = mapped_column(
        String(20),
        default="SUBMITTED",
        nullable=False,
        server_default=text("'SUBMITTED'"),
    )


# =========================================================
# EVIDENCE EXAMINATIONS
# =========================================================


class EvidenceExamination(Base):
    __tablename__ = "evidence_examinations"

    id: Mapped[str] = mapped_column(
        String(36),
        primary_key=True,
        default=uid,
    )

    evidence_id: Mapped[str] = mapped_column(
        ForeignKey("incident_evidence.id"),
        index=True,
        nullable=False,
    )

    incident_id: Mapped[str] = mapped_column(
        ForeignKey("incidents.id"),
        index=True,
        nullable=False,
    )

    examiner_id: Mapped[str] = mapped_column(
        ForeignKey("users.id"),
        nullable=False,
    )

    examination_type: Mapped[str] = mapped_column(
        String(40),
        default="OTHER",
        nullable=False,
        server_default=text("'OTHER'"),
    )

    tool_used: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
    )

    findings: Mapped[str] = mapped_column(
        Text,
        nullable=False,
    )

    result_hash: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
    )

    started_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    completed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=now,
        nullable=False,
    )


# =========================================================
# INCIDENT TIMELINE
# =========================================================


class IncidentTimeline(Base):
    __tablename__ = "incident_timeline"

    id: Mapped[str] = mapped_column(
        String(36),
        primary_key=True,
        default=uid,
    )

    incident_id: Mapped[str] = mapped_column(
        ForeignKey("incidents.id"),
        index=True,
        nullable=False,
    )

    event_time: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
    )

    title: Mapped[str] = mapped_column(
        String(200),
        nullable=False,
    )

    description: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
    )

    source_type: Mapped[str] = mapped_column(
        String(30),
        default="OTHER",
        nullable=False,
        server_default=text("'OTHER'"),
    )

    source_reference: Mapped[str | None] = mapped_column(
        String(500),
        nullable=True,
    )

    created_by: Mapped[str] = mapped_column(
        ForeignKey("users.id"),
        nullable=False,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=now,
        nullable=False,
    )


# =========================================================
# FORENSIC INVESTIGATIONS
# =========================================================


class ForensicInvestigation(Base):
    __tablename__ = "forensic_investigations"

    __table_args__ = (
        UniqueConstraint(
            "incident_id",
            name="uq_forensic_investigations_incident",
        ),
    )

    id: Mapped[str] = mapped_column(
        String(36),
        primary_key=True,
        default=uid,
    )

    incident_id: Mapped[str] = mapped_column(
        ForeignKey("incidents.id"),
        unique=True,
        nullable=False,
    )

    officer_id: Mapped[str] = mapped_column(
        ForeignKey("users.id"),
        index=True,
        nullable=False,
    )

    status: Mapped[str] = mapped_column(
        String(30),
        default="ASSIGNED",
        nullable=False,
        server_default=text("'ASSIGNED'"),
    )

    classification: Mapped[str | None] = mapped_column(
        String(100),
        nullable=True,
    )

    summary: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
    )

    notes: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
    )

    conclusion: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
    )

    recommendations: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
    )

    report_text: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
    )

    draft_saved_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    submitted_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    supervisor_reviewed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=now,
        nullable=False,
    )

    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=now,
        onupdate=now,
        nullable=False,
    )


# =========================================================
# EVIDENCE CUSTODY LOG
# =========================================================


class EvidenceCustodyLog(Base):
    __tablename__ = "evidence_custody_log"

    id: Mapped[str] = mapped_column(
        String(36),
        primary_key=True,
        default=uid,
    )

    evidence_id: Mapped[str] = mapped_column(
        ForeignKey("incident_evidence.id"),
        index=True,
        nullable=False,
    )

    action: Mapped[str] = mapped_column(
        String(30),
        nullable=False,
    )

    performed_by: Mapped[str] = mapped_column(
        ForeignKey("users.id"),
        nullable=False,
    )

    from_user_id: Mapped[str | None] = mapped_column(
        ForeignKey("users.id"),
        nullable=True,
    )

    to_user_id: Mapped[str | None] = mapped_column(
        ForeignKey("users.id"),
        nullable=True,
    )

    notes: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=now,
        nullable=False,
    )


# =========================================================
# RECOVERY REQUESTS
# =========================================================


class RecoveryRequest(Base):
    __tablename__ = "recovery_requests"

    __table_args__ = (
        UniqueConstraint(
            "incident_id",
            name="uq_recovery_requests_incident",
        ),
    )

    id: Mapped[str] = mapped_column(
        String(36),
        primary_key=True,
        default=uid,
    )

    incident_id: Mapped[str] = mapped_column(
        ForeignKey("incidents.id"),
        unique=True,
        nullable=False,
    )

    requested_by: Mapped[str] = mapped_column(
        ForeignKey("users.id"),
        nullable=False,
    )

    status: Mapped[str] = mapped_column(
        String(20),
        default="PENDING",
        nullable=False,
    )

    reason: Mapped[str] = mapped_column(
        Text,
        nullable=False,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=now,
        nullable=False,
    )

    reviewed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )


# =========================================================
# PASSWORD RESET CODES
# =========================================================


class PasswordResetCode(Base):
    __tablename__ = "password_reset_codes"

    id: Mapped[str] = mapped_column(
        String(36),
        primary_key=True,
        default=uid,
    )

    email: Mapped[str] = mapped_column(
        String(320),
        index=True,
        nullable=False,
    )

    code_hash: Mapped[str] = mapped_column(
        String(64),
        index=True,
        nullable=False,
    )

    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=now,
        nullable=False,
    )

    used_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )


# =========================================================
# ADMIN MESSAGES
# =========================================================


class AdminMessage(Base):
    __tablename__ = "admin_messages"

    id: Mapped[str] = mapped_column(
        String(36),
        primary_key=True,
        default=uid,
    )

    sender_id: Mapped[str] = mapped_column(
        ForeignKey("users.id"),
        nullable=False,
    )

    incident_id: Mapped[str | None] = mapped_column(
        ForeignKey("incidents.id"),
        nullable=True,
    )

    message: Mapped[str] = mapped_column(
        Text,
        nullable=False,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=now,
        nullable=False,
    )

    read_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )


# =========================================================
# DIRECT MESSAGES
# =========================================================


class DirectMessage(Base):
    __tablename__ = "direct_messages"

    id: Mapped[str] = mapped_column(
        String(36),
        primary_key=True,
        default=uid,
    )

    sender_id: Mapped[str] = mapped_column(
        ForeignKey("users.id"),
        nullable=False,
    )

    recipient_id: Mapped[str] = mapped_column(
        ForeignKey("users.id"),
        nullable=False,
    )

    incident_id: Mapped[str | None] = mapped_column(
        ForeignKey("incidents.id"),
        nullable=True,
    )

    message: Mapped[str] = mapped_column(
        Text,
        nullable=False,
    )

    attachment_url: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
    )

    attachment_name: Mapped[str | None] = mapped_column(
        String(255),
        nullable=True,
    )

    attachment_type: Mapped[str | None] = mapped_column(
        String(120),
        nullable=True,
    )

    attachment_size: Mapped[int | None] = mapped_column(
        Integer,
        nullable=True,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=now,
        nullable=False,
    )

    read_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )


# =========================================================
# AUDIT LOGS
# =========================================================


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id: Mapped[str] = mapped_column(
        String(36),
        primary_key=True,
        default=uid,
    )

    actor_id: Mapped[str | None] = mapped_column(
        String(36),
        index=True,
        nullable=True,
    )

    actor_name: Mapped[str | None] = mapped_column(
        String(120),
        nullable=True,
    )

    actor_role: Mapped[str | None] = mapped_column(
        String(20),
        index=True,
        nullable=True,
    )

    action: Mapped[str] = mapped_column(
        String(60),
        index=True,
        nullable=False,
    )

    entity_type: Mapped[str | None] = mapped_column(
        String(40),
        index=True,
        nullable=True,
    )

    entity_id: Mapped[str | None] = mapped_column(
        String(36),
        index=True,
        nullable=True,
    )

    description: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
    )

    metadata_json: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
    )

    ip_address: Mapped[str | None] = mapped_column(
        String(64),
        nullable=True,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=now,
        index=True,
        nullable=False,
    )
