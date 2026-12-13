from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.models.entities import (
    AdminMessage,
    EvidenceCustodyLog,
    EvidenceRequest,
    Incident,
    IncidentEvidence,
    IncidentTimeline,
    RecoveryRequest,
    User,
    now,
)
from app.schemas.auth import (
    Decision,
    EvidenceUploadInput,
    IncidentInput,
    StatusInput,
)
from app.guards.auth import guard, admin, current
from app.services.chat import member
from app.routes.auth import public_user

router = APIRouter(tags=["Incidents and Admin"])


class RecoveryRequestInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reason: str = Field(
        min_length=10,
        max_length=2000,
    )


class AdminMessageInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    incident_id: str | None = None

    subject: str = Field(
        min_length=3,
        max_length=160,
    )

    message: str = Field(
        min_length=5,
        max_length=5000,
    )


def output(incident: Incident) -> dict:
    return {
        "id": incident.id,
        "reported_by": incident.reported_by,
        "report_type": incident.report_type,
        "conversation_id": incident.conversation_id,
        "reported_guard_id": incident.reported_guard_id,
        "reason": incident.reason,
        "status": incident.status,
        "reviewed_by": incident.reviewed_by,
        "assigned_supervisor_id": incident.assigned_supervisor_id,
        "assigned_forensic_officer_id": (
            incident.assigned_forensic_officer_id
        ),
        "forensic_officer_id": incident.forensic_officer_id,
        "forensic_classification": incident.forensic_classification,
        "forensic_notes": incident.forensic_notes,
        "forensic_report": incident.forensic_report,
        "forwarded_at": incident.forwarded_at,
        "closed_at": incident.closed_at,
        "supervisor_decision": incident.supervisor_decision,
        "supervisor_comment": incident.supervisor_comment,
        "supervisor_reviewed_at": incident.supervisor_reviewed_at,
        "created_at": incident.created_at,
        "reviewed_at": incident.reviewed_at,
    }


def recovery_output(request: RecoveryRequest) -> dict:
    return {
        "id": request.id,
        "incident_id": request.incident_id,
        "requested_by": request.requested_by,
        "status": request.status,
        "reason": request.reason,
        "created_at": request.created_at,
        "reviewed_at": request.reviewed_at,
    }


def message_output(message: AdminMessage) -> dict:
    return {
        "id": message.id,
        "sender_id": message.sender_id,
        "incident_id": message.incident_id,
        "message": message.message,
        "created_at": message.created_at,
        "read_at": message.read_at,
    }


def evidence_output(item: IncidentEvidence) -> dict:
    return {
        "id": item.id,
        "incident_id": item.incident_id,
        "request_id": item.request_id,
        "uploaded_by": item.uploaded_by,
        "evidence_type": item.evidence_type,
        "file_name": item.file_name,
        "file_url": item.file_url,
        "file_hash": item.file_hash,
        "description": item.description,
        "collected_at": item.collected_at,
        "uploaded_at": item.uploaded_at,
        "custody_status": item.custody_status,
    }


def request_output(item: EvidenceRequest) -> dict:
    return {
        "id": item.id,
        "incident_id": item.incident_id,
        "requested_by": item.requested_by,
        "requested_from": item.requested_from,
        "request_message": item.request_message,
        "status": item.status,
        "created_at": item.created_at,
        "responded_at": item.responded_at,
    }


def get_active_supervisor(db: Session) -> User:
    supervisor_user = db.scalar(
        select(User)
        .where(
            User.role == "SUPERVISOR",
            User.active.is_(True),
            User.is_suspended.is_(False),
        )
        .order_by(User.email.asc())
        .limit(1)
    )

    if supervisor_user is None:
        raise HTTPException(
            status_code=503,
            detail="No supervisor is available to receive incident reports",
        )

    return supervisor_user


def add_timeline(
    db: Session,
    incident: Incident,
    actor: User,
    title: str,
    description: str | None = None,
    source_type: str = "SYSTEM",
    source_reference: str | None = None,
) -> IncidentTimeline:
    event = IncidentTimeline(
        incident_id=incident.id,
        event_time=now(),
        title=title,
        description=description,
        source_type=source_type,
        source_reference=source_reference,
        created_by=actor.id,
    )

    db.add(event)

    return event


# =========================================================
# GUARD INCIDENT REPORT
# =========================================================


@router.post("/incidents", status_code=201)
def report(
    data: IncidentInput,
    user: User = Depends(guard),
    db: Session = Depends(get_db),
):
    general_incident_types = {
        "SECURITY_INCIDENT",
        "EXAM_SECURITY",
        "OTHER",
    }

    if data.report_type == "CONVERSATION":
        if not data.conversation_id or data.reported_guard_id:
            raise HTTPException(
                status_code=422,
                detail="Select only a conversation",
            )

        member(
            db,
            data.conversation_id,
            user,
        )

    elif data.report_type == "GUARD":
        target = (
            db.get(User, data.reported_guard_id)
            if data.reported_guard_id
            else None
        )

        if (
            data.conversation_id
            or not target
            or target.role != "GUARD"
            or target.id == user.id
        ):
            raise HTTPException(
                status_code=422,
                detail="Select another Guard only",
            )

    elif data.report_type in general_incident_types:
        if data.conversation_id or data.reported_guard_id:
            raise HTTPException(
                status_code=422,
                detail=(
                    "A general incident report cannot include a "
                    "conversation or another Guard"
                ),
            )

    else:
        raise HTTPException(
            status_code=422,
            detail="Invalid incident report type",
        )

    supervisor_user = get_active_supervisor(db)

    reason_parts = [
        f"Title: {data.title.strip()}",
    ]

    if data.location:
        reason_parts.append(
            f"Location: {data.location.strip()}"
        )

    reason_parts.append(
        f"Priority: {data.priority}"
    )

    reason_parts.append(
        f"Details: {data.description.strip()}"
    )

    reason = "\n".join(reason_parts)

    incident = Incident(
        reported_by=user.id,
        report_type=data.report_type,
        conversation_id=data.conversation_id,
        reported_guard_id=data.reported_guard_id,
        reason=reason,
        status="REPORTED",
        assigned_supervisor_id=supervisor_user.id,
    )

    db.add(incident)
    db.flush()

    add_timeline(
        db=db,
        incident=incident,
        actor=user,
        title="Incident reported by guard",
        description=reason,
        source_type="GUARD_REPORT",
        source_reference=user.id,
    )

    db.commit()
    db.refresh(incident)

    return output(incident)


@router.get("/incidents/mine")
def mine(
    user: User = Depends(guard),
    db: Session = Depends(get_db),
):
    incidents = db.scalars(
        select(Incident)
        .where(Incident.reported_by == user.id)
        .order_by(Incident.created_at.desc())
        .limit(200)
    )

    return [output(incident) for incident in incidents]


@router.get("/incidents/{incident_id}/evidence")
def guard_incident_evidence(
    incident_id: str,
    user: User = Depends(guard),
    db: Session = Depends(get_db),
):
    incident = db.get(Incident, incident_id)

    if incident is None:
        raise HTTPException(
            status_code=404,
            detail="Incident not found",
        )

    if incident.reported_by != user.id:
        raise HTTPException(
            status_code=403,
            detail="This incident does not belong to you",
        )

    items = db.scalars(
        select(IncidentEvidence)
        .where(IncidentEvidence.incident_id == incident.id)
        .order_by(IncidentEvidence.uploaded_at.asc())
    )

    return [evidence_output(item) for item in items]


# =========================================================
# GUARD EVIDENCE REQUESTS
# =========================================================


@router.get("/evidence-requests/mine")
def my_evidence_requests(
    user: User = Depends(guard),
    db: Session = Depends(get_db),
):
    requests = db.scalars(
        select(EvidenceRequest)
        .where(EvidenceRequest.requested_from == user.id)
        .order_by(EvidenceRequest.created_at.desc())
        .limit(200)
    )

    results = []

    for item in requests:
        incident = db.get(Incident, item.incident_id)
        evidence = db.scalars(
            select(IncidentEvidence)
            .where(IncidentEvidence.request_id == item.id)
            .order_by(IncidentEvidence.uploaded_at.asc())
        )

        payload = request_output(item)
        payload["incident_status"] = (
            incident.status if incident else None
        )
        payload["evidence"] = [
            evidence_output(upload) for upload in evidence
        ]
        results.append(payload)

    return results


@router.post(
    "/incidents/{incident_id}/evidence",
    status_code=201,
)
def upload_evidence(
    incident_id: str,
    data: EvidenceUploadInput,
    user: User = Depends(guard),
    db: Session = Depends(get_db),
):
    incident = db.get(Incident, incident_id)

    if incident is None:
        raise HTTPException(
            status_code=404,
            detail="Incident not found",
        )

    request = None

    if data.request_id:
        request = db.get(EvidenceRequest, data.request_id)

        if request is None or request.incident_id != incident.id:
            raise HTTPException(
                status_code=404,
                detail="Evidence request not found for this incident",
            )

        if request.requested_from != user.id:
            raise HTTPException(
                status_code=403,
                detail="This evidence request is not assigned to you",
            )

        if request.status == "COMPLETED":
            raise HTTPException(
                status_code=409,
                detail="This evidence request is already completed",
            )
    else:
        request = db.scalar(
            select(EvidenceRequest)
            .where(
                EvidenceRequest.incident_id == incident.id,
                EvidenceRequest.requested_from == user.id,
                EvidenceRequest.status == "PENDING",
            )
            .order_by(EvidenceRequest.created_at.desc())
            .limit(1)
        )

    if request is None and incident.reported_by != user.id:
        raise HTTPException(
            status_code=403,
            detail="You cannot upload evidence for this incident",
        )

    if incident.status in {"CLOSED", "ESCALATED", "REJECTED"}:
        raise HTTPException(
            status_code=409,
            detail="This incident is already closed",
        )

    if incident.status not in {
        "REPORTED",
        "UNDER_REVIEW",
        "EVIDENCE_REQUESTED",
        "EVIDENCE_RECEIVED",
    }:
        raise HTTPException(
            status_code=409,
            detail=(
                "Evidence can no longer be added because the "
                "incident has been forwarded"
            ),
        )

    item = IncidentEvidence(
        incident_id=incident.id,
        request_id=request.id if request else None,
        uploaded_by=user.id,
        evidence_type=data.evidence_type,
        file_name=data.file_name.strip(),
        file_url=data.file_url.strip(),
        file_hash=data.file_hash,
        description=data.description,
        collected_at=data.collected_at,
        custody_status="SUBMITTED",
    )

    db.add(item)
    db.flush()

    if request is not None:
        request.status = "COMPLETED"
        request.responded_at = now()

    if incident.status == "REPORTED":
        incident.status = "UNDER_REVIEW"

    elif incident.status == "EVIDENCE_REQUESTED":
        incident.status = "EVIDENCE_RECEIVED"

    custody = EvidenceCustodyLog(
        evidence_id=item.id,
        action="UPLOADED",
        performed_by=user.id,
        from_user_id=user.id,
        to_user_id=None,
        notes="Evidence uploaded by guard",
    )

    db.add(custody)

    add_timeline(
        db=db,
        incident=incident,
        actor=user,
        title="Evidence uploaded",
        description=(
            f"{data.evidence_type}: {data.file_name.strip()}"
        ),
        source_type="EVIDENCE",
        source_reference=item.id,
    )

    db.commit()
    db.refresh(item)

    return evidence_output(item)


# =========================================================
# ADMIN MESSAGES
# =========================================================


@router.post("/admin/messages", status_code=201)
def send_admin_message(
    data: AdminMessageInput,
    user: User = Depends(current),
    db: Session = Depends(get_db),
):
    if user.role not in {"SUPERVISOR", "FORENSIC_OFFICER"}:
        raise HTTPException(
            status_code=403,
            detail=(
                "Only supervisors and forensic officers can "
                "message the admin"
            ),
        )

    if data.incident_id:
        incident = db.get(Incident, data.incident_id)

        if incident is None:
            raise HTTPException(
                status_code=404,
                detail="Incident not found",
            )

    message = AdminMessage(
        sender_id=user.id,
        incident_id=data.incident_id,
        message=(
            f"Subject: {data.subject.strip()}\n\n"
            f"{data.message.strip()}"
        ),
    )

    db.add(message)
    db.commit()

    return message_output(message)


@router.get("/admin/messages")
def list_admin_messages(
    user: User = Depends(admin),
    db: Session = Depends(get_db),
):
    messages = db.scalars(
        select(AdminMessage)
        .order_by(AdminMessage.created_at.desc())
        .limit(200)
    )

    return [message_output(message) for message in messages]


# =========================================================
# ADMIN INCIDENTS
# =========================================================


@router.get("/admin/incidents")
def all_incidents(
    user: User = Depends(admin),
    db: Session = Depends(get_db),
):
    incidents = db.scalars(
        select(Incident)
        .order_by(Incident.created_at.desc())
        .limit(200)
    )

    return [output(incident) for incident in incidents]


@router.post("/admin/incidents/{incident_id}/decision")
def decide(
    incident_id: str,
    data: Decision,
    user: User = Depends(admin),
    db: Session = Depends(get_db),
):
    incident = db.scalar(
        select(Incident)
        .where(Incident.id == incident_id)
        .with_for_update()
    )

    if incident is None:
        raise HTTPException(
            status_code=404,
            detail="Incident not found",
        )

    if incident.status not in {"PENDING", "REPORTED"}:
        raise HTTPException(
            status_code=409,
            detail="Incident already reviewed",
        )

    incident.status = data.decision
    incident.reviewed_by = user.id
    incident.reviewed_at = now()

    db.commit()

    return output(incident)


# =========================================================
# RECOVERY REQUESTS
# =========================================================


@router.post(
    "/admin/incidents/{incident_id}/recovery-request",
    status_code=201,
)
def request_recovery(
    incident_id: str,
    data: RecoveryRequestInput,
    user: User = Depends(admin),
    db: Session = Depends(get_db),
):
    incident = db.get(Incident, incident_id)

    if incident is None:
        raise HTTPException(
            status_code=404,
            detail="Incident not found",
        )

    if incident.status != "APPROVED":
        raise HTTPException(
            status_code=409,
            detail=(
                "Only approved incidents can be selected for recovery"
            ),
        )

    if not incident.conversation_id:
        raise HTTPException(
            status_code=409,
            detail="This incident is not linked to a conversation",
        )

    existing = db.scalar(
        select(RecoveryRequest)
        .where(RecoveryRequest.incident_id == incident_id)
    )

    if existing is not None:
        raise HTTPException(
            status_code=409,
            detail="A recovery request already exists for this incident",
        )

    recovery_request = RecoveryRequest(
        incident_id=incident_id,
        requested_by=user.id,
        reason=data.reason.strip(),
    )

    db.add(recovery_request)
    db.commit()

    return recovery_output(recovery_request)


@router.get("/admin/recovery-requests")
def list_recovery_requests(
    user: User = Depends(admin),
    db: Session = Depends(get_db),
):
    requests = db.scalars(
        select(RecoveryRequest)
        .order_by(RecoveryRequest.created_at.desc())
        .limit(200)
    )

    return [recovery_output(request) for request in requests]


# =========================================================
# ADMIN GUARDS
# =========================================================


@router.get("/admin/guards")
def list_guards(
    user: User = Depends(admin),
    db: Session = Depends(get_db),
):
    users = db.scalars(
        select(User)
        .where(User.role == "GUARD")
        .limit(200)
    )

    return [public_user(user) for user in users]


@router.patch("/admin/guards/{user_id}/status")
def status(
    user_id: str,
    data: StatusInput,
    user: User = Depends(admin),
    db: Session = Depends(get_db),
):
    target = db.get(User, user_id)

    if target is None or target.role != "GUARD":
        raise HTTPException(
            status_code=404,
            detail="Guard not found",
        )

    target.active = data.active
    db.commit()

    return public_user(target)


@router.post("/admin/incidents/{incident_id}/reconstruct")
def reconstruct(
    incident_id: str,
    user: User = Depends(admin),
    db: Session = Depends(get_db),
):
    incident = db.get(Incident, incident_id)

    if incident is None:
        raise HTTPException(
            status_code=404,
            detail="Incident not found",
        )

    if incident.status != "APPROVED":
        raise HTTPException(
            status_code=409,
            detail="Incident must be approved",
        )

    raise HTTPException(
        status_code=501,
        detail=(
            "Recovery cryptography is not configured. Approval cannot "
            "decrypt end-to-end encrypted content."
        ),
    )
