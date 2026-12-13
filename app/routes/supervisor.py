from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.guards.auth import supervisor
from app.models.entities import (
    DirectMessage,
    EvidenceCustodyLog,
    EvidenceRequest,
    ForensicInvestigation,
    Incident,
    IncidentEvidence,
    IncidentTimeline,
    User,
    now,
)
from app.schemas.auth import (
    EvidenceRequestInput,
    ForwardToForensicsInput,
    SupervisorFinalDecisionInput,
    SupervisorReviewInput,
)

router = APIRouter(
    prefix="/supervisor",
    tags=["Supervisor"],
)


class GuardZoneInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    zone: str = Field(
        min_length=1,
        max_length=100,
    )


ALLOWED_ZONES = {
    "Gate A",
    "Gate B",
    "Gate C",
    "Gate D",
    "Gate E",
}

CLOSED_STATUSES = {
    "CLOSED",
    "REJECTED",
    "ESCALATED",
}

FORENSIC_ROLES = {
    "FORENSIC",
    "FORENSIC_OFFICER",
    "FORENSIC OFFICER",
}


def guard_dict(user: User) -> dict:
    return {
        "id": user.id,
        "full_name": user.full_name,
        "email": user.email,
        "phone": user.phone,
        "zone": user.zone,
        "role": user.role,
        "status": user.status,
        "active": user.active,
        "is_suspended": user.is_suspended,
        "profile_photo_url": user.profile_photo_url,
    }


def officer_dict(user: User) -> dict:
    return {
        "id": user.id,
        "full_name": user.full_name,
        "email": user.email,
        "role": user.role,
        "active": user.active,
        "profile_photo_url": user.profile_photo_url,
    }


def incident_dict(incident: Incident) -> dict:
    return {
        "id": incident.id,
        "reported_by": incident.reported_by,
        "report_type": incident.report_type,
        "conversation_id": incident.conversation_id,
        "reported_guard_id": incident.reported_guard_id,
        "reason": incident.reason,
        "status": incident.status,
        "reviewed_by": incident.reviewed_by,
        "reviewed_at": incident.reviewed_at,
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
    }


def timeline_dict(event: IncidentTimeline) -> dict:
    return {
        "id": event.id,
        "incident_id": event.incident_id,
        "event_time": event.event_time,
        "title": event.title,
        "description": event.description,
        "source_type": event.source_type,
        "source_reference": event.source_reference,
        "created_by": event.created_by,
        "created_at": event.created_at,
    }


def get_incident_or_404(db: Session, incident_id: str) -> Incident:
    incident = db.get(Incident, incident_id)

    if incident is None:
        raise HTTPException(
            status_code=404,
            detail="Incident not found",
        )

    return incident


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


def add_custody(
    db: Session,
    evidence: IncidentEvidence,
    actor: User,
    action: str,
    to_user_id: str | None = None,
    notes: str | None = None,
) -> EvidenceCustodyLog:
    entry = EvidenceCustodyLog(
        evidence_id=evidence.id,
        action=action,
        performed_by=actor.id,
        from_user_id=evidence.uploaded_by,
        to_user_id=to_user_id,
        notes=notes,
    )

    db.add(entry)

    return entry


def ensure_not_closed(incident: Incident) -> None:
    if incident.status in CLOSED_STATUSES:
        raise HTTPException(
            status_code=400,
            detail="This incident is already closed or escalated",
        )


def require_status(
    incident: Incident,
    allowed: set[str],
    action: str,
) -> None:
    if incident.status not in allowed:
        raise HTTPException(
            status_code=409,
            detail=(
                f"Cannot {action} while the incident is "
                f"{incident.status}"
            ),
        )


def is_forensic_officer(user: User) -> bool:
    role = (user.role or "").upper()

    return role in FORENSIC_ROLES or role.startswith("FORENSIC")


def get_forensic_officer(
    db: Session,
    officer_id: str,
) -> User:
    officer = db.get(User, officer_id)

    if officer is None:
        raise HTTPException(
            status_code=404,
            detail="Forensic officer not found",
        )

    if not is_forensic_officer(officer):
        raise HTTPException(
            status_code=400,
            detail="Selected user is not a forensic officer",
        )

    if not officer.active or officer.is_suspended:
        raise HTTPException(
            status_code=400,
            detail="Selected forensic officer is not active",
        )

    return officer


# =========================================================
# GUARDS
# =========================================================


@router.get("/guards")
def list_guards(
    user: User = Depends(supervisor),
    db: Session = Depends(get_db),
):
    guards = db.scalars(
        select(User)
        .where(User.role == "GUARD")
        .order_by(User.full_name.asc().nulls_last())
        .limit(200)
    )

    return [guard_dict(guard) for guard in guards]


@router.patch("/guards/{guard_id}/zone")
def update_guard_zone(
    guard_id: str,
    data: GuardZoneInput,
    user: User = Depends(supervisor),
    db: Session = Depends(get_db),
):
    zone = data.zone.strip()

    if zone not in ALLOWED_ZONES:
        raise HTTPException(
            status_code=422,
            detail=(
                "Zone must be Gate A, Gate B, Gate C, "
                "Gate D, or Gate E"
            ),
        )

    guard = db.get(User, guard_id)

    if guard is None:
        raise HTTPException(
            status_code=404,
            detail="Guard not found",
        )

    if guard.role != "GUARD":
        raise HTTPException(
            status_code=400,
            detail="You can only change the zone of a guard",
        )

    previous_zone = guard.zone or "No zone"

    if previous_zone == zone:
        return guard_dict(guard)

    guard.zone = zone

    zone_message = DirectMessage(
        sender_id=user.id,
        recipient_id=guard.id,
        incident_id=None,
        message=(
            f"Your assigned zone has been changed from "
            f"{previous_zone} to {zone}."
        ),
    )

    db.add(zone_message)
    db.commit()

    return guard_dict(guard)


# =========================================================
# FORENSIC OFFICERS
# =========================================================


@router.get("/forensic-officers")
def list_forensic_officers(
    user: User = Depends(supervisor),
    db: Session = Depends(get_db),
):
    officers = db.scalars(
        select(User)
        .where(User.role.in_(FORENSIC_ROLES))
        .where(User.active.is_(True))
        .where(User.is_suspended.is_(False))
        .order_by(User.full_name.asc().nulls_last())
        .limit(200)
    )

    return [officer_dict(officer) for officer in officers]


# =========================================================
# INCIDENTS
# =========================================================


@router.get("/incidents")
def list_incidents(
    user: User = Depends(supervisor),
    db: Session = Depends(get_db),
):
    incidents = db.scalars(
        select(Incident)
        .order_by(Incident.created_at.desc())
        .limit(300)
    )

    return [incident_dict(incident) for incident in incidents]


@router.get("/incidents/{incident_id}")
def get_incident(
    incident_id: str,
    user: User = Depends(supervisor),
    db: Session = Depends(get_db),
):
    incident = get_incident_or_404(db, incident_id)
    evidence = db.scalars(
        select(IncidentEvidence)
        .where(IncidentEvidence.incident_id == incident.id)
        .order_by(IncidentEvidence.uploaded_at.asc())
    )
    timeline = db.scalars(
        select(IncidentTimeline)
        .where(IncidentTimeline.incident_id == incident.id)
        .order_by(IncidentTimeline.event_time.asc())
    )

    return {
        "incident": incident_dict(incident),
        "evidence": [
            {
                "id": item.id,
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
            for item in evidence
        ],
        "timeline": [timeline_dict(event) for event in timeline],
    }


@router.get("/incidents/{incident_id}/timeline")
def get_incident_timeline(
    incident_id: str,
    user: User = Depends(supervisor),
    db: Session = Depends(get_db),
):
    get_incident_or_404(db, incident_id)

    events = db.scalars(
        select(IncidentTimeline)
        .where(IncidentTimeline.incident_id == incident_id)
        .order_by(IncidentTimeline.event_time.asc())
    )

    return [timeline_dict(event) for event in events]


@router.get("/incidents/{incident_id}/evidence")
def get_incident_evidence(
    incident_id: str,
    user: User = Depends(supervisor),
    db: Session = Depends(get_db),
):
    get_incident_or_404(db, incident_id)

    items = db.scalars(
        select(IncidentEvidence)
        .where(IncidentEvidence.incident_id == incident_id)
        .order_by(IncidentEvidence.uploaded_at.asc())
    )

    return [
        {
            "id": item.id,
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
        for item in items
    ]


# =========================================================
# INCIDENT REVIEW
# =========================================================


@router.post("/incidents/{incident_id}/review")
def review_incident(
    incident_id: str,
    data: SupervisorReviewInput,
    user: User = Depends(supervisor),
    db: Session = Depends(get_db),
):
    incident = get_incident_or_404(db, incident_id)
    ensure_not_closed(incident)

    if data.decision == "APPROVE":
        incident.status = "UNDER_REVIEW"
        incident.supervisor_decision = "APPROVED"
        incident.supervisor_comment = data.notes
        title = "Incident approved by supervisor"
    elif data.decision == "REJECT":
        incident.status = "CLOSED"
        incident.supervisor_decision = "REJECTED"
        incident.supervisor_comment = (
            data.rejection_reason or data.notes
        )
        incident.closed_at = now()
        title = "Incident rejected by supervisor"
    else:
        incident.status = "CLOSED"
        incident.supervisor_decision = "CLOSED"
        incident.supervisor_comment = data.notes
        incident.closed_at = now()
        title = "Incident closed by supervisor"

    incident.reviewed_by = user.id
    incident.reviewed_at = now()
    incident.supervisor_reviewed_at = now()

    if incident.assigned_supervisor_id is None:
        incident.assigned_supervisor_id = user.id

    add_timeline(
        db=db,
        incident=incident,
        actor=user,
        title=title,
        description=(
            data.notes
            or data.rejection_reason
            or f"Decision: {data.decision}"
        ),
        source_type="SYSTEM",
    )

    db.commit()
    db.refresh(incident)

    return incident_dict(incident)


# =========================================================
# REQUEST EVIDENCE FROM GUARD
# =========================================================


@router.post("/incidents/{incident_id}/evidence-requests")
def request_evidence(
    incident_id: str,
    data: EvidenceRequestInput,
    user: User = Depends(supervisor),
    db: Session = Depends(get_db),
):
    incident = get_incident_or_404(db, incident_id)
    ensure_not_closed(incident)

    require_status(
        incident,
        {"REPORTED", "UNDER_REVIEW", "EVIDENCE_REQUESTED"},
        "request evidence",
    )

    if data.requested_from:
        requested_from = data.requested_from
    elif incident.reported_guard_id:
        requested_from = incident.reported_guard_id
    else:
        requested_from = incident.reported_by

    guard = db.get(User, requested_from)

    if guard is None:
        raise HTTPException(
            status_code=404,
            detail="Guard not found",
        )

    if guard.role != "GUARD":
        raise HTTPException(
            status_code=400,
            detail="Evidence must be requested from a guard",
        )

    request = EvidenceRequest(
        incident_id=incident.id,
        requested_by=user.id,
        requested_from=guard.id,
        request_message=data.request_message,
        status="PENDING",
    )

    db.add(request)

    incident.status = "EVIDENCE_REQUESTED"

    if incident.assigned_supervisor_id is None:
        incident.assigned_supervisor_id = user.id

    message = DirectMessage(
        sender_id=user.id,
        recipient_id=guard.id,
        incident_id=incident.id,
        message=(
            f"Evidence request for incident {incident.id}: "
            f"{data.request_message}"
        ),
    )

    db.add(message)

    add_timeline(
        db=db,
        incident=incident,
        actor=user,
        title="Evidence requested from guard",
        description=data.request_message,
        source_type="SYSTEM",
        source_reference=request.id,
    )

    db.commit()
    db.refresh(request)

    return {
        "id": request.id,
        "incident_id": request.incident_id,
        "requested_by": request.requested_by,
        "requested_from": request.requested_from,
        "request_message": request.request_message,
        "status": request.status,
        "created_at": request.created_at,
    }


@router.get("/incidents/{incident_id}/evidence-requests")
def list_evidence_requests(
    incident_id: str,
    user: User = Depends(supervisor),
    db: Session = Depends(get_db),
):
    get_incident_or_404(db, incident_id)

    requests = db.scalars(
        select(EvidenceRequest)
        .where(EvidenceRequest.incident_id == incident_id)
        .order_by(EvidenceRequest.created_at.desc())
    )

    return [
        {
            "id": item.id,
            "incident_id": item.incident_id,
            "requested_by": item.requested_by,
            "requested_from": item.requested_from,
            "request_message": item.request_message,
            "status": item.status,
            "created_at": item.created_at,
            "responded_at": item.responded_at,
        }
        for item in requests
    ]


# =========================================================
# FORWARD TO FORENSICS
# =========================================================


@router.post("/incidents/{incident_id}/forward")
def forward_to_forensics(
    incident_id: str,
    data: ForwardToForensicsInput,
    user: User = Depends(supervisor),
    db: Session = Depends(get_db),
):
    incident = get_incident_or_404(db, incident_id)
    ensure_not_closed(incident)

    require_status(
        incident,
        {
            "UNDER_REVIEW",
            "EVIDENCE_RECEIVED",
            "FURTHER_INVESTIGATION",
            "FORWARDED",
        },
        "forward the incident",
    )

    evidence_items = db.scalars(
        select(IncidentEvidence).where(
            IncidentEvidence.incident_id == incident.id
        )
    ).all()

    if not evidence_items:
        raise HTTPException(
            status_code=409,
            detail="Request and receive evidence before forwarding",
        )

    officer = get_forensic_officer(db, data.forensic_officer_id)

    incident.status = "FORWARDED"
    incident.forensic_officer_id = officer.id
    incident.assigned_forensic_officer_id = officer.id
    incident.forwarded_at = now()

    if incident.assigned_supervisor_id is None:
        incident.assigned_supervisor_id = user.id

    investigation = db.scalar(
        select(ForensicInvestigation).where(
            ForensicInvestigation.incident_id == incident.id
        )
    )

    if investigation is None:
        investigation = ForensicInvestigation(
            incident_id=incident.id,
            officer_id=officer.id,
            status="ASSIGNED",
            notes=data.notes,
        )
        db.add(investigation)
    else:
        investigation.officer_id = officer.id
        investigation.status = "ASSIGNED"
        investigation.notes = data.notes

    for evidence in evidence_items:
        evidence.custody_status = "WITH_FORENSICS"
        add_custody(
            db=db,
            evidence=evidence,
            actor=user,
            action="TRANSFERRED",
            to_user_id=officer.id,
            notes=data.notes,
        )

    message = DirectMessage(
        sender_id=user.id,
        recipient_id=officer.id,
        incident_id=incident.id,
        message=(
            "You have been assigned a forensic investigation "
            f"for incident {incident.id}."
        ),
    )

    db.add(message)

    add_timeline(
        db=db,
        incident=incident,
        actor=user,
        title="Incident forwarded to forensic officer",
        description=(
            data.notes
            or f"Assigned to {officer.full_name or officer.email}"
        ),
        source_type="SYSTEM",
    )

    db.commit()
    db.refresh(incident)

    return {
        "incident": incident_dict(incident),
        "forensic_officer": officer_dict(officer),
        "investigation_id": investigation.id,
    }


# =========================================================
# FINAL SUPERVISOR DECISION
# =========================================================


@router.post("/incidents/{incident_id}/decision")
def final_decision(
    incident_id: str,
    data: SupervisorFinalDecisionInput,
    user: User = Depends(supervisor),
    db: Session = Depends(get_db),
):
    incident = get_incident_or_404(db, incident_id)

    if incident.status in {"CLOSED", "ESCALATED"}:
        raise HTTPException(
            status_code=400,
            detail="This incident already has a final decision",
        )

    if incident.status != "REPORT_SUBMITTED":
        raise HTTPException(
            status_code=409,
            detail=(
                "A final decision requires a submitted "
                "forensic report"
            ),
        )

    if data.decision == "CLOSE":
        incident.status = "CLOSED"
        incident.closed_at = now()
        title = "Incident closed after forensic review"
    elif data.decision == "REQUEST_FURTHER_INVESTIGATION":
        incident.status = "FURTHER_INVESTIGATION"
        title = "Further investigation requested"
    else:
        incident.status = "ESCALATED"
        incident.closed_at = now()
        title = "Incident escalated to admin"

    incident.supervisor_decision = data.decision
    incident.supervisor_comment = data.comment
    incident.supervisor_reviewed_at = now()

    investigation = db.scalar(
        select(ForensicInvestigation).where(
            ForensicInvestigation.incident_id == incident.id
        )
    )

    if investigation is not None:
        investigation.supervisor_reviewed_at = now()

        if data.decision == "REQUEST_FURTHER_INVESTIGATION":
            investigation.status = "FURTHER_INVESTIGATION"

    add_timeline(
        db=db,
        incident=incident,
        actor=user,
        title=title,
        description=data.comment,
        source_type="SYSTEM",
    )

    db.commit()
    db.refresh(incident)

    return incident_dict(incident)
