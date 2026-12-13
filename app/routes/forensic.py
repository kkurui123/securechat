from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.guards.auth import forensic_officer
from app.models.entities import (
    DirectMessage,
    EvidenceCustodyLog,
    EvidenceExamination,
    ForensicInvestigation,
    Incident,
    IncidentEvidence,
    IncidentTimeline,
    User,
    now,
)
from app.schemas.auth import (
    EvidenceExaminationInput,
    ForensicClassificationInput,
    ForensicDraftInput,
    ForensicSubmitInput,
    TimelineEventInput,
)

router = APIRouter(
    prefix="/forensic",
    tags=["Forensic"],
)

CLOSED_STATUSES = {
    "CLOSED",
    "ESCALATED",
    "REJECTED",
}

ACTIVE_FORENSIC_STATUSES = {
    "FORWARDED",
    "UNDER_INVESTIGATION",
    "FURTHER_INVESTIGATION",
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
        "assigned_supervisor_id": incident.assigned_supervisor_id,
        "forensic_officer_id": incident.forensic_officer_id,
        "forensic_classification": incident.forensic_classification,
        "forensic_notes": incident.forensic_notes,
        "forensic_report": incident.forensic_report,
        "forwarded_at": incident.forwarded_at,
        "supervisor_decision": incident.supervisor_decision,
        "supervisor_comment": incident.supervisor_comment,
        "supervisor_reviewed_at": incident.supervisor_reviewed_at,
        "created_at": incident.created_at,
    }


def evidence_dict(item: IncidentEvidence) -> dict:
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


def examination_dict(item: EvidenceExamination) -> dict:
    return {
        "id": item.id,
        "evidence_id": item.evidence_id,
        "incident_id": item.incident_id,
        "examiner_id": item.examiner_id,
        "examination_type": item.examination_type,
        "tool_used": item.tool_used,
        "findings": item.findings,
        "result_hash": item.result_hash,
        "started_at": item.started_at,
        "completed_at": item.completed_at,
        "created_at": item.created_at,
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


def investigation_dict(item: ForensicInvestigation) -> dict:
    return {
        "id": item.id,
        "incident_id": item.incident_id,
        "officer_id": item.officer_id,
        "status": item.status,
        "classification": item.classification,
        "summary": item.summary,
        "notes": item.notes,
        "conclusion": item.conclusion,
        "recommendations": item.recommendations,
        "report_text": item.report_text,
        "draft_saved_at": item.draft_saved_at,
        "submitted_at": item.submitted_at,
        "supervisor_reviewed_at": item.supervisor_reviewed_at,
        "created_at": item.created_at,
        "updated_at": item.updated_at,
    }


def get_assigned_incident(
    db: Session,
    incident_id: str,
    officer: User,
) -> Incident:
    incident = db.get(Incident, incident_id)

    if incident is None:
        raise HTTPException(
            status_code=404,
            detail="Incident not found",
        )

    if incident.forensic_officer_id != officer.id:
        raise HTTPException(
            status_code=403,
            detail="This incident is not assigned to you",
        )

    return incident


def ensure_open(incident: Incident) -> None:
    if incident.status in CLOSED_STATUSES:
        raise HTTPException(
            status_code=409,
            detail="This incident is closed",
        )

    if incident.status not in ACTIVE_FORENSIC_STATUSES:
        raise HTTPException(
            status_code=409,
            detail=(
                "The forensic report has already been submitted. "
                "Wait for the Supervisor to request further work."
            ),
        )


def get_or_create_investigation(
    db: Session,
    incident: Incident,
    officer: User,
) -> ForensicInvestigation:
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
        )
        db.add(investigation)
        db.flush()
    else:
        investigation.officer_id = officer.id

    return investigation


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


def notify_supervisor(
    db: Session,
    incident: Incident,
    officer: User,
    message: str,
) -> None:
    supervisor_id = incident.assigned_supervisor_id

    if not supervisor_id:
        return

    db.add(
        DirectMessage(
            sender_id=officer.id,
            recipient_id=supervisor_id,
            incident_id=incident.id,
            message=message,
        )
    )


# =========================================================
# INCIDENT LIST / DETAIL
# =========================================================


@router.get("/incidents")
def my_incidents(
    user: User = Depends(forensic_officer),
    db: Session = Depends(get_db),
):
    incidents = db.scalars(
        select(Incident)
        .where(Incident.forensic_officer_id == user.id)
        .order_by(Incident.forwarded_at.desc().nulls_last())
        .limit(200)
    )

    return [incident_dict(incident) for incident in incidents]


@router.get("/incidents/{incident_id}")
def incident_detail(
    incident_id: str,
    user: User = Depends(forensic_officer),
    db: Session = Depends(get_db),
):
    incident = get_assigned_incident(db, incident_id, user)
    investigation = get_or_create_investigation(db, incident, user)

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
    examinations = db.scalars(
        select(EvidenceExamination)
        .where(EvidenceExamination.incident_id == incident.id)
        .order_by(EvidenceExamination.created_at.asc())
    )

    db.commit()
    db.refresh(investigation)

    return {
        "incident": incident_dict(incident),
        "investigation": investigation_dict(investigation),
        "evidence": [evidence_dict(item) for item in evidence],
        "timeline": [timeline_dict(event) for event in timeline],
        "examinations": [
            examination_dict(item) for item in examinations
        ],
    }


# =========================================================
# EVIDENCE EXAMINATION
# =========================================================


@router.post(
    "/evidence/{evidence_id}/examinations",
    status_code=201,
)
def examine_evidence(
    evidence_id: str,
    data: EvidenceExaminationInput,
    user: User = Depends(forensic_officer),
    db: Session = Depends(get_db),
):
    evidence = db.get(IncidentEvidence, evidence_id)

    if evidence is None:
        raise HTTPException(
            status_code=404,
            detail="Evidence not found",
        )

    incident = get_assigned_incident(
        db,
        evidence.incident_id,
        user,
    )
    ensure_open(incident)

    investigation = get_or_create_investigation(
        db,
        incident,
        user,
    )

    examination = EvidenceExamination(
        evidence_id=evidence.id,
        incident_id=incident.id,
        examiner_id=user.id,
        examination_type=data.examination_type,
        tool_used=data.tool_used,
        findings=data.findings.strip(),
        result_hash=data.result_hash,
        started_at=data.started_at,
        completed_at=data.completed_at,
    )

    db.add(examination)

    evidence.custody_status = "UNDER_EXAMINATION"
    investigation.status = "IN_PROGRESS"
    incident.status = "UNDER_INVESTIGATION"

    db.add(
        EvidenceCustodyLog(
            evidence_id=evidence.id,
            action="EXAMINED",
            performed_by=user.id,
            from_user_id=user.id,
            to_user_id=user.id,
            notes=(
                f"{data.examination_type} examination: "
                f"{data.findings.strip()[:300]}"
            ),
        )
    )

    add_timeline(
        db=db,
        incident=incident,
        actor=user,
        title=f"Evidence examined: {data.examination_type}",
        description=data.findings.strip(),
        source_type="EVIDENCE",
        source_reference=evidence.id,
    )

    db.commit()
    db.refresh(examination)

    return examination_dict(examination)


@router.get("/investigations/{investigation_id}/examinations")
def list_examinations(
    investigation_id: str,
    user: User = Depends(forensic_officer),
    db: Session = Depends(get_db),
):
    investigation = db.get(ForensicInvestigation, investigation_id)

    if investigation is None:
        raise HTTPException(
            status_code=404,
            detail="Investigation not found",
        )

    if investigation.officer_id != user.id:
        raise HTTPException(
            status_code=403,
            detail="This investigation is not assigned to you",
        )

    items = db.scalars(
        select(EvidenceExamination)
        .where(
            EvidenceExamination.incident_id
            == investigation.incident_id
        )
        .order_by(EvidenceExamination.created_at.asc())
    )

    return [examination_dict(item) for item in items]


# =========================================================
# TIMELINE
# =========================================================


@router.post(
    "/incidents/{incident_id}/timeline",
    status_code=201,
)
def add_incident_timeline(
    incident_id: str,
    data: TimelineEventInput,
    user: User = Depends(forensic_officer),
    db: Session = Depends(get_db),
):
    incident = get_assigned_incident(db, incident_id, user)
    ensure_open(incident)

    event = IncidentTimeline(
        incident_id=incident.id,
        event_time=data.event_time,
        title=data.title.strip(),
        description=data.description,
        source_type=data.source_type,
        source_reference=data.source_reference,
        created_by=user.id,
    )

    db.add(event)
    db.commit()
    db.refresh(event)

    return timeline_dict(event)


@router.get("/incidents/{incident_id}/timeline")
def get_incident_timeline(
    incident_id: str,
    user: User = Depends(forensic_officer),
    db: Session = Depends(get_db),
):
    get_assigned_incident(db, incident_id, user)

    events = db.scalars(
        select(IncidentTimeline)
        .where(IncidentTimeline.incident_id == incident_id)
        .order_by(IncidentTimeline.event_time.asc())
    )

    return [timeline_dict(event) for event in events]


# =========================================================
# CLASSIFICATION
# =========================================================


@router.post("/incidents/{incident_id}/classification")
def classify_incident(
    incident_id: str,
    data: ForensicClassificationInput,
    user: User = Depends(forensic_officer),
    db: Session = Depends(get_db),
):
    incident = get_assigned_incident(db, incident_id, user)
    ensure_open(incident)

    investigation = get_or_create_investigation(
        db,
        incident,
        user,
    )

    investigation.classification = data.classification
    investigation.status = "IN_PROGRESS"

    if data.notes:
        investigation.notes = data.notes

    incident.forensic_classification = data.classification
    incident.status = "UNDER_INVESTIGATION"

    add_timeline(
        db=db,
        incident=incident,
        actor=user,
        title="Forensic classification set",
        description=(
            f"{data.classification}"
            + (f": {data.notes}" if data.notes else "")
        ),
        source_type="SYSTEM",
        source_reference=investigation.id,
    )

    db.commit()
    db.refresh(investigation)

    return investigation_dict(investigation)


# =========================================================
# SAVE DRAFT
# =========================================================


@router.post("/incidents/{incident_id}/draft")
def save_draft(
    incident_id: str,
    data: ForensicDraftInput,
    user: User = Depends(forensic_officer),
    db: Session = Depends(get_db),
):
    incident = get_assigned_incident(db, incident_id, user)
    ensure_open(incident)

    investigation = get_or_create_investigation(
        db,
        incident,
        user,
    )

    if data.classification:
        investigation.classification = data.classification
        incident.forensic_classification = data.classification

    if data.summary is not None:
        investigation.summary = data.summary

    if data.notes is not None:
        investigation.notes = data.notes

    if data.conclusion is not None:
        investigation.conclusion = data.conclusion

    if data.recommendations is not None:
        investigation.recommendations = data.recommendations

    if data.report_text is not None:
        investigation.report_text = data.report_text

    investigation.status = "DRAFT"
    investigation.draft_saved_at = now()

    incident.status = "UNDER_INVESTIGATION"

    db.commit()
    db.refresh(investigation)

    return investigation_dict(investigation)


@router.get("/incidents/{incident_id}/draft")
def get_draft(
    incident_id: str,
    user: User = Depends(forensic_officer),
    db: Session = Depends(get_db),
):
    incident = get_assigned_incident(db, incident_id, user)
    investigation = get_or_create_investigation(
        db,
        incident,
        user,
    )

    db.commit()
    db.refresh(investigation)

    return investigation_dict(investigation)


# =========================================================
# SUBMIT FINAL REPORT
# =========================================================


@router.post("/incidents/{incident_id}/submit")
def submit_report(
    incident_id: str,
    data: ForensicSubmitInput,
    user: User = Depends(forensic_officer),
    db: Session = Depends(get_db),
):
    incident = get_assigned_incident(db, incident_id, user)
    ensure_open(incident)

    examination_count = db.scalar(
        select(func.count())
        .select_from(EvidenceExamination)
        .where(EvidenceExamination.incident_id == incident.id)
    )

    if not examination_count:
        raise HTTPException(
            status_code=409,
            detail=(
                "Examine at least one piece of evidence "
                "before submitting the report"
            ),
        )

    investigation = get_or_create_investigation(
        db,
        incident,
        user,
    )

    investigation.classification = data.classification
    investigation.summary = data.summary.strip()
    investigation.notes = data.notes
    investigation.conclusion = data.conclusion.strip()
    investigation.recommendations = data.recommendations
    investigation.report_text = data.report_text.strip()
    investigation.status = "SUBMITTED"
    investigation.submitted_at = now()
    investigation.supervisor_reviewed_at = None

    combined_report = "\n\n".join(
        part
        for part in [
            f"CLASSIFICATION: {data.classification}",
            f"SUMMARY:\n{data.summary.strip()}",
            (
                f"FINDINGS / NOTES:\n{data.notes.strip()}"
                if data.notes
                else None
            ),
            f"CONCLUSION:\n{data.conclusion.strip()}",
            (
                f"RECOMMENDATIONS:\n{data.recommendations.strip()}"
                if data.recommendations
                else None
            ),
            f"FULL REPORT:\n{data.report_text.strip()}",
        ]
        if part
    )

    incident.forensic_classification = data.classification
    incident.forensic_notes = data.notes
    incident.forensic_report = combined_report
    incident.status = "REPORT_SUBMITTED"
    incident.supervisor_decision = None
    incident.supervisor_comment = None
    incident.supervisor_reviewed_at = None

    add_timeline(
        db=db,
        incident=incident,
        actor=user,
        title="Forensic report submitted",
        description=data.summary.strip(),
        source_type="SYSTEM",
        source_reference=investigation.id,
    )

    notify_supervisor(
        db=db,
        incident=incident,
        officer=user,
        message=(
            f"Forensic report submitted for incident {incident.id}. "
            "Please review and make a final decision."
        ),
    )

    db.commit()
    db.refresh(investigation)

    return {
        "incident": incident_dict(incident),
        "investigation": investigation_dict(investigation),
    }
