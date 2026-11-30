from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.orm import Session



from app.core.database import get_db
from app.models.entities import User, Incident, RecoveryRequest, AdminMessage, now
from app.schemas.auth import IncidentInput, Decision, StatusInput
from app.guards.auth import guard, admin, supervisor, forensic_officer, current
from app.services.chat import member
from app.routes.auth import public_user



router = APIRouter(tags=["Incidents and Admin"])



class RecoveryRequestInput(BaseModel):
    model_config = ConfigDict(extra="forbid")



    reason: str = Field(
        min_length=10,
        max_length=2000,
    )



class ForwardInput(BaseModel):
    model_config = ConfigDict(extra="forbid")



    forensic_officer_id: str = Field(
        min_length=36,
        max_length=36,
    )



class ClassificationInput(BaseModel):
    model_config = ConfigDict(extra="forbid")



    classification: str = Field(
        min_length=3,
        max_length=20,
    )


    notes: str = Field(
        min_length=10,
        max_length=5000,
    )



class ReportInput(BaseModel):
    model_config = ConfigDict(extra="forbid")



    report: str = Field(
        min_length=20,
        max_length=10000,
    )



class AdminMessageInput(BaseModel):
    model_config = ConfigDict(extra="forbid")



    incident_id: str | None = None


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
        "assigned_forensic_officer_id": incident.assigned_forensic_officer_id,
        "forensic_classification": incident.forensic_classification,
        "forensic_notes": incident.forensic_notes,
        "forensic_report": incident.forensic_report,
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


    incident = Incident(
        reported_by=user.id,
        **data.model_dump(),
        status="PENDING",
        assigned_supervisor_id=supervisor_user.id,
    )


    db.add(incident)
    db.commit()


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



@router.get("/supervisor/incidents")
def supervisor_incidents(
    user: User = Depends(supervisor),
    db: Session = Depends(get_db),
):
    incidents = db.scalars(
        select(Incident)
        .where(
            Incident.assigned_supervisor_id == user.id,
            Incident.status.in_(
                [
                    "PENDING",
                    "FORWARDED",
                    "INVESTIGATING",
                    "CLOSED",
                ]
            ),
        )
        .order_by(Incident.created_at.desc())
        .limit(200)
    )


    return [output(incident) for incident in incidents]



@router.post("/supervisor/incidents/{incident_id}/forward")
def forward_incident(
    incident_id: str,
    data: ForwardInput,
    user: User = Depends(supervisor),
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


    if incident.assigned_supervisor_id != user.id:
        raise HTTPException(
            status_code=403,
            detail="This incident is not assigned to you",
        )


    if incident.status != "PENDING":
        raise HTTPException(
            status_code=409,
            detail="Only pending incidents can be forwarded",
        )


    forensic_user = db.get(User, data.forensic_officer_id)


    if (
        forensic_user is None
        or forensic_user.role != "FORENSIC_OFFICER"
        or not forensic_user.active
    ):
        raise HTTPException(
            status_code=422,
            detail="Select an active forensic officer",
        )


    incident.status = "FORWARDED"
    incident.assigned_forensic_officer_id = forensic_user.id
    incident.reviewed_by = user.id
    incident.reviewed_at = now()


    db.commit()


    return output(incident)



@router.get("/forensic/incidents")
def forensic_incidents(
    user: User = Depends(forensic_officer),
    db: Session = Depends(get_db),
):
    incidents = db.scalars(
        select(Incident)
        .where(
            Incident.assigned_forensic_officer_id == user.id,
            Incident.status.in_(
                [
                    "FORWARDED",
                    "INVESTIGATING",
                    "CLOSED",
                ]
            ),
        )
        .order_by(Incident.created_at.desc())
        .limit(200)
    )


    return [output(incident) for incident in incidents]



@router.post("/forensic/incidents/{incident_id}/classification")
def classify_incident(
    incident_id: str,
    data: ClassificationInput,
    user: User = Depends(forensic_officer),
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


    if incident.assigned_forensic_officer_id != user.id:
        raise HTTPException(
            status_code=403,
            detail="This incident is not assigned to you",
        )


    if incident.status not in {"FORWARDED", "INVESTIGATING"}:
        raise HTTPException(
            status_code=409,
            detail="This incident cannot be classified now",
        )


    classification = data.classification.strip().upper()


    if classification not in {"CONFIRMED", "DISMISSED"}:
        raise HTTPException(
            status_code=422,
            detail="Classification must be CONFIRMED or DISMISSED",
        )


    incident.forensic_classification = classification
    incident.forensic_notes = data.notes.strip()
    incident.status = "INVESTIGATING"


    db.commit()


    return output(incident)



@router.post("/forensic/incidents/{incident_id}/report")
def generate_report(
    incident_id: str,
    data: ReportInput,
    user: User = Depends(forensic_officer),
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


    if incident.assigned_forensic_officer_id != user.id:
        raise HTTPException(
            status_code=403,
            detail="This incident is not assigned to you",
        )


    if incident.status != "INVESTIGATING":
        raise HTTPException(
            status_code=409,
            detail="Classify the incident before generating a report",
        )


    incident.forensic_report = data.report.strip()
    incident.status = "CLOSED"


    db.commit()


    return output(incident)



@router.post("/admin/messages", status_code=201)
def send_admin_message(
    data: AdminMessageInput,
    user: User = Depends(current),
    db: Session = Depends(get_db),
):
    if user.role not in {"SUPERVISOR", "FORENSIC_OFFICER"}:
        raise HTTPException(
            status_code=403,
            detail="Only supervisors and forensic officers can message the admin",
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
        message=data.message.strip(),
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


    if incident.status != "PENDING":
        raise HTTPException(
            status_code=409,
            detail="Incident already reviewed",
        )


    incident.status = data.decision
    incident.reviewed_by = user.id
    incident.reviewed_at = now()


    db.commit()


    return output(incident)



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
            detail="Only approved incidents can be selected for recovery",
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
        raise HTTPException(from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.orm import Session



from app.core.database import get_db
from app.models.entities import User, Incident, RecoveryRequest, AdminMessage, now
from app.schemas.auth import IncidentInput, Decision, StatusInput
from app.guards.auth import guard, admin, supervisor, forensic_officer, current
from app.services.chat import member
from app.routes.auth import public_user



router = APIRouter(tags=["Incidents and Admin"])



class RecoveryRequestInput(BaseModel):
    model_config = ConfigDict(extra="forbid")



    reason: str = Field(
        min_length=10,
        max_length=2000,
    )



class ForwardInput(BaseModel):
    model_config = ConfigDict(extra="forbid")



    forensic_officer_id: str = Field(
        min_length=36,
        max_length=36,
    )



class ClassificationInput(BaseModel):
    model_config = ConfigDict(extra="forbid")



    classification: str = Field(
        min_length=3,
        max_length=20,
    )


    notes: str = Field(
        min_length=10,
        max_length=5000,
    )



class ReportInput(BaseModel):
    model_config = ConfigDict(extra="forbid")



    report: str = Field(
        min_length=20,
        max_length=10000,
    )



class AdminMessageInput(BaseModel):
    model_config = ConfigDict(extra="forbid")



    incident_id: str | None = None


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
        "assigned_forensic_officer_id": incident.assigned_forensic_officer_id,
        "forensic_classification": incident.forensic_classification,
        "forensic_notes": incident.forensic_notes,
        "forensic_report": incident.forensic_report,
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
        reason=reason,
        status="PENDING",
        assigned_supervisor_id=supervisor_user.id,
    )


    db.add(incident)
    db.commit()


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



@router.get("/supervisor/incidents")
def supervisor_incidents(
    user: User = Depends(supervisor),
    db: Session = Depends(get_db),
):
    incidents = db.scalars(
        select(Incident)
        .where(
            Incident.assigned_supervisor_id == user.id,
            Incident.status.in_(
                [
                    "PENDING",
                    "FORWARDED",
                    "INVESTIGATING",
                    "CLOSED",
                ]
            ),
        )
        .order_by(Incident.created_at.desc())
        .limit(200)
    )


    return [output(incident) for incident in incidents]



@router.post("/supervisor/incidents/{incident_id}/forward")
def forward_incident(
    incident_id: str,
    data: ForwardInput,
    user: User = Depends(supervisor),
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


    if incident.assigned_supervisor_id != user.id:
        raise HTTPException(
            status_code=403,
            detail="This incident is not assigned to you",
        )


    if incident.status != "PENDING":
        raise HTTPException(
            status_code=409,
            detail="Only pending incidents can be forwarded",
        )


    forensic_user = db.get(User, data.forensic_officer_id)


    if (
        forensic_user is None
        or forensic_user.role != "FORENSIC_OFFICER"
        or not forensic_user.active
    ):
        raise HTTPException(
            status_code=422,
            detail="Select an active forensic officer",
        )


    incident.status = "FORWARDED"
    incident.assigned_forensic_officer_id = forensic_user.id
    incident.reviewed_by = user.id
    incident.reviewed_at = now()


    db.commit()


    return output(incident)



@router.get("/forensic/incidents")
def forensic_incidents(
    user: User = Depends(forensic_officer),
    db: Session = Depends(get_db),
):
    incidents = db.scalars(
        select(Incident)
        .where(
            Incident.assigned_forensic_officer_id == user.id,
            Incident.status.in_(
                [
                    "FORWARDED",
                    "INVESTIGATING",
                    "CLOSED",
                ]
            ),
        )
        .order_by(Incident.created_at.desc())
        .limit(200)
    )


    return [output(incident) for incident in incidents]



@router.post("/forensic/incidents/{incident_id}/classification")
def classify_incident(
    incident_id: str,
    data: ClassificationInput,
    user: User = Depends(forensic_officer),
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


    if incident.assigned_forensic_officer_id != user.id:
        raise HTTPException(
            status_code=403,
            detail="This incident is not assigned to you",
        )


    if incident.status not in {"FORWARDED", "INVESTIGATING"}:
        raise HTTPException(
            status_code=409,
            detail="This incident cannot be classified now",
        )


    classification = data.classification.strip().upper()


    if classification not in {"CONFIRMED", "DISMISSED"}:
        raise HTTPException(
            status_code=422,
            detail="Classification must be CONFIRMED or DISMISSED",
        )


    incident.forensic_classification = classification
    incident.forensic_notes = data.notes.strip()
    incident.status = "INVESTIGATING"


    db.commit()


    return output(incident)



@router.post("/forensic/incidents/{incident_id}/report")
def generate_report(
    incident_id: str,
    data: ReportInput,
    user: User = Depends(forensic_officer),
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


    if incident.assigned_forensic_officer_id != user.id:
        raise HTTPException(
            status_code=403,
            detail="This incident is not assigned to you",
        )


    if incident.status != "INVESTIGATING":
        raise HTTPException(
            status_code=409,
            detail="Classify the incident before generating a report",
        )


    incident.forensic_report = data.report.strip()
    incident.status = "CLOSED"


    db.commit()


    return output(incident)



@router.post("/admin/messages", status_code=201)
def send_admin_message(
    data: AdminMessageInput,
    user: User = Depends(current),
    db: Session = Depends(get_db),
):
    if user.role not in {"SUPERVISOR", "FORENSIC_OFFICER"}:
        raise HTTPException(
            status_code=403,
            detail="Only supervisors and forensic officers can message the admin",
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
        message=data.message.strip(),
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


    if incident.status != "PENDING":
        raise HTTPException(
            status_code=409,
            detail="Incident already reviewed",
        )


    incident.status = data.decision
    incident.reviewed_by = user.id
    incident.reviewed_at = now()


    db.commit()


    return output(incident)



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
            detail="Only approved incidents can be selected for recovery",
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
