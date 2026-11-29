from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import or_, select
from sqlalchemy.orm import Session


from app.core.database import get_db
from app.guards.auth import current
from app.models.entities import DirectMessage, Incident, User, now


router = APIRouter(
    prefix="/messages",
    tags=["Direct Messages"],
)


class DirectMessageInput(BaseModel):
    model_config = ConfigDict(extra="forbid")


    recipient_id: str = Field(
        min_length=36,
        max_length=36,
    )

    incident_id: str | None = None

    message: str = Field(
        min_length=1,
        max_length=5000,
    )


ALLOWED_RECIPIENTS = {
    "GUARD": {"SUPERVISOR"},
    "SUPERVISOR": {"FORENSIC_OFFICER", "ADMIN"},
    "FORENSIC_OFFICER": {"SUPERVISOR", "ADMIN"},
    "ADMIN": {"SUPERVISOR", "FORENSIC_OFFICER"},
}


def message_output(message: DirectMessage) -> dict:
    return {
        "id": message.id,
        "sender_id": message.sender_id,
        "recipient_id": message.recipient_id,
        "incident_id": message.incident_id,
        "message": message.message,
        "created_at": message.created_at,
        "read_at": message.read_at,
    }


@router.post("", status_code=201)
def send_message(
    data: DirectMessageInput,
    user: User = Depends(current),
    db: Session = Depends(get_db),
):
    recipient = db.get(User, data.recipient_id)

    if recipient is None:
        raise HTTPException(
            status_code=404,
            detail="Recipient not found",
        )

    if recipient.id == user.id:
        raise HTTPException(
            status_code=400,
            detail="You cannot message yourself",
        )

    allowed_roles = ALLOWED_RECIPIENTS.get(user.role, set())

    if recipient.role not in allowed_roles:
        raise HTTPException(
            status_code=403,
            detail=(
                "You are not allowed to message this user role"
            ),
        )

    if data.incident_id:
        incident = db.get(Incident, data.incident_id)

        if incident is None:
            raise HTTPException(
                status_code=404,
                detail="Incident not found",
            )

    message = DirectMessage(
        sender_id=user.id,
        recipient_id=recipient.id,
        incident_id=data.incident_id,
        message=data.message.strip(),
    )

    db.add(message)
    db.commit()

    return message_output(message)


@router.get("/inbox")
def inbox(
    user: User = Depends(current),
    db: Session = Depends(get_db),
):
    messages = db.scalars(
        select(DirectMessage)
        .where(DirectMessage.recipient_id == user.id)
        .order_by(DirectMessage.created_at.desc())
        .limit(200)
    )

    return [message_output(message) for message in messages]


@router.get("/sent")
def sent(
    user: User = Depends(current),
    db: Session = Depends(get_db),
):
    messages = db.scalars(
        select(DirectMessage)
        .where(DirectMessage.sender_id == user.id)
        .order_by(DirectMessage.created_at.desc())
        .limit(200)
    )

    return [message_output(message) for message in messages]


@router.get("/conversation/{other_user_id}")
def conversation(
    other_user_id: str,
    user: User = Depends(current),
    db: Session = Depends(get_db),
):
    other_user = db.get(User, other_user_id)

    if other_user is None:
        raise HTTPException(
            status_code=404,
            detail="User not found",
        )

    messages = db.scalars(
        select(DirectMessage)
        .where(
            or_(
                (DirectMessage.sender_id == user.id)
                & (DirectMessage.recipient_id == other_user_id),
                (DirectMessage.sender_id == other_user_id)
                & (DirectMessage.recipient_id == user.id),
            )
        )
        .order_by(DirectMessage.created_at.asc())
        .limit(200)
    )

    return [message_output(message) for message in messages]


@router.post("/inbox/read")
def mark_inbox_read(
    user: User = Depends(current),
    db: Session = Depends(get_db),
):
    unread = db.scalars(
        select(DirectMessage)
        .where(
            DirectMessage.recipient_id == user.id,
            DirectMessage.read_at.is_(None),
        )
        .with_for_update()
    ).all()

    read_at = now()

    for message in unread:
        message.read_at = read_at

    db.commit()

    return {
        "marked_read": len(unread),
    }