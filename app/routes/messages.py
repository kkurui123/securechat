import os


import cloudinary
import cloudinary.uploader
from fastapi import APIRouter, Depends, File, HTTPException, UploadFile
from pydantic import BaseModel, ConfigDict, Field, model_validator
from sqlalchemy import or_, select
from sqlalchemy.orm import Session


from app.core.database import get_db
from app.guards.auth import current
from app.models.entities import DirectMessage, Incident, User, now


router = APIRouter(
    prefix="/messages",
    tags=["Direct Messages"],
)


MAX_ATTACHMENT_BYTES = 15 * 1024 * 1024


ALLOWED_ATTACHMENT_TYPES = {
    "image/jpeg",
    "image/png",
    "image/webp",
    "image/gif",
    "application/pdf",
    "application/msword",
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "application/zip",
    "text/plain",
}


class DirectMessageInput(BaseModel):
    model_config = ConfigDict(extra="forbid")


    recipient_id: str = Field(
        min_length=36,
        max_length=36,
    )

    incident_id: str | None = None

    message: str = Field(
        default="",
        max_length=5000,
    )

    attachment_url: str | None = Field(
        default=None,
        max_length=2048,
    )

    attachment_name: str | None = Field(
        default=None,
        max_length=255,
    )

    attachment_type: str | None = Field(
        default=None,
        max_length=120,
    )

    attachment_size: int | None = Field(
        default=None,
        ge=0,
        le=MAX_ATTACHMENT_BYTES,
    )


    @model_validator(mode="after")
    def validate_content(self):
        text = (self.message or "").strip()

        if not text and not self.attachment_url:
            raise ValueError(
                "Provide a message or an attachment"
            )

        if self.attachment_url and not self.attachment_name:
            raise ValueError(
                "Attachment name is required for an attachment"
            )

        return self


ALLOWED_RECIPIENTS = {
    "GUARD": {"SUPERVISOR"},
    "SUPERVISOR": {"GUARD", "FORENSIC_OFFICER", "ADMIN"},
    "FORENSIC_OFFICER": {"SUPERVISOR", "ADMIN"},
    "ADMIN": {"SUPERVISOR", "FORENSIC_OFFICER", "GUARD"},
}


def message_output(
    message: DirectMessage,
    sender: User | None = None,
    recipient: User | None = None,
) -> dict:
    return {
        "id": message.id,
        "sender_id": message.sender_id,
        "sender_name": sender.full_name if sender else None,
        "sender_role": sender.role if sender else None,
        "recipient_id": message.recipient_id,
        "recipient_name": recipient.full_name if recipient else None,
        "recipient_role": recipient.role if recipient else None,
        "incident_id": message.incident_id,
        "message": message.message,
        "attachment_url": message.attachment_url,
        "attachment_name": message.attachment_name,
        "attachment_type": message.attachment_type,
        "attachment_size": message.attachment_size,
        "created_at": message.created_at,
        "read_at": message.read_at,
    }


def configure_cloudinary() -> None:
    cloud_name = os.getenv("CLOUDINARY_CLOUD_NAME")
    api_key = os.getenv("CLOUDINARY_API_KEY")
    api_secret = os.getenv("CLOUDINARY_API_SECRET")

    if not cloud_name or not api_key or not api_secret:
        raise HTTPException(
            status_code=500,
            detail="Cloudinary is not configured on the server",
        )

    cloudinary.config(
        cloud_name=cloud_name,
        api_key=api_key,
        api_secret=api_secret,
        secure=True,
    )


@router.post("/upload", status_code=201)
async def upload_attachment(
    file: UploadFile = File(...),
    user: User = Depends(current),
):
    content_type = (file.content_type or "").lower()

    if content_type not in ALLOWED_ATTACHMENT_TYPES:
        raise HTTPException(
            status_code=400,
            detail="This file type is not allowed",
        )

    data = await file.read()

    if not data:
        raise HTTPException(
            status_code=400,
            detail="The uploaded file is empty",
        )

    if len(data) > MAX_ATTACHMENT_BYTES:
        raise HTTPException(
            status_code=413,
            detail="The file is larger than 15 MB",
        )

    configure_cloudinary()

    try:
        result = cloudinary.uploader.upload(
            data,
            resource_type="auto",
            folder="securechat/messages",
            use_filename=True,
            unique_filename=True,
            filename=file.filename,
        )
    except Exception as exc:
        raise HTTPException(
            status_code=502,
            detail="Could not upload the file to Cloudinary",
        ) from exc

    url = result.get("secure_url")

    if not url:
        raise HTTPException(
            status_code=502,
            detail="Cloudinary did not return a file URL",
        )

    return {
        "file_url": url,
        "file_name": file.filename or "attachment",
        "file_type": content_type,
        "file_size": len(data),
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
            detail="You are not allowed to message this user role",
        )

    if data.incident_id:
        incident = db.get(Incident, data.incident_id)

        if incident is None:
            raise HTTPException(
                status_code=404,
                detail="Incident not found",
            )

    text = data.message.strip()

    if not text and data.attachment_url:
        text = data.attachment_name or "Attachment"

    message = DirectMessage(
        sender_id=user.id,
        recipient_id=recipient.id,
        incident_id=data.incident_id,
        message=text,
        attachment_url=data.attachment_url,
        attachment_name=data.attachment_name,
        attachment_type=data.attachment_type,
        attachment_size=data.attachment_size,
    )

    db.add(message)
    db.commit()
    db.refresh(message)

    return message_output(message, user, recipient)


@router.get("/contacts")
def contacts(
    user: User = Depends(current),
    db: Session = Depends(get_db),
):
    roles = ALLOWED_RECIPIENTS.get(user.role, set())

    if not roles:
        return []

    users = db.scalars(
        select(User)
        .where(
            User.id != user.id,
            User.role.in_(roles),
            User.active.is_(True),
            User.is_suspended.is_(False),
        )
        .order_by(User.full_name.asc().nulls_last())
        .limit(200)
    )

    return [
        {
            "id": item.id,
            "full_name": item.full_name,
            "role": item.role,
            "zone": item.zone,
            "profile_photo_url": item.profile_photo_url,
        }
        for item in users
    ]


@router.get("/inbox")
def inbox(
    user: User = Depends(current),
    db: Session = Depends(get_db),
):
    rows = db.execute(
        select(DirectMessage, User)
        .join(User, User.id == DirectMessage.sender_id)
        .where(DirectMessage.recipient_id == user.id)
        .order_by(DirectMessage.created_at.desc())
        .limit(200)
    ).all()

    return [
        message_output(message, sender, user)
        for message, sender in rows
    ]


@router.get("/sent")
def sent(
    user: User = Depends(current),
    db: Session = Depends(get_db),
):
    rows = db.execute(
        select(DirectMessage, User)
        .join(User, User.id == DirectMessage.recipient_id)
        .where(DirectMessage.sender_id == user.id)
        .order_by(DirectMessage.created_at.desc())
        .limit(200)
    ).all()

    return [
        message_output(message, user, recipient)
        for message, recipient in rows
    ]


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

    result = []

    for message in messages:
        if message.sender_id == user.id:
            result.append(message_output(message, user, other_user))
        else:
            result.append(message_output(message, other_user, user))

    return result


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
