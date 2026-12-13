from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.audit import record_audit
from app.core.database import get_db
from app.guards.auth import (
    admin,
    supervisor,
    passwords,
    current,
)
from app.models.entities import AuditLog, User


router = APIRouter(
    prefix="/admin",
    tags=["Admin"],
)


class UserRoleInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    role: str = Field(
        min_length=4,
        max_length=20,
    )


class StaffAccountInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    full_name: str = Field(
        min_length=3,
        max_length=120,
    )
    email: str = Field(
        min_length=5,
        max_length=180,
    )
    phone: str = Field(
        min_length=7,
        max_length=25,
    )
    zone: str = Field(
        min_length=1,
        max_length=60,
    )
    password: str = Field(
        min_length=8,
        max_length=128,
    )
    confirm_password: str = Field(
        min_length=8,
        max_length=128,
    )


def admin_or_supervisor(
    user: User = Depends(current),
) -> User:
    if user.role not in {"ADMIN", "SUPERVISOR"}:
        raise HTTPException(
            status_code=403,
            detail="Admin or supervisor access required",
        )

    return user


def user_dict(user: User) -> dict:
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


def _validate_staff_account(
    data: StaffAccountInput,
    db: Session,
) -> None:
    email = data.email.strip().lower()
    phone = data.phone.strip()

    if data.password != data.confirm_password:
        raise HTTPException(
            status_code=422,
            detail="Passwords do not match",
        )

    existing_email = db.scalar(
        select(User).where(User.email == email)
    )

    if existing_email is not None:
        raise HTTPException(
            status_code=409,
            detail="An account with this email already exists",
        )

    existing_phone = db.scalar(
        select(User).where(User.phone == phone)
    )

    if existing_phone is not None:
        raise HTTPException(
            status_code=409,
            detail="An account with this phone number already exists",
        )


def _create_staff_account(
    data: StaffAccountInput,
    role: str,
    db: Session,
) -> User:
    _validate_staff_account(
        data,
        db,
    )

    user = User(
        full_name=data.full_name.strip(),
        email=data.email.strip().lower(),
        phone=data.phone.strip(),
        zone=data.zone.strip(),
        role=role,
        password_hash=passwords.hash(data.password),
        status="ACTIVE",
        active=True,
        is_suspended=False,
    )

    db.add(user)

    try:
        db.commit()
    except IntegrityError:
        db.rollback()

        raise HTTPException(
            status_code=409,
            detail="Account unavailable with these details",
        ) from None

    db.refresh(user)

    return user


def _get_target_user(
    user_id: str,
    db: Session,
) -> User:
    target = db.get(User, user_id)

    if target is None:
        raise HTTPException(
            status_code=404,
            detail="User not found",
        )

    return target


def _ensure_can_manage_user(
    actor: User,
    target: User,
) -> None:
    if target.id == actor.id:
        raise HTTPException(
            status_code=400,
            detail="You cannot perform this action on your own account",
        )

    if actor.role == "SUPERVISOR" and target.role != "GUARD":
        raise HTTPException(
            status_code=403,
            detail="Supervisors can only manage guard accounts",
        )


@router.get("/users")
def list_users(
    user: User = Depends(admin),
    db: Session = Depends(get_db),
):
    statement = (
        select(User)
        .order_by(
            User.full_name.asc().nulls_last(),
            User.email.asc(),
        )
        .limit(200)
    )

    users = db.scalars(statement)

    return [user_dict(item) for item in users]


@router.get("/audit-logs")
def list_audit_logs(
    action: str | None = Query(default=None),
    actor_id: str | None = Query(default=None),
    entity_type: str | None = Query(default=None),
    entity_id: str | None = Query(default=None),
    date_from: datetime | None = Query(default=None),
    date_to: datetime | None = Query(default=None),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
    user: User = Depends(admin),
    db: Session = Depends(get_db),
):
    filters = []

    if action:
        filters.append(
            AuditLog.action == action.strip().upper()
        )

    if actor_id:
        filters.append(
            AuditLog.actor_id == actor_id
        )

    if entity_type:
        filters.append(
            AuditLog.entity_type == entity_type.strip().upper()
        )

    if entity_id:
        filters.append(
            AuditLog.entity_id == entity_id
        )

    if date_from:
        filters.append(
            AuditLog.created_at >= date_from
        )

    if date_to:
        filters.append(
            AuditLog.created_at <= date_to
        )

    total = db.scalar(
        select(func.count())
        .select_from(AuditLog)
        .where(*filters)
    ) or 0

    rows = db.scalars(
        select(AuditLog)
        .where(*filters)
        .order_by(AuditLog.created_at.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
    ).all()

    return {
        "items": [
            {
                "id": row.id,
                "actor_id": row.actor_id,
                "actor_name": row.actor_name,
                "actor_role": row.actor_role,
                "action": row.action,
                "entity_type": row.entity_type,
                "entity_id": row.entity_id,
                "description": row.description,
                "metadata": row.metadata_json,
                "ip_address": row.ip_address,
                "created_at": row.created_at,
            }
            for row in rows
        ],
        "total": total,
        "page": page,
        "page_size": page_size,
    }


@router.post("/supervisors", status_code=201)
def create_supervisor(
    data: StaffAccountInput,
    user: User = Depends(admin),
    db: Session = Depends(get_db),
):
    created_user = _create_staff_account(
        data,
        "SUPERVISOR",
        db,
    )

    record_audit(
        db,
        user,
        "SUPERVISOR_CREATED",
        entity_type="USER",
        entity_id=created_user.id,
        description=f"Created supervisor {created_user.email}",
        metadata={
            "email": created_user.email,
            "zone": created_user.zone,
        },
    )
    db.commit()

    return user_dict(created_user)


@router.post("/forensic-officers", status_code=201)
def create_forensic_officer(
    data: StaffAccountInput,
    user: User = Depends(admin),
    db: Session = Depends(get_db),
):
    created_user = _create_staff_account(
        data,
        "FORENSIC_OFFICER",
        db,
    )

    record_audit(
        db,
        user,
        "FORENSIC_OFFICER_CREATED",
        entity_type="USER",
        entity_id=created_user.id,
        description=f"Created forensic officer {created_user.email}",
        metadata={
            "email": created_user.email,
            "zone": created_user.zone,
        },
    )
    db.commit()

    return user_dict(created_user)


@router.get("/supervisor/forensic-officers")
def list_forensic_officers(
    user: User = Depends(admin_or_supervisor),
    db: Session = Depends(get_db),
):
    officers = db.scalars(
        select(User)
        .where(
            User.role == "FORENSIC_OFFICER",
            User.active.is_(True),
            User.is_suspended.is_(False),
        )
        .order_by(User.full_name.asc().nulls_last())
        .limit(200)
    )

    return [
        {
            "id": officer.id,
            "full_name": officer.full_name,
            "email": officer.email,
            "phone": officer.phone,
            "zone": officer.zone,
            "role": officer.role,
        }
        for officer in officers
    ]


@router.patch("/users/{user_id}/suspend")
def suspend_user(
    user_id: str,
    user: User = Depends(admin_or_supervisor),
    db: Session = Depends(get_db),
):
    target = _get_target_user(
        user_id,
        db,
    )

    _ensure_can_manage_user(
        user,
        target,
    )

    target.is_suspended = True
    target.status = "SUSPENDED"

    record_audit(
        db,
        user,
        "USER_SUSPENDED",
        entity_type="USER",
        entity_id=target.id,
        description=f"Suspended {target.email}",
        metadata={
            "email": target.email,
            "role": target.role,
        },
    )

    db.commit()
    db.refresh(target)

    return user_dict(target)


@router.patch("/users/{user_id}/activate")
def activate_user(
    user_id: str,
    user: User = Depends(admin_or_supervisor),
    db: Session = Depends(get_db),
):
    target = _get_target_user(
        user_id,
        db,
    )

    _ensure_can_manage_user(
        user,
        target,
    )

    target.is_suspended = False
    target.status = "ACTIVE"

    record_audit(
        db,
        user,
        "USER_ACTIVATED",
        entity_type="USER",
        entity_id=target.id,
        description=f"Activated {target.email}",
        metadata={
            "email": target.email,
            "role": target.role,
        },
    )

    db.commit()
    db.refresh(target)

    return user_dict(target)


@router.patch("/users/{user_id}/role")
def change_user_role(
    user_id: str,
    data: UserRoleInput,
    user: User = Depends(admin),
    db: Session = Depends(get_db),
):
    role = data.role.strip().upper()

    if role not in {
        "GUARD",
        "SUPERVISOR",
        "FORENSIC_OFFICER",
        "ADMIN",
    }:
        raise HTTPException(
            status_code=422,
            detail=(
                "Role must be GUARD, SUPERVISOR, "
                "FORENSIC_OFFICER, or ADMIN"
            ),
        )

    target = _get_target_user(
        user_id,
        db,
    )

    if target.id == user.id and role != "ADMIN":
        raise HTTPException(
            status_code=400,
            detail="You cannot remove your own administrator access",
        )

    previous_role = target.role
    target.role = role

    record_audit(
        db,
        user,
        "USER_ROLE_CHANGED",
        entity_type="USER",
        entity_id=target.id,
        description=(
            f"Changed {target.email} from "
            f"{previous_role} to {role}"
        ),
        metadata={
            "email": target.email,
            "previous_role": previous_role,
            "new_role": role,
        },
    )

    db.commit()
    db.refresh(target)

    return user_dict(target)


@router.delete("/users/{user_id}")
def delete_user(
    user_id: str,
    user: User = Depends(admin_or_supervisor),
    db: Session = Depends(get_db),
):
    target = _get_target_user(
        user_id,
        db,
    )

    _ensure_can_manage_user(
        user,
        target,
    )

    target.active = False
    target.is_suspended = True
    target.status = "DELETED"

    record_audit(
        db,
        user,
        "USER_DELETED",
        entity_type="USER",
        entity_id=target.id,
        description=f"Soft-deleted {target.email}",
        metadata={
            "email": target.email,
            "role": target.role,
        },
    )

    db.commit()
    db.refresh(target)

    return {
        "detail": "User deleted",
    }
