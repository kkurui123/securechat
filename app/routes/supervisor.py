from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.orm import Session


from app.core.database import get_db
from app.guards.auth import supervisor
from app.models.entities import DirectMessage, User, now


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
