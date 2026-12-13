import json
from typing import Any

from sqlalchemy.orm import Session

from app.models.entities import AuditLog, User


def record_audit(
    db: Session,
    actor: User | None,
    action: str,
    *,
    entity_type: str | None = None,
    entity_id: str | None = None,
    description: str | None = None,
    metadata: dict[str, Any] | None = None,
    ip_address: str | None = None,
) -> AuditLog:
    entry = AuditLog(
        actor_id=actor.id if actor else None,
        actor_name=actor.full_name if actor else "System",
        actor_role=actor.role if actor else "SYSTEM",
        action=action.strip().upper(),
        entity_type=entity_type,
        entity_id=entity_id,
        description=description,
        metadata_json=(
            json.dumps(metadata, default=str)
            if metadata
            else None
        ),
        ip_address=ip_address,
    )

    db.add(entry)
    return entry
