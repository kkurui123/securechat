import os
import uuid


from fastapi import APIRouter, Depends, File, HTTPException, UploadFile
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.orm import Session


import cloudinary
import cloudinary.uploader


from app.core.database import get_db
from app.guards.auth import current
from app.models.entities import User



router = APIRouter(
    tags=["Profile"],
)



MAXIMUM_PHOTO_BYTES = 2 * 1024 * 1024



cloudinary.config(
    cloud_name=os.getenv("CLOUDINARY_CLOUD_NAME"),
    api_key=os.getenv("CLOUDINARY_API_KEY"),
    api_secret=os.getenv("CLOUDINARY_API_SECRET"),
    secure=True,
)



class ProfileUpdateInput(BaseModel):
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


def detect_image_type(contents: bytes) -> tuple[str, str] | None:
    if contents.startswith(b"\xff\xd8\xff"):
        return "image/jpeg", "jpg"


    if contents.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png", "png"


    if (
        len(contents) >= 12
        and contents[:4] == b"RIFF"
        and contents[8:12] == b"WEBP"
    ):
        return "image/webp", "webp"


    return None



@router.patch("/me/profile")
def update_profile(
    data: ProfileUpdateInput,
    user: User = Depends(current),
    db: Session = Depends(get_db),
):
    if user.role not in {
        "GUARD",
        "SUPERVISOR",
        "FORENSIC_OFFICER",
        "ADMIN",
    }:
        raise HTTPException(
            status_code=403,
            detail=(
                "Profile updates are not available "
                "for this role"
            ),
        )


    full_name = data.full_name.strip()
    email = data.email.strip().lower()
    phone = data.phone.strip()


    existing_email = db.scalar(
        select(User).where(
            User.email == email,
            User.id != user.id,
        )
    )


    if existing_email is not None:
        raise HTTPException(
            status_code=409,
            detail=(
                "An account with this email "
                "already exists"
            ),
        )


    existing_phone = db.scalar(
        select(User).where(
            User.phone == phone,
            User.id != user.id,
        )
    )


    if existing_phone is not None:
        raise HTTPException(
            status_code=409,
            detail=(
                "An account with this phone "
                "number already exists"
            ),
        )


    account = db.scalar(
        select(User)
        .where(User.id == user.id)
        .with_for_update()
    )


    if account is None or not account.active:
        raise HTTPException(
            status_code=403,
            detail="Active account required.",
        )


    account.full_name = full_name
    account.email = email
    account.phone = phone


    db.commit()
    db.refresh(account)


    return {
        "id": account.id,
        "full_name": account.full_name,
        "email": account.email,
        "phone": account.phone,
        "zone": account.zone,
        "role": account.role,
        "status": account.status,
        "active": account.active,
        "is_suspended": account.is_suspended,
        "profile_photo_url": account.profile_photo_url,
    }



@router.post("/me/profile-photo")
async def upload_profile_photo(
    photo: UploadFile = File(...),
    user: User = Depends(current),
    db: Session = Depends(get_db),
):
    if user.role not in {
        "GUARD",
        "SUPERVISOR",
        "FORENSIC_OFFICER",
        "ADMIN",
    }:
        raise HTTPException(
            status_code=403,
            detail=(
                "Profile photo upload is not available "
                "for this role"
            ),
        )


    contents = await photo.read()


    print(
        "PROFILE PHOTO UPLOAD: "
        f"declared_content_type={photo.content_type}, "
        f"size={len(contents)}, "
        f"first_bytes={contents[:12].hex()}"
    )


    if len(contents) == 0:
        raise HTTPException(
            status_code=422,
            detail="Choose a photo.",
        )


    if len(contents) > MAXIMUM_PHOTO_BYTES:
        raise HTTPException(
            status_code=413,
            detail="Photo must be 2 MB or smaller.",
        )


    detected = detect_image_type(contents)


    if detected is None:
        raise HTTPException(
            status_code=415,
            detail=(
                "Unsupported photo format. "
                "Use a JPG, PNG, or WebP photo."
            ),
        )


    content_type, extension = detected


    public_id = (
        "securechat/profile_photos/"
        f"{uuid.uuid4().hex}"
    )


    try:
        upload_result = cloudinary.uploader.upload(
            contents,
            public_id=public_id,
            overwrite=True,
            resource_type="image",
            format=extension,
        )
    except Exception as error:
        print(f"CLOUDINARY UPLOAD ERROR: {error}")


        raise HTTPException(
            status_code=502,
            detail=(
                "Could not save your profile photo. "
                "Please try again."
            ),
        ) from None


    secure_url = upload_result.get("secure_url")


    if not secure_url:
        raise HTTPException(
            status_code=502,
            detail=(
                "Could not save your profile photo. "
                "Please try again."
            ),
        )


    account = db.scalar(
        select(User)
        .where(User.id == user.id)
        .with_for_update()
    )


    if account is None or not account.active:
        raise HTTPException(
            status_code=403,
            detail="Active account required.",
        )


    account.profile_photo_url = secure_url


    db.commit()


    return {
        "profile_photo_url": secure_url,
    }
