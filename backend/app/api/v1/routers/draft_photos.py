"""Private photos for the owner's current listing draft."""
import asyncio
import io
import json
import secrets
from typing import Annotated
from uuid import UUID, uuid4

from fastapi import APIRouter, Header, HTTPException, Request
from PIL import Image, ImageOps
from pillow_heif import register_heif_opener
from pydantic import BaseModel, Field
from sqlalchemy import select

from app.api.v1.dependencies import DbDep, RedisDep, require_lister_or_admin
from app.api.v1.models.models import User, UserRole
from app.utils.storage import StorageClient, signed_read_url

router = APIRouter(prefix="/listings/draft/photos", tags=["Listing draft photos"])
Lister = Annotated[User, require_lister_or_admin()]
MAX_BYTES = 10 * 1024 * 1024
MAX_PHOTOS = 12
register_heif_opener()


class UploadRequest(BaseModel):
    filename: str = Field(min_length=1, max_length=255)


class PhotoOrder(BaseModel):
    ids: list[UUID] = Field(max_length=MAX_PHOTOS)


def key(owner: str, photo_id: str) -> str:
    return f"draft-photos/{owner}/{photo_id}.jpg"


def gallery(user: User):
    return [dict(photo, url=signed_read_url(key(user.id, photo["id"]))) for photo in user.draft_photos or []]


async def lock_owner(db, owner_id: str):
    result = await db.execute(select(User).where(User.id == owner_id).with_for_update()
                              .execution_options(populate_existing=True))
    user = result.scalar_one_or_none()
    if not user or user.is_deleted or not user.is_active or user.role not in (UserRole.ADMIN, UserRole.LISTER):
        raise HTTPException(403, "This draft is unavailable.")
    return user


def decode_photo(contents: bytes) -> bytes:
    try:
        with Image.open(io.BytesIO(contents), formats=("JPEG", "PNG", "HEIF")) as image:
            if image.width * image.height > 40_000_000:
                raise HTTPException(422, "Choose a photo smaller than 40 megapixels.")
            image.thumbnail((2560, 2560))
            preview = ImageOps.exif_transpose(image).convert("RGB")
            output = io.BytesIO()
            preview.save(output, "JPEG", quality=88)
            return output.getvalue()
    except (OSError, ValueError, SyntaxError, Image.DecompressionBombError):
        raise HTTPException(422, "Choose a readable JPG, PNG or HEIC photo.")


@router.get("")
async def get_photos(user: Lister):
    return gallery(user)


@router.post("/ticket")
async def upload_ticket(body: UploadRequest, user: Lister, redis: RedisDep):
    if len(user.draft_photos or []) >= MAX_PHOTOS:
        raise HTTPException(409, "Your draft already has 12 photos.")
    token = secrets.token_urlsafe(32)
    await redis.setex(f"draft-photo:{token}", 300, json.dumps([user.id, user.session_version, body.filename]))
    return {"ticket": token}


@router.post("/upload")
async def upload(request: Request, redis: RedisDep, db: DbDep, authorization: str = Header()):
    # Only this endpoint accepts the one-use ticket. The browser never receives the session token.
    if not authorization.startswith("Bearer "):
        raise HTTPException(401, "Request a new photo upload.")
    grant = await redis.getdel(f"draft-photo:{authorization[7:]}")
    if not grant:
        raise HTTPException(401, "Your upload expired. Choose the photo again.")
    owner, version, filename = json.loads(grant)
    data = bytearray()
    async for chunk in request.stream():
        if len(data) + len(chunk) > MAX_BYTES:
            raise HTTPException(413, "Each photo must be 10 MB or smaller.")
        data.extend(chunk)
    jpeg = await asyncio.to_thread(decode_photo, bytes(data))
    user = await lock_owner(db, owner)
    if user.session_version != version:
        raise HTTPException(401, "Sign in again to upload photos.")
    photos = user.draft_photos or []
    if len(photos) >= MAX_PHOTOS:
        raise HTTPException(409, "Your draft already has 12 photos.")
    photo_id = str(uuid4())
    storage = StorageClient()
    object_key = key(owner, photo_id)
    await storage.upload(key=object_key, data=jpeg, content_type="image/jpeg", public=False)
    user.draft_photos = [*photos, {"id": photo_id, "name": filename, "size": len(jpeg)}]
    try:
        await db.commit()
    except Exception:
        await storage.delete(object_key)
        raise
    return gallery(user)


@router.put("")
async def reorder(body: PhotoOrder, user: Lister, db: DbDep):
    user = await lock_owner(db, user.id)
    photos = {photo["id"]: photo for photo in user.draft_photos or []}
    ids = [str(item) for item in body.ids]
    if len(ids) != len(photos) or set(ids) != photos.keys():
        raise HTTPException(409, "The photos changed. Reload the page and try again.")
    user.draft_photos = [photos[item] for item in ids]
    return gallery(user)


@router.delete("/{photo_id}")
async def remove(photo_id: UUID, user: Lister, db: DbDep):
    user = await lock_owner(db, user.id)
    if not any(photo["id"] == str(photo_id) for photo in user.draft_photos or []):
        raise HTTPException(404, "This photo is no longer in the draft.")
    user.draft_photos = [photo for photo in user.draft_photos or [] if photo["id"] != str(photo_id)]
    await db.commit()
    await StorageClient().delete(key(user.id, str(photo_id)))
    return gallery(user)
