"""Pair a browser by proving possession of the original chat key."""
import base64
import hashlib
import json
import secrets
from typing import Annotated

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import select

from app.api.v1.dependencies import CurrentUser, DbDep, RedisDep
from app.api.v1.models.models import ChatKey, ConversationParticipant, Message

router = APIRouter(prefix="/devices")
Code = Annotated[str, Field(pattern=r"^[0-9a-f]{16}$")]
Wrapped = Annotated[str, Field(pattern=r"^[A-Za-z0-9+/]{342}==$")]
LABEL = b"rmf-chat-link-v1"


def rsa_key(raw):
    try:
        jwk = json.loads(raw)
        modulus = base64.urlsafe_b64decode(jwk["n"] + "==")
        if jwk["kty"] != "RSA" or jwk["e"] != "AQAB" or len(modulus) != 256:
            raise ValueError()
        return rsa.RSAPublicNumbers(65537, int.from_bytes(modulus, "big")).public_key()
    except (KeyError, ValueError, TypeError) as exc:
        raise HTTPException(422, "Invalid messaging public key.") from exc


def fingerprint(key):
    return hashlib.sha256(key.encode()).hexdigest()[:16]


async def account_key(db, user, lock=False):
    query = select(ChatKey).where(ChatKey.user_id == user.id)
    result = await db.scalar(query.with_for_update() if lock else query)
    if result is None:
        raise HTTPException(409, "Open Messages on your original device first.")
    return result


class PairRequest(BaseModel):
    public_key: str = Field(min_length=100, max_length=2048)


@router.post("/request")
async def request_link(body: PairRequest, current_user: CurrentUser, db: DbDep, redis: RedisDep):
    primary = await account_key(db, current_user, lock=True)
    rsa_key(body.public_key)
    code = fingerprint(body.public_key)
    proof = secrets.token_bytes(32)
    challenge = rsa_key(primary.public_key).encrypt(proof, padding.OAEP(
        mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=LABEL))
    # One pending device per account. Reissuing invalidates the previous challenge.
    await redis.setex(f"chat-link:{current_user.id}", 600, json.dumps({
        "code": code, "public_key": body.public_key, "challenge": base64.b64encode(challenge).decode(),
        "digest": hashlib.sha256(proof).hexdigest(),
    }))
    return {"code": code}


async def pending(redis, user, code):
    raw = await redis.get(f"chat-link:{user.id}")
    entry = json.loads(raw) if raw else {}
    if entry.get("code") != code:
        raise HTTPException(404, "Link code expired or incorrect. Request a new code.")
    return entry


@router.get("/{code}/challenge")
async def get_challenge(code: Code, current_user: CurrentUser, redis: RedisDep):
    entry = await pending(redis, current_user, code)
    return {"challenge": entry["challenge"], "public_key": entry["public_key"]}


class Approval(BaseModel):
    proof: str = Field(min_length=44, max_length=44)


@router.post("/{code}/approve")
async def approve(code: Code, body: Approval, current_user: CurrentUser, db: DbDep, redis: RedisDep):
    primary = await account_key(db, current_user, lock=True)
    entry = await pending(redis, current_user, code)
    try:
        proof = base64.b64decode(body.proof, validate=True)
    except ValueError:
        proof = b""
    if not secrets.compare_digest(hashlib.sha256(proof).hexdigest(), entry["digest"]):
        raise HTTPException(403, "Approval requires the original messaging device.")
    if code not in primary.device_keys and len(primary.device_keys) >= 12:
        raise HTTPException(409, "Device limit reached.")
    primary.device_keys = {**primary.device_keys, code: entry["public_key"]}
    await db.flush()
    token = secrets.token_urlsafe(32)
    await redis.setex(f"chat-history:{current_user.id}:{code}", 1800, token)
    await redis.delete(f"chat-link:{current_user.id}")
    return {"history_token": token}


def my_messages(user):
    return select(Message).join(ConversationParticipant,
        ConversationParticipant.conversation_id == Message.conversation_id).where(
        ConversationParticipant.user_id == user.id, Message.is_deleted.is_(False),
        Message.encrypted_content.is_not(None))


def envelope(message):
    try:
        value = json.loads(message.encrypted_content)
        if isinstance(value, dict) and value.get("v") == 1 and isinstance(value.get("keys"), dict):
            return value
    except ValueError:
        pass
    return {"keys": {}}


@router.get("/{code}/history")
async def history(code: Code, current_user: CurrentUser, db: DbDep, after: str = Query("", max_length=36)):
    primary = await account_key(db, current_user)
    if code not in primary.device_keys:
        raise HTTPException(404, "Unknown device.")
    rows = (await db.scalars(my_messages(current_user).where(Message.id > after).order_by(Message.id).limit(50))).all()
    items = []
    for row in rows:
        keys = envelope(row)["keys"]
        if current_user.id in keys and f"{current_user.id}:{code}" not in keys:
            items.append({"id": row.id, "wrapped": keys[current_user.id]})
    return {"items": items, "next": rows[-1].id if len(rows) == 50 else None}


class Grant(BaseModel):
    id: str = Field(max_length=36)
    source: Wrapped
    wrapped: Wrapped


class HistoryBatch(BaseModel):
    history_token: str = Field(max_length=64)
    grants: list[Grant] = Field(min_length=1, max_length=50)


@router.post("/{code}/history")
async def share_history(code: Code, body: HistoryBatch, current_user: CurrentUser, db: DbDep, redis: RedisDep):
    token = await redis.get(f"chat-history:{current_user.id}:{code}")
    if not token or not secrets.compare_digest(token.encode(), body.history_token.encode()):
        raise HTTPException(403, "Approval expired. Request a fresh link code to resume.")
    grants = {grant.id: grant for grant in body.grants}
    rows = await db.scalars(my_messages(current_user).where(Message.id.in_(grants)).order_by(Message.id).with_for_update(of=Message))
    slot = f"{current_user.id}:{code}"
    for row in rows:
        value = envelope(row)
        grant = grants[row.id]
        if value["keys"].get(current_user.id) == grant.source and slot not in value["keys"]:
            value["keys"][slot] = grant.wrapped
            row.encrypted_content = json.dumps(value, separators=(",", ":"))
    return {"ok": True}
