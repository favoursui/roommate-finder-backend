import base64
import json

import pytest
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes
from fastapi import FastAPI
from httpx import AsyncClient, ASGITransport

from app.api.v1.dependencies import get_current_user
from app.api.v1.models.models import ChatKey, Conversation, ConversationParticipant, Message, User
from app.api.v1.routers import chat
from app.core.redis import get_redis


def key_pair():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    n = key.public_key().public_numbers().n.to_bytes(256, "big")
    return key, json.dumps({"kty": "RSA", "e": "AQAB", "n": base64.urlsafe_b64encode(n).decode().rstrip("=")})


@pytest.mark.asyncio
async def test_link_requires_original_browser_and_grants_history(api):
    app = FastAPI()
    app.include_router(chat.router)
    original, public = key_pair()
    _, phone = key_pair()
    async with api.sessions() as db:
        user = User(email=api.email, hashed_password="test")
        conversation = Conversation()
        db.add_all([user, conversation])
        await db.flush()
        db.add_all([ChatKey(user_id=user.id, public_key=public),
                    ConversationParticipant(user_id=user.id, conversation_id=conversation.id)])
        source = base64.b64encode(bytes(256)).decode()
        message = Message(conversation_id=conversation.id, sender_id=user.id,
                          encrypted_content=json.dumps({"v": 1, "keys": {user.id: source}, "ciphertext": "unchanged"}))
        db.add(message)
        await db.commit()
    app.dependency_overrides[get_current_user] = lambda: user
    app.dependency_overrides[get_redis] = lambda: api.redis
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://testserver") as client:
        request = await client.post("/chat/devices/request", json={"public_key": phone})
        assert request.status_code == 200, request.text
        code = request.json()["code"]
        path = f"/chat/devices/{code}"
        challenge = (await client.get(path + "/challenge")).json()["challenge"]
        proof = original.decrypt(base64.b64decode(challenge), padding.OAEP(
            mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=b"rmf-chat-link-v1"))
        assert (await client.post(path + "/approve", json={"proof": "x"*44})).status_code == 403
        approval = {"proof": base64.b64encode(proof).decode()}
        response = await client.post(path + "/approve", json=approval)
        assert response.status_code == 200, response.text
        assert (await client.post(path + "/approve", json=approval)).status_code == 404
        assert (await client.get(f"/chat/keys/{user.id}")).json()["device_keys"][code] == phone
        assert (await client.get(path + "/history")).json()["items"] == [{"id": message.id, "wrapped": source}]
        grant = {"id": message.id, "source": source, "wrapped": base64.b64encode(bytes([1])*256).decode()}
        batch = {**response.json(), "grants": [grant]}
        assert (await client.post(path + "/history", json=batch)).status_code == 200
        assert (await client.get(path + "/history")).json()["items"] == []
    async with api.sessions() as db:
        saved = json.loads((await db.get(Message, message.id)).encrypted_content)
        assert saved["keys"] == {user.id: source, f"{user.id}:{code}": grant["wrapped"]}
        assert saved["ciphertext"] == "unchanged"
