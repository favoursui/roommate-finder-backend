import asyncio
import json
import secrets
from urllib.parse import urlencode

import httpx
import jwt
from fastapi import HTTPException, Request, Response
from sqlalchemy.exc import IntegrityError

from app.api.v1.models.models import UserRole
from app.api.v1.services.social_auth_service import SocialAuthService
from app.core.config import settings

APPLE_ISSUER = "https://appleid.apple.com"
APPLE_COOKIE = "rmf_apple_state"
APPLE_COOKIE_PATH = f"{settings.API_V1_PREFIX}/auth/apple/callback"
_signing_keys = jwt.PyJWKClient(f"{APPLE_ISSUER}/auth/keys", timeout=10)


class AppleAuthService(SocialAuthService):
    async def get_auth_url(self, response: Response, role: str | None) -> str:
        if not all((settings.APPLE_CLIENT_ID, settings.APPLE_CLIENT_SECRET, settings.APPLE_REDIRECT_URI)):
            raise HTTPException(503, "Apple sign-in is not configured.")
        state = secrets.token_urlsafe(32)
        nonce = secrets.token_urlsafe(32)
        await self._redis.setex(f"oauth:apple:{state}", 600, json.dumps([role, nonce]))
        response.set_cookie(APPLE_COOKIE, state, max_age=600, httponly=True,
                            secure=True, samesite="none", path=APPLE_COOKIE_PATH)
        response.headers["Cache-Control"] = "no-store"
        params = urlencode({
            "client_id": settings.APPLE_CLIENT_ID, "redirect_uri": settings.APPLE_REDIRECT_URI,
            "scope": "email", "response_type": "code", "response_mode": "form_post",
            "state": state, "nonce": nonce,
        })
        return f"{APPLE_ISSUER}/auth/authorize?{params}"

    async def _identity(self, code: str, nonce: str) -> dict:
        try:
            async with httpx.AsyncClient(timeout=15) as client:
                result = await client.post(f"{APPLE_ISSUER}/auth/token", data={
                    "client_id": settings.APPLE_CLIENT_ID, "client_secret": settings.APPLE_CLIENT_SECRET,
                    "redirect_uri": settings.APPLE_REDIRECT_URI, "grant_type": "authorization_code",
                    "code": code,
                })
            if result.status_code != 200:
                raise HTTPException(400, "Apple could not authorize this sign-in.")
            token = result.json()["id_token"]
            key = await asyncio.to_thread(_signing_keys.get_signing_key_from_jwt, token)
            claims = jwt.decode(token, key.key, algorithms=["RS256"], issuer=APPLE_ISSUER,
                                audience=settings.APPLE_CLIENT_ID,
                                options={"require": ["exp", "iat", "sub", "nonce"]})
            if claims["nonce"] != nonce or not claims["sub"]:
                raise ValueError("Invalid identity")
            return claims
        except (httpx.RequestError, jwt.PyJWKClientConnectionError):
            raise HTTPException(503, "Apple sign-in is temporarily unavailable.") from None
        except (jwt.PyJWTError, ValueError, TypeError, KeyError):
            raise HTTPException(400, "Invalid Apple identity token.") from None

    async def handle_callback(self, code: str, state: str, request: Request):
        cookie = request.cookies.get(APPLE_COOKIE, "")
        if not cookie or not secrets.compare_digest(cookie.encode(), state.encode()):
            raise HTTPException(400, "Invalid Apple sign-in state.")
        stored = await self._redis.getdel(f"oauth:apple:{state}")
        if not stored:
            raise HTTPException(400, "Apple sign-in expired.")
        role, nonce = json.loads(stored)
        identity = await self._identity(code, nonce)
        subject = identity["sub"]
        user = await self._users.get_by_apple_subject(subject)
        is_new = False
        if user is None:
            email = (identity.get("email") or "").strip().lower()
            if not email or identity.get("email_verified") not in (True, "true"):
                raise HTTPException(400, "Apple must verify your email before you can sign in.")
            user = await self._users.lock_by_email(email)
            if user and (not user.is_active or user.is_deleted or not user.is_email_verified
                         or user.apple_subject not in (None, subject)):
                raise HTTPException(403, "This account cannot be linked to Apple.")
            try:
                if user is None:
                    user = await self._create_user(email, {}, UserRole(role) if role else None)
                    is_new = True
                await self._users.update(user, apple_subject=subject)
            except IntegrityError:
                raise HTTPException(409, "Account details changed. Please try signing in again.") from None
        if not user.is_active or user.is_deleted:
            raise HTTPException(403, "This account has been deactivated.")
        return await self._issue_session(user, is_new, request)
