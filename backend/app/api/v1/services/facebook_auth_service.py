import hashlib
import hmac
import secrets
from urllib.parse import urlencode

import httpx
from fastapi import HTTPException, Request, Response
from sqlalchemy.exc import IntegrityError

from app.api.v1.models.models import UserRole
from app.api.v1.schemas.schemas import SocialLoginResponse
from app.api.v1.services.social_auth_service import SocialAuthService
from app.core.config import settings

GRAPH_VERSION = "v25.0"
GRAPH_API = f"https://graph.facebook.com/{GRAPH_VERSION}"
FACEBOOK_COOKIE = "rmf_facebook_state"
FACEBOOK_COOKIE_PATH = f"{settings.API_V1_PREFIX}/auth/facebook/callback"


class FacebookAuthService(SocialAuthService):
    async def get_auth_url(self, response: Response, role: str | None) -> str:
        if not all((settings.FACEBOOK_APP_ID, settings.FACEBOOK_APP_SECRET, settings.FACEBOOK_REDIRECT_URI)):
            raise HTTPException(503, "Facebook sign-in is not configured.")
        state = secrets.token_urlsafe(32)
        await self._redis.setex(f"oauth:facebook:{state}", 600, role or "login")
        response.set_cookie(FACEBOOK_COOKIE, state, path=FACEBOOK_COOKIE_PATH, max_age=600,
                            httponly=True, secure=not settings.is_development, samesite="lax")
        response.headers["Cache-Control"] = "no-store"
        params = urlencode({
            "client_id": settings.FACEBOOK_APP_ID, "redirect_uri": settings.FACEBOOK_REDIRECT_URI,
            "response_type": "code", "scope": "public_profile,email", "state": state,
        })
        return f"https://www.facebook.com/{GRAPH_VERSION}/dialog/oauth?{params}"

    async def _identity(self, code: str) -> dict:
        try:
            async with httpx.AsyncClient(timeout=12) as client:
                exchange = await client.post(f"{GRAPH_API}/oauth/access_token", data={
                    "client_id": settings.FACEBOOK_APP_ID, "client_secret": settings.FACEBOOK_APP_SECRET,
                    "redirect_uri": settings.FACEBOOK_REDIRECT_URI, "code": code,
                })
                exchange.raise_for_status()
                token = exchange.json()["access_token"]
                proof = hmac.new(settings.FACEBOOK_APP_SECRET.encode(), token.encode(), hashlib.sha256)
                profile = await client.get(f"{GRAPH_API}/me", headers={"Authorization": f"Bearer {token}"},
                                           params={"fields": "id,name,email", "appsecret_proof": proof.hexdigest()})
                profile.raise_for_status()
                identity = profile.json()
                if not isinstance(identity, dict) or not isinstance(identity.get("id"), str) or not identity["id"]:
                    raise ValueError("Missing identity")
                return identity
        except httpx.RequestError:
            raise HTTPException(503, "Facebook sign-in is temporarily unavailable.") from None
        except (httpx.HTTPStatusError, KeyError, ValueError, TypeError, AttributeError):
            raise HTTPException(400, "Facebook could not authorize this sign-in.") from None

    async def handle_callback(self, code: str, state: str, request: Request) -> SocialLoginResponse:
        cookie = request.cookies.get(FACEBOOK_COOKIE, "")
        if not cookie or not secrets.compare_digest(cookie.encode(), state.encode()):
            raise HTTPException(400, "Invalid Facebook sign-in state.")
        role = await self._redis.getdel(f"oauth:facebook:{state}")
        if not role:
            raise HTTPException(400, "Facebook sign-in expired.")
        if isinstance(role, bytes):
            role = role.decode()
        identity = await self._identity(code)
        subject = identity["id"]
        user = await self._users.get_by_facebook_subject(subject)
        is_new = user is None
        if user is None:
            email = (identity.get("email") or "").strip().lower()
            if not email:
                raise HTTPException(400, "Facebook email permission is required.")
            if await self._users.email_exists(email):
                raise HTTPException(409, "Use the original sign-in method for this email.")
            try:
                user = await self._create_user(email, identity, None if role == "login" else UserRole(role))
                await self._users.update(user, facebook_subject=subject)
            except IntegrityError:
                raise HTTPException(409, "An account already exists. Try signing in again.") from None
        if not user.is_active or user.is_deleted:
            raise HTTPException(403, "This account has been deactivated.")
        return await self._issue_session(user, is_new, request)
