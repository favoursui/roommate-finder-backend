"""
app/api/v1/services/google_auth_service.py
Google OAuth2 authentication service.

Flow:
  1. Frontend calls GET /auth/google → gets auth URL
  2. User is redirected to Google consent screen
  3. Google redirects to /auth/google/callback?code=xxx
  4. Backend exchanges code for tokens, fetches profile
  5. User is created or found, JWT tokens returned

No password is stored for social-login users.
"""
from __future__ import annotations

import secrets
from typing import Optional
from urllib.parse import urlencode

import httpx
import structlog
from fastapi import HTTPException, Request, Response, status

from app.api.v1.models.models import UserRole
from app.api.v1.schemas.schemas import SocialLoginResponse
from app.api.v1.services.social_auth_service import SocialAuthService
from app.core.config import settings

logger = structlog.get_logger(__name__)

GOOGLE_AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token"
GOOGLE_USERINFO_URL = "https://www.googleapis.com/oauth2/v3/userinfo"
GOOGLE_SCOPES = "openid email profile"
OAUTH_STATE_COOKIE = "rmf_google_state"
OAUTH_COOKIE_PATH = f"{settings.API_V1_PREFIX}/auth/google"


class GoogleAuthService(SocialAuthService):
    # Step 1: Generate Auth URL
    async def get_auth_url(self, response: Response, *, role: str | None = None) -> str:
        """
        Generate the Google OAuth2 authorization URL.
        A random state token is stored in Redis to prevent CSRF.
        """
        if not settings.GOOGLE_CLIENT_ID or not settings.GOOGLE_CLIENT_SECRET:
            raise HTTPException(status_code=503, detail="Google sign-in is not configured.")
        state = secrets.token_urlsafe(32)

        # Store state in Redis for 10 minutes
        await self._redis.setex(f"oauth:state:{state}", 600, role or "login")
        response.set_cookie(
            OAUTH_STATE_COOKIE, state, max_age=600, httponly=True,
            secure=not settings.is_development, samesite="lax", path=OAUTH_COOKIE_PATH,
        )
        response.headers["Cache-Control"] = "no-store"

        params = {
            "client_id": settings.GOOGLE_CLIENT_ID,
            "redirect_uri": settings.GOOGLE_REDIRECT_URI,
            "response_type": "code",
            "scope": GOOGLE_SCOPES,
            "state": state,
            "access_type": "offline",
            "prompt": "select_account",
        }

        return f"{GOOGLE_AUTH_URL}?{urlencode(params)}"

    # ── Step 2: Handle Callback
    async def handle_callback(
        self,
        code: str,
        state: Optional[str],
        request: Request,
    ) -> SocialLoginResponse:
        """
        Exchange the auth code for tokens, fetch Google profile,
        and return our own JWT tokens.
        """
        # Bind the callback to the initiating browser, then atomically consume
        # its state so concurrent callbacks cannot reuse it.
        cookie_state = request.cookies.get(OAUTH_STATE_COOKIE)
        if (
            not state or not cookie_state
            or not secrets.compare_digest(state.encode(), cookie_state.encode())
        ):
            raise HTTPException(status_code=400, detail="Invalid or missing OAuth state.")
        state_data = await self._redis.getdel(f"oauth:state:{state}")
        if not state_data:
            raise HTTPException(status_code=400, detail="Invalid or expired OAuth state.")
        if isinstance(state_data, bytes):
            state_data = state_data.decode()
        # Older in-flight states may contain role:date, a date alone, or "1".
        role = None
        if state_data not in {"login", "1"}:
            role = UserRole.LISTER if state_data.partition(":")[0] == "lister" else UserRole.SEEKER

        # Exchange code for Google tokens
        google_tokens = await self._exchange_code(code)

        # Fetch user profile from Google
        profile = await self._fetch_profile(google_tokens["access_token"])

        email = profile.get("email", "").lower().strip()
        if not email:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Could not retrieve email from Google account.",
            )

        if not profile.get("email_verified", False):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Google account email is not verified.",
            )

        # Find or create user
        user, is_new = await self._get_or_create_user(email, profile, role=role)

        return await self._issue_session(user, is_new, request)

    # Internal helpers 
    async def _exchange_code(self, code: str) -> dict:
        """Exchange OAuth code for Google access token."""
        async with httpx.AsyncClient() as client:
            response = await client.post(
                GOOGLE_TOKEN_URL,
                data={
                    "code": code,
                    "client_id": settings.GOOGLE_CLIENT_ID,
                    "client_secret": settings.GOOGLE_CLIENT_SECRET,
                    "redirect_uri": settings.GOOGLE_REDIRECT_URI,
                    "grant_type": "authorization_code",
                },
                timeout=15,
            )

        if response.status_code != 200:
            logger.error("google_token_exchange_failed", status=response.status_code, body=response.text)
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Failed to exchange Google authorization code.",
            )

        return response.json()

    async def _fetch_profile(self, access_token: str) -> dict:
        """Fetch user profile from Google using the access token."""
        async with httpx.AsyncClient() as client:
            response = await client.get(
                GOOGLE_USERINFO_URL,
                headers={"Authorization": f"Bearer {access_token}"},
                timeout=15,
            )

        if response.status_code != 200:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Failed to fetch Google profile.",
            )

        return response.json()
