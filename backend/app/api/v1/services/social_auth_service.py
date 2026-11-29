from __future__ import annotations

import secrets
from datetime import datetime, timedelta, timezone

import structlog

from fastapi import HTTPException, Request, status

from app.utils.email_policy import require_permanent_email
from app.api.v1.models.models import SecurityEventType, User, UserRole
from app.api.v1.repositories.user_repository import (
    DeviceRepository,
    RefreshTokenRepository,
    SecurityEventRepository,
    UserRepository,
    UserSessionRepository,
)
from app.api.v1.schemas.schemas import SocialLoginResponse, UserPublicResponse
from app.core.config import settings
from app.core.security import (
    create_access_token,
    generate_refresh_token,
    hash_password,
)

logger = structlog.get_logger(__name__)

class SocialAuthService:
    def __init__(
        self,
        user_repo: UserRepository,
        rt_repo: RefreshTokenRepository,
        session_repo: UserSessionRepository,
        device_repo: DeviceRepository,
        security_repo: SecurityEventRepository,
        redis,
    ) -> None:
        self._users = user_repo
        self._rt = rt_repo
        self._sessions = session_repo
        self._devices = device_repo
        self._security = security_repo
        self._redis = redis

    async def _issue_session(self, user: User, is_new: bool, request: Request) -> SocialLoginResponse:
        # Issue our JWT tokens
        access_token = create_access_token(
            subject=user.id,
            extra_claims={"role": user.role.value, "email": user.email, "sv": user.session_version},
        )
        raw_refresh, refresh_hash = generate_refresh_token()
        expires_at = datetime.now(timezone.utc) + timedelta(
            days=settings.REFRESH_TOKEN_EXPIRE_DAYS
        )
        await self._rt.create_token(
            user_id=user.id,
            token_hash=refresh_hash,
            session_version=user.session_version,
            device_id=None,
            expires_at=expires_at,
        )

        # Log security event
        ip = _get_client_ip(request)
        await self._security.log(
            user_id=user.id,
            event_type=SecurityEventType.LOGIN_SUCCESS,
            ip_address=ip,
            user_agent=request.headers.get("User-Agent", ""),
        )
        await self._users.update_last_active(user.id)

        logger.info(
            "social_login",
            user_id=user.id,
            is_new=is_new,
        )

        return SocialLoginResponse(
            access_token=access_token,
            refresh_token=raw_refresh,
            expires_in=settings.access_token_expire_seconds,
            user=UserPublicResponse.model_validate(user),
            is_new_user=is_new,
        )

    async def _get_or_create_user(
        self, email: str, profile: dict, *, role: UserRole | None = None
    ) -> tuple[User, bool]:
        """
        Find existing user by email or create a new one.
        Social login users are auto-verified and active.
        Returns (user, is_new_user).
        """
        existing = await self._users.get_by_email(email)

        if existing:
            if existing.is_deleted or not existing.is_active:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="This account has been deactivated.",
                )
            # Update avatar if not set
            if not existing.avatar_url and profile.get("picture"):
                await self._users.update(
                    existing, avatar_url=profile["picture"]
                )
            return existing, False

        return await self._create_user(email, profile, role), True

    async def _create_user(self, email: str, profile: dict, role: UserRole | None) -> User:
        if role is None:
            raise HTTPException(status_code=422, detail="Choose a role on the signup page to create an account.")
        require_permanent_email(email)

        # Create new user — no password for social login users
        # A valid hash of an unknown random password keeps password verification
        # safe without providing a usable password for social-login accounts.
        fake_hash = hash_password(secrets.token_urlsafe(64))

        user = await self._users.create_user(
            email=email,
            hashed_password=fake_hash,
            role=role,
        )

        # Auto-activate — The provider already verified the email
        await self._users.update(
            user,
            is_active=True,
            is_email_verified=True,
            display_name=profile.get("name"),
            avatar_url=profile.get("picture"),
        )

        # Refresh to get updated fields
        user = await self._users.get_by_id(user.id)

        logger.info("social_user_created", user_id=user.id, email=email)
        return user


def _get_client_ip(request: Request) -> str:
    forwarded_for = request.headers.get("X-Forwarded-For")
    if forwarded_for:
        return forwarded_for.split(",")[0].strip()
    return request.client.host if request.client else "unknown"
