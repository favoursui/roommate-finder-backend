from typing import Literal

from fastapi import APIRouter, Request, Response

from app.api.v1.dependencies import AppleAuthServiceDep
from app.api.v1.schemas.schemas import OAuthURLResponse, OAuthCallbackRequest, SocialLoginResponse
from app.api.v1.services.apple_auth_service import APPLE_COOKIE, APPLE_COOKIE_PATH

router = APIRouter(prefix="/auth/apple", tags=["Apple OAuth"])


@router.get("")
async def authorize(response: Response, service: AppleAuthServiceDep,
                    role: Literal["seeker", "lister"] | None = None) -> OAuthURLResponse:
    return OAuthURLResponse(auth_url=await service.get_auth_url(response, role))


@router.post("/callback")
async def callback(body: OAuthCallbackRequest, request: Request, response: Response,
                   service: AppleAuthServiceDep) -> SocialLoginResponse:
    result = await service.handle_callback(body.code, body.state, request)
    response.delete_cookie(APPLE_COOKIE, path=APPLE_COOKIE_PATH, secure=True, samesite="none")
    response.headers["Cache-Control"] = "no-store"
    return result
