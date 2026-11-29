from typing import Literal

from fastapi import APIRouter, Request, Response

from app.api.v1.dependencies import FacebookAuthServiceDep
from app.api.v1.schemas.schemas import OAuthURLResponse, OAuthCallbackRequest, SocialLoginResponse
from app.api.v1.services.facebook_auth_service import FACEBOOK_COOKIE, FACEBOOK_COOKIE_PATH

router = APIRouter(prefix="/auth/facebook", tags=["Facebook OAuth"])


@router.get("")
async def authorize(response: Response, service: FacebookAuthServiceDep,
                    role: Literal["seeker", "lister"] | None = None) -> OAuthURLResponse:
    return OAuthURLResponse(auth_url=await service.get_auth_url(response, role))


@router.post("/callback")
async def callback(body: OAuthCallbackRequest, request: Request, response: Response,
                   service: FacebookAuthServiceDep) -> SocialLoginResponse:
    result = await service.handle_callback(body.code, body.state, request)
    response.delete_cookie(FACEBOOK_COOKIE, path=FACEBOOK_COOKIE_PATH)
    response.headers["Cache-Control"] = "no-store"
    return result
