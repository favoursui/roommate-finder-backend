from urllib.parse import parse_qs, urlparse
from unittest.mock import AsyncMock
from types import SimpleNamespace

import pytest
from sqlalchemy import update

from app.api.v1.models.models import User
from app.api.v1.services.google_auth_service import GoogleAuthService, OAUTH_STATE_COOKIE
from app.core.config import settings
from app.core.security import decode_access_token, create_access_token
from app.api.v1.routers.calls import socket_authorized

pytestmark = pytest.mark.asyncio
AUTH = "/api/v1/auth"
PASSWORD = "LocalTest123!"


async def register(api):
    response = await api.client.post(f"{AUTH}/register", json={
        "email": api.email, "password": PASSWORD, "role": "lister", "display_name": "API Test",
    })
    assert response.status_code == 201, response.text
    assert response.json()["role"] == "lister"
    assert response.json()["display_name"] == "API Test"
    return response.json()


async def verify(api):
    otp = api.deliveries["send_otp_email"].call_args.kwargs["otp"]
    response = await api.client.post(f"{AUTH}/verify-email", json={"email": api.email, "otp": otp})
    assert response.status_code == 200, response.text


async def login(api, password=PASSWORD):
    return await api.client.post(f"{AUTH}/login", json={"email": api.email, "password": password})


async def test_register_verify_login_refresh_logout(api):
    await register(api)
    assert (await login(api)).status_code == 403
    await verify(api)
    response = await login(api)
    assert response.status_code == 200, response.text
    tokens = response.json()
    headers = {"Authorization": f"Bearer {tokens['access_token']}"}
    assert (await api.client.get("/api/v1/users/me", headers=headers)).status_code == 200
    assert (await api.client.get("/api/v1/users/me")).status_code in (401, 403)
    assert (await api.client.get("/api/v1/users/me", headers={"Authorization": "Bearer invalid"})).status_code == 401

    refreshed = await api.client.post(f"{AUTH}/refresh", json={"refresh_token": tokens["refresh_token"]})
    assert refreshed.status_code == 200, refreshed.text
    assert (await api.client.post(f"{AUTH}/refresh", json={"refresh_token": tokens["refresh_token"]})).status_code == 401
    tokens = refreshed.json()
    headers = {"Authorization": f"Bearer {tokens['access_token']}"}
    assert (await api.client.post(f"{AUTH}/logout", headers=headers, json={"refresh_token": tokens["refresh_token"]})).status_code == 200
    assert (await api.client.get("/api/v1/users/me", headers=headers)).status_code == 401
    assert (await api.client.post(f"{AUTH}/refresh", json={"refresh_token": tokens["refresh_token"]})).status_code == 401


async def test_duplicate_registration_and_admin_role_rejected(api):
    await register(api)
    response = await api.client.post(f"{AUTH}/register", json={"email": api.email, "password": PASSWORD})
    assert response.status_code == 409
    response = await api.client.post(f"{AUTH}/register", json={"email": api.email, "password": PASSWORD, "role": "admin"})
    assert response.status_code == 422


async def test_password_reset_and_lockout(api):
    await register(api)
    await verify(api)
    for _ in range(settings.LOGIN_MAX_ATTEMPTS):
        assert (await login(api, "wrong-password")).status_code == 401
    assert (await login(api)).status_code == 423
    await api.redis.delete(f"auth:lockout:{api.email}", f"auth:fails:{api.email}")
    response = await api.client.post(f"{AUTH}/forgot-password", json={"email": api.email})
    assert response.status_code == 200
    token = api.deliveries["send_password_reset_email"].call_args.kwargs["token"]
    body = {"token": token, "new_password": "Replacement123!"}
    assert (await api.client.post(f"{AUTH}/reset-password", json=body)).status_code == 200
    assert (await api.client.post(f"{AUTH}/reset-password", json=body)).status_code == 400
    assert (await login(api)).status_code == 401
    assert (await login(api, "Replacement123!")).status_code == 200


@pytest.mark.parametrize("action", ["change-password", "reset-password"])
async def test_password_update_ends_all_existing_sessions(api, action):
    await register(api)
    await verify(api)
    devices = [(await login(api)).json(), (await login(api)).json()]
    headers = {"Authorization": f"Bearer {devices[0]['access_token']}"}
    # Sessions issued before the migration carry no session version.
    legacy_token = create_access_token(subject=decode_access_token(devices[0]["access_token"])["sub"])
    socket = SimpleNamespace(state=SimpleNamespace(claims=decode_access_token(legacy_token)))
    legacy_headers = {"Authorization": f"Bearer {legacy_token}"}
    assert (await api.client.get(f"{AUTH}/session", headers=legacy_headers)).status_code == 204
    assert await socket_authorized(socket)
    body = {"new_password": "Replacement123!"}
    if action == "change-password":
        body["current_password"] = PASSWORD
    else:
        await api.client.post(f"{AUTH}/forgot-password", json={"email": api.email})
        body["token"] = api.deliveries["send_password_reset_email"].call_args.kwargs["token"]

    assert (await api.client.post(f"{AUTH}/{action}", headers=headers, json=body)).status_code == 200
    assert not await socket_authorized(socket)
    assert (await api.client.get(f"{AUTH}/session", headers=legacy_headers)).status_code == 401
    for device in devices:
        old_headers = {"Authorization": f"Bearer {device['access_token']}"}
        assert (await api.client.get(f"{AUTH}/session", headers=old_headers)).status_code == 401
        result = await api.client.post(f"{AUTH}/refresh", json={"refresh_token": device["refresh_token"]})
        assert result.status_code == 401
    fresh = (await login(api, body["new_password"])).json()
    headers = {"Authorization": f"Bearer {fresh['access_token']}"}
    assert (await api.client.get(f"{AUTH}/session", headers=headers)).status_code == 204


async def begin_google(api, monkeypatch, redirect=False, role="seeker"):
    monkeypatch.setattr(settings, "GOOGLE_CLIENT_ID", "test-client")
    monkeypatch.setattr(settings, "GOOGLE_CLIENT_SECRET", "test-secret")
    response = await api.client.get(f"{AUTH}/google" + ("/redirect" if redirect else ""), params={"role": role})
    assert response.status_code == (302 if redirect else 200)
    url = response.headers["location"] if redirect else response.json()["auth_url"]
    state = parse_qs(urlparse(url).query)["state"][0]
    assert "HttpOnly" in response.headers["set-cookie"]
    assert "SameSite=lax" in response.headers["set-cookie"]
    assert 0 < await api.redis.ttl(f"oauth:state:{state}") <= 600
    return state


@pytest.mark.parametrize("method", ["GET", "POST"])
async def test_google_state_rejects_missing_mismatch_expired_and_other_browser(api, monkeypatch, method):
    exchange = AsyncMock()
    monkeypatch.setattr(GoogleAuthService, "_exchange_code", exchange)
    state = await begin_google(api, monkeypatch)

    async def callback(value):
        body = {"code": "fake-code"}
        if value is not None:
            body["state"] = value
        return await api.client.request(method, f"{AUTH}/google/callback", **{
            "params" if method == "GET" else "json": body,
        })

    assert (await callback(None)).status_code in (400, 422)
    assert (await callback("wrong-state")).status_code == 400
    api.client.cookies.clear()
    assert (await callback(state)).status_code == 400
    api.client.cookies.set(OAUTH_STATE_COOKIE, state)
    await api.redis.delete(f"oauth:state:{state}")
    assert (await callback(state)).status_code == 400
    exchange.assert_not_awaited()


@pytest.mark.parametrize("method", ["GET", "POST"])
async def test_google_login_and_replay(api, monkeypatch, method):
    exchange = AsyncMock(return_value={"access_token": "mock-google-token"})
    monkeypatch.setattr(GoogleAuthService, "_exchange_code", exchange)
    monkeypatch.setattr(GoogleAuthService, "_fetch_profile", AsyncMock(return_value={
        "email": api.email, "email_verified": True, "name": "Google Test", "sub": "test-subject",
    }))
    role = "lister" if method == "POST" else "seeker"
    state = await begin_google(api, monkeypatch, redirect=method == "GET", role=role)
    body = {"code": "fake-code", "state": state}
    kwargs = {"params" if method == "GET" else "json": body}
    response = await api.client.request(method, f"{AUTH}/google/callback", **kwargs)
    assert response.status_code == 200, response.text
    assert response.json()["is_new_user"] is True
    assert response.json()["user"]["role"] == role
    token = response.json()["access_token"]
    assert (await api.client.get("/api/v1/users/me", headers={"Authorization": f"Bearer {token}"})).status_code == 200
    # Even restoring the original cookie cannot replay consumed state.
    api.client.cookies.set(OAUTH_STATE_COOKIE, state)
    assert (await api.client.request(method, f"{AUTH}/google/callback", **kwargs)).status_code == 400
    exchange.assert_awaited_once()
    assert (await login(api)).status_code == 401


async def test_google_rejects_inactive_existing_account(api, monkeypatch):
    await register(api)
    monkeypatch.setattr(GoogleAuthService, "_exchange_code", AsyncMock(return_value={"access_token": "mock"}))
    monkeypatch.setattr(GoogleAuthService, "_fetch_profile", AsyncMock(return_value={"email": api.email, "email_verified": True}))
    state = await begin_google(api, monkeypatch)
    response = await api.client.post(f"{AUTH}/google/callback", json={"code": "fake", "state": state})
    assert response.status_code == 403


async def test_legacy_google_password_placeholder_returns_401(api):
    user = await register(api)
    await verify(api)
    async with api.sessions() as db:
        await db.execute(update(User).where(User.id == user["id"]).values(hashed_password="google_oauth_old-placeholder"))
        await db.commit()
    assert (await login(api)).status_code == 401


async def test_google_configuration_and_denied_consent(api, monkeypatch):
    monkeypatch.setattr(settings, "GOOGLE_CLIENT_ID", "")
    monkeypatch.setattr(settings, "GOOGLE_CLIENT_SECRET", "")
    assert (await api.client.get(f"{AUTH}/google")).status_code == 503
    response = await api.client.get(f"{AUTH}/google/callback", params={"error": "access_denied"})
    assert response.status_code == 400
    assert "access_denied" in response.json()["detail"]
    schema = (await api.client.get("/openapi.json")).json()
    assert "requestBody" in schema["paths"][f"{AUTH}/google/callback"]["post"]


@pytest.mark.parametrize("channel", ["email", "phone"])
async def test_otp_attempt_limit_persists_after_failed_requests(api, channel):
    user = await register(api)
    if channel == "email":
        path = f"{AUTH}/verify-email"
        body = {"email": api.email}
        delivery = "send_otp_email"
    else:
        phone = "+234" + user["id"].split("-")[-1].zfill(10)
        async with api.sessions() as db:
            await db.execute(update(User).where(User.id == user["id"]).values(phone_number=phone))
            await db.commit()
        body = {"phone_number": phone}
        assert (await api.client.post(f"{AUTH}/send-phone-otp", json=body)).status_code == 200
        path = f"{AUTH}/verify-phone-otp"
        delivery = "send_otp_sms"
    valid = api.deliveries[delivery].call_args.kwargs["otp"]
    wrong = "000000" if valid != "000000" else "111111"
    for attempt in range(settings.OTP_MAX_ATTEMPTS):
        response = await api.client.post(path, json={**body, "otp": wrong})
        assert response.status_code == 400, response.text
        assert f"{settings.OTP_MAX_ATTEMPTS - attempt - 1} attempt(s)" in response.json()["detail"]
    assert (await api.client.post(path, json={**body, "otp": valid})).status_code == 429


@pytest.mark.parametrize("role", ["seeker", "lister"])
@pytest.mark.parametrize("channel", ["email", "phone"])
async def test_verification_session_and_resume_onboarding(api, role, channel):
    response = await api.client.post(f"{AUTH}/register", json={
        "email": api.email, "password": PASSWORD, "role": role,
    })
    assert response.status_code == 201, response.text
    user = response.json()
    if channel == "email":
        path = f"{AUTH}/verify-email"
        body = {"email": api.email}
        delivery = "send_otp_email"
    else:
        phone = "+234" + user["id"].split("-")[-1].zfill(10)
        async with api.sessions() as db:
            await db.execute(update(User).where(User.id == user["id"]).values(phone_number=phone))
            await db.commit()
        body = {"phone_number": phone}
        assert (await api.client.post(f"{AUTH}/send-phone-otp", json=body)).status_code == 200
        path = f"{AUTH}/verify-phone-otp"
        delivery = "send_otp_sms"
    otp = api.deliveries[delivery].call_args.kwargs["otp"]
    assert (await api.client.post(path, json={**body, "otp": "000000" if otp != "000000" else "111111"})).status_code == 400
    response = await api.client.post(path, json={**body, "otp": otp})
    assert response.status_code == 200, response.text
    tokens = response.json()
    assert tokens["user"]["role"] == role
    assert tokens["user"]["is_profile_complete"] is False
    headers = {"Authorization": f"Bearer {tokens['access_token']}"}
    profile = await api.client.get("/api/v1/users/me", headers=headers)
    assert profile.status_code == 200
    assert profile.json()["is_profile_complete"] is False
    # Verification is not a reusable passwordless-login endpoint.
    assert (await api.client.post(path, json={**body, "otp": otp})).status_code == 400
    assert (await api.client.post(path, json={**body, "otp": "123456"})).status_code == 400
    assert (await api.client.post(f"{AUTH}/refresh", json={"refresh_token": tokens["refresh_token"]})).status_code == 200
    resumed = await login(api)
    assert resumed.status_code == 200
    assert resumed.json()["user"]["is_profile_complete"] is False
    assert resumed.json()["access_token"] != tokens["access_token"]
    endpoint = "/api/v1/users/me/complete-profile"
    assert (await api.client.post(endpoint, json={"display_name": "Test"})).status_code in (401, 403)
    assert (await api.client.post(endpoint, headers=headers, json={"display_name": "  "})).status_code == 422
    # Saving a draft does not silently mark onboarding complete.
    draft = await api.client.patch("/api/v1/users/me", headers=headers, json={"bio": "Draft bio"})
    assert draft.status_code == 200
    assert draft.json()["is_profile_complete"] is False
    details = {"display_name": "  Test User  "}
    if role == "lister":
        details.update(phone_number="+234" + user["id"].split("-")[-1].zfill(10),
                       lister_profile={"lister_type": "property_owner", "property_name": "Test Property"})
    assert profile.json()["date_of_birth"] is None
    for invalid in (details, {**details, "date_of_birth": "2099-01-01"}):
        assert (await api.client.post(endpoint, headers=headers, json=invalid)).status_code == 422
    details["date_of_birth"] = "2000-01-01"
    completed = await api.client.post(endpoint, headers=headers, json=details)
    assert completed.status_code == 200, completed.text
    assert completed.json()["is_profile_complete"] is True
    assert completed.json()["display_name"] == "Test User"
    assert completed.json()["bio"] == "Draft bio"
    resumed = await login(api)
    assert resumed.status_code == 200
    assert resumed.json()["user"]["is_profile_complete"] is True


async def test_deleted_email_remains_reserved(api):
    user = await register(api)
    async with api.sessions() as session:
        await session.execute(update(User).where(User.id == user['id']).values(is_deleted=True, is_active=False))
        await session.commit()
    response = await api.client.post(f"{AUTH}/register", json={"email": api.email, "password": PASSWORD})
    assert response.status_code == 409, response.text
    assert "already exists" in response.text
    assert "INSERT INTO" not in response.text


async def test_registration_duplicate_after_precheck(api, monkeypatch):
    from app.api.v1.repositories.user_repository import UserRepository
    await register(api)
    deliveries = api.deliveries['send_otp_email'].call_count
    # Simulate another registration winning after the availability check.
    monkeypatch.setattr(UserRepository, 'email_exists', AsyncMock(return_value=False))
    response = await api.client.post(f"{AUTH}/register", json={"email": api.email, "password": PASSWORD})
    assert response.status_code == 409, response.text
    assert "already exists" in response.text
    assert "INSERT INTO" not in response.text
    assert api.deliveries['send_otp_email'].call_count == deliveries


async def test_apple_signup_login_and_callback_validation(api, monkeypatch):
    import time

    import httpx
    import jwt
    from cryptography.hazmat.primitives.asymmetric import rsa
    from app.api.v1.services import apple_auth_service as apple

    monkeypatch.setattr(settings, "APPLE_CLIENT_ID", "test.services.id")
    monkeypatch.setattr(settings, "APPLE_CLIENT_SECRET", "test-client-secret")
    monkeypatch.setattr(settings, "APPLE_REDIRECT_URI", "https://frontend.example/api/auth/apple/callback")
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    monkeypatch.setattr(apple._signing_keys, "get_signing_key_from_jwt",
                        lambda token: SimpleNamespace(key=key.public_key()))
    claims = {"iss": apple.APPLE_ISSUER, "aud": settings.APPLE_CLIENT_ID, "sub": api.email,
              "iat": int(time.time()), "exp": int(time.time()) + 600,
              "email": api.email, "email_verified": "true"}
    original_post = httpx.AsyncClient.post

    async def token_post(client, url, **kwargs):
        if url == apple.APPLE_ISSUER + "/auth/token":
            assert kwargs["data"]["client_secret"] == settings.APPLE_CLIENT_SECRET
            return httpx.Response(200, json={"id_token": jwt.encode(claims, key, algorithm="RS256")})
        return await original_post(client, url, **kwargs)

    monkeypatch.setattr(httpx.AsyncClient, "post", token_post)

    async def start(role=None):
        response = await api.client.get(f"{AUTH}/apple", params={"role": role} if role else {})
        assert response.status_code == 200
        query = parse_qs(urlparse(response.json()["auth_url"]).query)
        assert query["response_mode"] == ["form_post"]
        claims["nonce"] = query["nonce"][0]
        return query["state"][0]

    async def finish(state, cookie=None):
        return await api.client.post(f"{AUTH}/apple/callback", json={"code": "test-code", "state": state},
                                     headers={"Cookie": f"{apple.APPLE_COOKIE}={cookie or state}"})

    assert (await finish(await start())).status_code == 422
    state = await start("lister")
    assert (await finish(state, "wrong-cookie")).status_code == 400
    claims["nonce"] = "wrong-nonce"
    assert (await finish(state)).status_code == 400
    state = await start("lister")
    claims["aud"] = "another-app"
    assert (await finish(state)).status_code == 400
    claims["aud"] = settings.APPLE_CLIENT_ID
    state = await start("lister")
    signup = await finish(state)
    assert signup.status_code == 200, signup.text
    assert signup.json()["user"]["role"] == "lister"
    assert signup.json()["user"]["is_profile_complete"] is False
    assert (await finish(state)).status_code == 400
    del claims["email"]
    login_result = await finish(await start())
    assert login_result.status_code == 200, login_result.text
    assert login_result.json()["user"]["id"] == signup.json()["user"]["id"]
    assert login_result.json()["is_new_user"] is False


async def test_facebook_signup_login_state_and_email_collision(api, monkeypatch):
    from app.api.v1.services.facebook_auth_service import FacebookAuthService, FACEBOOK_COOKIE

    monkeypatch.setattr(settings, "FACEBOOK_APP_ID", "test-app")
    monkeypatch.setattr(settings, "FACEBOOK_APP_SECRET", "test-secret")
    identity = {"id": "fb-subject", "name": "Test Person", "email": api.email}
    exchange = AsyncMock(return_value=identity)
    monkeypatch.setattr(FacebookAuthService, "_identity", exchange)

    async def start(role=None):
        response = await api.client.get(f"{AUTH}/facebook", params={"role": role} if role else {})
        assert response.status_code == 200
        url = urlparse(response.json()["auth_url"])
        assert url.hostname == "www.facebook.com"
        return parse_qs(url.query)["state"][0]

    async def finish(state, cookie=None):
        return await api.client.post(f"{AUTH}/facebook/callback", json={"code": "fake", "state": state},
                                     headers={"Cookie": f"{FACEBOOK_COOKIE}={cookie or state}"})

    state = await start("seeker")
    assert (await finish(state, "incorrect")).status_code == 400
    exchange.assert_not_awaited()
    assert (await finish(await start())).status_code == 422
    del identity["email"]
    assert (await finish(await start("seeker"))).status_code == 400
    identity["email"] = api.email
    signup = await finish(state)
    assert signup.status_code == 200, signup.text
    assert signup.json()["user"]["role"] == "seeker"
    assert signup.json()["is_new_user"]
    assert (await finish(state)).status_code == 400
    del identity["email"]
    returning = await finish(await start())
    assert returning.status_code == 200
    assert returning.json()["user"]["id"] == signup.json()["user"]["id"]
    identity.update(id="different-fb-account", email=api.email)
    assert (await finish(await start("lister"))).status_code == 409
