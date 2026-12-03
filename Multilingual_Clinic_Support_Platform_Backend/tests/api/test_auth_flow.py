"""Registration -> email verification -> login (integration; needs PostgreSQL + Redis)."""
import pytest

from app.core.config import get_settings
from tests.helpers import PASSWORD, login, register, unique_email


async def test_unverified_user_cannot_login_until_email_is_verified(client, sent_emails):
    email = unique_email("flow")
    created = await register(client, email)

    assert created["is_verified"] is False
    assert created["roles"] == ["user"]
    assert len(sent_emails[email]) == 1  # verification email was queued

    # Correct password but unverified -> specific, actionable error code.
    blocked = await login(client, email)
    assert blocked.status_code == 403
    assert blocked.json()["error"]["code"] == "EMAIL_NOT_VERIFIED"

    # Wrong password must NOT reveal the account state.
    wrong = await login(client, email, "totally-wrong-password")
    assert wrong.status_code == 401
    assert wrong.json()["error"]["code"] == "INVALID_CREDENTIALS"

    # Verify with the emailed token.
    verified = await client.post(
        "/api/v1/auth/verify-email", json={"token": sent_emails[email][-1]}
    )
    assert verified.status_code == 200, verified.text

    ok = await login(client, email)
    assert ok.status_code == 200, ok.text
    body = ok.json()
    assert body["token_type"] == "bearer"
    assert body["user"]["email"] == email
    assert body["user"]["is_verified"] is True
    assert body["user"]["roles"] == ["user"]

    # Clicking the link a second time is harmless.
    again = await client.post(
        "/api/v1/auth/verify-email", json={"token": sent_emails[email][-1]}
    )
    assert again.status_code == 200

    # The new user can use a role-protected endpoint (needs the "user" role).
    me = await client.get(
        "/api/v1/rbac/user-area",
        headers={"Authorization": f"Bearer {body['access_token']}"},
    )
    assert me.status_code == 200


async def test_invalid_verification_token_is_rejected(client):
    response = await client.post(
        "/api/v1/auth/verify-email", json={"token": "x" * 43}
    )

    assert response.status_code == 400
    assert response.json()["error"]["code"] == "INVALID_VERIFICATION_TOKEN"


@pytest.mark.skipif(
    get_settings().email_verification_link_target != "api",
    reason="GET verification link is only exposed when the link target is 'api'.",
)
async def test_clicking_the_emailed_api_link_verifies_the_account(client, sent_emails):
    email = unique_email("link")
    await register(client, email)

    response = await client.get(
        "/api/v1/auth/verify-email", params={"token": sent_emails[email][-1]}
    )

    assert response.status_code == 200, response.text
    assert (await login(client, email)).status_code == 200


async def test_resend_verification_replaces_the_old_link(client, sent_emails):
    email = unique_email("resend")
    await register(client, email)
    first_token = sent_emails[email][-1]

    resent = await client.post("/api/v1/auth/resend-verification", json={"email": email})
    assert resent.status_code == 202
    assert len(sent_emails[email]) == 2

    # The previous link is no longer valid ...
    old = await client.post("/api/v1/auth/verify-email", json={"token": first_token})
    assert old.status_code == 400

    # ... and the new one works.
    new = await client.post(
        "/api/v1/auth/verify-email", json={"token": sent_emails[email][-1]}
    )
    assert new.status_code == 200


async def test_resend_does_not_reveal_whether_an_email_exists(client, sent_emails):
    unknown = await client.post(
        "/api/v1/auth/resend-verification", json={"email": unique_email("ghost")}
    )

    assert unknown.status_code == 202
    assert sent_emails == {}


async def test_account_is_locked_after_too_many_failed_logins(client, sent_emails):
    email = unique_email("lock")
    await register(client, email)
    max_attempts = get_settings().login_max_attempts

    for _ in range(max_attempts):
        response = await login(client, email, "wrong-password-value")
        assert response.status_code == 401

    locked = await login(client, email, "wrong-password-value")
    assert locked.status_code == 429
    assert locked.json()["error"]["code"] == "TOO_MANY_LOGIN_ATTEMPTS"
    assert "retry-after" in locked.headers


async def test_error_responses_use_the_standard_envelope(client):
    response = await client.post(
        "/api/v1/auth/login", json={"email": "not-an-email", "password": "x"}
    )

    assert response.status_code == 422
    error = response.json()["error"]
    assert error["code"] == "VALIDATION_ERROR"
    assert error["request_id"] == response.headers["x-request-id"]
    assert PASSWORD not in response.text
