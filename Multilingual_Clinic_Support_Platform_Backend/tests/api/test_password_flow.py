"""Forgot / reset / change password (integration; needs PostgreSQL + Redis)."""
import pytest

from tests.helpers import (
    PASSWORD,
    login,
    register,
    set_active,
    unique_email,
    verified_user,
)

NEW_PASSWORD = "A-Brand-New-Passphrase-2027"


@pytest.fixture
def password_emails(monkeypatch):
    """Capture reset tokens / change notifications instead of using Celery."""
    captured = {"reset": {}, "changed": []}

    def fake_reset(*, email, full_name, raw_token):
        captured["reset"].setdefault(email, []).append(raw_token)
        return True

    def fake_changed(*, email, full_name):
        captured["changed"].append(email)
        return True

    monkeypatch.setattr("app.services.password_service.queue_password_reset_email", fake_reset)
    monkeypatch.setattr("app.services.password_service.queue_password_changed_email", fake_changed)
    return captured


async def _forgot(client, email):
    return await client.post("/api/v1/auth/forgot-password", json={"email": email})


async def test_forgot_and_reset_password_end_to_end(client, password_emails):
    user = await verified_user(client, "forgot")
    email = user["email"]

    # An existing session that must die when the password is reset.
    first_login = (await login(client, email)).json()

    forgot = await _forgot(client, email)
    assert forgot.status_code == 202
    assert len(password_emails["reset"][email]) == 1
    token = password_emails["reset"][email][-1]

    # Immediate second request: same answer, but cooldown -> no 2nd email.
    again = await _forgot(client, email)
    assert again.status_code == 202
    assert len(password_emails["reset"][email]) == 1

    reset = await client.post(
        "/api/v1/auth/reset-password",
        json={"token": token, "new_password": NEW_PASSWORD},
    )
    assert reset.status_code == 200, reset.text
    assert password_emails["changed"] == [email]

    # Old password is dead, new one works.
    assert (await login(client, email, PASSWORD)).status_code == 401
    assert (await login(client, email, NEW_PASSWORD)).status_code == 200

    # Every pre-existing session is signed out.
    stale_access = await client.get(
        "/api/v1/users/me",
        headers={"Authorization": f"Bearer {first_login['access_token']}"},
    )
    assert stale_access.status_code == 401
    stale_refresh = await client.post(
        "/api/v1/auth/refresh", json={"refresh_token": first_login["refresh_token"]}
    )
    assert stale_refresh.status_code == 401

    # The link is single-use.
    reuse = await client.post(
        "/api/v1/auth/reset-password",
        json={"token": token, "new_password": "Yet-Another-Passphrase-1"},
    )
    assert reuse.status_code == 400
    assert reuse.json()["error"]["code"] == "INVALID_PASSWORD_RESET_TOKEN"


async def test_forgot_password_does_not_reveal_whether_an_account_exists(client, password_emails):
    unknown = await _forgot(client, unique_email("ghost"))

    assert unknown.status_code == 202
    assert password_emails["reset"] == {}


async def test_deactivated_accounts_get_no_reset_email(client, password_emails):
    user = await verified_user(client, "disabled")
    await set_active(user["id"], False)

    response = await _forgot(client, user["email"])

    assert response.status_code == 202
    assert password_emails["reset"] == {}


async def test_reset_link_also_verifies_an_unverified_email(client, password_emails, sent_emails):
    email = unique_email("unverified")
    await register(client, email)
    assert (await login(client, email)).status_code == 403  # EMAIL_NOT_VERIFIED

    await _forgot(client, email)
    reset = await client.post(
        "/api/v1/auth/reset-password",
        json={"token": password_emails["reset"][email][-1], "new_password": NEW_PASSWORD},
    )
    assert reset.status_code == 200

    assert (await login(client, email, NEW_PASSWORD)).status_code == 200


async def test_reset_clears_a_login_lockout(client, password_emails):
    from app.core.config import get_settings

    user = await verified_user(client, "locked")
    for _ in range(get_settings().login_max_attempts):
        await login(client, user["email"], "wrong-password-value")
    assert (await login(client, user["email"], PASSWORD)).status_code == 429

    await _forgot(client, user["email"])
    await client.post(
        "/api/v1/auth/reset-password",
        json={"token": password_emails["reset"][user["email"]][-1], "new_password": NEW_PASSWORD},
    )

    assert (await login(client, user["email"], NEW_PASSWORD)).status_code == 200


async def test_reset_rejects_bad_tokens_and_weak_passwords(client, password_emails):
    bad = await client.post(
        "/api/v1/auth/reset-password",
        json={"token": "x" * 43, "new_password": NEW_PASSWORD},
    )
    assert bad.status_code == 400
    assert bad.json()["error"]["code"] == "INVALID_PASSWORD_RESET_TOKEN"

    user = await verified_user(client, "weak")
    await _forgot(client, user["email"])
    weak = await client.post(
        "/api/v1/auth/reset-password",
        json={"token": password_emails["reset"][user["email"]][-1], "new_password": "short"},
    )
    assert weak.status_code == 422
    assert weak.json()["error"]["code"] == "VALIDATION_ERROR"

    # A rejected attempt must NOT burn the token.
    ok = await client.post(
        "/api/v1/auth/reset-password",
        json={"token": password_emails["reset"][user["email"]][-1], "new_password": NEW_PASSWORD},
    )
    assert ok.status_code == 200


async def test_change_password_keeps_this_device_and_logs_out_others(client, password_emails):
    user = await verified_user(client, "change")
    email = user["email"]

    device_a = (await login(client, email)).json()
    device_b = (await login(client, email)).json()

    changed = await client.post(
        "/api/v1/auth/change-password",
        json={"current_password": PASSWORD, "new_password": NEW_PASSWORD},
        headers={"Authorization": f"Bearer {device_a['access_token']}"},
    )
    assert changed.status_code == 200, changed.text
    fresh = changed.json()
    assert fresh["token_type"] == "bearer" and fresh["expires_in"] > 0
    assert password_emails["changed"] == [email]

    # Device A continues with the NEW tokens ...
    me = await client.get(
        "/api/v1/users/me", headers={"Authorization": f"Bearer {fresh['access_token']}"}
    )
    assert me.status_code == 200
    refreshed = await client.post(
        "/api/v1/auth/refresh", json={"refresh_token": fresh["refresh_token"]}
    )
    assert refreshed.status_code == 200

    # ... while its old token and every other device are signed out.
    old_a = await client.get(
        "/api/v1/users/me", headers={"Authorization": f"Bearer {device_a['access_token']}"}
    )
    assert old_a.status_code == 401
    other_refresh = await client.post(
        "/api/v1/auth/refresh", json={"refresh_token": device_b["refresh_token"]}
    )
    assert other_refresh.status_code == 401

    assert (await login(client, email, PASSWORD)).status_code == 401
    assert (await login(client, email, NEW_PASSWORD)).status_code == 200


async def test_change_password_error_cases(client, password_emails):
    user = await verified_user(client, "changeerr")

    wrong = await client.post(
        "/api/v1/auth/change-password",
        json={"current_password": "not-my-password", "new_password": NEW_PASSWORD},
        headers=user["headers"],
    )
    # 400, not 401: the session itself is still valid.
    assert wrong.status_code == 400
    assert wrong.json()["error"]["code"] == "INVALID_CURRENT_PASSWORD"

    same = await client.post(
        "/api/v1/auth/change-password",
        json={"current_password": PASSWORD, "new_password": PASSWORD},
        headers=user["headers"],
    )
    assert same.status_code == 400
    assert same.json()["error"]["code"] == "PASSWORD_UNCHANGED"

    short = await client.post(
        "/api/v1/auth/change-password",
        json={"current_password": PASSWORD, "new_password": "short"},
        headers=user["headers"],
    )
    assert short.status_code == 422

    anonymous = await client.post(
        "/api/v1/auth/change-password",
        json={"current_password": PASSWORD, "new_password": NEW_PASSWORD},
    )
    assert anonymous.status_code == 401

    # Nothing changed: the original password and session still work.
    assert (await client.get("/api/v1/users/me", headers=user["headers"])).status_code == 200
    assert password_emails["changed"] == []


async def test_change_password_guesses_are_throttled(client, password_emails):
    from app.core.config import get_settings

    user = await verified_user(client, "brute")
    for _ in range(get_settings().login_max_attempts):
        response = await client.post(
            "/api/v1/auth/change-password",
            json={"current_password": "guess-guess-guess", "new_password": NEW_PASSWORD},
            headers=user["headers"],
        )
        assert response.status_code == 400

    blocked = await client.post(
        "/api/v1/auth/change-password",
        json={"current_password": PASSWORD, "new_password": NEW_PASSWORD},
        headers=user["headers"],
    )
    assert blocked.status_code == 429
    assert blocked.json()["error"]["code"] == "TOO_MANY_PASSWORD_ATTEMPTS"
