"""Admin user management (integration; needs PostgreSQL + Redis)."""
from uuid import uuid4

from tests.helpers import login, verified_user

ADMIN_USERS = "/api/v1/admin/users"


async def test_only_admins_can_use_admin_user_endpoints(client):
    normal = await verified_user(client, "plain")

    anonymous = await client.get(ADMIN_USERS)
    forbidden = await client.get(ADMIN_USERS, headers=normal["headers"])
    delete_forbidden = await client.delete(
        f"{ADMIN_USERS}/{normal['id']}", headers=normal["headers"]
    )

    assert anonymous.status_code == 401
    assert forbidden.status_code == 403
    assert forbidden.json()["error"]["code"] == "ACCESS_FORBIDDEN"
    assert delete_forbidden.status_code == 403


async def test_admin_can_list_search_filter_and_paginate(client):
    admin = await verified_user(client, "boss", admin=True)
    target = await verified_user(client, "needle")

    found = await client.get(
        ADMIN_USERS,
        params={"search": target["email"], "page_size": 5},
        headers=admin["headers"],
    )

    assert found.status_code == 200, found.text
    body = found.json()
    assert body["total"] == 1
    assert body["page"] == 1 and body["page_size"] == 5 and body["pages"] == 1
    item = body["items"][0]
    assert item["id"] == target["id"]
    assert item["roles"] == ["user"]
    assert "hashed_password" not in item

    admins = await client.get(
        ADMIN_USERS, params={"role": "admin"}, headers=admin["headers"]
    )
    assert admin["id"] in {u["id"] for u in admins.json()["items"]}

    bad_page = await client.get(
        ADMIN_USERS, params={"page_size": 1000}, headers=admin["headers"]
    )
    assert bad_page.status_code == 422


async def test_deactivate_blocks_access_immediately_and_activate_restores_it(client):
    admin = await verified_user(client, "boss", admin=True)
    target = await verified_user(client, "victim")

    # Target is working before deactivation.
    assert (await client.get("/api/v1/users/me", headers=target["headers"])).status_code == 200

    deactivated = await client.patch(
        f"{ADMIN_USERS}/{target['id']}/deactivate", headers=admin["headers"]
    )
    assert deactivated.status_code == 200, deactivated.text
    assert deactivated.json()["is_active"] is False

    # Existing access token stops working at once; login reports why.
    assert (await client.get("/api/v1/users/me", headers=target["headers"])).status_code == 401
    blocked = await login(client, target["email"])
    assert blocked.status_code == 403
    assert blocked.json()["error"]["code"] == "ACCOUNT_DISABLED"

    activated = await client.patch(
        f"{ADMIN_USERS}/{target['id']}/activate", headers=admin["headers"]
    )
    assert activated.status_code == 200
    assert activated.json()["is_active"] is True
    assert (await login(client, target["email"])).status_code == 200


async def test_delete_permanently_removes_the_user(client):
    admin = await verified_user(client, "boss", admin=True)
    target = await verified_user(client, "doomed")

    deleted = await client.delete(f"{ADMIN_USERS}/{target['id']}", headers=admin["headers"])
    assert deleted.status_code == 204
    assert deleted.content == b""

    gone = await client.get(f"{ADMIN_USERS}/{target['id']}", headers=admin["headers"])
    assert gone.status_code == 404
    assert gone.json()["error"]["code"] == "USER_NOT_FOUND"

    # Old token is dead and the credentials no longer exist.
    assert (await client.get("/api/v1/users/me", headers=target["headers"])).status_code == 401
    relogin = await login(client, target["email"])
    assert relogin.status_code == 401
    assert relogin.json()["error"]["code"] == "INVALID_CREDENTIALS"


async def test_unknown_user_returns_404(client):
    admin = await verified_user(client, "boss", admin=True)

    for method, suffix in (("GET", ""), ("PATCH", "/activate"), ("PATCH", "/deactivate"), ("DELETE", "")):
        response = await client.request(
            method, f"{ADMIN_USERS}/{uuid4()}{suffix}", headers=admin["headers"]
        )
        assert response.status_code == 404, (method, suffix)


async def test_admin_cannot_delete_or_deactivate_themselves(client):
    admin = await verified_user(client, "boss", admin=True)

    delete = await client.delete(f"{ADMIN_USERS}/{admin['id']}", headers=admin["headers"])
    deactivate = await client.patch(
        f"{ADMIN_USERS}/{admin['id']}/deactivate", headers=admin["headers"]
    )

    for response in (delete, deactivate):
        assert response.status_code == 409
        assert response.json()["error"]["code"] == "SELF_ACTION_NOT_ALLOWED"


async def test_last_active_admin_is_protected(client, monkeypatch):
    from app.repositories.user_repository import UserRepository

    actor = await verified_user(client, "boss-a", admin=True)
    other = await verified_user(client, "boss-b", admin=True)

    # Simulate "only one active administrator exists" without depending on
    # whatever other admins live in the shared test database.
    async def only_other_is_admin(self):
        return [other["id"]]

    monkeypatch.setattr(UserRepository, "lock_active_admin_ids", only_other_is_admin)

    response = await client.delete(f"{ADMIN_USERS}/{other['id']}", headers=actor["headers"])

    assert response.status_code == 409
    assert response.json()["error"]["code"] == "LAST_ADMIN_PROTECTED"
