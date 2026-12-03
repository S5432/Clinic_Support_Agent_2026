
import pytest

from fastapi import FastAPI, Request
from fastapi.testclient import TestClient

from app.core.exceptions import (
    AppException,
    AuthenticationError,
    AuthorizationError,
    ConflictError,
    ResourceNotFoundError,
)
from app.core.exception_handlers import register_exception_handlers


@pytest.fixture
def test_app() -> FastAPI:
    application = FastAPI()

    register_exception_handlers(application)

    @application.get("/test/authentication")
    async def authentication_error():
        raise AuthenticationError()

    @application.get("/test/authorization")
    async def authorization_error():
        raise AuthorizationError()

    @application.get("/test/not-found")
    async def not_found_error():
        raise ResourceNotFoundError()

    @application.get("/test/conflict")
    async def conflict_error():
        raise ConflictError()

    @application.get("/test/internal")
    async def internal_error():
        raise RuntimeError("Sensitive internal database information")

    @application.get("/test/validation")
    async def validation_error(value: int):
        return {"value": value}

    return application


@pytest.fixture
def client(test_app: FastAPI) -> TestClient:
    return TestClient(
        test_app,
        raise_server_exceptions=False,
    )


def test_authentication_exception(client: TestClient):
    response = client.get("/test/authentication")

    assert response.status_code == 401
    assert response.json()["error"]["code"] == "AUTHENTICATION_FAILED"


def test_authorization_exception(client: TestClient):
    response = client.get("/test/authorization")

    assert response.status_code == 403
    assert response.json()["error"]["code"] == "ACCESS_FORBIDDEN"


def test_resource_not_found_exception(client: TestClient):
    response = client.get("/test/not-found")

    assert response.status_code == 404
    assert response.json()["error"]["code"] == "RESOURCE_NOT_FOUND"


def test_conflict_exception(client: TestClient):
    response = client.get("/test/conflict")

    assert response.status_code == 409
    assert response.json()["error"]["code"] == "RESOURCE_CONFLICT"


def test_validation_exception(client: TestClient):
    response = client.get(
        "/test/validation",
        params={"value": "not-an-integer"},
    )

    assert response.status_code == 422

    body = response.json()

    assert body["error"]["code"] == "VALIDATION_ERROR"
    assert "details" in body["error"]


def test_unexpected_exception_is_hidden(client: TestClient):
    response = client.get("/test/internal")

    assert response.status_code == 500

    body = response.json()

    assert body["error"]["code"] == "INTERNAL_SERVER_ERROR"

    response_text = response.text

    assert "Sensitive internal database information" not in response_text
    assert "RuntimeError" not in response_text
    assert "Traceback" not in response_text


def test_error_response_contains_request_id_field(client: TestClient):
    response = client.get("/test/not-found")

    assert "request_id" in response.json()["error"]
    assert response.json()["error"]["request_id"] is None
