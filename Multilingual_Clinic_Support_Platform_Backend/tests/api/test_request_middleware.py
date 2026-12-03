import json
import logging
import re

import pytest

from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.core.exception_handlers import register_exception_handlers
from app.core.exceptions import AuthenticationError
from app.middleware.logging import HTTPLoggingMiddleware
from app.middleware.request_id import RequestIDMiddleware


@pytest.fixture
def test_app() -> FastAPI:
    application = FastAPI()

    register_exception_handlers(application)

    # Register logging first, request ID second.
    application.add_middleware(HTTPLoggingMiddleware)
    application.add_middleware(RequestIDMiddleware)

    @application.get("/test/success")
    async def success():
        return {"message": "Success"}

    @application.get("/test/auth-error")
    async def auth_error():
        raise AuthenticationError()

    @application.get("/test/internal-error")
    async def internal_error():
        raise RuntimeError("Sensitive internal information")

    return application


@pytest.fixture
def client(test_app: FastAPI) -> TestClient:
    return TestClient(
        test_app,
        raise_server_exceptions=False,
    )


def test_success_response_contains_request_id(client: TestClient):
    response = client.get("/test/success")

    assert response.status_code == 200

    request_id = response.headers.get("X-Request-ID")

    assert request_id is not None
    assert re.fullmatch(
        r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
        request_id,
    )

    assert response.json() == {"message": "Success"}


def test_client_cannot_control_request_id(client: TestClient):
    response = client.get(
        "/test/success",
        headers={"X-Request-ID": "client-controlled-id"},
    )

    assert response.status_code == 200
    assert response.headers["X-Request-ID"] != "client-controlled-id"


def test_error_body_and_header_have_same_request_id(client: TestClient):
    response = client.get("/test/auth-error")

    assert response.status_code == 401

    header_request_id = response.headers.get("X-Request-ID")
    body_request_id = response.json()["error"]["request_id"]

    assert header_request_id is not None
    assert body_request_id == header_request_id


def test_unexpected_error_contains_request_id(client: TestClient):
    response = client.get("/test/internal-error")

    assert response.status_code == 500

    header_request_id = response.headers.get("X-Request-ID")
    body = response.json()

    assert header_request_id is not None
    assert body["error"]["request_id"] == header_request_id

    assert "Sensitive internal information" not in response.text
    assert "RuntimeError" not in response.text
    assert "Traceback" not in response.text


def test_http_request_is_logged_with_request_id(
    client: TestClient,
    caplog: pytest.LogCaptureFixture,
):
    caplog.set_level(logging.INFO, logger="app.http")

    response = client.get("/test/success")

    assert response.status_code == 200

    http_records = [
        record
        for record in caplog.records
        if record.name == "app.http"
        and getattr(record, "event", None) == "http_request"
    ]

    assert len(http_records) == 1

    record = http_records[0]

    assert record.method == "GET"
    assert record.path == "/test/success"
    assert record.status_code == 200
    assert record.duration_ms >= 0
    assert record.request_id == response.headers["X-Request-ID"]


def test_error_requests_are_logged_with_correct_status(
    client: TestClient,
    caplog: pytest.LogCaptureFixture,
):
    caplog.set_level(logging.WARNING, logger="app.http")

    response = client.get("/test/auth-error")

    assert response.status_code == 401

    http_records = [
        record
        for record in caplog.records
        if record.name == "app.http"
        and getattr(record, "event", None) == "http_request"
    ]

    assert len(http_records) == 1
    assert http_records[0].status_code == 401
    assert http_records[0].request_id == response.headers["X-Request-ID"]