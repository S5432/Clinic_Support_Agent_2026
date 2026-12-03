"""Unsafe production configurations must be rejected at start-up."""
import pytest
from pydantic import ValidationError

from app.core.config import Settings

GOOD = dict(
    app_env="production",
    database_url="postgresql+asyncpg://app:Sup3rS3cretDbPass@db:5432/app",
    jwt_secret_key="x7Kp9vQ2mL4nR8tW1yZ6cB3dF5gH0jAe",
    cors_origins=["https://app.example.com"],
    allowed_hosts=["api.example.com"],
    email_provider="smtp",
    smtp_host="smtp.example.com",
    smtp_username="user",
    smtp_password="pw",
    email_verification_base_url="https://app.example.com",
    api_public_url="https://api.example.com",
)


def build(**overrides) -> Settings:
    return Settings(_env_file=None, **{**GOOD, **overrides})


def test_valid_production_configuration_is_accepted():
    settings = build()
    assert settings.is_production_like
    # Docs are off in production unless explicitly enabled.
    assert settings.docs_enabled is False


@pytest.mark.parametrize(
    "overrides",
    [
        {"debug": True},
        {"jwt_secret_key": "short"},
        {"jwt_secret_key": "replace-with-a-random-secret-replace-with"},
        {"cors_origins": []},
        {"cors_origins": ["*"]},
        {"allowed_hosts": []},
        {"allowed_hosts": ["*"]},
        {"email_provider": "console"},
        {"email_verification_base_url": "http://app.example.com"},
        {"api_public_url": "http://api.example.com"},
        {"password_reset_base_url": "http://app.example.com"},
        {"database_url": "postgresql+asyncpg://app:replace_me@db:5432/app"},
        {"smtp_use_tls": False},
    ],
)
def test_unsafe_production_configuration_is_rejected(overrides):
    with pytest.raises(ValidationError):
        build(**overrides)


def test_password_reset_url_falls_back_to_the_verification_base_url():
    assert build().password_reset_frontend_url == "https://app.example.com"
    explicit = build(password_reset_base_url="https://accounts.example.com/")
    assert explicit.password_reset_frontend_url == "https://accounts.example.com"


def test_development_allows_local_defaults():
    settings = Settings(
        _env_file=None,
        app_env="development",
        database_url="postgresql+asyncpg://a:b@localhost/db",
        jwt_secret_key="dev-only",
    )
    assert settings.docs_enabled is True
    assert settings.email_provider == "console"
