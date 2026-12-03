"""Application settings.

All configuration comes from environment variables (or a local ``.env``
file in development).  Unsafe combinations are rejected at start-up so a
misconfigured deployment fails immediately instead of running insecurely.
"""
from functools import lru_cache
from typing import Literal
from urllib.parse import urlparse

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

_WEAK_SECRET_MARKERS = (
    "replace",
    "changeme",
    "change-me",
    "your-secret",
    "development-secret",
    "secret-key",
)


class Settings(BaseSettings):
    # ------------------------------------------------------------------
    # Application
    # ------------------------------------------------------------------
    app_name: str = "ShvetVarni FastAPI Template"
    app_env: Literal["development", "test", "staging", "production"] = "development"
    debug: bool = False
    api_v1_prefix: str = "/api/v1"
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"

    # Swagger UI / ReDoc / openapi.json.  ``None`` means "on everywhere
    # except production".  Set ENABLE_DOCS=true on staging for the UI team.
    enable_docs: bool | None = None

    # Public URL of THIS API (used for links that point back to the API).
    api_public_url: str = "http://localhost:8000"

    # ------------------------------------------------------------------
    # Database
    # ------------------------------------------------------------------
    database_url: SecretStr
    db_pool_size: int = Field(default=5, ge=1, le=50)
    db_max_overflow: int = Field(default=10, ge=0, le=100)
    db_pool_timeout: int = Field(default=30, ge=1, le=300)

    # ------------------------------------------------------------------
    # JWT
    # ------------------------------------------------------------------
    jwt_secret_key: SecretStr
    jwt_algorithm: Literal["HS256"] = "HS256"
    jwt_issuer: str = "shvetvarni-fastapi-template"
    jwt_audience: str = "shvetvarni-api"
    access_token_minutes: int = Field(default=15, ge=1, le=1440)
    refresh_token_days: int = Field(default=7, ge=1, le=90)

    # ------------------------------------------------------------------
    # Redis
    # ------------------------------------------------------------------
    redis_url: str = "redis://localhost:6379/0"

    # ------------------------------------------------------------------
    # Celery
    # ------------------------------------------------------------------
    celery_broker_url: str = "redis://localhost:6379/1"
    celery_result_backend: str = "redis://localhost:6379/2"
    celery_task_max_retries: int = Field(default=3, ge=0, le=10)
    celery_task_retry_delay_seconds: int = Field(default=30, ge=1, le=3600)

    # ------------------------------------------------------------------
    # Email
    # ------------------------------------------------------------------
    email_provider: Literal["console", "smtp"] = "console"
    email_from: str = "noreply@example.com"

    smtp_host: str | None = None
    smtp_port: int = Field(default=587, ge=1, le=65535)
    smtp_username: str | None = None
    smtp_password: SecretStr | None = None
    smtp_use_tls: bool = True

    # Where the link inside the verification email points:
    #   "frontend": {EMAIL_VERIFICATION_BASE_URL}{EMAIL_VERIFICATION_PATH}?token=...
    #               -> your UI reads the token and calls POST /auth/verify-email
    #   "api":      {API_PUBLIC_URL}{API_V1_PREFIX}/auth/verify-email?token=...
    #               -> clicking the link verifies directly (no UI required;
    #                  ideal for local testing and small projects).
    email_verification_link_target: Literal["frontend", "api"] = "api"
    email_verification_base_url: str = "http://localhost:3000"
    email_verification_path: str = "/verify-email"
    email_verification_token_minutes: int = Field(default=30, ge=1, le=1440)
    email_verification_resend_cooldown_seconds: int = Field(default=60, ge=0, le=3600)

    # ------------------------------------------------------------------
    # Password reset ("forgot password")
    #
    # The emailed link ALWAYS opens a frontend page (it needs a "new
    # password" form).  Until a UI exists, copy the token from the Celery
    # worker log and call POST /auth/reset-password (e.g. from /docs).
    # ------------------------------------------------------------------
    password_reset_token_minutes: int = Field(default=30, ge=1, le=1440)
    password_reset_resend_cooldown_seconds: int = Field(default=60, ge=0, le=3600)
    # Falls back to EMAIL_VERIFICATION_BASE_URL when not set.
    password_reset_base_url: str | None = None
    password_reset_path: str = "/reset-password"

    # ------------------------------------------------------------------
    # CORS / hosts
    # ------------------------------------------------------------------
    cors_origins: list[str] = Field(default_factory=list)
    allowed_hosts: list[str] = Field(default_factory=list)

    # ------------------------------------------------------------------
    # Production hardening
    # ------------------------------------------------------------------
    max_request_body_bytes: int = Field(default=1_048_576, ge=1024, le=10_485_760)

    rate_limit_enabled: bool = True
    rate_limit_requests: int = Field(default=100, ge=1, le=10_000)
    rate_limit_window_seconds: int = Field(default=60, ge=1, le=3600)
    # Stricter bucket for login / register / resend-verification / refresh.
    rate_limit_auth_requests: int = Field(default=10, ge=1, le=1000)

    # Per-account brute-force protection for /auth/login.
    login_max_attempts: int = Field(default=5, ge=1, le=100)
    login_lockout_seconds: int = Field(default=900, ge=10, le=86_400)

    # Only enable behind a reverse proxy you control (nginx, ALB, ...).
    trust_proxy_headers: bool = False

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    # ------------------------------------------------------------------
    # Derived helpers
    # ------------------------------------------------------------------
    @property
    def is_production_like(self) -> bool:
        return self.app_env in {"staging", "production"}

    @property
    def password_reset_frontend_url(self) -> str:
        base = self.password_reset_base_url or self.email_verification_base_url
        return base.rstrip("/")

    @property
    def docs_enabled(self) -> bool:
        if self.enable_docs is not None:
            return self.enable_docs
        return self.app_env != "production"

    # ------------------------------------------------------------------
    # Validation
    # ------------------------------------------------------------------
    @field_validator("cors_origins", "allowed_hosts")
    @classmethod
    def normalize_string_lists(cls, values: list[str]) -> list[str]:
        return [v.strip().rstrip("/") for v in values if v.strip()]

    @field_validator("jwt_issuer", "jwt_audience")
    @classmethod
    def validate_jwt_identifiers(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("JWT issuer and audience cannot be empty.")
        return value

    @field_validator("api_v1_prefix")
    @classmethod
    def validate_prefix(cls, value: str) -> str:
        value = "/" + value.strip().strip("/")
        return "" if value == "/" else value

    @field_validator("email_verification_path", "password_reset_path")
    @classmethod
    def validate_verification_path(cls, value: str) -> str:
        return "/" + value.strip().lstrip("/")

    @model_validator(mode="after")
    def validate_security_configuration(self):
        jwt_secret = self.jwt_secret_key.get_secret_value()

        if self.is_production_like:
            if self.debug:
                raise ValueError("DEBUG must be false in staging and production.")

            if len(jwt_secret) < 32:
                raise ValueError(
                    "JWT_SECRET_KEY must contain at least 32 characters "
                    "in staging and production."
                )

            if any(marker in jwt_secret.lower() for marker in _WEAK_SECRET_MARKERS):
                raise ValueError(
                    "A placeholder or weak JWT_SECRET_KEY is not allowed "
                    "in staging or production."
                )

            if "replace_me" in self.database_url.get_secret_value().lower():
                raise ValueError(
                    "DATABASE_URL still contains the placeholder password."
                )

            if not self.cors_origins:
                raise ValueError(
                    "CORS_ORIGINS must contain at least one trusted origin "
                    "in staging and production."
                )

            if "*" in self.cors_origins:
                raise ValueError(
                    "Wildcard CORS origins are not allowed in staging or production."
                )

            if self.email_provider == "console":
                raise ValueError(
                    "The console email provider is not allowed in staging or production."
                )

            for name, url in (
                ("EMAIL_VERIFICATION_BASE_URL", self.email_verification_base_url),
                ("API_PUBLIC_URL", self.api_public_url),
            ):
                parsed = urlparse(url)
                if parsed.scheme != "https" or not parsed.netloc:
                    raise ValueError(
                        f"{name} must be a valid HTTPS URL in staging and production."
                    )

            if self.password_reset_base_url is not None:
                parsed = urlparse(self.password_reset_base_url)
                if parsed.scheme != "https" or not parsed.netloc:
                    raise ValueError(
                        "PASSWORD_RESET_BASE_URL must be a valid HTTPS URL "
                        "in staging and production."
                    )

            if not self.allowed_hosts:
                raise ValueError(
                    "ALLOWED_HOSTS must be configured in staging and production."
                )

            if "*" in self.allowed_hosts:
                raise ValueError(
                    "Wildcard ALLOWED_HOSTS is not allowed in staging or production."
                )

        if self.email_provider == "smtp":
            if not self.smtp_host:
                raise ValueError("SMTP_HOST is required when EMAIL_PROVIDER=smtp.")
            if not self.smtp_username or not self.smtp_password:
                raise ValueError(
                    "SMTP_USERNAME and SMTP_PASSWORD are required "
                    "when EMAIL_PROVIDER=smtp."
                )

        if self.smtp_username and not self.smtp_password:
            raise ValueError("SMTP_PASSWORD is required when SMTP_USERNAME is set.")

        if self.app_env == "production" and self.email_provider == "smtp" and not self.smtp_use_tls:
            raise ValueError("SMTP_USE_TLS must be enabled in production.")

        return self


@lru_cache
def get_settings() -> Settings:
    return Settings()
