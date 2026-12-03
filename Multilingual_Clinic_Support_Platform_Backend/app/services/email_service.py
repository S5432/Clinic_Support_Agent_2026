import logging
import smtplib
from email.message import EmailMessage
from urllib.parse import urlencode

from app.core.config import get_settings

logger = logging.getLogger(__name__)
settings = get_settings()


class PermanentEmailError(Exception):
    """The email cannot be delivered without changing configuration or input."""


class TemporaryEmailError(Exception):
    """The email delivery failure may be resolved by retrying."""


def build_verification_url(token: str) -> str:
    """Build the link placed in the verification email.

    ``frontend`` target -> your UI page (it must POST the token to
    /auth/verify-email).  ``api`` target -> the API verifies on click.
    """
    query = urlencode({"token": token})

    if settings.email_verification_link_target == "api":
        base_url = settings.api_public_url.rstrip("/")
        return f"{base_url}{settings.api_v1_prefix}/auth/verify-email?{query}"

    base_url = settings.email_verification_base_url.rstrip("/")
    return f"{base_url}{settings.email_verification_path}?{query}"


def send_verification_email(
    *,
    recipient: str,
    full_name: str,
    token: str,
) -> None:
    verification_url = build_verification_url(token)

    subject = "Verify your email address"
    body = (
        f"Hello {full_name or 'there'},\n\n"
        "Thank you for registering.\n"
        "Please verify your email address using this link:\n\n"
        f"{verification_url}\n\n"
        f"This link expires in "
        f"{settings.email_verification_token_minutes} minutes.\n\n"
        "If you did not create this account, you can ignore this email."
    )

    deliver_email(recipient=recipient, subject=subject, body=body)


def build_password_reset_url(token: str) -> str:
    """Link in the reset email.  Always the FRONTEND: the page must show a
    "choose a new password" form and POST {token, new_password} to
    /auth/reset-password."""
    query = urlencode({"token": token})
    return (
        f"{settings.password_reset_frontend_url}"
        f"{settings.password_reset_path}?{query}"
    )


def send_password_reset_email(
    *,
    recipient: str,
    full_name: str,
    token: str,
) -> None:
    reset_url = build_password_reset_url(token)

    subject = "Reset your password"
    body = (
        f"Hello {full_name or 'there'},\n\n"
        "We received a request to reset the password for your account.\n"
        "Choose a new password using this link:\n\n"
        f"{reset_url}\n\n"
        f"This link expires in {settings.password_reset_token_minutes} minutes "
        "and can be used only once.\n\n"
        "If you did not request this, you can safely ignore this email - "
        "your password will not change."
    )

    deliver_email(recipient=recipient, subject=subject, body=body)


def send_password_changed_email(
    *,
    recipient: str,
    full_name: str,
) -> None:
    """Security notification after a reset or change (no secrets inside)."""
    subject = "Your password was changed"
    body = (
        f"Hello {full_name or 'there'},\n\n"
        "The password for your account was just changed and all your other "
        "sessions were signed out.\n\n"
        "If this was you, no action is needed.\n"
        "If it was NOT you, reset your password immediately using the "
        "'Forgot password' option and contact support."
    )

    deliver_email(recipient=recipient, subject=subject, body=body)


def deliver_email(*, recipient: str, subject: str, body: str) -> None:
    """Send one plain-text email through the configured provider."""

    if settings.email_provider == "console":
        # DEVELOPMENT ONLY (rejected in staging/production by config
        # validation): print the email so you can copy the link from the
        # Celery worker output.  Real providers never log the link.
        logger.info(
            "Console email provider selected for recipient=%s. "
            "Email content is not sent to an actual mailbox.",
            recipient,
        )
        print(
            "\n--- DEVELOPMENT EMAIL ---\n"
            f"To: {recipient}\n"
            f"Subject: {subject}\n"
            f"Body:\n{body}\n"
            "--- END DEVELOPMENT EMAIL ---\n"
        )
        return

    if settings.email_provider != "smtp":
        raise PermanentEmailError("Unsupported email provider.")

    if not settings.smtp_host:
        raise PermanentEmailError("SMTP_HOST is not configured.")

    message = EmailMessage()
    message["Subject"] = subject
    message["From"] = settings.email_from
    message["To"] = recipient
    message.set_content(body)

    try:
        with smtplib.SMTP(
            settings.smtp_host,
            settings.smtp_port,
            timeout=15,
        ) as smtp:
            smtp.ehlo()

            if settings.smtp_use_tls:
                smtp.starttls()
                smtp.ehlo()

            if settings.smtp_username:
                if not settings.smtp_password:
                    raise PermanentEmailError(
                        "SMTP_PASSWORD is required when SMTP_USERNAME is set."
                    )

                smtp.login(
                    settings.smtp_username,
                    settings.smtp_password.get_secret_value(),
                )

            smtp.send_message(message)

    except PermanentEmailError:
        raise
    except smtplib.SMTPAuthenticationError as exc:
        raise PermanentEmailError(
            "SMTP authentication failed; check provider credentials."
        ) from exc
    except smtplib.SMTPRecipientsRefused as exc:
        raise PermanentEmailError(
            "The email provider refused the recipient."
        ) from exc
    except (smtplib.SMTPConnectError, smtplib.SMTPServerDisconnected,
            TimeoutError, OSError) as exc:
        raise TemporaryEmailError(
            "The email provider is temporarily unreachable."
        ) from exc
    except smtplib.SMTPResponseException as exc:
        if 400 <= exc.smtp_code < 500:
            raise TemporaryEmailError(
                "The email provider returned a temporary error."
            ) from exc

        raise PermanentEmailError(
            "The email provider rejected the message."
        ) from exc