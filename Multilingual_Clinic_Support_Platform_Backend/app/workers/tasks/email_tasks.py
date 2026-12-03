import logging
from collections.abc import Callable

from celery import Task

from app.core.config import get_settings
from app.services.email_service import (
    PermanentEmailError,
    TemporaryEmailError,
    send_password_changed_email,
    send_password_reset_email,
    send_verification_email,
)
from app.workers.celery_app import celery_app

logger = logging.getLogger(__name__)
settings = get_settings()


def _run_email_task(task: Task, description: str, send: Callable[[], None]) -> None:
    """Run one email send with the project's retry / failure policy.

    * Permanent failures (bad config, refused recipient) are not retried.
    * Temporary and unknown failures retry with exponential back-off, up to
      CELERY_TASK_MAX_RETRIES.
    * Task arguments (which contain tokens) are never logged.
    """
    try:
        send()

    except PermanentEmailError:
        logger.exception(
            "Permanent email delivery failure (%s). task_id=%s",
            description,
            task.request.id,
        )
        # Permanent failures should not be retried automatically.
        raise

    except TemporaryEmailError as exc:
        retries = task.request.retries

        if retries >= settings.celery_task_max_retries:
            logger.exception(
                "Email delivery exhausted retries (%s). task_id=%s",
                description,
                task.request.id,
            )
            raise

        countdown = settings.celery_task_retry_delay_seconds * (2**retries)

        logger.warning(
            "Temporary email delivery failure (%s); retrying. task_id=%s retry=%s",
            description,
            task.request.id,
            retries + 1,
        )

        raise task.retry(
            exc=exc,
            countdown=countdown,
            max_retries=settings.celery_task_max_retries,
        ) from exc

    except Exception as exc:
        # Unknown failures may be transient, so retry a bounded number of
        # times. The raw exception and task arguments are not logged.
        retries = task.request.retries

        if retries >= settings.celery_task_max_retries:
            logger.exception(
                "Unexpected email task failure after retries (%s). task_id=%s",
                description,
                task.request.id,
            )
            raise

        countdown = settings.celery_task_retry_delay_seconds * (2**retries)

        logger.exception(
            "Unexpected email task failure (%s); retrying. task_id=%s",
            description,
            task.request.id,
        )

        raise task.retry(
            exc=exc,
            countdown=countdown,
            max_retries=settings.celery_task_max_retries,
        ) from exc

    logger.info(
        "Email processed successfully (%s). task_id=%s",
        description,
        task.request.id,
    )


@celery_app.task(
    bind=True,
    name="app.workers.tasks.email_tasks.send_verification_email_task",
    ignore_result=True,
)
def send_verification_email_task(
    self: Task,
    recipient: str,
    full_name: str,
    token: str,
) -> None:
    _run_email_task(
        self,
        "verification",
        lambda: send_verification_email(
            recipient=recipient,
            full_name=full_name,
            token=token,
        ),
    )


@celery_app.task(
    bind=True,
    name="app.workers.tasks.email_tasks.send_password_reset_email_task",
    ignore_result=True,
)
def send_password_reset_email_task(
    self: Task,
    recipient: str,
    full_name: str,
    token: str,
) -> None:
    _run_email_task(
        self,
        "password-reset",
        lambda: send_password_reset_email(
            recipient=recipient,
            full_name=full_name,
            token=token,
        ),
    )


@celery_app.task(
    bind=True,
    name="app.workers.tasks.email_tasks.send_password_changed_email_task",
    ignore_result=True,
)
def send_password_changed_email_task(
    self: Task,
    recipient: str,
    full_name: str,
) -> None:
    _run_email_task(
        self,
        "password-changed",
        lambda: send_password_changed_email(
            recipient=recipient,
            full_name=full_name,
        ),
    )
