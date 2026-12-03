FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_ROOT_USER_ACTION=ignore

WORKDIR /app

# Run as an unprivileged user.
# (a regular, not --system, user: system accounts are limited to UIDs < 1000)
RUN groupadd --gid 10001 app \
 && useradd --uid 10001 --gid app --no-create-home --home-dir /app --shell /usr/sbin/nologin app

# Dependencies first so this layer is cached between code changes.
COPY requirements.txt .
RUN python -m pip install -r requirements.txt

COPY --chown=app:app . .

USER app

EXPOSE 8000

# --no-access-log: uvicorn would print full URLs (including ?token=...);
# the app's own request logger records method/path/status without query strings.
# Health checks are defined per service in docker-compose.yml
# (the API and the Celery worker need different checks).
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--no-server-header", "--no-access-log"]
