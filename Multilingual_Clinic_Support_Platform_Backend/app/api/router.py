from fastapi import APIRouter

from app.api.routes import admin, admin_users, auth, health, users

api_router = APIRouter()

api_router.include_router(health.router, prefix="/health")

api_router.include_router(auth.router, prefix="/auth", tags=["Authentication"])

api_router.include_router(users.router, prefix="/users", tags=["Users"])

api_router.include_router(
    admin_users.router,
    prefix="/admin/users",
    tags=["Admin - Users"],
)

# Phase 4 RBAC demonstration endpoints.
api_router.include_router(
    admin.router,
    prefix="/rbac",
    tags=["RBAC and Authorization"],
)

# To add a feature: create app/api/routes/<feature>.py, then include it here.
