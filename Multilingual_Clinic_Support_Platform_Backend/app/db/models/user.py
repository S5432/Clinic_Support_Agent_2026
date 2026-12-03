
import uuid
from datetime import datetime
import sqlalchemy as sa
from sqlalchemy import Boolean
from sqlalchemy.orm import Mapped, mapped_column,  relationship
from typing import TYPE_CHECKING
if TYPE_CHECKING:
    from app.db.models.role import Role

from sqlalchemy import (
    Boolean,
    DateTime,
    Index,
    String,
    func,
    text,
    Integer,
)


from app.db.base import Base
from app.db.models.user_role import user_roles
# from app.db.models.role import Role


class User(Base):
    __tablename__ = "users"

    __table_args__ = (
        Index(
            "uq_users_email_lower",
            func.lower(text("email")),
            unique=True,
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        primary_key=True,
        default=uuid.uuid4,
    )

    email: Mapped[str] = mapped_column(
        String(320),
        nullable=False,
    )

    full_name: Mapped[str | None] = mapped_column(
        String(120),
        nullable=True,
    )

    hashed_password: Mapped[str] = mapped_column(
        String(255),
        nullable=False,
    )

    is_active: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=True,
        server_default=text("true"),
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )

    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    )

    token_version: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=0,
        server_default=text("0"),
    )

    roles: Mapped[list["Role"]] = relationship(
        secondary=user_roles, back_populates="users", lazy="selectin"
    )

    is_verified: Mapped[bool] = mapped_column(
    Boolean,
    default=False,
    server_default=sa.false(),
    nullable=False,
    )





