"""seed default roles and backfill existing users

Revision ID: a1f4c9d27b10
Revises: 60f41a6c58e8
Create Date: 2026-11-19 10:00:00.000000

Why this migration exists
-------------------------
* The ``roles`` table was created empty, so registered users never had the
  ``user`` role and received 403 on every role-protected endpoint.
* Administrators provisioned with ``scripts.create_admin`` before the
  verification feature existed were left with ``is_verified = false`` and
  could not log in.

This migration is idempotent and never deletes data.
"""
from typing import Sequence, Union

from alembic import op

# revision identifiers, used by Alembic.
revision: str = "a1f4c9d27b10"
down_revision: Union[str, Sequence[str], None] = "60f41a6c58e8"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # 1. Built-in roles (gen_random_uuid() is built in since PostgreSQL 13).
    op.execute(
        """
        INSERT INTO roles (id, name, description)
        VALUES
            (gen_random_uuid(), 'user',  'Standard authenticated user'),
            (gen_random_uuid(), 'admin', 'Administrator with elevated permissions')
        ON CONFLICT (name) DO NOTHING
        """
    )

    # 2. Every existing account gets the base "user" role.
    op.execute(
        """
        INSERT INTO user_roles (user_id, role_id)
        SELECT u.id, r.id
        FROM users u
        CROSS JOIN roles r
        WHERE r.name = 'user'
          AND NOT EXISTS (
              SELECT 1 FROM user_roles ur
              WHERE ur.user_id = u.id AND ur.role_id = r.id
          )
        """
    )

    # 3. Admins were provisioned from a trusted CLI: mark them verified.
    op.execute(
        """
        UPDATE users
        SET is_verified = true
        WHERE id IN (
            SELECT ur.user_id
            FROM user_roles ur
            JOIN roles r ON r.id = ur.role_id
            WHERE r.name = 'admin'
        )
        """
    )


def downgrade() -> None:
    # Intentionally a no-op: removing roles/assignments could lock people
    # out or destroy data, and the upgrade is safe to leave in place.
    pass
