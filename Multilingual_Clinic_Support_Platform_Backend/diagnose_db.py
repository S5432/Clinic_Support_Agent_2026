import asyncio

from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine

from app.core.config import get_settings


async def main():
    settings = get_settings()
    database_url = settings.database_url.get_secret_value()

    engine = create_async_engine(database_url)

    try:
        async with engine.connect() as connection:
            result = await connection.execute(
                text("""
                    SELECT
                        current_database() AS database_name,
                        current_schema() AS schema_name,
                        inet_server_addr() AS server_address,
                        inet_server_port() AS server_port,
                        to_regclass('public.password_reset_tokens') AS reset_table
                """)
            )

            print("Database connection details:")
            print(dict(result.mappings().one()))

            revision = await connection.execute(
                text("SELECT version_num FROM alembic_version")
            )
            print("Alembic revision:", revision.scalar_one())

    finally:
        await engine.dispose()


asyncio.run(main())