from collections.abc import Iterator

from fastapi import HTTPException, Request
from sqlalchemy import create_engine
from sqlalchemy.engine import Engine
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session


def build_engine(url: str) -> Engine:
    return create_engine(
        url,
        pool_pre_ping=True,
        pool_size=5,
        max_overflow=5,
        connect_args={"connect_timeout": 5},
    )


def get_session(request: Request) -> Iterator[Session]:
    engine = request.app.state.db_engine
    if engine is None:
        raise HTTPException(
            503, "Database is not configured. Set DATABASE_URL and run migrations."
        )
    try:
        with Session(engine) as session:
            yield session
    except SQLAlchemyError:
        # Never expose connection strings, SQL parameters, or credentials to the client.
        raise HTTPException(
            503, "Database unavailable. Check PostgreSQL and apply migrations."
        ) from None
