"""Database session management and the declarative base."""

from collections.abc import Iterator

from sqlalchemy import create_engine, event
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from app.core.config import settings

engine = create_engine(settings.database_url, pool_pre_ping=True, future=True)
SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


class Base(DeclarativeBase):
    pass


@event.listens_for(SessionLocal, "after_begin")
def _profile_is_current(_session, _transaction, connection) -> None:
    # Every transaction applies the complexity profile as it now is, in every
    # API worker and in the scheduler (PRF-5).
    from app.core import profile

    profile.refresh(connection)


def get_session() -> Iterator[Session]:
    session = SessionLocal()
    try:
        yield session
    finally:
        session.close()
