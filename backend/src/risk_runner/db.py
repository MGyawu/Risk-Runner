from collections.abc import Iterator

from sqlalchemy import create_engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker
from sqlalchemy.pool import NullPool

from .config import settings


class Base(DeclarativeBase):
    pass




def connect_args(url: str, ca_file: str) -> dict:
    if url.startswith("sqlite"):
        return {"check_same_thread": False}
    if ca_file and "sslmode=verify-" in url and "sslrootcert=" not in url:
        return {"sslrootcert": ca_file}
    return {}


_pool_args = {"poolclass": NullPool} if settings.db_pool == "none" else {}
engine = create_engine(settings.database_url, connect_args=connect_args(settings.database_url, settings.db_ca_file), pool_pre_ping=True, **_pool_args)
SessionLocal = sessionmaker(bind=engine, expire_on_commit=False)


def init_db() -> None:
    from . import models  # noqa: F401  (register tables)

    Base.metadata.create_all(engine)


def get_session() -> Iterator[Session]:
    with SessionLocal() as session:
        yield session
