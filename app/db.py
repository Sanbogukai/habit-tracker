from sqlalchemy import create_engine
from sqlalchemy.engine import Engine
from sqlalchemy.orm import DeclarativeBase, sessionmaker


class Base(DeclarativeBase):
    pass


def normalize_url(url: str) -> str:
    """Points a plain PostgreSQL URL, as Neon gives it, at the psycopg 3 driver.

    SQLAlchemy reads postgresql:// as psycopg2, which is not installed.
    """
    for prefix in ("postgresql://", "postgres://"):
        if url.startswith(prefix):
            return "postgresql+psycopg://" + url[len(prefix):]
    return url


def make_engine(url: str) -> Engine:
    url = normalize_url(url)
    # SQLite refuses to be used from more than one thread unless told otherwise; FastAPI runs
    # request handlers in a thread pool.
    # PostgreSQL: psycopg prepares a query on the server after a few runs, and Neon's pooled
    # address can hand the next query to a different server connection that never saw it.
    # prepare_threshold None turns that off.
    connect_args = {"check_same_thread": False} if url.startswith("sqlite") else {"prepare_threshold": None}
    # pool_pre_ping: Neon closes idle connections, so each one is tested before use.
    return create_engine(url, connect_args=connect_args, pool_pre_ping=True)


def make_session_factory(url: str) -> sessionmaker:
    engine = make_engine(url)
    # Imported here so every model is registered on Base before the tables are created.
    from . import models  # noqa: F401

    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine, expire_on_commit=False)
