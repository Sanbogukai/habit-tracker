import os
from datetime import datetime, timedelta

import pytest
from fastapi.testclient import TestClient

from app import models  # noqa: F401  registers the tables on Base
from app.db import Base, make_engine
from app.main import create_app


class Clock:
    """A clock the tests move by hand, for code steps, lockouts and the 24-hour recovery wait."""

    def __init__(self) -> None:
        self.now = datetime(2026, 11, 26, 12, 0, 0)

    def __call__(self) -> datetime:
        return self.now

    def advance(self, **kwargs) -> None:
        self.now += timedelta(**kwargs)


class Outbox:
    """Keeps sent emails in a list instead of sending them."""

    def __init__(self) -> None:
        self.sent: list[dict[str, str]] = []

    def send(self, to: str, subject: str, text: str) -> None:
        self.sent.append({"to": to, "subject": subject, "text": text})


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def outbox():
    return Outbox()


@pytest.fixture
def app(tmp_path, clock, outbox):
    # CI sets TEST_DATABASE_URL to a throwaway PostgreSQL, the same database type as production.
    # Locally the tests use a fresh SQLite file.
    url = os.environ.get("TEST_DATABASE_URL")
    if url:
        engine = make_engine(url)
        Base.metadata.drop_all(engine)
        engine.dispose()
    else:
        url = f"sqlite:///{tmp_path / 'test.db'}"
    return create_app(database_url=url, secret_key="test-secret", mailer=outbox, clock=clock,
                      public_url="http://testserver")


@pytest.fixture
def client(app):
    return TestClient(app, follow_redirects=False)
