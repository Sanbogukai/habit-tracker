import os
import re

import pytest
from fastapi.testclient import TestClient

from app import models  # noqa: F401  registers the tables on Base
from app.db import Base, make_engine, normalize_url
from app.main import create_app

PASSWORD = "correct horse battery"
CSRF_PATTERN = re.compile(r'name="csrf" value="([^"]+)"')


@pytest.fixture
def app(tmp_path):
    # CI sets TEST_DATABASE_URL to a throwaway PostgreSQL, the same database type as production.
    # Locally the tests use a fresh SQLite file.
    url = os.environ.get("TEST_DATABASE_URL")
    if url:
        engine = make_engine(url)
        Base.metadata.drop_all(engine)
        engine.dispose()
    else:
        url = f"sqlite:///{tmp_path / 'test.db'}"
    return create_app(database_url=url, secret_key="test-secret")


@pytest.fixture
def client(app):
    return TestClient(app, follow_redirects=False)


def csrf_from(client: TestClient, path: str = "/login") -> str:
    match = CSRF_PATTERN.search(client.get(path).text)
    assert match, f"no csrf token on {path}"
    return match.group(1)


def register(client: TestClient, email: str = "ann@example.com", password: str = PASSWORD):
    token = csrf_from(client, "/register")
    return client.post("/register", data={"csrf": token, "email": email, "password": password})


def login(client: TestClient, email: str = "ann@example.com", password: str = PASSWORD):
    token = csrf_from(client, "/login")
    return client.post("/login", data={"csrf": token, "email": email, "password": password})


def add_habit(client: TestClient, name: str):
    token = csrf_from(client, "/")
    return client.post("/habits", data={"csrf": token, "name": name})


def test_neon_urls_use_the_psycopg_driver():
    assert normalize_url("postgresql://u:p@host/db?sslmode=require") == "postgresql+psycopg://u:p@host/db?sslmode=require"
    assert normalize_url("postgres://u:p@host/db") == "postgresql+psycopg://u:p@host/db"
    assert normalize_url("sqlite:///./habits.db") == "sqlite:///./habits.db"


def test_health_check_answers(client):
    res = client.get("/healthz")
    assert res.status_code == 200
    assert res.json() == {"ok": True}


def test_stylesheet_is_served(client):
    res = client.get("/static/style.css")
    assert res.status_code == 200
    assert "text/css" in res.headers["content-type"]


def test_home_sends_guests_to_sign_in(client):
    res = client.get("/")
    assert res.status_code == 303
    assert res.headers["location"] == "/login"


def test_register_signs_in_and_shows_empty_list(client):
    assert register(client).status_code == 303
    page = client.get("/")
    assert page.status_code == 200
    assert "No habits yet" in page.text


def test_register_rejects_short_password(client):
    res = register(client, password="short")
    assert res.status_code == 400
    assert "at least 12 characters" in res.text


def test_register_rejects_duplicate_email(client):
    register(client)
    client.cookies.clear()
    res = register(client)
    assert res.status_code == 400
    assert "already exists" in res.text


def test_wrong_password_is_refused_with_a_generic_message(client):
    register(client)
    client.cookies.clear()
    res = login(client, password="wrong password here")
    assert res.status_code == 400
    assert "Email or password is wrong." in res.text


def test_unknown_email_gets_the_same_message(client):
    res = login(client, email="nobody@example.com")
    assert res.status_code == 400
    assert "Email or password is wrong." in res.text


def test_add_tick_and_streak(client):
    register(client)
    add_habit(client, "Read 10 pages")
    page = client.get("/")
    assert "Read 10 pages" in page.text
    assert "Streak 0" in page.text

    habit_id = re.search(r"/habits/(\d+)/toggle", page.text).group(1)
    token = csrf_from(client, "/")
    assert client.post(f"/habits/{habit_id}/toggle", data={"csrf": token}).status_code == 303

    page = client.get("/")
    assert "Streak 1 · Best 1" in page.text
    assert 'aria-pressed="true"' in page.text

    # Ticking again today unticks it.
    client.post(f"/habits/{habit_id}/toggle", data={"csrf": token})
    assert 'aria-pressed="false"' in client.get("/").text


def test_empty_habit_name_is_ignored(client):
    register(client)
    add_habit(client, "   ")
    assert "No habits yet" in client.get("/").text


def test_other_users_habit_looks_missing(client):
    register(client)
    add_habit(client, "Private")
    habit_id = re.search(r"/habits/(\d+)/toggle", client.get("/").text).group(1)

    client.cookies.clear()
    register(client, email="bob@example.com")
    token = csrf_from(client, "/")
    assert client.post(f"/habits/{habit_id}/toggle", data={"csrf": token}).status_code == 404
    assert client.post(f"/habits/{habit_id}/delete", data={"csrf": token}).status_code == 404


def test_post_without_csrf_token_is_refused(client):
    register(client)
    res = client.post("/habits", data={"name": "Sneaky"})
    assert res.status_code == 403


def test_post_with_wrong_csrf_token_is_refused(client):
    register(client)
    res = client.post("/habits", data={"csrf": "not-the-token", "name": "Sneaky"})
    assert res.status_code == 403


def test_logout_ends_the_session(client):
    register(client)
    token = csrf_from(client, "/")
    client.post("/logout", data={"csrf": token})
    assert client.get("/").headers["location"] == "/login"
