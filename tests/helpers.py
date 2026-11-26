"""Steps the app tests share: reading the CSRF token, registering, signing in, turning on two-step sign-in."""
import re
from datetime import UTC

import pyotp
from fastapi.testclient import TestClient

PASSWORD = "correct horse battery"
CSRF_PATTERN = re.compile(r'name="csrf" value="([^"]+)"')
KEY_PATTERN = re.compile(r'<code class="key">([^<]+)</code>')
CODE_PATTERN = re.compile(r"<li><code>([a-z0-9]{5}-[a-z0-9]{5})</code></li>")
LINK_PATTERN = re.compile(r"http://testserver(/\S+)")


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


def totp(secret: str, clock) -> str:
    """The code an authenticator app would show at the test clock's time."""
    return pyotp.TOTP(secret).at(int(clock.now.replace(tzinfo=UTC).timestamp()))


def turn_on_mfa(client: TestClient, clock) -> tuple[str, list[str]]:
    """Turns on two-step sign-in for the signed-in account. Returns the secret and the recovery codes."""
    token = csrf_from(client, "/settings")
    assert client.post("/settings/mfa/start", data={"csrf": token, "password": PASSWORD}).status_code == 303
    page = client.get("/settings/mfa/setup")
    secret = KEY_PATTERN.search(page.text).group(1).replace(" ", "")
    res = client.post("/settings/mfa/setup", data={"csrf": token, "code": totp(secret, clock)})
    assert res.status_code == 200
    codes = CODE_PATTERN.findall(res.text)
    assert len(codes) == 10
    return secret, codes


def submit_code(client: TestClient, code: str):
    token = csrf_from(client, "/login/code")
    return client.post("/login/code", data={"csrf": token, "code": code})


def last_link(outbox) -> str:
    """The path of the link in the newest email."""
    return LINK_PATTERN.search(outbox.sent[-1]["text"]).group(1)
