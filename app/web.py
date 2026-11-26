"""What every page shares: templates, the clock, the database session, the signed-in user, CSRF,
and sending email after the response."""
import hmac
import secrets
from datetime import UTC, datetime
from pathlib import Path

from fastapi import BackgroundTasks, Depends, Form, HTTPException, Request
from fastapi.responses import RedirectResponse, Response
from fastapi.templating import Jinja2Templates
from sqlalchemy.orm import Session

from .mailer import send_safely
from .models import User

HERE = Path(__file__).parent
TEMPLATES = Jinja2Templates(directory=HERE / "templates")


def utc_now() -> datetime:
    """UTC without a time zone, the form the database stores."""
    return datetime.now(UTC).replace(tzinfo=None)


def now(request: Request) -> datetime:
    # Read from the app, so tests can move time forward.
    return request.app.state.clock()


def get_db(request: Request):
    db = request.app.state.session_factory()
    try:
        yield db
    finally:
        db.close()


def current_user(request: Request, db: Session = Depends(get_db)) -> User | None:
    user_id = request.session.get("user_id")
    return db.get(User, user_id) if user_id else None


def csrf_token(request: Request) -> str:
    # One token per session. Every form posts it back, so a page from another site cannot make the
    # browser change data here.
    token = request.session.get("csrf")
    if not token:
        token = secrets.token_urlsafe(32)
        request.session["csrf"] = token
    return token


def check_csrf(request: Request, csrf: str = Form("")) -> None:
    expected = request.session.get("csrf", "")
    if not expected or not hmac.compare_digest(expected, csrf):
        raise HTTPException(status_code=403, detail="The form expired. Go back and try again.")


def sign_in(request: Request, user: User) -> None:
    # A new session on sign-in: any old session state, a half-finished code step included, is dropped.
    request.session.clear()
    request.session["user_id"] = user.id
    csrf_token(request)


def to(path: str) -> RedirectResponse:
    return RedirectResponse(path, status_code=303)


def flash(request: Request, message: str) -> None:
    """A one-off message for the next page, such as "Two-step sign-in is off"."""
    request.session["notice"] = message


def render(request: Request, template: str, context: dict, *, user: User | None = None,
           status_code: int = 200, no_store: bool = False) -> Response:
    page = {"user_email": user.email if user else None, "csrf": csrf_token(request)}
    page.update(context)
    res = TEMPLATES.TemplateResponse(request, template, page, status_code=status_code)
    if no_store:
        # Secrets on the page (QR code, recovery codes): the browser must not keep a copy.
        res.headers["Cache-Control"] = "no-store"
    return res


def message(request: Request, title: str, text: str, *, status_code: int = 200) -> Response:
    return render(request, "message.html", {"title": title, "text": text}, status_code=status_code)


def public_url(request: Request) -> str:
    return request.app.state.public_url or str(request.base_url).rstrip("/")


def send_email(request: Request, background: BackgroundTasks, to_address: str, subject: str, text: str) -> None:
    # Sent once the response has gone, so a slow mail service never holds up the page.
    background.add_task(send_safely, request.app.state.mailer, to_address, subject, text)


def when(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%d %H:%M UTC")
