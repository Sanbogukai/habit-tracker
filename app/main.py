import hmac
import re
import secrets
from datetime import date
from pathlib import Path

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from fastapi import Depends, FastAPI, Form, HTTPException, Request
from fastapi.responses import RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from sqlalchemy import select, text
from sqlalchemy.orm import Session
from starlette.middleware.sessions import SessionMiddleware

from . import config
from .db import make_session_factory
from .models import Check, Habit, User
from .streaks import current_and_longest

HERE = Path(__file__).parent
TEMPLATES = Jinja2Templates(directory=HERE / "templates")
HASHER = PasswordHasher()
EMAIL_PATTERN = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
MAX_EMAIL = 254
MIN_PASSWORD = 12
# Long passwords make Argon2 slow to check, so a very long one is refused rather than hashed.
MAX_PASSWORD = 256
MAX_HABIT_NAME = 80
SESSION_SECONDS = 60 * 60 * 24 * 14
# Checked when the email is unknown, so a login takes the same time whether or not the account exists.
DUMMY_HASH = HASHER.hash("not-the-password-of-any-account")


def create_app(database_url: str | None = None, secret_key: str | None = None) -> FastAPI:
    app = FastAPI(title="Habit Tracker", docs_url=None, redoc_url=None, openapi_url=None)
    session_factory = make_session_factory(database_url or config.DATABASE_URL)
    app.add_middleware(
        SessionMiddleware,
        secret_key=secret_key or config.SECRET_KEY,
        same_site="lax",
        https_only=config.HTTPS_ONLY,
        max_age=SESSION_SECONDS,
    )
    app.mount("/static", StaticFiles(directory=HERE / "static"), name="static")

    def get_db():
        db = session_factory()
        try:
            yield db
        finally:
            db.close()

    def current_user(request: Request, db: Session = Depends(get_db)) -> User | None:
        user_id = request.session.get("user_id")
        return db.get(User, user_id) if user_id else None

    def csrf_token(request: Request) -> str:
        # One token per session. Every form posts it back, so a page from another site cannot
        # make the browser change data here.
        token = request.session.get("csrf")
        if not token:
            token = secrets.token_urlsafe(32)
            request.session["csrf"] = token
        return token

    def check_csrf(request: Request, csrf: str = Form("")) -> None:
        expected = request.session.get("csrf", "")
        if not expected or not hmac.compare_digest(expected, csrf):
            raise HTTPException(status_code=403, detail="The form expired. Go back and try again.")

    def owned_habit(db: Session, user: User, habit_id: int) -> Habit:
        habit = db.get(Habit, habit_id)
        # Someone else's habit looks exactly like a missing one.
        if habit is None or habit.user_id != user.id:
            raise HTTPException(status_code=404, detail="No such habit.")
        return habit

    def sign_in(request: Request, user: User) -> None:
        # A new session on sign-in: any old session state is dropped.
        request.session.clear()
        request.session["user_id"] = user.id
        csrf_token(request)

    def to(path: str) -> RedirectResponse:
        return RedirectResponse(path, status_code=303)

    @app.get("/healthz")
    def health(db: Session = Depends(get_db)) -> dict[str, bool]:
        # Render waits for this before sending traffic to a new version, so it asks the database too.
        db.execute(text("SELECT 1"))
        return {"ok": True}

    @app.get("/")
    def home(request: Request, user: User | None = Depends(current_user)) -> Response:
        if user is None:
            return to("/login")
        today = date.today()
        rows = []
        for habit in user.habits:
            days = {check.day for check in habit.checks}
            current, longest = current_and_longest(days, today)
            rows.append(
                {"id": habit.id, "name": habit.name, "done_today": today in days, "current": current, "longest": longest}
            )
        return TEMPLATES.TemplateResponse(
            request,
            "index.html",
            {"title": "Today", "habits": rows, "email": user.email, "csrf": csrf_token(request),
             "max_name": MAX_HABIT_NAME},
        )

    @app.post("/habits", dependencies=[Depends(check_csrf)])
    def create_habit(request: Request, name: str = Form(""), user: User | None = Depends(current_user),
                     db: Session = Depends(get_db)) -> Response:
        if user is None:
            return to("/login")
        cleaned = name.strip()
        if 0 < len(cleaned) <= MAX_HABIT_NAME:
            db.add(Habit(user_id=user.id, name=cleaned))
            db.commit()
        return to("/")

    @app.post("/habits/{habit_id}/toggle", dependencies=[Depends(check_csrf)])
    def toggle_today(habit_id: int, user: User | None = Depends(current_user),
                     db: Session = Depends(get_db)) -> Response:
        if user is None:
            return to("/login")
        habit = owned_habit(db, user, habit_id)
        today = date.today()
        existing = next((check for check in habit.checks if check.day == today), None)
        if existing is None:
            db.add(Check(habit_id=habit.id, day=today))
        else:
            db.delete(existing)
        db.commit()
        return to("/")

    @app.post("/habits/{habit_id}/delete", dependencies=[Depends(check_csrf)])
    def delete_habit(habit_id: int, user: User | None = Depends(current_user),
                     db: Session = Depends(get_db)) -> Response:
        if user is None:
            return to("/login")
        db.delete(owned_habit(db, user, habit_id))
        db.commit()
        return to("/")

    @app.get("/register")
    def register_form(request: Request, user: User | None = Depends(current_user)) -> Response:
        if user is not None:
            return to("/")
        return TEMPLATES.TemplateResponse(
            request, "auth.html", {"title": "Create account", "action": "/register", "csrf": csrf_token(request),
                                   "error": None, "email": "", "min_password": MIN_PASSWORD}
        )

    @app.post("/register", dependencies=[Depends(check_csrf)])
    def register(request: Request, email: str = Form(""), password: str = Form(""),
                 db: Session = Depends(get_db)) -> Response:
        email = email.strip().lower()
        error = None
        if len(email) > MAX_EMAIL or not EMAIL_PATTERN.match(email):
            error = "Enter a valid email address."
        elif len(password) < MIN_PASSWORD:
            error = f"Use a password of at least {MIN_PASSWORD} characters."
        elif len(password) > MAX_PASSWORD:
            error = f"Use a password of at most {MAX_PASSWORD} characters."
        elif db.scalar(select(User.id).where(User.email == email)) is not None:
            error = "An account with that email already exists. Sign in instead."
        if error:
            return TEMPLATES.TemplateResponse(
                request, "auth.html", {"title": "Create account", "action": "/register", "csrf": csrf_token(request),
                                       "error": error, "email": email, "min_password": MIN_PASSWORD},
                status_code=400,
            )
        user = User(email=email, password_hash=HASHER.hash(password))
        db.add(user)
        db.commit()
        sign_in(request, user)
        return to("/")

    @app.get("/login")
    def login_form(request: Request, user: User | None = Depends(current_user)) -> Response:
        if user is not None:
            return to("/")
        return TEMPLATES.TemplateResponse(
            request, "auth.html", {"title": "Sign in", "action": "/login", "csrf": csrf_token(request),
                                   "error": None, "email": "", "min_password": MIN_PASSWORD}
        )

    @app.post("/login", dependencies=[Depends(check_csrf)])
    def login(request: Request, email: str = Form(""), password: str = Form(""),
              db: Session = Depends(get_db)) -> Response:
        email = email.strip().lower()
        user = db.scalar(select(User).where(User.email == email))
        try:
            HASHER.verify(user.password_hash if user else DUMMY_HASH, password[:MAX_PASSWORD])
            ok = user is not None
        except (VerificationError, InvalidHashError):
            ok = False
        if not ok or user is None:
            return TEMPLATES.TemplateResponse(
                request, "auth.html", {"title": "Sign in", "action": "/login", "csrf": csrf_token(request),
                                       "error": "Email or password is wrong.", "email": email,
                                       "min_password": MIN_PASSWORD},
                status_code=400,
            )
        if HASHER.check_needs_rehash(user.password_hash):
            user.password_hash = HASHER.hash(password)
            db.commit()
        sign_in(request, user)
        return to("/")

    @app.post("/logout", dependencies=[Depends(check_csrf)])
    def logout(request: Request) -> Response:
        request.session.clear()
        return to("/login")

    return app


app = create_app()
