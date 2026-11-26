"""Accounts: register, sign in (with the code step when two-step sign-in is on), sign out, and
recovery by emailed link when both the authenticator and the recovery codes are lost."""
from datetime import datetime, timedelta

from fastapi import APIRouter, BackgroundTasks, Depends, Form, Request
from fastapi.responses import Response
from sqlalchemy import select
from sqlalchemy.orm import Session

from . import links, mfa
from .models import User
from .security import HASHER, MAX_PASSWORD, MIN_PASSWORD, check_password, mask_email, valid_email
from .web import (check_csrf, current_user, get_db, message, now, public_url, render, send_email,
                  sign_in, to, when)

router = APIRouter()

# How long the code step waits after a right password before the password is asked for again.
CODE_STEP = timedelta(minutes=5)
RECOVER_LINK_LIFETIME = timedelta(hours=1)
# Between confirming a recovery link and two-step sign-in turning off. Someone who only got into
# the inbox has to wait this out, while the owner is warned and can cancel by signing in with a code.
RECOVERY_DELAY = timedelta(hours=24)


def auth_page(request: Request, *, register: bool, error: str | None = None, email: str = "",
              status_code: int = 200) -> Response:
    return render(request, "auth.html", {
        "title": "Create account" if register else "Sign in",
        "action": "/register" if register else "/login",
        "error": error, "email": email, "min_password": MIN_PASSWORD,
    }, status_code=status_code)


@router.get("/register")
def register_form(request: Request, user: User | None = Depends(current_user)) -> Response:
    if user is not None:
        return to("/")
    return auth_page(request, register=True)


@router.post("/register", dependencies=[Depends(check_csrf)])
def register(request: Request, email: str = Form(""), password: str = Form(""),
             db: Session = Depends(get_db)) -> Response:
    email = email.strip().lower()
    error = None
    if not valid_email(email):
        error = "Enter a valid email address."
    elif len(password) < MIN_PASSWORD:
        error = f"Use a password of at least {MIN_PASSWORD} characters."
    elif len(password) > MAX_PASSWORD:
        error = f"Use a password of at most {MAX_PASSWORD} characters."
    elif db.scalar(select(User.id).where(User.email == email)) is not None:
        error = "An account with that email already exists. Sign in instead."
    if error:
        return auth_page(request, register=True, error=error, email=email, status_code=400)
    user = User(email=email, password_hash=HASHER.hash(password))
    db.add(user)
    db.commit()
    sign_in(request, user)
    return to("/")


@router.get("/login")
def login_form(request: Request, user: User | None = Depends(current_user)) -> Response:
    if user is not None:
        return to("/")
    return auth_page(request, register=False)


@router.post("/login", dependencies=[Depends(check_csrf)])
def login(request: Request, email: str = Form(""), password: str = Form(""),
          db: Session = Depends(get_db)) -> Response:
    email = email.strip().lower()
    user = db.scalar(select(User).where(User.email == email))
    if not check_password(user.password_hash if user else None, password) or user is None:
        return auth_page(request, register=False, error="Email or password is wrong.", email=email,
                         status_code=400)
    if HASHER.check_needs_rehash(user.password_hash):
        user.password_hash = HASHER.hash(password)
        db.commit()

    moment = now(request)
    # A recovery link was confirmed and its 24 hours are up: two-step sign-in is off from now on.
    if user.mfa is not None and user.mfa.disable_at is not None and user.mfa.disable_at <= moment:
        mfa.turn_off(db, user)
    if user.mfa is None:
        sign_in(request, user)
        return to("/")

    # Password right, code still owed. The session remembers who, but nobody is signed in yet.
    request.session.clear()
    request.session["mfa_user"] = user.id
    request.session["mfa_started"] = moment.isoformat()
    return to("/login/code")


def pending_user(request: Request, db: Session) -> User | None:
    """The account whose password was right and whose code is still owed, or None."""
    user_id = request.session.get("mfa_user")
    started = request.session.get("mfa_started")
    if not user_id or not started:
        return None
    if now(request) - datetime.fromisoformat(started) > CODE_STEP:
        request.session.pop("mfa_user", None)
        request.session.pop("mfa_started", None)
        return None
    user = db.get(User, user_id)
    return user if user is not None and user.mfa is not None else None


def code_page(request: Request, error: str | None = None, status_code: int = 200) -> Response:
    return render(request, "mfa_login.html", {"title": "Enter your code", "error": error},
                  status_code=status_code)


@router.get("/login/code")
def code_form(request: Request, db: Session = Depends(get_db)) -> Response:
    if pending_user(request, db) is None:
        return to("/login")
    return code_page(request)


@router.post("/login/code", dependencies=[Depends(check_csrf)])
def code_submit(request: Request, code: str = Form(""), db: Session = Depends(get_db)) -> Response:
    user = pending_user(request, db)
    if user is None:
        return auth_page(request, register=False, error="That took too long. Sign in again.", status_code=400)
    result = mfa.check_code(db, user, code, now(request))
    if result == "locked":
        return code_page(request, "Too many wrong codes. Wait 15 minutes, then try again.", 429)
    if result == "wrong":
        return code_page(request, "That code is wrong. Use the newest code, or a recovery code.", 400)
    # The owner signed in with a code, so a pending recovery link is cancelled.
    if user.mfa.disable_at is not None:
        user.mfa.disable_at = None
        db.commit()
    sign_in(request, user)
    return to("/")


def recovery_addresses(user: User) -> dict[str, str]:
    addresses = {"primary": user.email}
    if user.backup_email is not None and user.backup_email.verified_at is not None:
        addresses["backup"] = user.backup_email.email
    return addresses


def recover_page(request: Request, user: User, *, error: str | None = None, sent: str | None = None,
                 status_code: int = 200) -> Response:
    choices = [(key, mask_email(address)) for key, address in recovery_addresses(user).items()]
    return render(request, "recover.html", {"title": "Recover by email", "choices": choices,
                                            "error": error, "sent": sent}, status_code=status_code)


@router.get("/login/recover")
def recover_form(request: Request, db: Session = Depends(get_db)) -> Response:
    # Only after a right password, so the page can't be used to learn which addresses an account has.
    user = pending_user(request, db)
    if user is None:
        return to("/login")
    return recover_page(request, user)


@router.post("/login/recover", dependencies=[Depends(check_csrf)])
def recover_send(request: Request, background: BackgroundTasks, target: str = Form("primary"),
                 db: Session = Depends(get_db)) -> Response:
    user = pending_user(request, db)
    if user is None:
        return to("/login")
    address = recovery_addresses(user).get(target)
    if address is None:
        return recover_page(request, user, error="Pick one of the addresses.", status_code=400)
    moment = now(request)
    if links.sent_recently(db, user, "recover", moment) >= links.LINKS_PER_HOUR:
        return recover_page(request, user, error="Too many recovery emails in the last hour. Try again later.",
                            status_code=429)
    token = links.issue(db, user, "recover", address, moment, RECOVER_LINK_LIFETIME)
    send_email(request, background, address, "Your Habit Tracker recovery link",
               "Someone asked to turn off two-step sign-in on your Habit Tracker account.\n\n"
               f"To go ahead, open this link within 1 hour:\n{public_url(request)}/recover/{token}\n\n"
               "Two-step sign-in then turns off 24 hours later. If this wasn't you, ignore this email "
               "and change your password: whoever asked knows it.\n")
    return recover_page(request, user, sent=mask_email(address))


def invalid_link(request: Request) -> Response:
    return message(request, "This link doesn't work",
                   "It was already used, or it expired. Ask for a new one.", status_code=400)


@router.get("/recover/{token}")
def recover_link(request: Request, token: str, db: Session = Depends(get_db)) -> Response:
    # Opening the link only shows a button. Mail scanners open links on their own, and a click
    # from a scanner must not start anything.
    if links.find(db, token, "recover", now(request)) is None:
        return invalid_link(request)
    return render(request, "link_confirm.html", {
        "title": "Turn off two-step sign-in?",
        "text": "Two-step sign-in on your account turns off 24 hours after you confirm. Every email "
                "address on the account is told, and signing in with a code before then cancels it.",
        "action": f"/recover/{token}", "button": "Confirm",
    })


@router.post("/recover/{token}", dependencies=[Depends(check_csrf)])
def recover_confirm(request: Request, token: str, background: BackgroundTasks,
                    db: Session = Depends(get_db)) -> Response:
    moment = now(request)
    link = links.find(db, token, "recover", moment)
    if link is None:
        return invalid_link(request)
    link.used_at = moment
    user = db.get(User, link.user_id)
    if user.mfa is None:
        db.commit()
        return message(request, "Two-step sign-in is already off", "Your password alone signs you in.")
    off_at = moment + RECOVERY_DELAY
    if user.mfa.disable_at is None or user.mfa.disable_at > off_at:
        user.mfa.disable_at = off_at
    db.commit()
    for address in recovery_addresses(user).values():
        send_email(request, background, address, "Two-step sign-in is turning off",
                   "A recovery link was used on your Habit Tracker account.\n\n"
                   f"Two-step sign-in turns off at {when(user.mfa.disable_at)}. After that, your "
                   "password alone signs you in.\n\n"
                   "If this wasn't you, sign in with your authenticator code before then. That cancels it.\n")
    return message(request, "Two-step sign-in turns off in 24 hours",
                   f"At {when(user.mfa.disable_at)} your password alone will sign you in. Every address "
                   "on the account was told. Sign in with a code before then to cancel.")


@router.post("/logout", dependencies=[Depends(check_csrf)])
def logout(request: Request) -> Response:
    request.session.clear()
    return to("/login")
