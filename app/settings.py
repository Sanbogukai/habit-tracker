"""The settings page: two-step sign-in on and off, recovery codes, and the backup email."""
from datetime import timedelta

from fastapi import APIRouter, BackgroundTasks, Depends, Form, Request
from fastapi.responses import Response
from sqlalchemy.orm import Session

from . import links, mfa
from .models import BackupEmail, User
from .security import check_password, grouped, new_totp_secret, totp_qr_svg, totp_step, valid_email
from .web import (check_csrf, current_user, flash, get_db, message, now, public_url, render, send_email,
                  to, when)

router = APIRouter()
VERIFY_LINK_LIFETIME = timedelta(hours=24)
WRONG_PASSWORD = "That password is wrong."


def settings_page(request: Request, db: Session, user: User, *, error: str | None = None,
                  status_code: int = 200) -> Response:
    setting = user.mfa
    return render(request, "settings.html", {
        "title": "Settings",
        "mfa": setting,
        "codes_left": mfa.codes_left(db, user) if setting else 0,
        "disable_at": when(setting.disable_at) if setting and setting.disable_at else None,
        "backup": user.backup_email,
        "error": error,
        "notice": request.session.pop("notice", None),
    }, user=user, status_code=status_code)


@router.get("/settings")
def settings(request: Request, user: User | None = Depends(current_user),
             db: Session = Depends(get_db)) -> Response:
    if user is None:
        return to("/login")
    return settings_page(request, db, user)


@router.post("/settings/mfa/start", dependencies=[Depends(check_csrf)])
def mfa_start(request: Request, password: str = Form(""), user: User | None = Depends(current_user),
              db: Session = Depends(get_db)) -> Response:
    if user is None:
        return to("/login")
    if user.mfa is not None:
        return to("/settings")
    # The password too, so someone using a signed-in browser can't tie the account to their own phone.
    if not check_password(user.password_hash, password):
        return settings_page(request, db, user, error=WRONG_PASSWORD, status_code=400)
    # The new secret waits in the signed session until a code from it proves the app has it.
    request.session["mfa_setup"] = new_totp_secret()
    return to("/settings/mfa/setup")


def setup_page(request: Request, user: User, secret: str, error: str | None = None,
               status_code: int = 200) -> Response:
    return render(request, "mfa_setup.html", {
        "title": "Set up your authenticator", "qr": totp_qr_svg(secret, user.email),
        "key": grouped(secret), "error": error,
    }, user=user, status_code=status_code, no_store=True)


@router.get("/settings/mfa/setup")
def mfa_setup_form(request: Request, user: User | None = Depends(current_user)) -> Response:
    if user is None:
        return to("/login")
    secret = request.session.get("mfa_setup")
    if user.mfa is not None or not secret:
        return to("/settings")
    return setup_page(request, user, secret)


@router.post("/settings/mfa/setup", dependencies=[Depends(check_csrf)])
def mfa_setup(request: Request, code: str = Form(""), user: User | None = Depends(current_user),
              db: Session = Depends(get_db)) -> Response:
    if user is None:
        return to("/login")
    secret = request.session.get("mfa_setup")
    if user.mfa is not None or not secret:
        return to("/settings")
    step = totp_step(secret, code, now(request), 0)
    if step is None:
        return setup_page(request, user, secret,
                          "That code is wrong. Check the time on your phone is right, then try the newest code.",
                          400)
    codes = mfa.turn_on(db, user, secret, step, now(request))
    request.session.pop("mfa_setup", None)
    return codes_page(request, user, codes)


def codes_page(request: Request, user: User, codes: list[str]) -> Response:
    return render(request, "codes.html", {"title": "Your recovery codes", "codes": codes},
                  user=user, no_store=True)


def confirm_identity(request: Request, db: Session, user: User, password: str, code: str) -> str | None:
    """None when both the password and the code are right, otherwise the error to show."""
    if not check_password(user.password_hash, password):
        return WRONG_PASSWORD
    result = mfa.check_code(db, user, code, now(request))
    if result == "locked":
        return "Too many wrong codes. Wait 15 minutes, then try again."
    if result == "wrong":
        return "That code is wrong."
    return None


@router.post("/settings/mfa/codes", dependencies=[Depends(check_csrf)])
def new_codes(request: Request, password: str = Form(""), code: str = Form(""),
              user: User | None = Depends(current_user), db: Session = Depends(get_db)) -> Response:
    if user is None:
        return to("/login")
    if user.mfa is None:
        return to("/settings")
    error = confirm_identity(request, db, user, password, code)
    if error:
        return settings_page(request, db, user, error=error, status_code=400)
    codes = mfa.replace_codes(db, user)
    db.commit()
    return codes_page(request, user, codes)


@router.post("/settings/mfa/disable", dependencies=[Depends(check_csrf)])
def mfa_disable(request: Request, password: str = Form(""), code: str = Form(""),
                user: User | None = Depends(current_user), db: Session = Depends(get_db)) -> Response:
    if user is None:
        return to("/login")
    if user.mfa is None:
        return to("/settings")
    error = confirm_identity(request, db, user, password, code)
    if error:
        return settings_page(request, db, user, error=error, status_code=400)
    mfa.turn_off(db, user)
    flash(request, "Two-step sign-in is off.")
    return to("/settings")


@router.post("/settings/mfa/keep", dependencies=[Depends(check_csrf)])
def mfa_keep(request: Request, user: User | None = Depends(current_user),
             db: Session = Depends(get_db)) -> Response:
    """Cancels a recovery link that is counting down."""
    if user is None:
        return to("/login")
    if user.mfa is not None and user.mfa.disable_at is not None:
        user.mfa.disable_at = None
        db.commit()
        flash(request, "Two-step sign-in stays on.")
    return to("/settings")


@router.post("/settings/backup-email", dependencies=[Depends(check_csrf)])
def set_backup_email(request: Request, background: BackgroundTasks, email: str = Form(""),
                     password: str = Form(""), user: User | None = Depends(current_user),
                     db: Session = Depends(get_db)) -> Response:
    if user is None:
        return to("/login")
    email = email.strip().lower()
    moment = now(request)
    error, status_code = None, 400
    if not valid_email(email):
        error = "Enter a valid email address."
    elif email == user.email:
        error = "Use an address other than the one you sign in with."
    # The password too: recovery links can go to this address, so it must be the owner adding it.
    elif not check_password(user.password_hash, password):
        error = WRONG_PASSWORD
    elif links.sent_recently(db, user, "verify", moment) >= links.LINKS_PER_HOUR:
        error, status_code = "Too many emails in the last hour. Try again later.", 429
    if error:
        return settings_page(request, db, user, error=error, status_code=status_code)

    if user.backup_email is None:
        user.backup_email = BackupEmail(email=email)
    else:
        user.backup_email.email = email
        user.backup_email.verified_at = None
    db.commit()
    token = links.issue(db, user, "verify", email, moment, VERIFY_LINK_LIFETIME)
    send_email(request, background, email, "Confirm your backup email",
               "This address was added as the backup email for a Habit Tracker account.\n\n"
               f"To confirm it, open this link within 24 hours:\n{public_url(request)}/verify-email/{token}\n\n"
               "If you didn't expect this, ignore this email.\n")
    flash(request, f"We sent a link to {email}. Open it to confirm the address.")
    return to("/settings")


@router.post("/settings/backup-email/remove", dependencies=[Depends(check_csrf)])
def remove_backup_email(request: Request, password: str = Form(""), user: User | None = Depends(current_user),
                        db: Session = Depends(get_db)) -> Response:
    if user is None:
        return to("/login")
    if not check_password(user.password_hash, password):
        return settings_page(request, db, user, error=WRONG_PASSWORD, status_code=400)
    user.backup_email = None
    db.commit()
    flash(request, "Backup email removed.")
    return to("/settings")


def invalid_link(request: Request) -> Response:
    return message(request, "This link doesn't work",
                   "It was already used, or it expired. Add the address again in Settings.", status_code=400)


@router.get("/verify-email/{token}")
def verify_link(request: Request, token: str, db: Session = Depends(get_db)) -> Response:
    link = links.find(db, token, "verify", now(request))
    if link is None:
        return invalid_link(request)
    return render(request, "link_confirm.html", {
        "title": "Confirm backup email",
        "text": f"Confirm {link.email} as the backup email for your Habit Tracker account.",
        "action": f"/verify-email/{token}", "button": "Confirm",
    })


@router.post("/verify-email/{token}", dependencies=[Depends(check_csrf)])
def verify_confirm(request: Request, token: str, db: Session = Depends(get_db)) -> Response:
    moment = now(request)
    link = links.find(db, token, "verify", moment)
    if link is None:
        return invalid_link(request)
    link.used_at = moment
    user = db.get(User, link.user_id)
    backup = user.backup_email
    # The address may have been changed or removed after this link was sent.
    if backup is None or backup.email != link.email:
        db.commit()
        return invalid_link(request)
    backup.verified_at = moment
    db.commit()
    return message(request, "Backup email confirmed", f"Recovery links can now go to {link.email}.")
