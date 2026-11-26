"""Two-step sign-in for one account: checking a code, recovery codes, turning it on and off."""
from datetime import datetime, timedelta

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from .models import MfaSetting, RecoveryCode, User
from .security import hash_recovery_code, new_recovery_codes, totp_step

# Five wrong codes in a row stop code checks for 15 minutes: at most 20 guesses an hour against a
# million possible codes.
MAX_FAILURES = 5
LOCK = timedelta(minutes=15)


def codes_left(db: Session, user: User) -> int:
    return db.scalar(
        select(func.count()).select_from(RecoveryCode)
        .where(RecoveryCode.user_id == user.id, RecoveryCode.used_at.is_(None))
    )


def check_code(db: Session, user: User, code: str, now: datetime) -> str:
    """"ok", "wrong" or "locked". Accepts an authenticator code or an unused recovery code."""
    mfa = user.mfa
    if mfa.locked_until is not None:
        if mfa.locked_until > now:
            return "locked"
        mfa.locked_until = None

    ok = False
    step = totp_step(mfa.secret, code, now, mfa.last_step)
    if step is not None:
        mfa.last_step = step
        ok = True
    else:
        found = db.scalar(
            select(RecoveryCode).where(
                RecoveryCode.user_id == user.id,
                RecoveryCode.code_hash == hash_recovery_code(code),
                RecoveryCode.used_at.is_(None),
            )
        )
        if found is not None:
            found.used_at = now
            ok = True

    if ok:
        mfa.failed_attempts = 0
    else:
        mfa.failed_attempts += 1
        if mfa.failed_attempts >= MAX_FAILURES:
            mfa.failed_attempts = 0
            mfa.locked_until = now + LOCK
    db.commit()
    if ok:
        return "ok"
    return "locked" if mfa.locked_until is not None else "wrong"


def replace_codes(db: Session, user: User) -> list[str]:
    """Drops the old recovery codes and makes ten new ones. The caller commits."""
    db.execute(delete(RecoveryCode).where(RecoveryCode.user_id == user.id))
    codes = new_recovery_codes()
    db.add_all(RecoveryCode(user_id=user.id, code_hash=hash_recovery_code(code)) for code in codes)
    return codes


def turn_on(db: Session, user: User, secret: str, step: int, now: datetime) -> list[str]:
    # step is the one the setup code was for, so that same code can't then sign in.
    user.mfa = MfaSetting(secret=secret, enabled_at=now, last_step=step, failed_attempts=0)
    codes = replace_codes(db, user)
    db.commit()
    return codes


def turn_off(db: Session, user: User) -> None:
    db.execute(delete(RecoveryCode).where(RecoveryCode.user_id == user.id))
    user.mfa = None
    db.commit()
