"""Passwords, authenticator codes, recovery codes and email-link tokens.

Nothing here touches the database or the web layer, so each piece can be tested on its own.
"""
import hashlib
import hmac
import re
import secrets
from datetime import UTC, datetime

import pyotp
import segno
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError

# The name authenticator apps show next to the code.
ISSUER = "Habit Tracker"
HASHER = PasswordHasher()
EMAIL_PATTERN = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
MAX_EMAIL = 254
MIN_PASSWORD = 12
# Long passwords make Argon2 slow to check, so a very long one is refused rather than hashed.
MAX_PASSWORD = 256
# Checked when the email is unknown, so a login takes the same time whether or not the account exists.
DUMMY_HASH = HASHER.hash("not-the-password-of-any-account")
# Recovery codes leave out 0/o, 1/l/i so they can be copied from paper without mistakes.
RECOVERY_ALPHABET = "abcdefghjkmnpqrstuvwxyz23456789"
RECOVERY_CODE_COUNT = 10


def valid_email(email: str) -> bool:
    return len(email) <= MAX_EMAIL and EMAIL_PATTERN.match(email) is not None


def check_password(stored_hash: str | None, password: str) -> bool:
    """True when the password matches. With no stored hash (unknown account) a dummy hash is checked
    anyway, so the answer takes the same time either way."""
    try:
        HASHER.verify(stored_hash or DUMMY_HASH, password[:MAX_PASSWORD])
        return stored_hash is not None
    except (VerificationError, InvalidHashError):
        return False


def new_totp_secret() -> str:
    # 32 base32 characters: 160 random bits, the size RFC 4226 recommends.
    return pyotp.random_base32()


def grouped(secret: str) -> str:
    """The secret in groups of four, for typing into an app by hand."""
    return " ".join(secret[i:i + 4] for i in range(0, len(secret), 4))


def totp_qr_svg(secret: str, email: str) -> str:
    """The QR code an authenticator app scans, as inline SVG, so no image request is needed."""
    uri = pyotp.TOTP(secret).provisioning_uri(name=email, issuer_name=ISSUER)
    return segno.make(uri, error="m").svg_inline(scale=5, border=2, dark="#000", light="#fff")


def totp_step(secret: str, code: str, now: datetime, after_step: int) -> int | None:
    """The 30-second time step a 6-digit code belongs to, or None if it matches none.

    One step either side of now is accepted, for a phone clock that is slightly off. A step at or
    before after_step is refused, so a code that was already used, or an older one, can't be used again.
    """
    code = re.sub(r"\s", "", code)
    if len(code) != 6 or not code.isdigit():
        return None
    totp = pyotp.TOTP(secret)
    current = int(now.replace(tzinfo=UTC).timestamp()) // totp.interval
    for step in (current - 1, current, current + 1):
        if step > after_step and hmac.compare_digest(totp.at(step * totp.interval), code):
            return step
    return None


def new_recovery_codes() -> list[str]:
    """Ten codes like k7m2p-x9qhd: 50 random bits each."""
    def one() -> str:
        chars = "".join(secrets.choice(RECOVERY_ALPHABET) for _ in range(10))
        return f"{chars[:5]}-{chars[5:]}"

    return [one() for _ in range(RECOVERY_CODE_COUNT)]


def hash_recovery_code(code: str) -> str:
    """Codes are stored hashed. Case, spaces and dashes don't matter when one is typed back.

    SHA-256 rather than Argon2: each code is 50 random bits, not a guessable password, and wrong
    codes are counted and locked out."""
    cleaned = re.sub(r"[\s-]", "", code.lower())
    return hashlib.sha256(cleaned.encode()).hexdigest()


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def new_link_token() -> tuple[str, str]:
    """A token for an emailed link, and its hash. Only the hash is stored, so a copy of the
    database can't be turned into working links."""
    token = secrets.token_urlsafe(32)
    return token, hash_token(token)


def mask_email(email: str) -> str:
    """ann@example.com becomes a•••@example.com: enough to recognise, not enough to learn it."""
    local, _, domain = email.partition("@")
    return f"{local[:1]}•••@{domain}"
