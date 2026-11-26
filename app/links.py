"""Emailed one-time links: making one, finding it again, and counting how many went out lately."""
from datetime import datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .models import EmailToken, User
from .security import hash_token, new_link_token

# Per account and purpose, so the site can't be used to flood someone's inbox.
LINKS_PER_HOUR = 3


def issue(db: Session, user: User, purpose: str, email: str, now: datetime, lifetime: timedelta) -> str:
    token, token_hash = new_link_token()
    db.add(EmailToken(user_id=user.id, purpose=purpose, email=email, token_hash=token_hash,
                      created_at=now, expires_at=now + lifetime))
    db.commit()
    return token


def find(db: Session, token: str, purpose: str, now: datetime) -> EmailToken | None:
    """The link for this token if it is unused and unexpired, otherwise None."""
    link = db.scalar(select(EmailToken).where(EmailToken.token_hash == hash_token(token)))
    if link is None or link.purpose != purpose or link.used_at is not None or link.expires_at <= now:
        return None
    return link


def sent_recently(db: Session, user: User, purpose: str, now: datetime) -> int:
    return db.scalar(
        select(func.count()).select_from(EmailToken).where(
            EmailToken.user_id == user.id,
            EmailToken.purpose == purpose,
            EmailToken.created_at > now - timedelta(hours=1),
        )
    )
