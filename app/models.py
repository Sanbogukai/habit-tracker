from datetime import date, datetime

from sqlalchemy import Date, DateTime, ForeignKey, Integer, String, UniqueConstraint, func
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .db import Base

# Two-step sign-in lives in tables of its own rather than new columns on users: create_all adds
# missing tables to an existing database, but never adds columns to an existing table.


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(primary_key=True)
    email: Mapped[str] = mapped_column(String(254), unique=True)
    password_hash: Mapped[str] = mapped_column(String(255))
    created_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now())

    habits: Mapped[list["Habit"]] = relationship(
        back_populates="user", cascade="all, delete-orphan", order_by="Habit.id"
    )
    mfa: Mapped["MfaSetting | None"] = relationship(cascade="all, delete-orphan")
    backup_email: Mapped["BackupEmail | None"] = relationship(cascade="all, delete-orphan")


class Habit(Base):
    __tablename__ = "habits"

    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(80))
    created_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now())

    user: Mapped[User] = relationship(back_populates="habits")
    checks: Mapped[list["Check"]] = relationship(cascade="all, delete-orphan")


class Check(Base):
    """One day a habit was done. A day can be ticked once, so the pair is unique."""

    __tablename__ = "checks"
    __table_args__ = (UniqueConstraint("habit_id", "day"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    habit_id: Mapped[int] = mapped_column(ForeignKey("habits.id", ondelete="CASCADE"), index=True)
    day: Mapped[date] = mapped_column(Date)


class MfaSetting(Base):
    """Two-step sign-in for one account. A row exists only while it is on.

    Times are UTC without a time zone, as SQLite keeps them."""

    __tablename__ = "mfa"

    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), primary_key=True)
    # The authenticator secret. The app needs it in the clear to work out the expected code.
    secret: Mapped[str] = mapped_column(String(64))
    enabled_at: Mapped[datetime] = mapped_column(DateTime)
    # The last 30-second step a code was accepted for. Older or equal steps are refused.
    last_step: Mapped[int] = mapped_column(Integer, default=0)
    # Wrong codes in a row. Kept here, not in the session cookie, where an old copy could reset it.
    failed_attempts: Mapped[int] = mapped_column(Integer, default=0)
    locked_until: Mapped[datetime | None] = mapped_column(DateTime)
    # Set by an email recovery link: two-step sign-in turns off at this time unless a code is used first.
    disable_at: Mapped[datetime | None] = mapped_column(DateTime)


class RecoveryCode(Base):
    __tablename__ = "recovery_codes"

    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    code_hash: Mapped[str] = mapped_column(String(64))
    used_at: Mapped[datetime | None] = mapped_column(DateTime)


class BackupEmail(Base):
    """A second address recovery links can go to. It counts only once confirmed from its own inbox."""

    __tablename__ = "backup_emails"

    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), primary_key=True)
    email: Mapped[str] = mapped_column(String(254))
    verified_at: Mapped[datetime | None] = mapped_column(DateTime)


class EmailToken(Base):
    """One emailed link. purpose is "recover" (turn off two-step sign-in) or "verify" (confirm a
    backup email). Only the token's hash is stored, and each link works once."""

    __tablename__ = "email_tokens"

    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    purpose: Mapped[str] = mapped_column(String(20))
    email: Mapped[str] = mapped_column(String(254))
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    created_at: Mapped[datetime] = mapped_column(DateTime)
    expires_at: Mapped[datetime] = mapped_column(DateTime)
    used_at: Mapped[datetime | None] = mapped_column(DateTime)
