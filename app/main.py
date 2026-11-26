from collections.abc import Callable
from datetime import datetime

from fastapi import Depends, FastAPI
from fastapi.staticfiles import StaticFiles
from sqlalchemy import text
from sqlalchemy.orm import Session
from starlette.middleware.sessions import SessionMiddleware

from . import auth, config, habits, settings
from .db import make_session_factory
from .mailer import default_mailer
from .web import HERE, get_db, utc_now

SESSION_SECONDS = 60 * 60 * 24 * 14


def create_app(database_url: str | None = None, secret_key: str | None = None, *, mailer=None,
               clock: Callable[[], datetime] | None = None, public_url: str | None = None) -> FastAPI:
    """Builds the app. Tests pass their own database, mailer and clock."""
    app = FastAPI(title="Habit Tracker", docs_url=None, redoc_url=None, openapi_url=None)
    app.state.session_factory = make_session_factory(database_url or config.DATABASE_URL)
    app.state.mailer = mailer or default_mailer()
    app.state.clock = clock or utc_now
    app.state.public_url = (config.PUBLIC_URL if public_url is None else public_url).rstrip("/")
    app.add_middleware(
        SessionMiddleware,
        secret_key=secret_key or config.SECRET_KEY,
        same_site="lax",
        https_only=config.HTTPS_ONLY,
        max_age=SESSION_SECONDS,
    )
    app.mount("/static", StaticFiles(directory=HERE / "static"), name="static")

    @app.get("/healthz")
    def health(db: Session = Depends(get_db)) -> dict[str, bool]:
        # Render waits for this before sending traffic to a new version, so it asks the database too.
        db.execute(text("SELECT 1"))
        return {"ok": True}

    app.include_router(habits.router)
    app.include_router(auth.router)
    app.include_router(settings.router)
    return app


app = create_app()
