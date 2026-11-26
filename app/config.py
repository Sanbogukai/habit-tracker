import os
import secrets

# Where the data lives. Locally a SQLite file; on Render, a PostgreSQL URL.
DATABASE_URL = os.environ.get("DATABASE_URL", "sqlite:///./habits.db")

# Signs the session cookie. Without it set, a random key is used, so every restart logs everyone out.
SECRET_KEY = os.environ.get("SECRET_KEY") or secrets.token_urlsafe(32)

# Sends the session cookie only over HTTPS. Turn on in production.
HTTPS_ONLY = os.environ.get("HTTPS_ONLY") == "1"
