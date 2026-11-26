import os
import secrets

# Where the data lives. Locally a SQLite file; on Render, a PostgreSQL URL.
DATABASE_URL = os.environ.get("DATABASE_URL", "sqlite:///./habits.db")

# Signs the session cookie. Without it set, a random key is used, so every restart logs everyone out.
SECRET_KEY = os.environ.get("SECRET_KEY") or secrets.token_urlsafe(32)

# Sends the session cookie only over HTTPS. Turn on in production.
HTTPS_ONLY = os.environ.get("HTTPS_ONLY") == "1"

# The site's own address, used in emailed links. Fixed rather than read from the request, so a
# forged Host header can't make a link point somewhere else. Empty locally: the request's is used.
PUBLIC_URL = os.environ.get("PUBLIC_URL", "")

# Brevo sends the emails. Without a key they go to the log instead.
BREVO_API_KEY = os.environ.get("BREVO_API_KEY", "")
# The sender address, verified in Brevo first.
MAIL_FROM = os.environ.get("MAIL_FROM", "")
MAIL_FROM_NAME = os.environ.get("MAIL_FROM_NAME", "Habit Tracker")
