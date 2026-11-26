"""Sending email. On Render through Brevo's HTTPS API: Render's free plan blocks the SMTP ports.
Without a Brevo key (local runs) the email is written to the log instead, links included."""
import logging

import httpx

from . import config

log = logging.getLogger("habit_tracker.mail")


class LogMailer:
    def send(self, to: str, subject: str, text: str) -> None:
        log.warning("Email to %s: %s\n%s", to, subject, text)


class BrevoMailer:
    URL = "https://api.brevo.com/v3/smtp/email"

    def __init__(self, api_key: str, sender: str, sender_name: str) -> None:
        self.api_key = api_key
        self.sender = sender
        self.sender_name = sender_name

    def send(self, to: str, subject: str, text: str) -> None:
        res = httpx.post(
            self.URL,
            headers={"api-key": self.api_key, "accept": "application/json"},
            json={
                "sender": {"name": self.sender_name, "email": self.sender},
                "to": [{"email": to}],
                "subject": subject,
                "textContent": text,
            },
            timeout=10,
        )
        res.raise_for_status()


def default_mailer() -> LogMailer | BrevoMailer:
    if config.BREVO_API_KEY and config.MAIL_FROM:
        return BrevoMailer(config.BREVO_API_KEY, config.MAIL_FROM, config.MAIL_FROM_NAME)
    return LogMailer()


def send_safely(mailer, to: str, subject: str, text: str) -> None:
    """Runs after the response is sent. A failure is logged, never shown to the visitor."""
    try:
        mailer.send(to, subject, text)
    except Exception:
        log.exception("Email to %s failed", to)
