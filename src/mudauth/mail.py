"""Optional mail sending for mudauth: configuration, message checks, codes.

Mail is off unless every required ``MAIL_*`` variable is set. This module
holds the parts that need no network: reading the configuration, deciding
whether a request is acceptable, drawing a numeric code and building the
message in the form the Gmail API takes. Uses only the standard library.
"""

from __future__ import annotations

import base64
import os
import secrets
from dataclasses import dataclass
from email.message import EmailMessage

# Module-level so a test can point them at a local server.
GMAIL_TOKEN_URL = "https://oauth2.googleapis.com/token"
GMAIL_SEND_URL = "https://gmail.googleapis.com/gmail/v1/users/me/messages/send"
GMAIL_AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
GMAIL_SCOPE = "https://www.googleapis.com/auth/gmail.send"

DEFAULT_MAX_PER_HOUR = 60
MAX_ADDRESS = 254
MAX_SUBJECT = 200
MAX_TEXT = 8000
CODE_MARKER = "{code}"
MIN_CODE_DIGITS = 4
MAX_CODE_DIGITS = 12

_REQUIRED = (
    "MAIL_GMAIL_CLIENT_ID",
    "MAIL_GMAIL_CLIENT_SECRET",
    "MAIL_GMAIL_REFRESH_TOKEN",
    "MAIL_FROM",
)
_ADDRESS_FORBIDDEN = ",<>\"'"


@dataclass(frozen=True)
class MailConfig:
    """Everything needed to send through Gmail."""

    client_id: str
    client_secret: str
    refresh_token: str
    sender: str
    max_per_hour: int


def _has_control(value: str) -> bool:
    return any(ord(c) < 32 or ord(c) == 127 for c in value)


def load_config() -> tuple[MailConfig | None, list[str]]:
    """Read the ``MAIL_*`` variables.

    Returns the config, or ``None`` when mail is off or misconfigured, and
    one line per problem. Problem lines name a variable, never its value.
    An empty variable counts as unset.
    """
    values = {name: os.environ.get(name, "") for name in _REQUIRED}
    cap_text = os.environ.get("MAIL_MAX_PER_HOUR", "")
    if not any(values.values()) and not cap_text:
        return None, []

    problems = [f"{name} is not set" for name, v in values.items() if not v]
    if values["MAIL_FROM"] and _has_control(values["MAIL_FROM"]):
        problems.append("MAIL_FROM contains a control character")

    max_per_hour = DEFAULT_MAX_PER_HOUR
    if cap_text:
        try:
            max_per_hour = int(cap_text)
        except ValueError:
            max_per_hour = 0
        if max_per_hour < 1:
            problems.append("MAIL_MAX_PER_HOUR must be a whole number of at least 1")

    if problems:
        return None, problems
    return (
        MailConfig(
            client_id=values["MAIL_GMAIL_CLIENT_ID"],
            client_secret=values["MAIL_GMAIL_CLIENT_SECRET"],
            refresh_token=values["MAIL_GMAIL_REFRESH_TOKEN"],
            sender=values["MAIL_FROM"],
            max_per_hour=max_per_hour,
        ),
        [],
    )


def _address_problem(to: object) -> str | None:
    if not isinstance(to, str) or not to:
        return "to must be an address"
    if len(to) > MAX_ADDRESS:
        return "to is too long"
    if to.count("@") != 1:
        return "to must be one address"
    local, domain = to.split("@")
    if not local or not domain:
        return "to must be one address"
    for c in to:
        if c.isspace() or _has_control(c) or c in _ADDRESS_FORBIDDEN:
            return "to must be one plain address"
    return None


def message_problem(to, subject, text, code_digits) -> str | None:
    """The reason a request is refused, or ``None`` if it is acceptable."""
    problem = _address_problem(to)
    if problem:
        return problem
    if not isinstance(subject, str) or not subject:
        return "subject must be text"
    if len(subject) > MAX_SUBJECT:
        return "subject is too long"
    if _has_control(subject):
        return "subject must not contain control characters"
    if not isinstance(text, str) or not text:
        return "text must be text"
    if len(text) > MAX_TEXT:
        return "text is too long"
    if code_digits is not None:
        if not isinstance(code_digits, int) or isinstance(code_digits, bool):
            return "code_digits must be a whole number"
        if not MIN_CODE_DIGITS <= code_digits <= MAX_CODE_DIGITS:
            return f"code_digits must be from {MIN_CODE_DIGITS} to {MAX_CODE_DIGITS}"
        if CODE_MARKER not in text:
            return f"text must contain {CODE_MARKER} when code_digits is set"
    return None


def make_code(digits: int) -> str:
    """A random numeric code of the given length, drawn from ``secrets``."""
    return "".join(secrets.choice("0123456789") for _ in range(digits))


def build_raw(sender: str, to: str, subject: str, text: str) -> str:
    """The message as base64url, the form the Gmail API takes.

    Inputs must already have passed ``message_problem()``.
    """
    msg = EmailMessage()
    msg["From"] = sender
    msg["To"] = to
    msg["Subject"] = subject
    msg.set_content(text)
    return base64.urlsafe_b64encode(msg.as_bytes()).decode("ascii")
