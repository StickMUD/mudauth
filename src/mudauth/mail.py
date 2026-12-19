"""Optional mail sending for mudauth: configuration, message checks, codes.

Mail is off unless every required ``MAIL_*`` variable is set. This module
reads the configuration, decides whether a request is acceptable, draws a
numeric code, builds the message in the form the Gmail API takes and sends
it. Uses only the standard library.
"""

from __future__ import annotations

import base64
import http.client
import json
import os
import re
import secrets
import threading
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
import uuid
from dataclasses import dataclass
from email.message import EmailMessage

from . import providers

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
# The same ten minutes as server.PENDING_TTL; kept here so the modules do not
# import each other.
RESULT_TTL = 600
_HOUR = 3600

_REQUIRED = (
    "MAIL_GMAIL_CLIENT_ID",
    "MAIL_GMAIL_CLIENT_SECRET",
    "MAIL_GMAIL_REFRESH_TOKEN",
    "MAIL_FROM",
)
# A conservative ASCII addr-spec. Anything wider (quotes, comments, a domain
# literal, non-ASCII) is something the message builder would refuse, rewrite or
# encode, so the caller would get a 202 for a message never sent as given.
_PLAIN_ADDRESS = re.compile(
    r"[A-Za-z0-9.!#$%&*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+"
)
# C0 and C1 controls (NEL included), lone surrogates, and the Unicode line and
# paragraph separators, which some mail software treats as line breaks.
_CONTROL_CATEGORIES = frozenset({"Cc", "Cs", "Zl", "Zp"})


@dataclass(frozen=True)
class MailConfig:
    """Everything needed to send through Gmail."""

    client_id: str
    client_secret: str
    refresh_token: str
    sender: str
    max_per_hour: int


def _has_control(value: str) -> bool:
    return any(unicodedata.category(c) in _CONTROL_CATEGORIES for c in value)


def _is_one_address(value: str) -> bool:
    """Whether a header holding ``value`` parses as exactly one full address."""
    msg = EmailMessage()
    try:
        msg["From"] = value
        header = msg["From"]
    except Exception:  # noqa: BLE001 - the parser raises assorted errors, e.g. IndexError
        return False
    if header.defects or len(header.addresses) != 1:
        return False
    address = header.addresses[0]
    return bool(address.username and address.domain)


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
    if values["MAIL_FROM"]:
        if _has_control(values["MAIL_FROM"]):
            problems.append("MAIL_FROM contains a control character")
        elif not _is_one_address(values["MAIL_FROM"]):
            problems.append("MAIL_FROM must be exactly one address")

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
    if not _PLAIN_ADDRESS.fullmatch(to):
        return "to must be one plain address"
    # The pattern admits "=" and "?", so an encoded word such as
    # "=?utf-8?q?alice?=@x" passes it and then goes out decoded, to another
    # mailbox. Parse the header as build_raw() writes it and refuse any change.
    msg = EmailMessage()
    try:
        msg["To"] = to
        parsed = msg["To"]
    except Exception:  # noqa: BLE001 - e.g. ValueError for an encoded CR or LF
        return "to must be one plain address"
    if parsed.defects or [a.addr_spec for a in parsed.addresses] != [to]:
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
    if any(unicodedata.category(c) == "Cs" for c in text):
        return "text must not contain lone surrogates"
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


def _post(step: str, url: str, data: bytes, headers: dict[str, str]) -> tuple[int, object]:
    """POST and return the status and the reply parsed as JSON.

    The reply is ``None`` when the body is not JSON. Status 0 means no HTTP
    answer came back; that is logged here by exception class only, since an
    exception's text can carry the URL or a socket detail.
    """
    headers = {"User-Agent": providers.user_agent(), **headers}
    req = urllib.request.Request(url, data=data, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=providers._FETCH_TIMEOUT) as resp:
            status, body = resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        status = exc.code
        try:
            body = exc.read()
        except (OSError, http.client.HTTPException):
            body = b""
        finally:
            exc.close()
    except (OSError, http.client.HTTPException) as exc:
        print(f"[auth] mail: {step} request error: {type(exc).__name__}", flush=True)
        return 0, None
    try:
        return status, json.loads(body)
    except ValueError:
        return status, None


def _machine_code(value: object) -> str:
    """``value`` if it looks like one of Google's error codes, else ``""``.

    Only codes reach the log: Google's free-text fields may echo a header,
    and the To header is the player's address.
    """
    if isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", value):
        return value
    return ""


def _send_reason(reply: object) -> object:
    try:
        return reply["error"]["errors"][0]["reason"]
    except (KeyError, IndexError, TypeError):
        return None


def send_gmail(cfg: MailConfig, to: str, subject: str, text: str) -> bool:
    """Send one message through the Gmail API.

    Refreshes an access token, then posts the message. No token is cached:
    at the hourly cap a refresh per send costs nothing. Returns True when
    Google accepted the message and False when either request is refused
    or fails. An unexpected error, such as a malformed token reply or a
    message that cannot be encoded, can still raise; ``Mailer``'s worker
    catches it and counts the send as failed. Inputs must already have
    passed ``message_problem()``.
    """
    form = urllib.parse.urlencode(
        {
            "grant_type": "refresh_token",
            "refresh_token": cfg.refresh_token,
            "client_id": cfg.client_id,
            "client_secret": cfg.client_secret,
        }
    ).encode()
    status, reply = _post(
        "token",
        GMAIL_TOKEN_URL,
        form,
        {"Content-Type": "application/x-www-form-urlencoded"},
    )
    if not status:
        return False
    if not 200 <= status < 300:
        code = _machine_code(reply.get("error") if isinstance(reply, dict) else None)
        print(f"[auth] mail: token refresh failed: {status} {code}".rstrip(), flush=True)
        return False
    token = reply.get("access_token") if isinstance(reply, dict) else None
    if not isinstance(token, str) or not token:
        print(f"[auth] mail: token reply {status} had no access token", flush=True)
        return False

    body = json.dumps({"raw": build_raw(cfg.sender, to, subject, text)}).encode()
    status, reply = _post(
        "send",
        GMAIL_SEND_URL,
        body,
        {"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
    )
    if not status:
        return False
    if 200 <= status < 300:
        return True
    code = _machine_code(_send_reason(reply))
    print(f"[auth] mail: send failed: {status} {code}".rstrip(), flush=True)
    return False


class Mailer:
    """Checks a message, applies the hourly cap and sends on a worker thread.

    Results live in memory for ``RESULT_TTL`` seconds, so a caller can poll
    for the outcome. ``send`` is the one function a different transport
    would replace.
    """

    def __init__(self, cfg: MailConfig, send=send_gmail) -> None:
        self._cfg = cfg
        self._send = send
        self._lock = threading.Lock()
        self._results: dict[str, tuple[str, float]] = {}
        self._sends: list[float] = []

    def submit(self, to, subject, text, code_digits=None) -> tuple[int, dict]:
        """Accept a message for sending.

        Returns ``(400, {"error": reason})`` for a refused message,
        ``(429, {"error": "hourly limit reached"})`` over the cap, else
        ``(202, {"id": ..., "code": ...})`` with the send started on a
        daemon thread. ``code`` is ``None`` unless ``code_digits`` is given.
        """
        problem = message_problem(to, subject, text, code_digits)
        if problem:
            return 400, {"error": problem}

        now = time.time()
        with self._lock:
            self._sends = [t for t in self._sends if now - t < _HOUR]
            if len(self._sends) >= self._cfg.max_per_hour:
                return 429, {"error": "hourly limit reached"}
            self._sends.append(now)

            code = None
            if code_digits is not None:
                code = make_code(code_digits)
                text = text.replace(CODE_MARKER, code)
            mail_id = str(uuid.uuid4())
            self._results[mail_id] = ("pending", now)

        threading.Thread(
            target=self._work,
            args=(mail_id, to, subject, text),
            name="mudauth-mail",
            daemon=True,
        ).start()
        return 202, {"id": mail_id, "code": code}

    def _work(self, mail_id: str, to: str, subject: str, text: str) -> None:
        try:
            ok = bool(self._send(self._cfg, to, subject, text))
        except Exception as exc:  # noqa: BLE001 - any sender failure is a failed send
            # Class name only: an exception's text can carry the address.
            print(f"[auth] mail: send raised {type(exc).__name__}", flush=True)
            ok = False
        outcome = "sent" if ok else "failed"
        # Log before storing, so a caller that sees the result also sees the
        # line; store in ``finally`` so a failed print cannot leave it pending.
        try:
            domain = to.rsplit("@", 1)[-1].lower()
            print(f"[auth] mail: {outcome} \u2014 domain={domain}", flush=True)
        finally:
            with self._lock:
                entry = self._results.get(mail_id)
                if entry is not None:
                    self._results[mail_id] = (outcome, entry[1])

    def result(self, mail_id: str) -> str | None:
        """``"pending"``, ``"sent"`` or ``"failed"``; ``None`` if unknown or expired."""
        with self._lock:
            entry = self._results.get(mail_id)
        if entry is None or time.time() - entry[1] > RESULT_TTL:
            return None
        return entry[0]

    def sweep(self) -> None:
        """Drop results older than ``RESULT_TTL`` and send times older than an hour."""
        now = time.time()
        with self._lock:
            self._results = {
                k: v for k, v in self._results.items() if now - v[1] <= RESULT_TTL
            }
            self._sends = [t for t in self._sends if now - t < _HOUR]
