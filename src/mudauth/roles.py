"""Optional Discord role lookup for mudauth: configuration, request, worker.

The lookup is off unless ``DISCORD_BOT_TOKEN`` and ``DISCORD_GUILD_ID`` are
both set. This module reads the configuration, asks Discord which roles one
user has in one server, and keeps each answer for a minute. Uses only the
standard library.
"""

from __future__ import annotations

import http.client
import io
import json
import math
import os
import re
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from types import SimpleNamespace

from . import providers

# Module-level so a test can point it at a local server.
DISCORD_API = "https://discord.com/api/v10"
UNKNOWN_MEMBER = 10007

RESULT_TTL = 60
MAX_QUEUE = 200
MAX_REPLY = 256 * 1024
# Seconds for one request to Discord. The fetch timeout only limits each read,
# so a reply sent a byte at a time could hold the one worker for hours.
LOOKUP_DEADLINE = 15

# Seconds to wait after a 429. The default is for a 429 that names no usable
# time; the longest only guards against a nonsense value.
DEFAULT_RETRY_WAIT = 60.0
MIN_RETRY_WAIT = 0.25
MAX_RETRY_WAIT = 24 * 3600.0

_now = time.monotonic

_SNOWFLAKE = re.compile(r"[0-9]{15,21}")
_ROLE_ID = re.compile(r"[0-9]+")
# The bearer token charset of RFC 6750: nothing in it can break a header.
_TOKEN = re.compile(r"[A-Za-z0-9._~+/-]+=*")


@dataclass(frozen=True)
class RolesConfig:
    """Everything needed to look up a member of one Discord server."""

    bot_token: str = field(repr=False)
    guild_id: str


def load_config() -> tuple[RolesConfig | None, list[str]]:
    """Read ``DISCORD_BOT_TOKEN`` and ``DISCORD_GUILD_ID``.

    Returns the config, or ``None`` when the lookup is off or misconfigured,
    and one line per problem. Problem lines name a variable, never its value.
    An empty variable counts as unset.
    """
    token = os.environ.get("DISCORD_BOT_TOKEN", "").strip()
    guild = os.environ.get("DISCORD_GUILD_ID", "").strip()
    if not token and not guild:
        return None, []

    problems = []
    if not token:
        problems.append("DISCORD_BOT_TOKEN is not set")
    elif not _TOKEN.fullmatch(token):
        problems.append(
            "DISCORD_BOT_TOKEN has a character no bot token has; "
            'give the token alone, without "Bot" in front'
        )
    if not guild:
        problems.append("DISCORD_GUILD_ID is not set")
    elif not _SNOWFLAKE.fullmatch(guild):
        problems.append("DISCORD_GUILD_ID must be 15 to 21 digits")
    if problems:
        return None, problems
    return RolesConfig(bot_token=token, guild_id=guild), []


def valid_user(user: str) -> bool:
    """Whether ``user`` has the form of a Discord id."""
    return bool(_SNOWFLAKE.fullmatch(user))


class RateLimited(Exception):
    """Discord answered 429; ``wait`` is how many seconds to send nothing."""

    def __init__(self, wait: float) -> None:
        super().__init__(wait)
        self.wait = wait


def retry_wait(header: str | None, reply: object) -> float:
    """The wait a 429 asks for: the longer of its header and its body."""
    try:
        from_header = float(header or "nan")
    except ValueError:
        from_header = math.nan
    from_body = reply.get("retry_after") if isinstance(reply, dict) else None
    waits = [
        value
        for value in (from_header, from_body)
        if type(value) in (int, float) and 0 <= value < math.inf
    ]
    if not waits:
        return DEFAULT_RETRY_WAIT
    return min(max(*waits, MIN_RETRY_WAIT), MAX_RETRY_WAIT)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    # urllib would send the Authorization header on to wherever it is pointed.
    def redirect_request(self, *args, **kwargs):
        return None


class _DeadlineReader(io.RawIOBase):
    """Reads a socket, with a timeout that shrinks to nothing at the deadline."""

    def __init__(self, sock, deadline: float) -> None:
        self._sock = sock
        self._raw = sock.makefile("rb", buffering=0)
        self._deadline = deadline

    def readable(self) -> bool:
        return True

    def readinto(self, buffer) -> int | None:
        left = self._deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError
        self._sock.settimeout(min(left, providers._FETCH_TIMEOUT))
        return self._raw.readinto(buffer)

    def close(self) -> None:
        self._raw.close()
        super().close()


class _Deadline:
    """Puts a deadline on everything a urllib handler reads, headers included."""

    def __init__(self, deadline: float) -> None:
        super().__init__()
        self._deadline = deadline

    def do_open(self, http_class, req, **kwargs):
        def respond(sock, *args, **kw):
            # All that HTTPResponse does with its socket is call makefile().
            reader = io.BufferedReader(_DeadlineReader(sock, self._deadline))
            return http.client.HTTPResponse(
                SimpleNamespace(makefile=lambda mode: reader), *args, **kw
            )

        def connection(*args, **kw):
            conn = http_class(*args, **kw)
            conn.response_class = respond
            return conn

        return super().do_open(connection, req, **kwargs)


class _HTTPHandler(_Deadline, urllib.request.HTTPHandler):
    pass


class _HTTPSHandler(_Deadline, urllib.request.HTTPSHandler):
    pass


def _get(cfg: RolesConfig, user: str) -> tuple[int, str | None, object]:
    """Ask Discord; return the status, ``Retry-After`` and the reply as JSON.

    The reply is ``None`` when the body is not JSON. Status 0 means no HTTP
    answer came back.
    """
    req = urllib.request.Request(
        f"{DISCORD_API}/guilds/{cfg.guild_id}/members/{user}",
        headers={
            "Authorization": f"Bot {cfg.bot_token}",
            "User-Agent": providers.user_agent(),
            "Accept": "application/json",
        },
    )
    deadline = time.monotonic() + LOOKUP_DEADLINE
    opener = urllib.request.build_opener(
        _NoRedirect, _HTTPHandler(deadline), _HTTPSHandler(deadline)
    )
    try:
        try:
            resp = opener.open(req, timeout=providers._FETCH_TIMEOUT)
        except urllib.error.HTTPError as exc:
            resp = exc
        with resp:
            status, retry_after = resp.status, resp.headers.get("Retry-After")
            try:
                body = resp.read(MAX_REPLY + 1)
            except (OSError, http.client.HTTPException):
                # A 429 whose body is cut off must still be waited out.
                body = b""
    except (OSError, http.client.HTTPException) as exc:
        # Class name only: an exception's text can carry the URL.
        print(f"[auth] discord roles: request error: {type(exc).__name__}", flush=True)
        return 0, None, None
    if len(body) > MAX_REPLY:
        return status, retry_after, None
    try:
        return status, retry_after, json.loads(body)
    except (ValueError, RecursionError):
        return status, retry_after, None


def fetch_member(cfg: RolesConfig, user: str) -> dict:
    """Look one user up and return the answer for the game.

    "Not a member" needs Discord's own code for it: a 404 can also mean an
    unknown server or a wrong address. Everything unclear is "failed".
    Raises ``RateLimited`` on a 429.
    """
    status, retry_after, reply = _get(cfg, user)
    if status == 429:
        raise RateLimited(retry_wait(retry_after, reply))
    code = reply.get("code") if isinstance(reply, dict) else None
    if status == 404 and code == UNKNOWN_MEMBER:
        return {"status": "done", "member": False, "roles": []}
    if status == 200 and isinstance(reply, dict):
        role_ids = reply.get("roles")
        if isinstance(role_ids, list) and all(
            isinstance(r, str) and _ROLE_ID.fullmatch(r) for r in role_ids
        ):
            return {"status": "done", "member": True, "roles": role_ids}
    if status:
        # Only a number from the reply is logged: its text could echo anything.
        shown = f" {code}" if isinstance(code, int) else ""
        print(f"[auth] discord roles: lookup failed: {status}{shown}", flush=True)
    return {"status": "failed"}


class RoleLookup:
    """Answers at once from memory and looks users up on one worker thread.

    ``fetch`` is the one function that talks to Discord. The lock is never
    held while it runs.
    """

    def __init__(self, cfg: RolesConfig, fetch=fetch_member) -> None:
        self._cfg = cfg
        self._fetch = fetch
        self._lock = threading.Lock()
        # In order of arrival; the first is the one being looked up.
        self._queue: dict[str, None] = {}
        self._results: dict[str, tuple[dict, float]] = {}
        self._worker: threading.Thread | None = None

    def ask(self, user: str) -> dict:
        """What is known about ``user`` now; starts a lookup if nothing is."""
        with self._lock:
            waiting = user in self._queue
            if not waiting:
                entry = self._results.get(user)
                if entry is not None and _now() - entry[1] <= RESULT_TTL:
                    if entry[0]["status"] == "failed":
                        del self._results[user]
                    return entry[0]
                if len(self._queue) < MAX_QUEUE:
                    self._results.pop(user, None)
                    self._queue[user] = None
                    waiting = True
            # is_alive() covers a worker that an unexpected error ended.
            if self._worker is None or not self._worker.is_alive():
                self._worker = threading.Thread(
                    target=self._work, name="mudauth-roles", daemon=True
                )
                self._worker.start()
        return {"status": "pending" if waiting else "failed"}

    def _work(self) -> None:
        while True:
            with self._lock:
                user = next(iter(self._queue), None)
                if user is None:
                    self._worker = None
                    return
            self._settle(user)

    def _settle(self, user: str) -> None:
        answer = {"status": "failed"}
        try:
            answer = self._look_up(user)
        except Exception as exc:  # noqa: BLE001 - any failure is a failed lookup
            print(f"[auth] discord roles: lookup raised {type(exc).__name__}", flush=True)
        finally:
            with self._lock:
                self._queue.pop(user, None)
                self._results[user] = (answer, _now())

    def _look_up(self, user: str) -> dict:
        while True:
            try:
                return self._fetch(self._cfg, user)
            except RateLimited as exc:
                wait = exc.wait
            print(f"[auth] discord roles: rate limited; waiting {wait:g} s", flush=True)
            # On the only worker, so nothing else is sent meanwhile.
            time.sleep(wait)

    def sweep(self) -> None:
        """Drop answers older than ``RESULT_TTL``."""
        now = _now()
        with self._lock:
            self._results = {
                k: v for k, v in self._results.items() if now - v[1] <= RESULT_TTL
            }
