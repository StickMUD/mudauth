"""``mudauth`` command line: serve, check, apple-secret, mail-test, mail-authorize."""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import os
import secrets
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, quote, urlencode, urlsplit

from . import __version__, client, mail, roles, server
from .providers import SUPPORTED_PROVIDERS

# Module-level so a test can shorten them.
MAIL_TEST_POLL_SECONDS = 1.0
MAIL_TEST_WAIT_SECONDS = 30
MAIL_AUTHORIZE_WAIT_SECONDS = 300


def load_env_file(path: str) -> dict[str, str]:
    """Parse a KEY=VALUE file (comments, blank lines, ``export``, quotes)."""
    out: dict[str, str] = {}
    with open(path, encoding="utf-8") as fh:
        for raw in fh:
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            if line.startswith("export "):
                line = line[7:].lstrip()
            key, _, value = line.partition("=")
            value = value.strip()
            if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
                value = value[1:-1]
            out[key.strip()] = value
    return out


def _apply_env_file(args: argparse.Namespace) -> None:
    """Load ``--env-file`` into the environment, if given.

    Raises ``ValueError`` -- the same "configuration error" treatment as a
    bad AUTH_BIND or hop count -- when the file cannot be opened at all
    (missing, a directory, unreadable, a broken symlink, ...). A malformed
    *line* inside a file that did open is not this function's concern:
    load_env_file already tolerates that by skipping the line.
    """
    if not getattr(args, "env_file", None):
        return
    try:
        env = load_env_file(args.env_file)
    except OSError as exc:
        raise ValueError(f"cannot read --env-file {args.env_file}: {exc}") from None
    for k, v in env.items():
        os.environ.setdefault(k, v)


def _is_local_host(host: str) -> bool:
    """True for a loopback literal or the name that resolves to one."""
    return host == "localhost" or server._is_loopback(host)


def _bind_host_port() -> tuple[str, int]:
    """Host and port the listener binds, from AUTH_BIND.

    Raises ``ValueError`` on an unparseable port, with a message clear enough
    to print as-is -- the same "configuration error" treatment as a bad hop
    count, rather than an uncaught exception and a raw traceback.
    """
    bind = os.environ.get("AUTH_BIND", "127.0.0.1:7700")
    host, _, port_s = bind.rpartition(":")
    port_s = port_s or "7700"
    try:
        port = int(port_s)
    except ValueError:
        raise ValueError(f"AUTH_BIND port must be a number, not {port_s!r}") from None
    return host or "127.0.0.1", port


def build_server_from_env():
    return server.make_server(*_bind_host_port())


def serve(args: argparse.Namespace) -> int:
    try:
        _apply_env_file(args)
    except ValueError as exc:
        print(f"[auth] configuration error: {exc}", file=sys.stderr)
        return 2
    if args.bind:
        os.environ["AUTH_BIND"] = args.bind
    try:
        httpd = build_server_from_env()
    except ValueError as exc:
        # Refuse to come up rather than serve with a degraded origin binding.
        print(f"[auth] configuration error: {exc}", file=sys.stderr)
        return 2
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("[auth] shutting down")
        httpd.shutdown()
    return 0


def _service_url() -> str:
    """URL to probe: an explicit AUTH_SERVICE_URL wins, else the AUTH_BIND listener."""
    override = os.environ.get("AUTH_SERVICE_URL")
    if override:
        return override.rstrip("/")
    try:
        host, port = _bind_host_port()
    except ValueError:
        # check() has already reported this; fall back to the documented
        # default rather than raising a second time on the same bad value.
        return "http://127.0.0.1:7700"
    return f"http://{host}:{port}"


def check(args: argparse.Namespace) -> int:
    try:
        _apply_env_file(args)
    except ValueError as exc:
        print(f"[auth] configuration error: {exc}", file=sys.stderr)
        return 2
    problems = 0
    base = server._public_base()
    print(f"AUTH_PUBLIC_BASE: {base}")
    if base.rstrip("/").endswith("/auth"):
        print("  WARNING: ends in /auth — the service adds /auth/* itself, so URLs would become /auth/auth/*")
        problems += 1
    if not base.startswith("https://"):
        # Everything the player's browser carries over this base is live: the
        # provider redirect, the authorization code, the nonce. The default is
        # http://localhost:7700, so an install nobody configured lands here.
        if _is_local_host(urlsplit(base).hostname or ""):
            print("  WARNING: not https — a loopback base only works for local development; players need an https AUTH_PUBLIC_BASE behind your TLS proxy")
        else:
            print("  WARNING: not https — the login URL and the provider redirect would cross the network in the clear")
        problems += 1
    # `serve` refuses to start on an unparseable AUTH_BIND port, so `check`
    # has to say so too rather than crashing on the same bad value.
    try:
        host, port = _bind_host_port()
        print(f"AUTH_BIND: {host}:{port}")
        if not _is_local_host(host):
            print("  WARNING: not a loopback address — this listener has no authentication of its own and must not be reachable off-box; bind 127.0.0.1 and let your reverse proxy front it")
            problems += 1
    except ValueError as exc:
        print(f"AUTH_BIND: ERROR: {exc}; `mudauth serve` will refuse to start")
        problems += 1
    # `serve` refuses to start on a bad hop count, so `check` has to say so
    # too rather than reporting a configuration that will not come up.
    try:
        print(f"AUTH_TRUSTED_PROXY_HOPS: {server._configure_trusted_proxy_hops()}")
    except ValueError as exc:
        print(f"  ERROR: {exc}; `mudauth serve` will refuse to start")
        problems += 1
    # Unset is a deliberately supported, backward-compatible state (not a
    # problem to count), but an operator should still see it at a glance.
    token = server._configure_auth_service_token()
    if token:
        print("AUTH_SERVICE_TOKEN: configured")
    else:
        print("AUTH_SERVICE_TOKEN: not set — the loopback exemption falls back to "
              "peer + absent forwarding headers; see docs/deploy.md")
    mail_cfg, mail_problems = mail.load_config()
    if mail_cfg is None and not mail_problems:
        print("mail: not configured")
    elif mail_cfg is not None and token:
        print(f"mail: on, sending as {mail_cfg.sender}")
    else:
        print("mail: off")
        for problem in mail_problems:
            print(f"  WARNING: {problem}")
            problems += 1
        if mail_cfg is not None:
            # The service refuses to enable mail without the token: without it
            # a trusted caller is any loopback peer without forwarding headers.
            print("  WARNING: AUTH_SERVICE_TOKEN is not set; mail stays off until it is")
            problems += 1
    brand, brand_problems = server.brand()
    print(f"browser page: {brand['name']}, accent {brand['accent']}, "
          f"logo {brand['logo'] or '(none)'}, link {brand['url'] or '(none)'}")
    for problem in brand_problems:
        print(f"  WARNING: {problem}")
        problems += 1
    configs = server._load_provider_configs()
    enabled = sorted(configs)
    print(f"providers enabled: {', '.join(enabled) or '(none)'}")
    if not enabled:
        print("  WARNING: no provider is configured — nobody can sign in; set a <PROVIDER>_CLIENT_ID and _CLIENT_SECRET (or STEAM_API_KEY)")
        problems += 1
    for p in sorted(SUPPORTED_PROVIDERS):
        if p not in configs and (os.environ.get(f"{p.upper()}_CLIENT_ID") or os.environ.get(f"{p.upper()}_CLIENT_SECRET")):
            print(f"  WARNING: {p} has only one of CLIENT_ID / CLIENT_SECRET set; it is disabled")
            problems += 1
    for p in enabled:
        print(f"  {p}: callback {configs[p].callback_url}")
    roles_cfg, roles_problems = roles.load_config()
    if roles_cfg is None and not roles_problems:
        print("discord roles: not configured")
    elif roles_cfg is not None and token:
        print(f"discord roles: on, server {roles_cfg.guild_id}")
    else:
        print("discord roles: off")
        for problem in roles_problems:
            print(f"  WARNING: {problem}")
            problems += 1
        if roles_cfg is not None:
            print("  WARNING: AUTH_SERVICE_TOKEN is not set; discord roles stay off until it is")
            problems += 1
    url = _service_url()
    r = client.request("GET", "/auth/healthz", base_url=url, timeout=3)
    if r["status"] == 200:
        print(f"service at {url}: ok")
    else:
        print(f"service at {url}: unreachable ({r['body'] or r['status']}) — is `mudauth serve` running?")
        problems += 1
    return 1 if problems else 0


def apple_secret(args: argparse.Namespace) -> int:
    if not 0 < args.days <= 180:
        print("--days must be 1..180 (Apple rejects JWTs valid > 6 months)", file=sys.stderr)
        return 2
    try:
        import jwt
    except ImportError:
        print("PyJWT is required: pip install 'mudauth[apple]'", file=sys.stderr)
        return 1
    try:
        with open(args.p8) as fh:
            key = fh.read()
    except OSError as exc:
        print(f"cannot read --p8 file {args.p8}: {exc}", file=sys.stderr)
        return 1
    now = int(time.time())
    try:
        token = jwt.encode(
            {"iss": args.team_id, "iat": now, "exp": now + args.days * 86400,
             "aud": "https://appleid.apple.com", "sub": args.client_id},
            key, algorithm="ES256", headers={"kid": args.key_id},
        )
    except Exception as exc:  # noqa: BLE001 — PyJWT/cryptography raise various types
        print(f"--p8 file {args.p8} is not a usable Sign in with Apple key: {exc}", file=sys.stderr)
        return 1
    print(token.decode() if isinstance(token, bytes) else token)
    return 0


def _json_body(text: str) -> dict:
    try:
        body = json.loads(text)
    except ValueError:
        return {}
    return body if isinstance(body, dict) else {}


def _mail_service_problem(r: dict, url: str) -> str:
    """One line saying what to fix, for a reply other than the expected one."""
    status = r["status"]
    if status == 0:
        return f"the service is unreachable at {url} ({r['body']}); is `mudauth serve` running?"
    if status == 403:
        return ("the service refused this caller (403); AUTH_SERVICE_TOKEN here must match the "
                "running service's, and mail-test must run on the service's host")
    if status == 429:
        return "the service's hourly limit (MAIL_MAX_PER_HOUR) is reached; try again later"
    if status == 503:
        return "mail is not enabled on the running service; run `mudauth check` to see why"
    if status == 400:
        reason = _json_body(r["body"]).get("error")
        return f"the service refused the address: {reason or 'no reason given'}"
    return f"unexpected reply {status} from the service at {url}"


def mail_test(args: argparse.Namespace) -> int:
    try:
        _apply_env_file(args)
    except ValueError as exc:
        print(f"[auth] configuration error: {exc}", file=sys.stderr)
        return 2
    url = _service_url()
    message = {
        "to": args.address,
        "subject": "mudauth test message",
        "text": "This is a test message from mudauth's mail-test command. "
                "If it arrived, mudauth can send mail.\n",
    }
    r = client.request("POST", "/mail/send", json.dumps(message), base_url=url, timeout=10)
    # The reply may carry a code; it is never printed, though this message asks for none.
    mail_id = _json_body(r["body"]).get("id") if r["status"] == 202 else None
    if not isinstance(mail_id, str) or not mail_id:
        if r["status"] == 202:
            print(f"mail-test: the service at {url} accepted the message but returned no id",
                  file=sys.stderr)
        else:
            print(f"mail-test: {_mail_service_problem(r, url)}", file=sys.stderr)
        return 1

    deadline = time.monotonic() + MAIL_TEST_WAIT_SECONDS
    while True:
        r = client.request("GET", f"/mail/result?id={quote(mail_id)}", base_url=url, timeout=10)
        if r["status"] == 200:
            status = _json_body(r["body"]).get("status")
            if status == "sent":
                print(f"mail-test: sent; Google accepted the message for {args.address}. "
                      "Check that inbox, spam folder included.")
                return 0
            if status == "failed":
                print("mail-test: the message failed to send; the service's log has Google's "
                      "status and error code", file=sys.stderr)
                return 1
        elif r["status"] == 404:
            print("mail-test: the service no longer knows this message; was it restarted?",
                  file=sys.stderr)
            return 1
        else:
            print(f"mail-test: {_mail_service_problem(r, url)}", file=sys.stderr)
            return 1
        if time.monotonic() >= deadline:
            print(f"mail-test: still pending after {MAIL_TEST_WAIT_SECONDS} seconds; "
                  "check the service's log", file=sys.stderr)
            return 1
        time.sleep(MAIL_TEST_POLL_SECONDS)


_AUTHORIZE_PAGE = b"mudauth received Google's answer. You can close this window.\n"


class _RedirectServer(ThreadingHTTPServer):
    """Keeps the query of the first redirect to ``/``."""

    def __init__(self, *args) -> None:
        super().__init__(*args)
        self.query: dict[str, list[str]] | None = None
        self.received = threading.Event()
        self._lock = threading.Lock()

    def take(self, query: dict[str, list[str]]) -> None:
        with self._lock:
            if self.query is None:
                self.query = query
                self.received.set()


class _RedirectHandler(BaseHTTPRequestHandler):
    # A browser may open a connection it never uses; do not let it hold a thread.
    timeout = 10

    def do_GET(self) -> None:
        url = urlsplit(self.path)
        if url.path != "/":
            self._reply(404, b"Not found.\n")
            return
        self._reply(200, _AUTHORIZE_PAGE)
        self.server.take(parse_qs(url.query))

    def _reply(self, status: int, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args) -> None:
        # The default log line is the request line, which carries the code.
        pass


def mail_authorize(args: argparse.Namespace) -> int:
    try:
        _apply_env_file(args)
    except ValueError as exc:
        print(f"[auth] configuration error: {exc}", file=sys.stderr)
        return 2
    client_id = os.environ.get("MAIL_GMAIL_CLIENT_ID", "")
    client_secret = os.environ.get("MAIL_GMAIL_CLIENT_SECRET", "")
    missing = [name for name, value in (("MAIL_GMAIL_CLIENT_ID", client_id),
                                        ("MAIL_GMAIL_CLIENT_SECRET", client_secret)) if not value]
    for name in missing:
        print(f"mail-authorize: {name} is not set", file=sys.stderr)
    if missing:
        return 2
    if not 0 <= args.port <= 65535:
        print("mail-authorize: --port must be 0..65535", file=sys.stderr)
        return 2

    try:
        httpd = _RedirectServer(("127.0.0.1", args.port), _RedirectHandler)
    except OSError as exc:
        print(f"mail-authorize: cannot listen on 127.0.0.1:{args.port}: {exc.strerror or exc}",
              file=sys.stderr)
        return 1
    serving = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.1},
                               name="mudauth-authorize", daemon=True)
    serving.start()
    try:
        # Google's loopback example has no path, and the exchange must repeat
        # the redirect_uri exactly.
        redirect_uri = f"http://127.0.0.1:{httpd.server_address[1]}"
        state = secrets.token_urlsafe(32)
        # 64 bytes give 86 characters, all in PKCE's allowed set and inside 43-128.
        verifier = secrets.token_urlsafe(64)
        challenge = base64.urlsafe_b64encode(
            hashlib.sha256(verifier.encode("ascii")).digest()).rstrip(b"=").decode("ascii")
        consent = mail.GMAIL_AUTH_URL + "?" + urlencode({
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "response_type": "code",
            "scope": mail.GMAIL_SCOPE,
            "access_type": "offline",
            "prompt": "consent",
            "state": state,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        })
        print("Open this URL in a browser on this machine, signed in as the account that "
              "sends the mail, and allow access:")
        print(consent)
        print(f"On a remote host, forward the port first (ssh -L {httpd.server_address[1]}:"
              f"127.0.0.1:{httpd.server_address[1]} <host>) and open the URL locally.")
        print(f"Waiting up to {MAIL_AUTHORIZE_WAIT_SECONDS} seconds for the redirect to "
              f"{redirect_uri} ...", flush=True)
        httpd.received.wait(MAIL_AUTHORIZE_WAIT_SECONDS)
        query = httpd.query
    finally:
        httpd.shutdown()
        serving.join()
        httpd.server_close()

    if query is None:
        print(f"mail-authorize: no redirect arrived within {MAIL_AUTHORIZE_WAIT_SECONDS} seconds",
              file=sys.stderr)
        return 1

    def first(name: str) -> str:
        return query.get(name, [""])[0]

    if not hmac.compare_digest(first("state").encode(), state.encode()):
        print("mail-authorize: the redirect's state does not match; nothing was exchanged",
              file=sys.stderr)
        return 1
    if first("error"):
        print(f"mail-authorize: Google answered with an error: "
              f"{mail._machine_code(first('error')) or '(unreadable)'}", file=sys.stderr)
        return 1
    if not first("code"):
        print("mail-authorize: the redirect carried no code", file=sys.stderr)
        return 1

    form = urlencode({
        "code": first("code"),
        "client_id": client_id,
        "client_secret": client_secret,
        "redirect_uri": redirect_uri,
        "grant_type": "authorization_code",
        "code_verifier": verifier,
    }).encode()
    status, reply = mail._post("code exchange", mail.GMAIL_TOKEN_URL, form,
                               {"Content-Type": "application/x-www-form-urlencoded"})
    if not status:
        print("mail-authorize: Google's token endpoint could not be reached", file=sys.stderr)
        return 1
    if not 200 <= status < 300:
        code = mail._machine_code(reply.get("error") if isinstance(reply, dict) else None)
        print(f"mail-authorize: Google refused the code exchange: {status} {code}".rstrip(),
              file=sys.stderr)
        return 1
    refresh = reply.get("refresh_token") if isinstance(reply, dict) else None
    if not isinstance(refresh, str) or not refresh:
        print("mail-authorize: Google's reply carried no refresh token; run mail-authorize again",
              file=sys.stderr)
        return 1
    print(f"MAIL_GMAIL_REFRESH_TOKEN={refresh}")
    print("Put that line in the env file mudauth serve reads, then restart it.")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="mudauth", description="Stateless OAuth/OIDC sign-in broker for MUDs")
    ap.add_argument("--version", action="version", version=f"mudauth {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("serve", help="run the loopback listener")
    s.add_argument("--env-file", help="KEY=VALUE file to load (values already in the environment win)")
    s.add_argument("--bind", help="host:port to listen on (default AUTH_BIND or 127.0.0.1:7700)")
    s.set_defaults(func=serve)

    c = sub.add_parser("check", help="validate configuration and reach the running service")
    c.add_argument("--env-file")
    c.set_defaults(func=check)

    a = sub.add_parser("apple-secret", help="generate the Sign in with Apple client secret JWT")
    a.add_argument("--team-id", required=True)
    a.add_argument("--key-id", required=True)
    a.add_argument("--client-id", required=True, help="Services ID (the OAuth client_id)")
    a.add_argument("--p8", required=True, help="path to AuthKey_<KID>.p8")
    a.add_argument("--days", type=int, default=180)
    a.set_defaults(func=apple_secret)

    m = sub.add_parser("mail-test", help="send one test message through the running service")
    m.add_argument("address", help="where to send the test message")
    m.add_argument("--env-file")
    m.set_defaults(func=mail_test)

    g = sub.add_parser("mail-authorize",
                       help="run Google's one-time consent and print MAIL_GMAIL_REFRESH_TOKEN")
    g.add_argument("--env-file")
    g.add_argument("--port", type=int, default=0,
                   help="loopback port for Google's redirect (default: a free port)")
    g.set_defaults(func=mail_authorize)

    args = ap.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
