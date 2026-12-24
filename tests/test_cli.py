import argparse
import contextlib
import io
import os
import tempfile
import unittest
import unittest.mock

from mudauth import cli


def _running_as_root():
    return hasattr(os, "geteuid") and os.geteuid() == 0


class EnvFileTest(unittest.TestCase):
    def _load(self, text):
        with tempfile.NamedTemporaryFile("w", suffix=".env", delete=False) as fh:
            fh.write(text)
        try:
            return cli.load_env_file(fh.name)
        finally:
            os.unlink(fh.name)

    def test_parses_key_value_comments_and_blank_lines(self):
        env = self._load("# c\n\nAUTH_BIND=127.0.0.1:7700\nGITHUB_CLIENT_ID=abc\n")
        self.assertEqual(env, {"AUTH_BIND": "127.0.0.1:7700", "GITHUB_CLIENT_ID": "abc"})

    def test_strips_export_and_quotes(self):
        env = self._load('export A="x y"\nB=\'z\'\n')
        self.assertEqual(env, {"A": "x y", "B": "z"})

    def test_keeps_trailing_hash_inside_value(self):
        self.assertEqual(self._load("A=ab#c\n")["A"], "ab#c")


class UnusableEnvFileTest(unittest.TestCase):
    """A missing/unreadable --env-file must fail like any other bad config:

    ``[auth] configuration error: ...`` on stderr and exit 2 -- not a raw
    traceback -- for both `serve` and `check`.
    """

    def _run(self, cmd, path):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            rc = cli.main([cmd, "--env-file", path])
        return rc, err.getvalue()

    def test_serve_reports_missing_env_file(self):
        rc, err = self._run("serve", "/nonexistent/mudauth.env")
        self.assertEqual(rc, 2)
        self.assertIn("[auth] configuration error:", err)
        self.assertIn("/nonexistent/mudauth.env", err)

    def test_check_reports_missing_env_file(self):
        rc, err = self._run("check", "/nonexistent/mudauth.env")
        self.assertEqual(rc, 2)
        self.assertIn("[auth] configuration error:", err)
        self.assertIn("/nonexistent/mudauth.env", err)

    def test_serve_reports_env_file_that_is_a_directory(self):
        with tempfile.TemporaryDirectory() as d:
            rc, err = self._run("serve", d)
        self.assertEqual(rc, 2)
        self.assertIn("[auth] configuration error:", err)
        self.assertIn(d, err)

    def test_check_reports_env_file_that_is_a_directory(self):
        with tempfile.TemporaryDirectory() as d:
            rc, err = self._run("check", d)
        self.assertEqual(rc, 2)
        self.assertIn("[auth] configuration error:", err)
        self.assertIn(d, err)

    @unittest.skipIf(_running_as_root(), "permission bits are not enforced for root")
    def test_serve_reports_unreadable_env_file(self):
        with tempfile.NamedTemporaryFile("w", suffix=".env", delete=False) as fh:
            fh.write("A=b\n")
            path = fh.name
        try:
            os.chmod(path, 0o000)
            rc, err = self._run("serve", path)
            self.assertEqual(rc, 2)
            self.assertIn("[auth] configuration error:", err)
            self.assertIn(path, err)
        finally:
            os.chmod(path, 0o644)
            os.unlink(path)

    @unittest.skipIf(_running_as_root(), "permission bits are not enforced for root")
    def test_check_reports_unreadable_env_file(self):
        with tempfile.NamedTemporaryFile("w", suffix=".env", delete=False) as fh:
            fh.write("A=b\n")
            path = fh.name
        try:
            os.chmod(path, 0o000)
            rc, err = self._run("check", path)
            self.assertEqual(rc, 2)
            self.assertIn("[auth] configuration error:", err)
            self.assertIn(path, err)
        finally:
            os.chmod(path, 0o644)
            os.unlink(path)

    def test_apply_env_file_loads_a_readable_file(self):
        with tempfile.NamedTemporaryFile("w", suffix=".env", delete=False) as fh:
            fh.write("MUDAUTH_TEST_VAR=hello\n")
            path = fh.name
        try:
            with unittest.mock.patch.dict(os.environ, {}, clear=False):
                os.environ.pop("MUDAUTH_TEST_VAR", None)
                cli._apply_env_file(argparse.Namespace(env_file=path))
                self.assertEqual(os.environ.get("MUDAUTH_TEST_VAR"), "hello")
        finally:
            os.unlink(path)

    def test_check_still_works_with_a_readable_env_file(self):
        with tempfile.NamedTemporaryFile("w", suffix=".env", delete=False) as fh:
            fh.write("AUTH_PUBLIC_BASE=https://mud.example\nDISCORD_CLIENT_ID=i\nDISCORD_CLIENT_SECRET=s\n")
            path = fh.name
        out = io.StringIO()
        try:
            with unittest.mock.patch.dict(os.environ, {}, clear=True), contextlib.redirect_stdout(out), \
                 unittest.mock.patch("mudauth.client.request", return_value={"status": 200, "body": "{}"}):
                rc = cli.main(["check", "--env-file", path])
            self.assertEqual(rc, 0)
            self.assertIn("https://mud.example", out.getvalue())
        finally:
            os.unlink(path)

    def test_serve_still_works_with_a_readable_env_file(self):
        with tempfile.NamedTemporaryFile("w", suffix=".env", delete=False) as fh:
            fh.write("AUTH_BIND=127.0.0.1:0\n")
            path = fh.name
        try:
            with unittest.mock.patch.dict(os.environ, {}, clear=True):
                args = argparse.Namespace(env_file=path, bind=None)
                cli._apply_env_file(args)
                httpd = cli.build_server_from_env()
            try:
                self.assertEqual(httpd.server_address[0], "127.0.0.1")
            finally:
                httpd.server_close()
                companion = getattr(httpd, "ipv6_companion", None)
                if companion is not None:
                    companion.server_close()
        finally:
            os.unlink(path)


class CheckTest(unittest.TestCase):
    def test_warns_when_public_base_ends_in_auth(self):
        env = {"AUTH_PUBLIC_BASE": "https://mud.example/auth", "GITHUB_CLIENT_ID": "i", "GITHUB_CLIENT_SECRET": "s"}
        out = io.StringIO()
        with unittest.mock.patch.dict(os.environ, env, clear=True), contextlib.redirect_stdout(out), \
             unittest.mock.patch("mudauth.client.request", return_value={"status": 200, "body": "{}"}):
            rc = cli.main(["check"])
        self.assertEqual(rc, 1)
        self.assertIn("ends in /auth", out.getvalue())
        self.assertIn("github", out.getvalue())

    def test_reports_unreachable_service(self):
        out = io.StringIO()
        with unittest.mock.patch.dict(os.environ, {"AUTH_PUBLIC_BASE": "https://mud.example"}, clear=True), \
             contextlib.redirect_stdout(out), \
             unittest.mock.patch("mudauth.client.request", return_value={"status": 0, "body": "refused"}):
            rc = cli.main(["check"])
        self.assertEqual(rc, 1)
        self.assertIn("unreachable", out.getvalue())

    def test_ok_when_everything_is_fine(self):
        env = {"AUTH_PUBLIC_BASE": "https://mud.example", "DISCORD_CLIENT_ID": "i", "DISCORD_CLIENT_SECRET": "s"}
        out = io.StringIO()
        with unittest.mock.patch.dict(os.environ, env, clear=True), contextlib.redirect_stdout(out), \
             unittest.mock.patch("mudauth.client.request", return_value={"status": 200, "body": "{}"}):
            self.assertEqual(cli.main(["check"]), 0)

    def _check(self, env):
        out = io.StringIO()
        with unittest.mock.patch.dict(os.environ, env, clear=True), contextlib.redirect_stdout(out), \
             unittest.mock.patch("mudauth.client.request", return_value={"status": 200, "body": "{}"}):
            rc = cli.main(["check"])
        return rc, out.getvalue()

    def test_warns_when_public_base_is_not_https(self):
        env = {"AUTH_PUBLIC_BASE": "http://mud.example", "GITHUB_CLIENT_ID": "i", "GITHUB_CLIENT_SECRET": "s"}
        rc, out = self._check(env)
        self.assertEqual(rc, 1)
        self.assertIn("not https", out)

    def test_warns_about_the_unconfigured_http_localhost_default(self):
        # No AUTH_PUBLIC_BASE at all: the default is http://localhost:7700, so
        # an install nobody configured must not report itself healthy.
        env = {"GITHUB_CLIENT_ID": "i", "GITHUB_CLIENT_SECRET": "s"}
        rc, out = self._check(env)
        self.assertEqual(rc, 1)
        self.assertIn("not https", out)
        self.assertIn("local development", out)

    def test_warns_when_bind_is_not_loopback(self):
        env = {"AUTH_PUBLIC_BASE": "https://mud.example", "AUTH_BIND": "0.0.0.0:7700",
               "GITHUB_CLIENT_ID": "i", "GITHUB_CLIENT_SECRET": "s"}
        rc, out = self._check(env)
        self.assertEqual(rc, 1)
        self.assertIn("not a loopback address", out)

    def test_loopback_binds_do_not_warn(self):
        for bind in ("127.0.0.1:7700", "localhost:7700", "::1:7700", "127.0.0.2:7700"):
            env = {"AUTH_PUBLIC_BASE": "https://mud.example", "AUTH_BIND": bind,
                   "GITHUB_CLIENT_ID": "i", "GITHUB_CLIENT_SECRET": "s"}
            rc, out = self._check(env)
            self.assertEqual(rc, 0, (bind, out))

    def test_warns_when_no_provider_is_configured(self):
        rc, out = self._check({"AUTH_PUBLIC_BASE": "https://mud.example"})
        self.assertEqual(rc, 1)
        self.assertIn("no provider is configured", out)

    def test_reports_auth_service_token_unset(self):
        # Unset is legitimate and backward-compatible, so it must not itself
        # add to `problems` -- only surface it for visibility.
        env = {"AUTH_PUBLIC_BASE": "https://mud.example", "DISCORD_CLIENT_ID": "i",
               "DISCORD_CLIENT_SECRET": "s"}
        rc, out = self._check(env)
        self.assertEqual(rc, 0)
        self.assertIn("AUTH_SERVICE_TOKEN: not set", out)

    def test_reports_the_browser_page_branding(self):
        env = {"AUTH_PUBLIC_BASE": "https://mud.example", "DISCORD_CLIENT_ID": "i",
               "DISCORD_CLIENT_SECRET": "s", "AUTH_BRAND_NAME": "Realm of Bob",
               "AUTH_BRAND_LOGO_URL": "https://bob.example/logo.png"}
        rc, out = self._check(env)
        self.assertEqual(rc, 0, out)
        self.assertIn("browser page: Realm of Bob", out)
        self.assertIn("logo https://bob.example/logo.png", out)

    def test_warns_about_unusable_branding(self):
        env = {"AUTH_PUBLIC_BASE": "https://mud.example", "DISCORD_CLIENT_ID": "i",
               "DISCORD_CLIENT_SECRET": "s", "AUTH_BRAND_ACCENT": "orange",
               "AUTH_BRAND_LOGO_URL": "http://bob.example/logo.png"}
        rc, out = self._check(env)
        self.assertEqual(rc, 1)
        self.assertIn("AUTH_BRAND_ACCENT must be", out)
        self.assertIn("AUTH_BRAND_LOGO_URL must be a https:// URL", out)

    def test_reports_auth_service_token_configured_without_leaking_it(self):
        env = {"AUTH_PUBLIC_BASE": "https://mud.example", "DISCORD_CLIENT_ID": "i",
               "DISCORD_CLIENT_SECRET": "s", "AUTH_SERVICE_TOKEN": "s3cr3t-value"}
        rc, out = self._check(env)
        self.assertEqual(rc, 0)
        self.assertIn("AUTH_SERVICE_TOKEN: configured", out)
        self.assertNotIn("s3cr3t-value", out)


class ServeTest(unittest.TestCase):
    def test_serve_smoke(self):
        import threading
        import urllib.request
        with unittest.mock.patch.dict(os.environ, {"AUTH_BIND": "127.0.0.1:0"}):
            httpd = cli.build_server_from_env()
        port = httpd.server_address[1]
        t = threading.Thread(target=httpd.serve_forever, daemon=True)
        t.start()
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/auth/healthz", timeout=5) as r:
                self.assertEqual(r.status, 200)
        finally:
            httpd.shutdown()
            httpd.server_close()
            # A 127.0.0.1 bind also starts an IPv6 [::1] companion server
            # (server.make_server stashes it as httpd.ipv6_companion);
            # leaving that running leaks its socket and daemon thread.
            companion = getattr(httpd, "ipv6_companion", None)
            if companion is not None:
                companion.shutdown()
                companion.server_close()


class VersionTest(unittest.TestCase):
    def test_version_flag(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), self.assertRaises(SystemExit):
            cli.main(["--version"])
        from mudauth import __version__
        self.assertIn(__version__, out.getvalue())


_CHECK_BASE = {"AUTH_PUBLIC_BASE": "https://mud.example", "DISCORD_CLIENT_ID": "i",
               "DISCORD_CLIENT_SECRET": "s"}
_MAIL_ENV = {"MAIL_GMAIL_CLIENT_ID": "mail-client-id", "MAIL_GMAIL_CLIENT_SECRET": "mail-secret-x9",
             "MAIL_GMAIL_REFRESH_TOKEN": "mail-refresh-y7", "MAIL_FROM": "Example MUD <noreply@mud.example>"}


class CheckMailTest(unittest.TestCase):
    def _check(self, env):
        out = io.StringIO()
        with unittest.mock.patch.dict(os.environ, {**_CHECK_BASE, **env}, clear=True), \
             contextlib.redirect_stdout(out), \
             unittest.mock.patch("mudauth.client.request", return_value={"status": 200, "body": "{}"}):
            rc = cli.main(["check"])
        return rc, out.getvalue()

    def test_no_mail_variables_is_not_a_problem(self):
        rc, out = self._check({})
        self.assertEqual(rc, 0, out)
        self.assertIn("mail: not configured", out)
        self.assertNotIn("WARNING", out)

    def test_full_config_and_token_reports_mail_on(self):
        rc, out = self._check({**_MAIL_ENV, "AUTH_SERVICE_TOKEN": "svc-token"})
        self.assertEqual(rc, 0, out)
        self.assertIn("mail: on, sending as Example MUD <noreply@mud.example>", out)
        self.assertNotIn("WARNING", out)

    def test_the_mail_line_sits_between_the_token_and_the_brand(self):
        _, out = self._check({**_MAIL_ENV, "AUTH_SERVICE_TOKEN": "svc-token"})
        lines = out.splitlines()
        token = next(i for i, line in enumerate(lines) if line.startswith("AUTH_SERVICE_TOKEN:"))
        self.assertTrue(lines[token + 1].startswith("mail: on"), out)
        self.assertTrue(lines[token + 2].startswith("browser page:"), out)

    def test_full_config_without_token_warns_and_counts(self):
        rc, out = self._check(_MAIL_ENV)
        self.assertEqual(rc, 1, out)
        self.assertIn("mail: off", out)
        self.assertIn("  WARNING: AUTH_SERVICE_TOKEN is not set; mail stays off until it is", out)

    def test_a_partial_config_warns_and_counts(self):
        rc, out = self._check({"MAIL_FROM": "noreply@mud.example", "MAIL_MAX_PER_HOUR": "0",
                               "AUTH_SERVICE_TOKEN": "svc-token"})
        self.assertEqual(rc, 1, out)
        self.assertIn("mail: off", out)
        self.assertIn("  WARNING: MAIL_GMAIL_CLIENT_ID is not set", out)
        self.assertIn("  WARNING: MAIL_GMAIL_CLIENT_SECRET is not set", out)
        self.assertIn("  WARNING: MAIL_GMAIL_REFRESH_TOKEN is not set", out)
        self.assertIn("  WARNING: MAIL_MAX_PER_HOUR must be", out)
        self.assertNotIn("mail stays off until it is", out)

    def test_check_prints_no_secret(self):
        for env in (_MAIL_ENV, {**_MAIL_ENV, "AUTH_SERVICE_TOKEN": "svc-token"}):
            _, out = self._check(env)
            self.assertNotIn("mail-secret-x9", out)
            self.assertNotIn("mail-refresh-y7", out)
            self.assertNotIn("svc-token", out)


_ROLES_ENV = {"DISCORD_BOT_TOKEN": "fake-bot.token.value", "DISCORD_GUILD_ID": "111111111111111111"}


class CheckRolesTest(unittest.TestCase):
    def _check(self, env):
        out = io.StringIO()
        with (
            unittest.mock.patch.dict(os.environ, {**_CHECK_BASE, **env}, clear=True),
            unittest.mock.patch("mudauth.client.request",
                                return_value={"status": 200, "body": "{}"}),
            unittest.mock.patch("urllib.request.OpenerDirector.open") as network,
            contextlib.redirect_stdout(out), contextlib.redirect_stderr(out),
        ):
            rc = cli.main(["check"])
        network.assert_not_called()
        self.assertNotIn("fake-bot.token.value", out.getvalue())
        return rc, out.getvalue()

    def test_no_role_settings_is_not_a_problem(self):
        rc, out = self._check({})
        self.assertEqual(rc, 0, out)
        self.assertIn("discord roles: not configured", out)

    def test_full_config_and_token_reports_roles_on(self):
        rc, out = self._check({**_ROLES_ENV, "AUTH_SERVICE_TOKEN": "svc-token"})
        self.assertEqual(rc, 0, out)
        self.assertIn("discord roles: on, server 111111111111111111\n", out)

    def test_without_the_service_token_roles_are_off_and_a_problem(self):
        rc, out = self._check(_ROLES_ENV)
        self.assertEqual(rc, 1)
        self.assertIn("discord roles: off\n", out)
        self.assertIn(
            "  WARNING: AUTH_SERVICE_TOKEN is not set; discord roles stay off until it is", out
        )

    def test_a_partial_config_names_what_is_missing(self):
        for name in _ROLES_ENV:
            env = {k: v for k, v in _ROLES_ENV.items() if k != name}
            rc, out = self._check({**env, "AUTH_SERVICE_TOKEN": "svc-token"})
            self.assertEqual(rc, 1)
            self.assertIn("discord roles: off\n", out)
            self.assertIn(f"  WARNING: {name} is not set", out)

    def test_a_malformed_config_is_named_without_the_token(self):
        rc, out = self._check({"DISCORD_BOT_TOKEN": "Bot fake-bot.token.value",
                               "DISCORD_GUILD_ID": "my-server"})
        self.assertEqual(rc, 1)
        self.assertIn("  WARNING: DISCORD_BOT_TOKEN ", out)
        self.assertIn("  WARNING: DISCORD_GUILD_ID must be 15 to 21 digits", out)
        self.assertNotIn("stay off until it is", out)


_MAIL_ID = "0b8f6c1e-6a52-4f1b-9d1e-3f1c2a7b9e40"


class _FakeMailService:
    """A stand-in for ``mudauth serve`` answering /mail/send and /mail/result."""

    def __init__(self, send=(202, {"id": _MAIL_ID, "code": None}), results=((200, {"status": "sent"}),)):
        import http.server
        import json
        import threading

        fake = self
        self.sends = []
        self.result_queries = []
        self.headers = []
        self._results = list(results)

        class Handler(http.server.BaseHTTPRequestHandler):
            def _answer(self, status, payload):
                body = json.dumps(payload).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                fake.sends.append((self.path, json.loads(self.rfile.read(length))))
                fake.headers.append(dict(self.headers))
                self._answer(*send)

            def do_GET(self):
                fake.result_queries.append(self.path)
                answer = fake._results.pop(0) if len(fake._results) > 1 else fake._results[0]
                self._answer(*answer)

            def log_message(self, format, *args):
                pass

        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        self.thread = threading.Thread(target=self.httpd.serve_forever, kwargs={"poll_interval": 0.05})
        self.thread.start()

    def close(self):
        self.httpd.shutdown()
        self.thread.join()
        self.httpd.server_close()


def _closed_port_url():
    import socket
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    return f"http://127.0.0.1:{port}"


class MailTestCommandTest(unittest.TestCase):
    def setUp(self):
        patches = [unittest.mock.patch.object(cli, "MAIL_TEST_POLL_SECONDS", 0.01),
                   unittest.mock.patch.object(cli, "MAIL_TEST_WAIT_SECONDS", 0.3)]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)

    def _run(self, url, env=None, argv=("mail-test", "player@mud.example")):
        out = io.StringIO()
        environ = {"AUTH_SERVICE_URL": url, "AUTH_SERVICE_TOKEN": "svc-token", **(env or {})}
        with unittest.mock.patch.dict(os.environ, environ, clear=True), \
             contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            rc = cli.main(list(argv))
        return rc, out.getvalue()

    def _serve(self, **kwargs):
        fake = _FakeMailService(**kwargs)
        self.addCleanup(fake.close)
        return fake

    def test_a_sent_message_exits_0(self):
        fake = self._serve(results=((200, {"status": "pending"}), (200, {"status": "sent"})))
        rc, out = self._run(fake.url)
        self.assertEqual(rc, 0, out)
        self.assertIn("sent", out)
        self.assertIn("player@mud.example", out)
        path, body = fake.sends[0]
        self.assertEqual(path, "/mail/send")
        self.assertEqual(body["to"], "player@mud.example")
        self.assertEqual(body["subject"], "mudauth test message")
        self.assertIn("mail-test", body["text"])
        self.assertNotIn("code_digits", body)
        self.assertEqual(fake.headers[0].get("X-Auth-Service-Token"), "svc-token")
        self.assertEqual(fake.result_queries, [f"/mail/result?id={_MAIL_ID}"] * 2)

    def test_it_reads_the_env_file(self):
        fake = self._serve()
        with tempfile.NamedTemporaryFile("w", suffix=".env", delete=False) as fh:
            fh.write(f"AUTH_SERVICE_URL={fake.url}\n")
            path = fh.name
        self.addCleanup(os.unlink, path)
        rc, out = self._run(_closed_port_url(), argv=("mail-test", "player@mud.example", "--env-file", path))
        # The environment's AUTH_SERVICE_URL wins over the file, as for check.
        self.assertEqual(rc, 1, out)
        out_env = io.StringIO()
        with unittest.mock.patch.dict(os.environ, {"AUTH_SERVICE_TOKEN": "svc-token"}, clear=True), \
             contextlib.redirect_stdout(out_env), contextlib.redirect_stderr(out_env):
            rc = cli.main(["mail-test", "player@mud.example", "--env-file", path])
        self.assertEqual(rc, 0, out_env.getvalue())

    def test_a_missing_env_file_exits_2(self):
        rc, out = self._run(_closed_port_url(),
                            argv=("mail-test", "player@mud.example", "--env-file", "/nonexistent/m.env"))
        self.assertEqual(rc, 2)
        self.assertIn("[auth] configuration error:", out)

    def test_a_failed_message_exits_1(self):
        fake = self._serve(results=((200, {"status": "failed"}),))
        rc, out = self._run(fake.url)
        self.assertEqual(rc, 1, out)
        self.assertIn("failed", out)
        self.assertIn("log", out)

    def test_a_message_still_pending_times_out(self):
        fake = self._serve(results=((200, {"status": "pending"}),))
        rc, out = self._run(fake.url)
        self.assertEqual(rc, 1, out)
        self.assertIn("still pending", out)
        self.assertGreater(len(fake.result_queries), 1)

    def test_mail_not_enabled_exits_1_and_says_so(self):
        fake = self._serve(send=(503, {"error": "mail is not enabled"}))
        rc, out = self._run(fake.url)
        self.assertEqual(rc, 1, out)
        self.assertIn("mail is not enabled", out)
        self.assertIn("mudauth check", out)
        self.assertEqual(fake.result_queries, [])

    def test_a_refused_caller_exits_1_and_names_the_token(self):
        fake = self._serve(send=(403, {"error": "forbidden"}))
        rc, out = self._run(fake.url)
        self.assertEqual(rc, 1, out)
        self.assertIn("AUTH_SERVICE_TOKEN", out)
        self.assertIn("host", out)
        self.assertNotIn("svc-token", out)

    def test_the_hourly_limit_exits_1_and_says_so(self):
        fake = self._serve(send=(429, {"error": "hourly limit reached"}))
        rc, out = self._run(fake.url)
        self.assertEqual(rc, 1, out)
        self.assertIn("hourly limit", out)

    def test_a_refused_address_exits_1_with_the_reason(self):
        fake = self._serve(send=(400, {"error": "to must be one address"}))
        rc, out = self._run(fake.url, argv=("mail-test", "not-an-address"))
        self.assertEqual(rc, 1, out)
        self.assertIn("to must be one address", out)

    def test_an_unreachable_service_exits_1(self):
        url = _closed_port_url()
        rc, out = self._run(url)
        self.assertEqual(rc, 1, out)
        self.assertIn(f"unreachable at {url}", out)

    def test_it_never_prints_the_code(self):
        fake = self._serve(send=(202, {"id": _MAIL_ID, "code": "40417719"}))
        rc, out = self._run(fake.url)
        self.assertEqual(rc, 0, out)
        self.assertNotIn("40417719", out)


class _Watched(io.StringIO):
    """stdout a helper thread can wait on."""

    def __init__(self):
        import threading
        super().__init__()
        self._cond = threading.Condition()

    def write(self, s):
        with self._cond:
            n = super().write(s)
            self._cond.notify_all()
        return n

    def wait_for(self, pattern, timeout=5):
        import re
        with self._cond:
            found = self._cond.wait_for(lambda: re.search(pattern, self.getvalue()), timeout)
        return found


class _FakeGoogleToken:
    """A token endpoint that records each code exchange."""

    def __init__(self, reply=(200, {"access_token": "fake-access", "refresh_token": "fake-refresh",
                                    "expires_in": 3599, "token_type": "Bearer"})):
        import http.server
        import json
        import threading
        import urllib.parse

        fake = self
        self.forms = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                fake.forms.append(dict(urllib.parse.parse_qsl(self.rfile.read(length).decode())))
                body = json.dumps(reply[1]).encode()
                self.send_response(reply[0])
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format, *args):
                pass

        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}/token"
        self.thread = threading.Thread(target=self.httpd.serve_forever, kwargs={"poll_interval": 0.05})
        self.thread.start()

    def close(self):
        self.httpd.shutdown()
        self.thread.join()
        self.httpd.server_close()


class MailAuthorizeTest(unittest.TestCase):
    AUTH_URL = "https://accounts.example/o/oauth2/v2/auth"

    def setUp(self):
        from mudauth import mail
        self.google = _FakeGoogleToken()
        self.addCleanup(self.google.close)
        patches = [unittest.mock.patch.object(mail, "GMAIL_AUTH_URL", self.AUTH_URL),
                   unittest.mock.patch.object(mail, "GMAIL_TOKEN_URL", self.google.url),
                   unittest.mock.patch.object(cli, "MAIL_AUTHORIZE_WAIT_SECONDS", 5)]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)

    def _use_google(self, reply):
        self.google.close()
        self.google = _FakeGoogleToken(reply)
        self.addCleanup(self.google.close)
        p = unittest.mock.patch("mudauth.mail.GMAIL_TOKEN_URL", self.google.url)
        p.start()
        self.addCleanup(p.stop)

    def _run(self, browser=None, env=None, argv=("mail-authorize",)):
        """Run the command; ``browser(params, out)`` acts on the printed consent URL.

        Returns rc, the combined output, the consent URL's parameters and what
        the browser function returned.
        """
        import threading
        import urllib.parse

        out = _Watched()
        seen = {}

        def act():
            if not out.wait_for(r"https://accounts\.example/\S+"):
                seen["error"] = "no consent URL printed"
                return
            import re
            url = re.search(r"https://accounts\.example/\S+", out.getvalue()).group(0)
            params = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(url).query))
            seen["params"] = params
            if browser is not None:
                seen["browser"] = browser(params)

        environ = {"MAIL_GMAIL_CLIENT_ID": "mail-client-id", "MAIL_GMAIL_CLIENT_SECRET": "mail-secret-x9",
                   **(env or {})}
        helper = threading.Thread(target=act)
        with unittest.mock.patch.dict(os.environ, environ, clear=True), \
             contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            helper.start()
            try:
                rc = cli.main(list(argv))
            finally:
                helper.join()
        self.assertNotIn("error", seen)
        return rc, out.getvalue(), seen.get("params", {}), seen.get("browser")

    @staticmethod
    def _get(url):
        import urllib.error
        import urllib.request
        try:
            with urllib.request.urlopen(url, timeout=5) as resp:
                return resp.status, resp.read().decode()
        except urllib.error.HTTPError as exc:
            with exc:
                return exc.code, exc.read().decode()

    def _redirect(self, query):
        def browser(params):
            return self._get(params["redirect_uri"] + "/?" + query(params))
        return browser

    def _good(self, params):
        import urllib.parse
        return urllib.parse.urlencode({"code": "code-4b1d", "state": params["state"],
                                       "scope": "https://www.googleapis.com/auth/gmail.send"})

    def _assert_listener_closed(self, redirect_uri):
        import socket
        port = int(redirect_uri.rsplit(":", 1)[1])
        with self.assertRaises(OSError):
            socket.create_connection(("127.0.0.1", port), timeout=1).close()

    def test_it_prints_the_refresh_token(self):
        rc, out, params, page = self._run(self._redirect(self._good))
        self.assertEqual(rc, 0, out)
        self.assertIn("\nMAIL_GMAIL_REFRESH_TOKEN=fake-refresh\n", "\n" + out)
        self.assertIn("env file", out)
        self.assertEqual(page[0], 200)
        self.assertIn("close", page[1])
        self._assert_listener_closed(params["redirect_uri"])

    def test_it_prints_no_other_secret(self):
        rc, out, _, _ = self._run(self._redirect(self._good))
        self.assertEqual(rc, 0, out)
        for secret in ("mail-secret-x9", "code-4b1d", "fake-access"):
            self.assertNotIn(secret, out)

    def test_the_consent_url_asks_for_offline_send_access(self):
        rc, out, params, _ = self._run(self._redirect(self._good))
        self.assertEqual(rc, 0, out)
        self.assertEqual(params["scope"], "https://www.googleapis.com/auth/gmail.send")
        self.assertEqual(params["access_type"], "offline")
        self.assertEqual(params["prompt"], "consent")
        self.assertEqual(params["response_type"], "code")
        self.assertEqual(params["client_id"], "mail-client-id")
        self.assertRegex(params["redirect_uri"], r"^http://127\.0\.0\.1:[1-9][0-9]*$")
        self.assertGreaterEqual(len(params["state"]), 16)
        self.assertIn("browser", out)

    def test_the_consent_url_carries_a_pkce_challenge(self):
        rc, out, params, _ = self._run(self._redirect(self._good))
        self.assertEqual(rc, 0, out)
        self.assertEqual(params["code_challenge_method"], "S256")
        self.assertRegex(params["code_challenge"], r"^[A-Za-z0-9_-]{43}$")

    def test_the_exchange_proves_the_challenge_and_reuses_the_redirect_uri(self):
        import base64
        import hashlib
        rc, out, params, _ = self._run(self._redirect(self._good))
        self.assertEqual(rc, 0, out)
        self.assertEqual(len(self.google.forms), 1)
        form = self.google.forms[0]
        self.assertEqual(form["grant_type"], "authorization_code")
        self.assertEqual(form["code"], "code-4b1d")
        self.assertEqual(form["client_id"], "mail-client-id")
        self.assertEqual(form["client_secret"], "mail-secret-x9")
        self.assertEqual(form["redirect_uri"], params["redirect_uri"])
        verifier = form["code_verifier"]
        self.assertRegex(verifier, r"^[A-Za-z0-9._~-]{43,128}$")
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=")
        self.assertEqual(challenge.decode(), params["code_challenge"])

    def test_other_paths_get_404_and_do_not_count(self):
        def browser(params):
            first = self._get(params["redirect_uri"] + "/favicon.ico")
            self._get(params["redirect_uri"] + "/?" + self._good(params))
            return first
        rc, out, _, first = self._run(browser)
        self.assertEqual(first[0], 404)
        self.assertEqual(rc, 0, out)

    def test_a_given_port_is_used(self):
        import socket
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        rc, out, params, _ = self._run(self._redirect(self._good), argv=("mail-authorize", "--port", str(port)))
        self.assertEqual(rc, 0, out)
        self.assertEqual(params["redirect_uri"], f"http://127.0.0.1:{port}")

    def test_a_wrong_state_is_refused(self):
        rc, out, params, _ = self._run(self._redirect(lambda p: "code=code-4b1d&state=wrong"))
        self.assertEqual(rc, 1, out)
        self.assertIn("state", out)
        self.assertEqual(self.google.forms, [])
        self.assertNotIn("MAIL_GMAIL_REFRESH_TOKEN=", out)
        self._assert_listener_closed(params["redirect_uri"])

    def test_a_google_error_is_named(self):
        rc, out, _, _ = self._run(self._redirect(lambda p: f"error=access_denied&state={p['state']}"))
        self.assertEqual(rc, 1, out)
        self.assertIn("access_denied", out)
        self.assertEqual(self.google.forms, [])

    def test_a_refused_exchange_names_only_the_code(self):
        self._use_google((400, {"error": "invalid_grant", "error_description": "Bad Request detail"}))
        rc, out, _, _ = self._run(self._redirect(self._good))
        self.assertEqual(rc, 1, out)
        self.assertIn("invalid_grant", out)
        self.assertNotIn("Bad Request detail", out)

    def test_a_reply_without_a_refresh_token_is_an_error(self):
        self._use_google((200, {"access_token": "fake-access", "expires_in": 3599}))
        rc, out, _, _ = self._run(self._redirect(self._good))
        self.assertEqual(rc, 1, out)
        self.assertIn("refresh token", out)
        self.assertNotIn("MAIL_GMAIL_REFRESH_TOKEN=", out)
        self.assertNotIn("fake-access", out)

    def test_no_redirect_times_out(self):
        with unittest.mock.patch.object(cli, "MAIL_AUTHORIZE_WAIT_SECONDS", 0.2):
            rc, out, params, _ = self._run()
        self.assertEqual(rc, 1, out)
        self.assertIn("no redirect", out)
        self._assert_listener_closed(params["redirect_uri"])

    def test_missing_client_settings_exit_2(self):
        for missing in ("MAIL_GMAIL_CLIENT_ID", "MAIL_GMAIL_CLIENT_SECRET"):
            out = io.StringIO()
            env = {"MAIL_GMAIL_CLIENT_ID": "mail-client-id", "MAIL_GMAIL_CLIENT_SECRET": "mail-secret-x9"}
            del env[missing]
            with unittest.mock.patch.dict(os.environ, env, clear=True), \
                 contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                rc = cli.main(["mail-authorize"])
            self.assertEqual(rc, 2, out.getvalue())
            self.assertIn(missing, out.getvalue())
            self.assertNotIn("accounts.example", out.getvalue())
