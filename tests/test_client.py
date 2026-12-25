import json
import os
import socket
import threading
import time
import unittest
import unittest.mock
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mudauth import client, ldmud


class _Echo(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(404 if self.path == "/missing" else 200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps({
            "path": self.path,
            "token": self.headers.get(client.AUTH_SERVICE_TOKEN_HEADER),
        }).encode())

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(n)
        self.send_response(200)
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, *a):
        pass


class ClientTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Echo)
        cls.base = f"http://127.0.0.1:{cls.httpd.server_address[1]}"
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()

    def test_get_returns_status_and_body(self):
        r = client.request("GET", "/auth/healthz", base_url=self.base)
        self.assertEqual(r["status"], 200)
        self.assertEqual(json.loads(r["body"])["path"], "/auth/healthz")

    def test_non_2xx_is_returned_not_raised(self):
        self.assertEqual(client.request("GET", "/missing", base_url=self.base)["status"], 404)

    def test_post_sends_json_body(self):
        r = client.request("POST", "/x", '{"nonce":"n"}', base_url=self.base)
        self.assertEqual(r["body"], '{"nonce":"n"}')

    def test_leading_slash_is_added(self):
        r = client.request("GET", "auth/providers", base_url=self.base)
        self.assertEqual(json.loads(r["body"])["path"], "/auth/providers")

    def test_transport_error_is_status_zero(self):
        r = client.request("GET", "/", base_url="http://127.0.0.1:1", timeout=1)
        self.assertEqual(r["status"], 0)
        self.assertTrue(r["body"])

    def test_a_roles_question_does_not_wait_long_for_a_silent_service(self):
        # The kernel accepts the connection, and nobody ever replies.
        with socket.create_server(("127.0.0.1", 0)) as silent:
            base = f"http://127.0.0.1:{silent.getsockname()[1]}"
            start = time.monotonic()
            with (
                unittest.mock.patch.object(client, "DEFAULT_BASE_URL", base),
                self.assertLogs(client._logger, level="WARNING"),
            ):
                out = ldmud.auth_service_request("GET", "/discord/roles?user=1", "")
            took = time.monotonic() - start
        self.assertEqual(json.loads(out)["status"], 0)
        self.assertGreater(took, 1.5)
        self.assertLess(took, 4)

    def test_only_a_roles_question_has_the_short_limit(self):
        for path, given, limit in (
            ("/discord/roles?user=222222222222222222", {}, 2),
            ("discord/roles", {}, 2),
            ("/discord/roles", {"timeout": 7}, 7),
            ("/auth/login?next=/discord/roles", {}, 10),
            ("/auth/token-poll?nonce=n", {}, 10),
            ("/mail/send", {}, 10),
        ):
            with (
                self.subTest(path, **given),
                unittest.mock.patch("urllib.request.urlopen", side_effect=OSError) as urlopen,
                self.assertLogs(client._logger, level="WARNING"),
            ):
                client.request("GET", path, base_url=self.base, **given)
                self.assertEqual(urlopen.call_args.kwargs["timeout"], limit)

    def test_a_failed_request_is_logged_without_its_query(self):
        user = "222222222222222222"
        for path in (
            f"/discord/roles?user={user}",
            f"/discord/roles?user={user}&x=a b",  # http.client raises InvalidURL, quoting it
            f"/discord/roles?user={user}\u00e9",  # and UnicodeEncodeError here
        ):
            with self.subTest(path), self.assertLogs(client._logger, level="WARNING") as logs:
                r = client.request("GET", path, base_url="http://127.0.0.1:1", timeout=1)
                self.assertEqual(r["status"], 0)
            self.assertIn("GET /discord/roles failed: ", logs.output[0])
            self.assertNotIn(user, "".join(logs.output))

    def test_efun_wrapper_returns_json_string(self):
        with unittest.mock.patch.object(client, "DEFAULT_BASE_URL", self.base):
            out = ldmud.auth_service_request("GET", "/auth/healthz", "")
        self.assertEqual(json.loads(out)["status"], 200)

    def test_efun_rejects_unknown_method(self):
        out = json.loads(ldmud.auth_service_request("DELETE", "/", ""))
        self.assertEqual(out["status"], 0)

    def test_sends_the_token_header_when_the_env_var_is_set(self):
        with unittest.mock.patch.dict(os.environ, {"AUTH_SERVICE_TOKEN": "s3cr3t"}):
            r = client.request("GET", "/x", base_url=self.base)
        self.assertEqual(json.loads(r["body"])["token"], "s3cr3t")

    def test_omits_the_token_header_when_the_env_var_is_unset(self):
        with unittest.mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("AUTH_SERVICE_TOKEN", None)
            r = client.request("GET", "/x", base_url=self.base)
        self.assertIsNone(json.loads(r["body"])["token"])

    def test_a_token_containing_a_newline_is_never_sent_or_logged(self):
        # http.client.putheader raises ValueError("Invalid header value %r" %
        # value) on a header containing \n/\r, embedding the whole value --
        # and the request must still complete (with the header simply
        # omitted) rather than raising that exception up to the caller.
        with (
            unittest.mock.patch.dict(os.environ, {"AUTH_SERVICE_TOKEN": "sekrit\nX-Evil: 1"}),
            self.assertLogs(client._logger, level="WARNING") as logs,
        ):
            r = client.request("GET", "/x", base_url=self.base)
        self.assertEqual(r["status"], 200)
        self.assertIsNone(json.loads(r["body"])["token"])
        self.assertTrue(any("sekrit" not in line for line in logs.output))
        self.assertFalse(any("sekrit" in line for line in logs.output))

    def test_a_token_with_leading_or_trailing_whitespace_is_stripped(self):
        with unittest.mock.patch.dict(os.environ, {"AUTH_SERVICE_TOKEN": "  s3cr3t  \n"}):
            r = client.request("GET", "/x", base_url=self.base)
        self.assertEqual(json.loads(r["body"])["token"], "s3cr3t")

    def test_token_is_resolved_at_call_time_not_import_time(self):
        # Set the env var only after the module has already been imported
        # (it was, at the top of this file), then change it between two
        # calls in the same process -- both must reflect the live value.
        with unittest.mock.patch.dict(os.environ, {"AUTH_SERVICE_TOKEN": "first"}):
            r1 = client.request("GET", "/x", base_url=self.base)
        with unittest.mock.patch.dict(os.environ, {"AUTH_SERVICE_TOKEN": "second"}):
            r2 = client.request("GET", "/x", base_url=self.base)
        self.assertEqual(json.loads(r1["body"])["token"], "first")
        self.assertEqual(json.loads(r2["body"])["token"], "second")
