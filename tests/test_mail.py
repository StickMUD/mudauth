import base64
import contextlib
import email
import email.policy
import io
import json
import os
import threading
import time
import unittest
import uuid
from collections import namedtuple
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock
from urllib.parse import parse_qs

from mudauth import mail, providers, server

FULL = {
    "MAIL_GMAIL_CLIENT_ID": "1234567890-abcdefghijklmnop.apps.googleusercontent.com",
    "MAIL_GMAIL_CLIENT_SECRET": "GOCSPX-fakeSecretValue1234567890",
    "MAIL_GMAIL_REFRESH_TOKEN": "1//0gFakeRefreshTokenValue-abcdefghijklmnopqrstuv",
    "MAIL_FROM": "Example MUD <mail@mud.example>",
}


def _config(**env):
    with mock.patch.dict(os.environ, env, clear=True):
        return mail.load_config()


class LoadConfigTest(unittest.TestCase):
    def test_no_mail_variables_is_off_with_no_problems(self):
        self.assertEqual(_config(), (None, []))

    def test_all_four_variables_enable_it_with_the_default_cap(self):
        cfg, problems = _config(**FULL)
        self.assertEqual(cfg.max_per_hour, 60)
        self.assertEqual(cfg.sender, "Example MUD <mail@mud.example>")
        self.assertEqual(cfg.client_id, FULL["MAIL_GMAIL_CLIENT_ID"])
        self.assertEqual(cfg.client_secret, FULL["MAIL_GMAIL_CLIENT_SECRET"])
        self.assertEqual(cfg.refresh_token, FULL["MAIL_GMAIL_REFRESH_TOKEN"])
        self.assertEqual(problems, [])

    def test_a_valid_cap_is_used(self):
        cfg, problems = _config(**FULL, MAIL_MAX_PER_HOUR="5")
        self.assertEqual(cfg.max_per_hour, 5)
        self.assertEqual(problems, [])

    def test_one_missing_variable_is_off_and_named(self):
        env = {k: v for k, v in FULL.items() if k != "MAIL_GMAIL_REFRESH_TOKEN"}
        cfg, problems = _config(**env)
        self.assertIsNone(cfg)
        self.assertEqual(len(problems), 1)
        self.assertIn("MAIL_GMAIL_REFRESH_TOKEN", problems[0])

    def test_only_a_cap_set_names_every_required_variable(self):
        cfg, problems = _config(MAIL_MAX_PER_HOUR="5")
        self.assertIsNone(cfg)
        text = "\n".join(problems)
        for name in FULL:
            self.assertIn(name, text)

    def test_a_bad_cap_is_off_and_named(self):
        for bad in ("0", "-1", "many", "1.5"):
            with self.subTest(cap=bad):
                cfg, problems = _config(**FULL, MAIL_MAX_PER_HOUR=bad)
                self.assertIsNone(cfg)
                self.assertTrue(any("MAIL_MAX_PER_HOUR" in p for p in problems))

    def test_a_sender_with_a_control_character_is_off_and_named(self):
        for bad in ("a@mud.example\r\nBcc: x@evil.example", "a\x07@mud.example"):
            with self.subTest(sender=bad):
                cfg, problems = _config(**{**FULL, "MAIL_FROM": bad})
                self.assertIsNone(cfg)
                self.assertTrue(any("MAIL_FROM" in p for p in problems))

    def test_a_sender_that_is_not_exactly_one_address_is_off_and_named(self):
        for bad in (
            "a@mud.example, b@mud.example",
            "Example MUD <a@mud.example>, b@mud.example",
            "a@mud.example\u2028b@mud.example",
            "a@mud.example\u0085",
            "noreply",
            "a@",
            "undisclosed-recipients:;",
        ):
            with self.subTest(sender=bad):
                cfg, problems = _config(**{**FULL, "MAIL_FROM": bad})
                self.assertIsNone(cfg)
                self.assertEqual(len(problems), 1)
                self.assertIn("MAIL_FROM", problems[0])
                self.assertNotIn(bad, problems[0])

    def test_a_sender_with_a_quoted_display_name_is_accepted(self):
        cfg, problems = _config(**{**FULL, "MAIL_FROM": '"Example MUD, Inc" <a@mud.example>'})
        self.assertEqual(problems, [])
        self.assertEqual(cfg.sender, '"Example MUD, Inc" <a@mud.example>')

    def test_no_problem_line_holds_a_secret(self):
        cases = [
            {**FULL, "MAIL_MAX_PER_HOUR": "many"},
            {**FULL, "MAIL_FROM": "bad\r\nsender"},
            {k: v for k, v in FULL.items() if k == "MAIL_GMAIL_CLIENT_SECRET"},
        ]
        for env in cases:
            _, problems = _config(**env)
            self.assertTrue(problems)
            for line in problems:
                for secret in FULL.values():
                    self.assertNotIn(secret, line)
                self.assertNotIn("many", line)
                self.assertNotIn("bad", line)


class MessageProblemTest(unittest.TestCase):
    def test_a_plain_message_is_accepted(self):
        self.assertIsNone(
            mail.message_problem(
                "a.b+c@mud.example", "Hello", "Your code is {code}", 8
            )
        )

    def test_a_message_with_no_code_is_accepted(self):
        self.assertIsNone(
            mail.message_problem("a@mud.example", "Hi", "line one\nline two", None)
        )

    def test_bad_recipients_are_refused(self):
        for to in (
            "",
            "no-at-sign",
            "a@b@c.example",
            "@mud.example",
            "a@",
            "a b@mud.example",
            "a@mud.example,b@mud.example",
            "<a@mud.example>",
            '"a"@mud.example',
            "a@mud.example\r\nBcc: x@evil.example",
            "a\x00@mud.example",
            "a" * 250 + "@mud.example",
            "j\u00f6rg@b.example",
            "a@b\u00fccher.example",
            "a:b@c.example",
            "a;b@c.example",
            "a(b)@c.example",
            "a[b]@c.example",
            "a@[127.0.0.1]",
            "a\\b@c.example",
            "o'brien@mud.example",
            "a@localhost",
            "a@mud.example\n",
            "a\u2028@mud.example",
            "=?utf-8?q?alice?=@mud.example",
            "=?us-ascii?b?YWxpY2U=?=@mud.example",
            "=?utf-8?q?=0A?=@mud.example",
            "=?utf-8?q?=0D?=@mud.example",
            7,
            None,
        ):
            with self.subTest(to=to):
                self.assertIsNotNone(mail.message_problem(to, "s", "t", None))

    def test_plain_recipients_are_accepted(self):
        for to in ("a.b+c@mud.example", "player+tag@mail.mud.example", "A_1-x@mud-2.example"):
            with self.subTest(to=to):
                self.assertIsNone(mail.message_problem(to, "s", "t", None))

    def test_an_accepted_recipient_is_the_to_header_on_the_wire(self):
        for to in (
            "a.b+c@mud.example",
            "o!x#y$@mud.example",
            "a=?x?=b@mud.example",
            "x=?utf-8?q?a?=@mud.example",
        ):
            with self.subTest(to=to):
                self.assertIsNone(mail.message_problem(to, "s", "t", None))
                raw = base64.urlsafe_b64decode(
                    mail.build_raw("mail@mud.example", to, "s", "t")
                )
                self.assertIn(f"\nTo: {to}\n".encode(), raw.replace(b"\r\n", b"\n"))

    def test_a_recipient_of_254_characters_is_accepted(self):
        to = "a" * (254 - len("@mud.example")) + "@mud.example"
        self.assertEqual(len(to), 254)
        self.assertIsNone(mail.message_problem(to, "s", "t", None))

    def test_a_subject_with_a_control_character_is_refused(self):
        for subject in (
            "a\nb",
            "a\rb",
            "a\r\nBcc: x@evil.example",
            "a\x00b",
            "a\tb",
            "a\x7fb",
            "a\u0085b",
            "a\u2028b",
            "a\u2029b",
            "a\ud800b",
        ):
            with self.subTest(subject=subject):
                self.assertIsNotNone(
                    mail.message_problem("a@mud.example", subject, "t", None)
                )

    def test_text_with_a_lone_surrogate_is_refused(self):
        self.assertIsNotNone(
            mail.message_problem("a@mud.example", "s", "a\udc80b", None)
        )

    def test_text_with_line_feeds_is_accepted(self):
        self.assertIsNone(
            mail.message_problem("a@mud.example", "s", "one\ntwo\n\nthree", None)
        )

    def test_an_oversized_subject_or_text_is_refused(self):
        self.assertIsNone(
            mail.message_problem("a@mud.example", "s" * 200, "t" * 8000, None)
        )
        self.assertIsNotNone(
            mail.message_problem("a@mud.example", "s" * 201, "t", None)
        )
        self.assertIsNotNone(
            mail.message_problem("a@mud.example", "s", "t" * 8001, None)
        )

    def test_a_non_string_subject_or_text_is_refused_not_raised(self):
        for value in (None, 7, b"x", ["x"]):
            with self.subTest(value=value):
                self.assertIsNotNone(
                    mail.message_problem("a@mud.example", value, "t", None)
                )
                self.assertIsNotNone(
                    mail.message_problem("a@mud.example", "s", value, None)
                )

    def test_code_digits_outside_4_to_12_is_refused(self):
        for digits in (-1, 0, 3, 13, 100):
            with self.subTest(digits=digits):
                self.assertIsNotNone(
                    mail.message_problem("a@mud.example", "s", "{code}", digits)
                )
        for digits in (4, 8, 12):
            with self.subTest(digits=digits):
                self.assertIsNone(
                    mail.message_problem("a@mud.example", "s", "{code}", digits)
                )

    def test_code_digits_needs_the_marker_in_the_text(self):
        self.assertIsNotNone(
            mail.message_problem("a@mud.example", "s", "no marker here", 8)
        )

    def test_code_digits_that_is_not_an_int_is_refused(self):
        for digits in ("8", 8.0, True, False, [8]):
            with self.subTest(digits=digits):
                self.assertIsNotNone(
                    mail.message_problem("a@mud.example", "s", "{code}", digits)
                )


class CodeAndBodyTest(unittest.TestCase):
    def test_a_code_is_all_digits_of_the_length_asked(self):
        for digits in (4, 8, 12):
            code = mail.make_code(digits)
            self.assertRegex(code, rf"^\d{{{digits}}}$")

    def test_results_live_as_long_as_a_pending_sign_in(self):
        self.assertEqual(mail.RESULT_TTL, server.PENDING_TTL)

    def test_codes_differ(self):
        self.assertGreater(len({mail.make_code(8) for _ in range(50)}), 45)

    def test_the_built_message_round_trips(self):
        raw = mail.build_raw(
            "Example MUD <mail@mud.example>",
            "a@mud.example",
            "Ünïcode subject",
            "Body with {name} and a { brace\nline two",
        )
        self.assertIsInstance(raw, str)
        msg = email.message_from_bytes(
            base64.urlsafe_b64decode(raw), policy=email.policy.default
        )
        self.assertEqual(msg["To"], "a@mud.example")
        self.assertEqual(msg["From"], "Example MUD <mail@mud.example>")
        self.assertEqual(msg["Subject"], "Ünïcode subject")
        self.assertEqual(
            msg.get_content().rstrip("\n"),
            "Body with {name} and a { brace\nline two",
        )
        self.assertEqual(msg.get_content_type(), "text/plain")


CFG = mail.MailConfig(
    client_id="9876543210-zyxwvutsrqponmlk.apps.googleusercontent.com",
    client_secret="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456789abcdef",
    refresh_token="1//0gDistinctiveRefreshToken-ZYXWVUTSRQPONMLKJIHGFEDCBA9876",
    sender="Example MUD <mail@mud.example>",
    max_per_hour=60,
)

Recorded = namedtuple("Recorded", "path headers body")


class FakeGoogle:
    """A local stand-in for Google's token and Gmail send endpoints."""

    def __init__(self):
        self.requests = []
        self.token_reply = (
            200,
            {"access_token": "fake-access", "expires_in": 3599, "token_type": "Bearer"},
        )
        self.send_reply = (200, {"id": "m1"})
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
                fake.requests.append(Recorded(self.path, self.headers, body))
                if self.path == "/token":
                    status, reply = fake.token_reply
                else:
                    status, reply = fake.send_reply
                data = reply if isinstance(reply, bytes) else json.dumps(reply).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *a):
                pass

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.base = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        self.thread = threading.Thread(
            target=self.httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
        )
        self.thread.start()

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join()


class SendGmailTest(unittest.TestCase):
    def setUp(self):
        self.google = FakeGoogle()
        self.saved = (mail.GMAIL_TOKEN_URL, mail.GMAIL_SEND_URL)
        mail.GMAIL_TOKEN_URL = self.google.base + "/token"
        mail.GMAIL_SEND_URL = self.google.base + "/send"

    def tearDown(self):
        mail.GMAIL_TOKEN_URL, mail.GMAIL_SEND_URL = self.saved
        self.google.close()

    def _send(self, to="a@mud.example", subject="S", text="T"):
        """Send, returning the result and everything printed."""
        with contextlib.redirect_stdout(io.StringIO()) as out:
            ok = mail.send_gmail(CFG, to, subject, text)
        return ok, out.getvalue()

    def test_a_send_refreshes_a_token_then_posts_the_message(self):
        self.assertTrue(mail.send_gmail(CFG, "a@mud.example", "S", "T"))
        token_req, send_req = self.google.requests
        self.assertEqual(token_req.path, "/token")
        self.assertEqual(
            token_req.headers["Content-Type"], "application/x-www-form-urlencoded"
        )
        self.assertEqual(token_req.headers["User-Agent"], providers.user_agent())
        form = parse_qs(token_req.body.decode())
        self.assertEqual(form["grant_type"], ["refresh_token"])
        self.assertEqual(form["refresh_token"], [CFG.refresh_token])
        self.assertEqual(form["client_id"], [CFG.client_id])
        self.assertEqual(form["client_secret"], [CFG.client_secret])
        self.assertEqual(send_req.path, "/send")
        self.assertEqual(send_req.headers["Authorization"], "Bearer fake-access")
        self.assertEqual(send_req.headers["Content-Type"], "application/json")
        self.assertEqual(send_req.headers["User-Agent"], providers.user_agent())
        raw = json.loads(send_req.body)["raw"]
        self.assertIn(b"To: a@mud.example", base64.urlsafe_b64decode(raw))

    def test_a_rejected_refresh_token_fails_and_keeps_the_secret_out(self):
        self.google.token_reply = (
            400,
            {"error": "invalid_grant", "error_description": "Token has been expired"},
        )
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertFalse(mail.send_gmail(CFG, "a@mud.example", "S", "T"))
        self.assertEqual(len(self.google.requests), 1)  # no send attempted
        self.assertIn("invalid_grant", out.getvalue())
        self.assertIn("400", out.getvalue())
        self.assertNotIn("expired", out.getvalue())
        self.assertNotIn(CFG.refresh_token, out.getvalue())
        self.assertNotIn(CFG.client_secret, out.getvalue())

    def test_a_token_reply_without_an_access_token_fails_before_sending(self):
        for reply in ({"token_type": "Bearer"}, {"access_token": 7}, b"<html>no</html>"):
            with self.subTest(reply=reply):
                self.google.requests.clear()
                self.google.token_reply = (200, reply)
                ok, _ = self._send()
                self.assertFalse(ok)
                self.assertEqual([r.path for r in self.google.requests], ["/token"])

    def test_a_refused_send_fails(self):
        self.google.send_reply = (403, {"error": {"message": "nope"}})
        ok, out = self._send()
        self.assertFalse(ok)
        self.assertEqual(len(self.google.requests), 2)
        self.assertIn("403", out)
        self.assertNotIn("nope", out)

    def test_a_refused_send_is_logged_by_its_reason_not_its_message(self):
        text = "Recipient a@mud.example was refused"
        self.google.send_reply = (
            403,
            {
                "error": {
                    "code": 403,
                    "message": text,
                    "errors": [
                        {"domain": "global", "reason": "domainPolicy", "message": text}
                    ],
                }
            },
        )
        ok, out = self._send()
        self.assertFalse(ok)
        self.assertIn("domainPolicy", out)
        self.assertNotIn("a@mud.example", out)
        self.assertNotIn("refused", out)

    def test_a_send_error_body_that_is_not_json_fails(self):
        self.google.send_reply = (500, b"<html>a@mud.example</html>")
        ok, out = self._send()
        self.assertFalse(ok)
        self.assertIn("500", out)
        self.assertNotIn("a@mud.example", out)

    def test_an_unreachable_google_fails(self):
        mail.GMAIL_TOKEN_URL = "http://127.0.0.1:1/token"
        ok, out = self._send()
        self.assertFalse(ok)
        self.assertEqual(self.google.requests, [])
        self.assertIn("URLError", out)

    def test_no_log_line_holds_the_address_or_the_text(self):
        to, subject, text = (
            "someone.distinct@mud.example",
            "Subject-Zeta-77",
            "Body-Omega-88",
        )
        ok, good_out = self._send(to, subject, text)
        self.assertTrue(ok)
        self.google.send_reply = (
            400,
            {
                "error": {
                    "code": 400,
                    "message": f"Invalid To header: {to} {subject} {text}",
                    "errors": [{"reason": "badRequest", "message": f"{to}"}],
                }
            },
        )
        ok, bad_out = self._send(to, subject, text)
        self.assertFalse(ok)
        self.assertIn("badRequest", bad_out)
        for out in (good_out, bad_out):
            for secret in (
                to,
                "someone.distinct",
                subject,
                text,
                CFG.refresh_token,
                CFG.client_secret,
                "fake-access",
            ):
                self.assertNotIn(secret, out)


class MailerTest(unittest.TestCase):
    def setUp(self):
        self.sent = []
        self.release = threading.Event()
        self.result_value = True
        self.raise_once = False
        self.now = 1_000_000.0
        patcher = mock.patch("time.time", lambda: self.now)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(self.release.set)
        quiet = mock.patch("sys.stdout", io.StringIO())
        quiet.start()
        self.addCleanup(quiet.stop)
        self.mailer = self.make_mailer(60)

    def fake_send(self, *args):
        self.sent.append(args)
        self.release.wait(5)
        if self.raise_once:
            self.raise_once = False
            raise RuntimeError("secret detail a@mud.example")
        return self.result_value

    def make_mailer(self, cap):
        cfg = mail.MailConfig("id", "secret", "refresh", "Example MUD <m@mud.example>", cap)
        return mail.Mailer(cfg, send=self.fake_send)

    def settled(self, mail_id):
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline:
            result = self.mailer.result(mail_id)
            if result != "pending":
                return result
            time.sleep(0.005)
        return self.mailer.result(mail_id)

    def test_a_send_is_pending_then_sent(self):
        status, body = self.mailer.submit("a@mud.example", "S", "Code: {code}", 8)
        self.assertEqual(status, 202)
        self.assertRegex(body["code"], r"^\d{8}$")
        self.assertEqual(self.mailer.result(body["id"]), "pending")
        self.release.set()
        self.assertEqual(self.settled(body["id"]), "sent")
        self.assertEqual(self.sent[0][3], f"Code: {body['code']}")
        self.assertEqual(self.sent[0][1], "a@mud.example")
        self.assertEqual(self.sent[0][2], "S")

    def test_only_the_marker_is_replaced(self):
        _, body = self.mailer.submit("a@mud.example", "S", "Hi {name}, { code {code}", 6)
        self.release.set()
        self.settled(body["id"])
        self.assertEqual(self.sent[0][3], f"Hi {{name}}, {{ code {body['code']}")

    def test_without_code_digits_there_is_no_code(self):
        self.release.set()
        status, body = self.mailer.submit("a@mud.example", "S", "{code}")
        self.assertEqual(status, 202)
        self.assertIsNone(body["code"])
        self.settled(body["id"])
        self.assertEqual(self.sent[0][3], "{code}")

    def test_a_refused_message_is_400_and_starts_nothing(self):
        mailer = self.make_mailer(1)
        before = threading.active_count()
        status, body = mailer.submit("not-an-address", "S", "text")
        self.assertEqual(status, 400)
        self.assertEqual(body, {"error": "to must be one address"})
        self.assertEqual(self.sent, [])
        self.assertEqual(threading.active_count(), before)
        # the refusal did not use the one slot
        self.release.set()
        self.assertEqual(mailer.submit("a@mud.example", "S", "text")[0], 202)

    def test_a_sender_that_returns_false_is_failed(self):
        self.result_value = False
        self.release.set()
        _, body = self.mailer.submit("a@mud.example", "S", "text")
        self.assertEqual(self.settled(body["id"]), "failed")

    def test_a_sender_that_raises_is_failed_and_the_next_still_sends(self):
        self.raise_once = True
        self.release.set()
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            _, first = self.mailer.submit("a@mud.example", "S", "text")
            self.assertEqual(self.settled(first["id"]), "failed")
            _, second = self.mailer.submit("a@mud.example", "S", "text")
            self.assertEqual(self.settled(second["id"]), "sent")
        self.assertIn("RuntimeError", out.getvalue())
        self.assertNotIn("secret detail", out.getvalue())

    def test_the_hourly_cap_answers_429(self):
        mailer = self.make_mailer(2)
        self.release.set()
        self.assertEqual(mailer.submit("a@mud.example", "S", "t")[0], 202)
        self.assertEqual(mailer.submit("a@mud.example", "S", "t")[0], 202)
        status, body = mailer.submit("a@mud.example", "S", "t")
        self.assertEqual((status, body), (429, {"error": "hourly limit reached"}))
        deadline = time.monotonic() + 2
        while len(self.sent) < 2 and time.monotonic() < deadline:
            time.sleep(0.005)
        time.sleep(0.05)
        self.assertEqual(len(self.sent), 2)

    def test_the_cap_frees_up_after_an_hour(self):
        mailer = self.make_mailer(1)
        self.release.set()
        self.assertEqual(mailer.submit("a@mud.example", "S", "t")[0], 202)
        self.assertEqual(mailer.submit("a@mud.example", "S", "t")[0], 429)
        self.now += 3601
        self.assertEqual(mailer.submit("a@mud.example", "S", "t")[0], 202)

    def test_two_submits_at_once_cannot_both_take_the_last_slot(self):
        mailer = self.make_mailer(1)
        barrier = threading.Barrier(2)
        statuses = []

        def go():
            barrier.wait(2)
            statuses.append(mailer.submit("a@mud.example", "S", "t")[0])

        threads = [threading.Thread(target=go) for _ in range(2)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(5)
        self.release.set()
        self.assertEqual(sorted(statuses), [202, 429])
        deadline = time.monotonic() + 2
        while not self.sent and time.monotonic() < deadline:
            time.sleep(0.005)
        time.sleep(0.05)
        self.assertEqual(len(self.sent), 1)

    def test_an_unknown_id_has_no_result(self):
        self.assertIsNone(self.mailer.result(str(uuid.uuid4())))

    def test_an_old_result_is_gone_even_before_sweep(self):
        self.release.set()
        _, body = self.mailer.submit("a@mud.example", "S", "t")
        self.assertEqual(self.settled(body["id"]), "sent")
        self.now += mail.RESULT_TTL + 1
        self.assertIsNone(self.mailer.result(body["id"]))

    def test_sweep_drops_an_old_result_and_old_send_times(self):
        mailer = self.make_mailer(1)
        self.release.set()
        _, body = mailer.submit("a@mud.example", "S", "t")
        self.settled(body["id"])
        self.now += 3601
        mailer.sweep()
        self.assertIsNone(mailer.result(body["id"]))
        self.assertEqual(mailer._results, {})
        self.assertEqual(mailer._sends, [])

    def test_sweep_keeps_a_fresh_result(self):
        self.release.set()
        _, body = self.mailer.submit("a@mud.example", "S", "t")
        self.settled(body["id"])
        self.now += 100
        self.mailer.sweep()
        self.assertEqual(self.mailer.result(body["id"]), "sent")

    def test_a_send_logs_the_domain_and_outcome_only(self):
        out = io.StringIO()
        self.release.set()
        with contextlib.redirect_stdout(out):
            _, body = self.mailer.submit("A@Mud.Example", "Secret subject", "Code {code}", 6)
            self.settled(body["id"])
        log = out.getvalue()
        self.assertIn("[auth] mail: sent \u2014 domain=mud.example", log)
        self.assertNotIn("A@Mud.Example", log.replace("domain=mud.example", ""))
        self.assertNotIn("a@mud.example", log.lower().replace("domain=mud.example", ""))
        self.assertNotIn("Secret subject", log)
        self.assertNotIn(body["code"], log)

    def test_a_failed_send_logs_failed(self):
        self.result_value = False
        self.release.set()
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            _, body = self.mailer.submit("a@mud.example", "S", "t")
            self.settled(body["id"])
        self.assertIn("[auth] mail: failed \u2014 domain=mud.example", out.getvalue())

    def test_the_worker_is_a_named_daemon_thread(self):
        seen = []
        self.release.set()

        def send(*args):
            t = threading.current_thread()
            seen.append((t.daemon, t.name))
            return True

        mailer = mail.Mailer(self.mailer._cfg, send=send)
        _, body = mailer.submit("a@mud.example", "S", "t")
        self.mailer = mailer
        self.settled(body["id"])
        self.assertEqual(seen, [(True, "mudauth-mail")])


if __name__ == "__main__":
    unittest.main()
