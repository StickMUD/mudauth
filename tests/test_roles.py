import contextlib
import io
import json
import os
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

from mudauth import providers, roles

BOT_TOKEN = "fake.bot.token"
GUILD = "111111111111111111"
ALICE = "222222222222222222"
BOB = "333333333333333333"
FULL = {"DISCORD_BOT_TOKEN": BOT_TOKEN, "DISCORD_GUILD_ID": GUILD}
CONFIG = roles.RolesConfig(bot_token=BOT_TOKEN, guild_id=GUILD)

PENDING = {"status": "pending"}
FAILED = {"status": "failed"}
NOT_A_MEMBER = {"status": "done", "member": False, "roles": []}


def _member(*role_ids):
    return {"status": "done", "member": True, "roles": list(role_ids)}


def _config(**env):
    with mock.patch.dict(os.environ, env, clear=True):
        return roles.load_config()


class LoadConfigTest(unittest.TestCase):
    def test_no_variables_is_off_with_no_problems(self):
        self.assertEqual(_config(), (None, []))
        self.assertEqual(_config(DISCORD_BOT_TOKEN="", DISCORD_GUILD_ID=" "), (None, []))

    def test_both_variables_enable_it(self):
        self.assertEqual(_config(**FULL), (CONFIG, []))

    def test_surrounding_whitespace_is_stripped(self):
        padded = {name: f" {value}\n" for name, value in FULL.items()}
        self.assertEqual(_config(**padded), (CONFIG, []))

    def test_one_missing_variable_is_off_and_named(self):
        for name in FULL:
            env = {k: v for k, v in FULL.items() if k != name}
            self.assertEqual(_config(**env), (None, [f"{name} is not set"]))

    def test_a_malformed_guild_id_is_off_and_named(self):
        for value in ("my-server", "1" * 14, "1" * 22, "-" + "1" * 17, "\u0661" * 18):
            cfg, problems = _config(**{**FULL, "DISCORD_GUILD_ID": value})
            self.assertIsNone(cfg, value)
            self.assertEqual(problems, ["DISCORD_GUILD_ID must be 15 to 21 digits"])

    def test_a_malformed_bot_token_is_off_and_never_quoted(self):
        for value in (f"Bot {BOT_TOKEN}", BOT_TOKEN + "\r\nX-Evil: 1", BOT_TOKEN + "\u00e9"):
            cfg, problems = _config(**{**FULL, "DISCORD_BOT_TOKEN": value})
            self.assertIsNone(cfg, value)
            self.assertEqual(len(problems), 1)
            self.assertTrue(problems[0].startswith("DISCORD_BOT_TOKEN "), problems)
            self.assertNotIn(BOT_TOKEN, problems[0])

    def test_the_config_does_not_show_the_token_when_printed(self):
        self.assertNotIn(BOT_TOKEN, repr(CONFIG))


class ValidUserTest(unittest.TestCase):
    def test_15_to_21_ascii_digits_only(self):
        for user in ("1" * 15, "1" * 18, "1" * 21):
            self.assertTrue(roles.valid_user(user), user)
        for user in ("", "1" * 14, "1" * 22, "1" * 17 + "a", "1" * 18 + "\n", "\u0661" * 18):
            self.assertFalse(roles.valid_user(user), user)


class AddressTest(unittest.TestCase):
    def test_the_api_address(self):
        self.assertEqual(roles.DISCORD_API, "https://discord.com/api/v10")


class RetryWaitTest(unittest.TestCase):
    def test_the_longer_of_header_and_body_is_used(self):
        self.assertEqual(roles.retry_wait("2", {"retry_after": 1.5}), 2)
        self.assertEqual(roles.retry_wait("2", {"retry_after": 2.5}), 2.5)
        self.assertEqual(roles.retry_wait("3600", None), 3600)
        self.assertEqual(roles.retry_wait(None, {"retry_after": 64.57}), 64.57)

    def test_a_reply_without_a_usable_time_waits_the_default(self):
        for header, reply in (
            (None, None),
            (None, []),
            ("soon", {}),
            ("nan", {"retry_after": float("inf")}),
            ("-5", {"retry_after": "2"}),
            (None, {"retry_after": True}),
        ):
            self.assertEqual(
                roles.retry_wait(header, reply), roles.DEFAULT_RETRY_WAIT, (header, reply)
            )

    def test_a_wait_is_never_zero_and_never_beyond_the_longest(self):
        self.assertEqual(roles.retry_wait("0", {"retry_after": 0}), roles.MIN_RETRY_WAIT)
        self.assertEqual(roles.retry_wait("1e300", None), roles.MAX_RETRY_WAIT)


class FakeDiscord:
    """A local stand-in for Discord's API.

    Each user has a list of ``(status, reply, headers)`` answers; the last one
    repeats. A cleared ``gate`` holds every answer back. ``drip`` names the
    part of a reply, "headers" or "body", that is sent a byte at a time.
    """

    def __init__(self):
        self.requests = []
        self.answers = {}
        self.gate = threading.Event()
        self.gate.set()
        self.drip = None
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                fake.requests.append((time.monotonic(), self.path, self.headers))
                fake.gate.wait(30)
                user = self.path.rsplit("/", 1)[-1]
                answers = fake.answers.get(user, [(404, {"code": 10007}, {})])
                status, reply, headers = answers.pop(0) if len(answers) > 1 else answers[0]
                data = reply if isinstance(reply, bytes) else json.dumps(reply).encode()
                with contextlib.suppress(OSError):
                    self.send_response(status)
                    for name, value in headers.items():
                        self.send_header(name, value)
                    padding = b" " * 250 if fake.drip == "body" else b""
                    self.send_header("Content-Length", str(len(padding + data)))
                    if fake.drip == "headers":
                        self.flush_headers()
                        self.wfile.write(b"X-Slow: ")
                        self._drip(b"x" * 250)
                        self.wfile.write(b"\r\n")
                    self.end_headers()
                    self._drip(padding)
                    self.wfile.write(data)

            def _drip(self, data):
                for byte in data:
                    self.wfile.write(bytes([byte]))
                    time.sleep(0.02)

            def log_message(self, *a):
                pass

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.base = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        self.thread = threading.Thread(
            target=self.httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
        )
        self.thread.start()

    def answer(self, user, status, reply, headers=None):
        self.answers.setdefault(user, []).append((status, reply, headers or {}))

    @property
    def users(self):
        """The users asked about, in the order the requests came in."""
        return [path.rsplit("/", 1)[-1] for _, path, _ in self.requests]

    def close(self):
        self.gate.set()
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join()


class RoleLookupTest(unittest.TestCase):
    def setUp(self):
        self.discord = FakeDiscord()
        self.addCleanup(self.discord.close)
        patcher = mock.patch.object(roles, "DISCORD_API", self.discord.base + "/api/v10")
        patcher.start()
        self.addCleanup(patcher.stop)
        self.log = io.StringIO()
        redirect = contextlib.redirect_stdout(self.log)
        redirect.__enter__()
        self.addCleanup(redirect.__exit__, None, None, None)
        self.lookup = roles.RoleLookup(CONFIG)
        # Runs before the clean-ups above, so no worker is left mid-request.
        self.addCleanup(self._drain)

    def _drain(self):
        self.discord.gate.set()
        self._until(lambda: self.lookup._worker is None)

    def _until(self, condition):
        deadline = time.monotonic() + 10
        while not condition():
            if time.monotonic() > deadline:
                self.fail("gave up waiting")
            time.sleep(0.005)

    def settled(self, user):
        """Ask until the answer is no longer "pending"."""
        answer = {}

        def done():
            answer.update(self.lookup.ask(user))
            return answer["status"] != "pending"

        self._until(done)
        return answer

    # ── what Discord is sent, and what its answers mean ───────────────────

    def test_a_member_is_pending_then_done_with_the_role_ids(self):
        self.discord.answer(ALICE, 200, {"roles": ["41", "42"], "nick": "Al"})
        self.assertEqual(self.lookup.ask(ALICE), PENDING)
        self.assertEqual(self.settled(ALICE), _member("41", "42"))

    def test_a_member_without_roles_is_still_a_member(self):
        self.discord.answer(ALICE, 200, {"roles": []})
        self.assertEqual(self.settled(ALICE), _member())

    def test_the_request_names_the_guild_the_user_the_bot_and_the_agent(self):
        with mock.patch.dict(os.environ, {"AUTH_USER_AGENT": "ExampleMUD/1.0"}):
            self.settled(ALICE)
        ((_, path, headers),) = self.discord.requests
        self.assertEqual(path, f"/api/v10/guilds/{GUILD}/members/{ALICE}")
        self.assertEqual(headers["Authorization"], f"Bot {BOT_TOKEN}")
        self.assertEqual(headers["User-Agent"], "ExampleMUD/1.0")

    def test_unknown_member_is_not_a_member(self):
        self.discord.answer(ALICE, 404, {"message": "Unknown Member", "code": 10007})
        self.assertEqual(self.settled(ALICE), NOT_A_MEMBER)

    def test_anything_else_is_failed(self):
        for status, reply in (
            (404, {"message": "Unknown Guild", "code": 10004}),
            (404, {"message": "Unknown User", "code": 10013}),
            (404, {"message": "404: Not Found", "code": 0}),
            (404, {}),
            (404, [10007]),
            (404, b"<html>not found</html>"),
            (401, {"message": "401: Unauthorized", "code": 0}),
            (403, {"message": "Missing Access", "code": 50001}),
            (403, {"code": 10007}),
            (500, {"code": 10007}),
            (503, b"upstream error"),
            (200, b"<html>hello</html>"),
            (200, b""),
            (200, b"[" * 100000),
            (200, []),
            (200, {}),
            (200, {"code": 10007}),
            (200, {"roles": None}),
            (200, {"roles": "41"}),
            (200, {"roles": ["41", 42]}),
            (200, {"roles": ["everyone"]}),
            (202, {"roles": ["41"]}),
        ):
            with self.subTest(status=status, reply=reply if len(reply) < 80 else "long"):
                self.discord.answers.clear()
                self.discord.answer(ALICE, status, reply)
                self.assertEqual(self.settled(ALICE), FAILED)

    def test_an_oversized_reply_is_failed(self):
        self.discord.answer(ALICE, 200, {"roles": ["41"], "x": "y" * roles.MAX_REPLY})
        self.assertEqual(self.settled(ALICE), FAILED)

    def test_a_redirect_is_failed_and_the_token_does_not_follow_it(self):
        elsewhere = FakeDiscord()
        self.addCleanup(elsewhere.close)
        elsewhere.answer(ALICE, 200, {"roles": ["41"]})
        self.discord.answer(ALICE, 302, {}, {"Location": f"{elsewhere.base}/{ALICE}"})
        self.assertEqual(self.settled(ALICE), FAILED)
        self.assertEqual(elsewhere.requests, [])

    def test_a_timeout_is_failed(self):
        self.discord.gate.clear()
        with mock.patch.object(providers, "_FETCH_TIMEOUT", 0.1):
            self.assertEqual(self.settled(ALICE), FAILED)

    def test_a_reply_sent_byte_by_byte_is_failed_at_the_deadline(self):
        # Five seconds a reply, and no single read ever times out.
        self.discord.answer(ALICE, 200, {"roles": ["41"]})
        for part in ("headers", "body"):
            with self.subTest(part), mock.patch.object(roles, "LOOKUP_DEADLINE", 0.3):
                self.discord.drip = part
                self.assertEqual(self.settled(ALICE), FAILED)
        self.discord.drip = None
        self.assertEqual(self.settled(ALICE), _member("41"))

    def test_an_unreachable_discord_is_failed(self):
        with mock.patch.object(roles, "DISCORD_API", "http://127.0.0.1:1"):
            self.assertEqual(self.settled(ALICE), FAILED)

    # ── what is kept, and for how long ────────────────────────────────────

    def test_failed_is_told_once_and_the_next_request_looks_again(self):
        self.discord.answer(ALICE, 500, {})
        self.discord.answer(ALICE, 200, {"roles": ["41"]})
        self.assertEqual(self.settled(ALICE), FAILED)
        self.assertEqual(self.lookup.ask(ALICE), PENDING)
        self.assertEqual(self.settled(ALICE), _member("41"))

    def test_a_known_answer_is_given_again_without_a_lookup(self):
        self.discord.answer(ALICE, 200, {"roles": ["41"]})
        self.settled(ALICE)
        for _ in range(3):
            self.assertEqual(self.lookup.ask(ALICE), _member("41"))
        self.assertEqual(self.discord.users, [ALICE])

    def test_an_answer_older_than_60_seconds_is_looked_up_again(self):
        self.assertEqual(roles.RESULT_TTL, 60)
        self.discord.answer(ALICE, 200, {"roles": ["41"]})
        self.discord.answer(ALICE, 200, {"roles": ["42"]})
        self.settled(ALICE)
        later = time.monotonic() + 61
        with mock.patch.object(roles, "_now", lambda: later):
            self.assertEqual(self.lookup.ask(ALICE), PENDING)
            self.assertEqual(self.settled(ALICE), _member("42"))

    def test_sweep_drops_old_answers_that_nobody_fetched_and_keeps_fresh_ones(self):
        self.discord.answer(ALICE, 500, {})
        self.lookup.ask(ALICE)
        self.lookup.ask(BOB)
        self._until(lambda: len(self.lookup._results) == 2)
        self.lookup.sweep()
        self.assertEqual(set(self.lookup._results), {ALICE, BOB})
        later = time.monotonic() + 61
        with mock.patch.object(roles, "_now", lambda: later):
            self.lookup.sweep()
        self.assertEqual(self.lookup._results, {})

    # ── one worker, a bounded queue ───────────────────────────────────────

    def test_two_requests_for_one_user_make_one_lookup(self):
        self.discord.gate.clear()
        for _ in range(5):
            self.assertEqual(self.lookup.ask(ALICE), PENDING)
        self.discord.gate.set()
        self.settled(ALICE)
        self.assertEqual(self.discord.users, [ALICE])

    def test_one_request_is_out_at_a_time_and_users_go_in_order(self):
        self.discord.gate.clear()
        users = [str(400000000000000000 + n) for n in range(5)]
        for user in users:
            self.lookup.ask(user)
        self._until(lambda: self.discord.requests)
        time.sleep(0.1)
        self.assertEqual(self.discord.users, users[:1])
        self.discord.gate.set()
        self.assertEqual(self.settled(users[-1]), NOT_A_MEMBER)
        self.assertEqual(self.discord.users, users)

    def test_beyond_a_queue_of_200_is_failed_and_not_remembered(self):
        self.assertEqual(roles.MAX_QUEUE, 200)
        self.discord.gate.clear()
        users = [str(400000000000000000 + n) for n in range(200)]
        for user in users:
            self.assertEqual(self.lookup.ask(user), PENDING)
        self.assertEqual(self.lookup.ask(ALICE), FAILED)
        self.assertEqual(self.lookup.ask(users[-1]), PENDING)
        self.discord.gate.set()
        self.settled(users[-1])
        self.assertEqual(self.lookup.ask(ALICE), PENDING)
        self.assertEqual(self.settled(ALICE), NOT_A_MEMBER)

    def test_a_fetch_that_raises_is_failed_and_the_next_still_runs(self):
        def fetch(cfg, user):
            if user == ALICE:
                raise RuntimeError(f"broke on {user} with {cfg.bot_token}")
            return NOT_A_MEMBER

        self.lookup = roles.RoleLookup(CONFIG, fetch=fetch)
        self.lookup.ask(ALICE)
        self.lookup.ask(BOB)
        self.assertEqual(self.settled(ALICE), FAILED)
        self.assertEqual(self.settled(BOB), NOT_A_MEMBER)
        self.assertIn("RuntimeError", self.log.getvalue())
        self.assertNotIn(ALICE, self.log.getvalue())
        self.assertNotIn(BOT_TOKEN, self.log.getvalue())

    def test_a_worker_that_died_is_replaced_at_the_next_request(self):
        with (
            mock.patch.object(threading, "excepthook"),
            mock.patch.object(roles.RoleLookup, "_settle", side_effect=OSError),
        ):
            self.lookup.ask(ALICE)
            self.lookup._worker.join(10)
        self.assertEqual(self.settled(ALICE), NOT_A_MEMBER)

    def test_a_request_that_finds_the_queue_full_also_replaces_a_dead_worker(self):
        with (
            mock.patch.object(threading, "excepthook"),
            mock.patch.object(roles.RoleLookup, "_settle", side_effect=OSError),
            mock.patch.object(roles, "MAX_QUEUE", 1),
        ):
            self.lookup.ask(ALICE)
            self.lookup._worker.join(10)
        with mock.patch.object(roles, "MAX_QUEUE", 1):
            self.assertEqual(self.lookup.ask(BOB), FAILED)
        self._until(lambda: self.lookup._worker is None)
        self.assertEqual(self.discord.users, [ALICE])

    # ── a rate limit ──────────────────────────────────────────────────────

    def test_a_429_waits_as_long_as_discord_asks_and_sends_nothing_meanwhile(self):
        self.discord.answer(ALICE, 429, {"retry_after": 0.6, "global": False})
        self.discord.answer(ALICE, 200, {"roles": ["41"]})
        self.lookup.ask(ALICE)
        self._until(lambda: "rate limited" in self.log.getvalue())
        self.assertEqual(self.lookup.ask(ALICE), PENDING)
        self.assertEqual(self.lookup.ask(BOB), PENDING)
        self.assertEqual(self.settled(BOB), NOT_A_MEMBER)
        self.assertEqual(self.lookup.ask(ALICE), _member("41"))
        self.assertEqual(self.discord.users, [ALICE, ALICE, BOB])
        first, second, _ = [when for when, _, _ in self.discord.requests]
        self.assertGreaterEqual(second - first, 0.6)

    def test_the_retry_after_header_alone_is_enough(self):
        self.discord.answer(ALICE, 429, b"<html>slow down</html>", {"Retry-After": "1"})
        self.discord.answer(ALICE, 200, {"roles": []})
        self.assertEqual(self.settled(ALICE), _member())
        first, second = [when for when, _, _ in self.discord.requests]
        self.assertGreaterEqual(second - first, 1)

    # ── the log ───────────────────────────────────────────────────────────

    def test_a_refusal_is_logged_by_status_and_code_only(self):
        self.discord.answer(ALICE, 403, {"message": f"no {ALICE} {BOT_TOKEN}", "code": 50001})
        self.settled(ALICE)
        self.assertEqual(
            self.log.getvalue().splitlines(),
            ["[auth] discord roles: lookup failed: 403 50001"],
        )

    def test_no_log_line_holds_the_token_or_a_user(self):
        echo = f"{ALICE} {BOT_TOKEN}"
        for status, reply, headers in (
            (200, {"roles": ["41"]}, {}),
            (404, {"code": 10007, "message": echo}, {}),
            (404, {"code": echo}, {}),
            (401, echo.encode(), {}),
            (500, {"code": [echo]}, {}),
            (302, {}, {"Location": f"/{ALICE}?{BOT_TOKEN}"}),
        ):
            self.discord.answers.clear()
            self.discord.answer(ALICE, status, reply, headers)
            self.settled(ALICE)
            self.lookup._results.clear()
        self.discord.answers.clear()
        self.discord.answer(ALICE, 429, {"retry_after": 0, "message": echo})
        self.discord.answer(ALICE, 200, b"no json " + echo.encode())
        self.settled(ALICE)
        with mock.patch.object(roles, "DISCORD_API", "http://127.0.0.1:1"):
            self.settled(ALICE)
        log = self.log.getvalue()
        self.assertIn("rate limited", log)
        self.assertNotIn(ALICE, log)
        self.assertNotIn(BOT_TOKEN, log)
