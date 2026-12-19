import base64
import email
import email.policy
import os
import unittest
from unittest import mock

from mudauth import mail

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
            7,
            None,
        ):
            with self.subTest(to=to):
                self.assertIsNotNone(mail.message_problem(to, "s", "t", None))

    def test_a_recipient_of_254_characters_is_accepted(self):
        to = "a" * (254 - len("@mud.example")) + "@mud.example"
        self.assertEqual(len(to), 254)
        self.assertIsNone(mail.message_problem(to, "s", "t", None))

    def test_a_subject_with_a_control_character_is_refused(self):
        for subject in ("a\nb", "a\rb", "a\r\nBcc: x@evil.example", "a\x00b", "a\tb"):
            with self.subTest(subject=subject):
                self.assertIsNotNone(
                    mail.message_problem("a@mud.example", subject, "t", None)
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


if __name__ == "__main__":
    unittest.main()
