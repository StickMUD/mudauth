# Changelog

## 0.4.0 — 2026-12-24

- Add: optional Discord role lookup. `GET /discord/roles?user=<id>` tells the
  game which roles a user has in one Discord server, so it can act on them.
  A worker thread asks Discord; the endpoint answers at once with `pending`,
  `done` or `failed`. It answers only the trusted loopback caller, and stays
  off unless `AUTH_SERVICE_TOKEN` is set.
- New optional env vars `DISCORD_BOT_TOKEN` and `DISCORD_GUILD_ID`.
  `/auth/providers` gains a `discord_roles` field, and the startup banner says
  `discord roles: on` or `discord roles: off`. `mudauth check` reports the
  settings.
- Improve: `mudauth.client.request()`, and with it the LDMud efun, logs a failed
  request without the query, which can hold a sign-in nonce or a Discord id.
- Improve: `mudauth.client.request()`, and with it the LDMud efun, waits at most
  2 seconds for an answer to `/discord/roles`, since the game stands still
  meanwhile. Every other request still waits up to 10.

## 0.3.0 — 2026-12-18

- Add: optional mail. `POST /mail/send` sends one plain-text message
  through the Gmail API on a worker thread and can put a numeric code,
  drawn from `secrets`, into the text; `GET /mail/result` reports whether
  Google accepted it. Both answer only the trusted loopback caller, and
  mail stays off unless `AUTH_SERVICE_TOKEN` is set.
- New optional env vars `MAIL_GMAIL_CLIENT_ID`, `MAIL_GMAIL_CLIENT_SECRET`,
  `MAIL_GMAIL_REFRESH_TOKEN`, `MAIL_FROM` and `MAIL_MAX_PER_HOUR`
  (default 60). `/auth/providers` gains a `mail` field, and the startup
  banner says `mail: on` or `mail: off`.
- New commands: `mudauth mail-authorize` runs Google's one-time consent
  and prints the refresh token; `mudauth mail-test` sends a test message
  through the running service. `mudauth check` reports the mail settings.

## 0.2.0 — 2026-11-27

- Improve: the browser page players see after signing in is redesigned for
  phones and desktops, follows the browser's light or dark setting, and
  says plainly whether the sign-in worked. Every HTML response, errors
  included, now gets this page instead of bare text.
- New optional env vars `AUTH_BRAND_URL`, `AUTH_BRAND_LOGO_URL` and
  `AUTH_BRAND_ACCENT` brand that page. An unusable value is ignored with a
  startup log line, and `mudauth check` reports it.

## 0.1.1 — 2026-08-30

- Fix: `--env-file` (on `serve` and `check`) no longer crashes with a raw
  traceback when the file is missing, unreadable, or a directory — it now
  reports `[auth] configuration error: ...` and exits 2, like every other
  bad configuration value. This matters for `brew services`: the tap's
  documented first-run path runs `mudauth serve --env-file ...` under
  `keep_alive true`, and a user who starts the service before creating that
  file previously got a crashloop instead of one clear, actionable error.

## 0.1.0 — 2026-08-30

First public release, extracted from the auth service of an existing LDMud game.

- Stateless `/auth/*` broker for Discord, GitHub, Google, Microsoft, Apple, Twitch, Facebook, Steam.
- `mudauth serve`, `mudauth check`, `mudauth apple-secret`.
- `mudauth.client.request()` and the optional LDMud `auth_service_request` efun.
- New optional env vars `AUTH_BRAND_NAME`, `AUTH_USER_AGENT` and
  `AUTH_TRUSTED_PROXY_HOPS`.
