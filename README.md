# mudauth

Sign in to your MUD with Discord, GitHub, Google, Microsoft, Apple, Twitch, Facebook, or Steam.
`mudauth` is a small, **stateless** OAuth/OIDC broker for games that implement the
[GMCP Authentication standard](https://wiki.mudlet.org/w/Standards:GMCP_Authentication) — supported today by Mudlet 5 and LociTerm.

- **No database.** It verifies a provider identity and hands `{provider, provider_id, username}` to your game once. Your game stays the source of truth for accounts and characters.
- **No dependencies.** Python 3.11+ standard library only. One process, one env file.
- **No inbound port on the game.** The game polls `mudauth` over loopback; only `mudauth` sits behind your TLS proxy.
- **Eight providers**, each enabled by environment variables — a client id and secret for the seven OAuth/OIDC providers, a single Web API key for Steam.

## Install

    pipx install mudauth            # or: pip install mudauth
    brew install stickmud/tap/mudauth

## Run

    mudauth serve --env-file .env   # listens on 127.0.0.1:7700
    mudauth check --env-file .env   # validates config and reaches the running service

`.env` is yours to write: `AUTH_PUBLIC_BASE` and one provider's id and secret are
enough to start. `pip`/`pipx` install only the Python code and the `mudauth`
command, so the annotated template lives in the source rather than on your PATH —
take it from a checkout, from the sdist, or straight from the repository:

    curl -fsSLO https://raw.githubusercontent.com/StickMUD/mudauth/main/.env.example
    cp .env.example .env

Put a TLS reverse proxy in front of `AUTH_PUBLIC_BASE` and forward `/auth/` to the
loopback listener. See [docs/deploy.md](docs/deploy.md) for systemd, nginx, and Apache.

## Integrate your game

Your game starts a login with `GET /auth/login/<provider>/<nonce>`, hands the player
the returned URL over `Char.Login.URL`, and polls `GET /auth/token-poll?nonce=` until
the identity arrives. Full contract: [docs/protocol.md](docs/protocol.md).
Driver-specific notes (LDMud efun, Evennia, Node): [docs/integrating.md](docs/integrating.md).

LDMud games get a ready-made efun: `pip install "mudauth[ldmud]"` registers
`auth_service_request(method, path, body)`.

## Endpoints

| Method | Path | Purpose |
|--------|------|---------|
| GET | `/auth/providers` | List configured providers and the public base |
| GET | `/auth/login/<provider>/<nonce>` | Begin a login (302 to the provider) |
| GET | `/auth/callback?code=&state=` | OAuth redirect target |
| GET | `/auth/token-poll?nonce=` | Poll for the verified identity (returned once) |
| POST | `/auth/login-cancel` `{nonce}` | Drop a pending login |
| GET | `/auth/healthz` | Liveness check |
| POST | `/mail/send` `{to, subject, text, code_digits}` | Send one message through Gmail (optional; trusted caller only) |
| GET | `/mail/result?id=` | Whether that message was sent (trusted caller only) |
| GET | `/discord/roles?user=` | A user's roles in one Discord server (optional; trusted caller only) |

## Configuration

All settings are environment variables; `--env-file` loads a `KEY=VALUE` file.

| Variable | Default | Meaning |
|----------|---------|---------|
| `AUTH_BIND` | `127.0.0.1:7700` | Loopback listener. Never expose it. |
| `AUTH_PUBLIC_BASE` | `http://localhost:7700` | Browser-facing prefix *before* `/auth/*` |
| `AUTH_CALLBACK_URL` | `$AUTH_PUBLIC_BASE/auth/callback` | Redirect URI registered with each provider |
| `AUTH_BRAND_NAME` | `mudauth` | Name on the browser page players see after signing in |
| `AUTH_BRAND_URL` | unset | Your game's website; the browser page links to it |
| `AUTH_BRAND_LOGO_URL` | unset | `https://` image shown in the page's emblem and as its tab icon; without it, the name's first letter stands in |
| `AUTH_BRAND_ACCENT` | `#4f8fd8` | `#rgb` or `#rrggbb` color for the emblem's ring and tint, and focus outlines |
| `AUTH_TRUSTED_PROXY_HOPS` | `1` | Proxies that append to `X-Forwarded-For` between the browser and the service |
| `AUTH_SERVICE_TOKEN` | unset | Shared secret identifying the game to the loopback exemption; set the *same* value in the game's environment. Recommended — see [docs/deploy.md](docs/deploy.md) for the migration order. |
| `AUTH_USER_AGENT` | `mudauth/<version>` | Outbound User-Agent; set it to name your game |
| `<PROVIDER>_CLIENT_ID` / `_CLIENT_SECRET` | — | Enables that provider |
| `<PROVIDER>_CALLBACK_URL` | `$AUTH_CALLBACK_URL` | Per-provider override |
| `STEAM_API_KEY` | — | Steam uses OpenID 2.0; the key is only for the persona lookup |
| `MAIL_GMAIL_CLIENT_ID` / `_CLIENT_SECRET` | — | The Google OAuth client mail is sent through |
| `MAIL_GMAIL_REFRESH_TOKEN` | — | Printed by `mudauth mail-authorize` |
| `MAIL_FROM` | — | The sending address: the Gmail mailbox that gave consent, or one of its "Send mail as" addresses |
| `MAIL_MAX_PER_HOUR` | `60` | Messages accepted in any rolling hour; more answer 429 |
| `DISCORD_BOT_TOKEN` | — | The bot that looks up roles in your Discord server |
| `DISCORD_GUILD_ID` | — | The id of that server; the bot must be in it |

Mail is off unless `MAIL_GMAIL_CLIENT_ID`, `MAIL_GMAIL_CLIENT_SECRET`,
`MAIL_GMAIL_REFRESH_TOKEN`, `MAIL_FROM` and `AUTH_SERVICE_TOKEN` are all set. A partial
or invalid setup is logged at startup and reported by `mudauth check`. Setup steps:
[docs/deploy.md](docs/deploy.md#7-optional-sending-mail).

The role lookup is off unless `DISCORD_BOT_TOKEN`, `DISCORD_GUILD_ID` and
`AUTH_SERVICE_TOKEN` are all set, and is logged and reported the same way. Setup steps:
[docs/providers.md](docs/providers.md#discord-roles-optional).

One more variable belongs to the *game* side, not the service: `AUTH_SERVICE_URL`
(default `http://127.0.0.1:7700`) names the loopback listener the game talks to.

Provider registration walkthroughs: [docs/providers.md](docs/providers.md).

## Security model

Random per-flow `state` (CSRF); client-generated `nonce` with a 10-minute TTL; the
identity is returned exactly once and forgotten; non-loopback pollers must come from
the IP that started the flow; provider secrets never leave the service. Loopback
callers are trusted — the listener must stay on loopback. `X-Forwarded-For` and
`X-Real-IP` are believed only from a loopback peer (your reverse proxy), and only
the rightmost `X-Forwarded-For` element — the hop your proxy appended — is read, so
a caller cannot name its own origin. If two proxies append to the header, set
`AUTH_TRUSTED_PROXY_HOPS=2`.

Count the appending proxies exactly. Reading too few hops back binds every login to one
of your own proxies' addresses instead of the player's; reading too many reads an
element the client wrote whenever a client pads the header. The value is validated at
startup — a non-integer or anything below 1 stops the service with a message rather
than being clamped — and the effective count is printed in the startup banner. When a
request's forwarding header is not the shape that count promises, or carries something
that is not an IP address, the service logs an `[auth][security]` line and refuses the
request; it never falls back to the loopback peer, which would make every origin match.

That "loopback caller" test is itself worth strengthening: by default it rests on the
*absence* of `X-Forwarded-For`/`X-Real-IP`, which a proxy that stops adding them (a
misconfiguration, not an attack) can erase for every internet caller at once. Set
`AUTH_SERVICE_TOKEN` to the same value in the service's environment and the game's, and
the exemption instead requires a loopback peer, a matching `X-Auth-Service-Token`
header, **and** that same header absence — the token tightens the legacy rule, it does
not replace it, so a caller who learns the token still cannot claim the exemption
through the proxy. Unset is a supported, backward-compatible default — the service warns
at startup — but see [docs/deploy.md](docs/deploy.md) for the order to turn it on without
taking logins down.

The `/mail/` endpoints answer only that trusted caller: a loopback peer with no
forwarding header and a matching `X-Auth-Service-Token`. Mail never turns on without the
token. Every other caller gets 403 before any other check, whether mail is on or not,
and the refusal is logged as an `[auth][security]` line. A proxy that maps a prefix to
the service root forwards `/mail/` like any other path. The trusted-caller rule refuses
such a request: it arrives with a forwarding header, and the caller does not hold the
token. The mail log records the recipient's domain and the outcome, never the full
address, the subject, the body, a code or a token.

Both shipped proxy configs turn access logging off for `/auth/`, because the request
line carries the nonce and the authorization code. Report vulnerabilities per
[SECURITY.md](SECURITY.md).

## Test

    python -m unittest discover -s tests -v

## Credits and license

Originally built as the auth service for [StickMUD](https://stickmud.com), following
the pattern proven by [MUDdown](https://github.com/MUDdown/MUDdown). MIT licensed —
see [LICENSE](LICENSE).
