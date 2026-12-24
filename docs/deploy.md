# Deploying mudauth

A long-lived loopback listener managed by **systemd**, fronted by **nginx**
terminating TLS via **certbot**. The MUD never accepts inbound HTTP — nginx proxies
the public `/auth/` path to `127.0.0.1:7700`, and the game talks to the same loopback
port.

```text
Browser ──HTTPS──> nginx (mud.example:443) ──/auth/──> 127.0.0.1:7700 (this service)
Game    ──loopback ────────────────────────────────────> 127.0.0.1:7700
```

## 1. Install

Create an unprivileged user for the service and install the package as that user:

```bash
sudo adduser --system --group --home /home/mudauth mudauth
sudo -u mudauth -H pipx install mudauth     # or: pip install --user mudauth
```

Requirements: Python 3.11+ and the standard library. `mudauth` has no runtime
dependencies. (`mudauth apple-secret` is the one exception — it needs the optional
`apple` extra, and you only ever run it by hand.) `pipx` itself must be installed
system-wide (`sudo apt install pipx`) for the `sudo -u` invocation to find it; the
`pip install --user` alternative has the same effect.

That install puts the entry point at `/home/mudauth/.local/bin/mudauth`, which is
where the shipped systemd unit expects it. It is on the `mudauth` user's `PATH`, not
on yours — every later command in this guide either runs as root or names that path
in full.

The service is stateless, so there is no data directory to provision.

### Get the support files

`.env.example` and everything under `deploy/` are **not** installed by the package —
`pipx`/`pip` ship only the Python code and the `mudauth` entry point. Every `sudo cp`
in the steps below copies from a checkout of the source repository, so fetch one now,
as your own admin user:

```bash
git clone https://github.com/StickMUD/mudauth.git ~/mudauth-src
cd ~/mudauth-src
# Match the support files to the version pipx installed -- main may be ahead.
git checkout "v$(mudauth --version | cut -d' ' -f2)"
```

No git? Download and unpack the tarball instead:

```bash
ver="$(mudauth --version | cut -d' ' -f2)"
curl -fsSL "https://github.com/StickMUD/mudauth/archive/refs/tags/v${ver}.tar.gz" \
  | tar xz -C ~ && cd ~/"mudauth-${ver}"
```

Run the rest of this guide from that directory. Nothing on the host depends on it
afterwards — it is only a source of files to copy — so you can delete it once the
service is up.

## 2. Configure the environment

```bash
sudo mkdir -p /etc/mudauth
sudo cp .env.example /etc/mudauth/.env
sudo chown root:mudauth /etc/mudauth/.env && sudo chmod 640 /etc/mudauth/.env
sudoedit /etc/mudauth/.env
```

Set, at minimum:

- `AUTH_PUBLIC_BASE=https://mud.example` (the host root — the prefix BEFORE
  the service's own `/auth/*` routes; the game appends `/auth/login/...`)
- `AUTH_CALLBACK_URL=https://mud.example/auth/callback`
- `AUTH_BIND=127.0.0.1:7700`
- One or more provider `*_CLIENT_ID` / `*_CLIENT_SECRET` pairs. Only providers
  with **both** set appear in the login menu.

Register `https://mud.example/auth/callback` as the redirect URI in each
provider's developer console. See [providers.md](providers.md).

Also **recommended**, though not required to get a first login working:
`AUTH_SERVICE_TOKEN`, a shared secret that lets the service identify your game
by something only it can present, instead of only by the *absence* of
forwarding headers. See step 5 below for what it does and the order to turn
it on safely — set it here now, but do not restart the service with it until
your game is already sending it.

## 3. Install the systemd unit

**Before any restart of an already-running service** (this first install
included, but especially a later upgrade): `AUTH_TRUSTED_PROXY_HOPS` is
validated at startup and refuses to come up on a value that previously
clamped silently -- `0`, a negative number, or anything that is not a whole
number. Confirm `/etc/mudauth/.env` either **omits** the variable (the
default of `1` applies) or sets it to a **whole number ≥ 1** before you
restart. Skipping this check is not fatal -- the service exits cleanly with
`configuration error: ...` rather than serving with a degraded origin
binding -- but the restart is then not "safe to assume worked"; always watch
the next two commands for that message rather than just running
`enable --now` and moving on.

```bash
sudo cp deploy/mudauth.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now mudauth
systemctl status mudauth
journalctl -u mudauth -f
```

`systemctl status mudauth` reports `failed` with a `configuration error` line
under `Main PID` when this happens; `journalctl -u mudauth` carries the same
message the service printed to stderr, naming the offending variable.

The shipped unit sets `Environment=PYTHONUNBUFFERED=1`, so the journal
reflects reality promptly: Python block-buffers stdout when it is not a TTY
(always true under systemd), so without this, diagnostics — including the
`[auth][security]` lines — can sit unflushed for a long time before a burst
of writes flushes the buffer all at once, misleading anyone reading the
journal live during an incident. `server.py` also flushes every `print()`
itself, so this is belt and braces; if you write your own unit instead of
using the shipped one, set `PYTHONUNBUFFERED=1` there too.

> The shipped unit runs `ExecStart=/home/mudauth/.local/bin/mudauth serve`, which is
> where `pipx`/`pip --user` put the entry point for a home under `/home`. It sets
> `ProtectHome=read-only` so systemd can still execute it; if you installed
> somewhere outside `/home`, point `ExecStart` there and tighten to
> `ProtectHome=yes`.

## 4. Add the reverse proxy and TLS

Use whichever of the two sections below matches your web server. Skip the other one.

### nginx

Install the shipped `/auth/` location block as an nginx snippet:

```bash
sudo mkdir -p /etc/nginx/snippets
sudo cp deploy/nginx/mudauth.conf /etc/nginx/snippets/mudauth.conf
```

Then define the rate-limit zone once at `http{}` scope, and include the snippet from
the HTTPS `server { }` block that serves mud.example — the same block certbot manages:

```nginx
# http { } scope
limit_req_zone $binary_remote_addr zone=auth:10m rate=10r/s;
```

```nginx
# inside the mud.example server { } block
include snippets/mudauth.conf;
```

(If you would rather not keep a snippet file, paste the contents of
[`../deploy/nginx/mudauth.conf`](../deploy/nginx/mudauth.conf) into the `server { }`
block instead of the `include` line. The `limit_req_zone` still has to go at `http{}`
scope either way.)

Then obtain/renew TLS and reload:

```bash
sudo certbot --nginx -d mud.example -d www.mud.example
sudo nginx -t && sudo systemctl reload nginx
```

### Apache

Apache has no snippet-include convention to copy a file into, so these directives go
**inside** the HTTPS `<VirtualHost *:443>` that serves mud.example — the block certbot
manages, typically `/etc/apache2/sites-available/mud.example-le-ssl.conf`. Find it with
`sudo apache2ctl -S`:

```apache
ProxyPreserveHost On
RequestHeader set X-Forwarded-Proto "https"
RequestHeader set X-Real-IP "%{REMOTE_ADDR}s"
ProxyAddHeaders On
RequestHeader unset X-Auth-Service-Token

ProxyPass        /auth/ http://127.0.0.1:7700/auth/
ProxyPassReverse /auth/ http://127.0.0.1:7700/auth/
```

`ProxyAddHeaders On` is `mod_proxy`'s default, and it is what appends the client to
`X-Forwarded-For`. It is stated explicitly because turning it `Off` — a common privacy
hardening — would strip the forwarding headers, and every internet request would then
reach the service from `127.0.0.1` with nothing to distinguish it from the game's own
loopback calls: origin binding would be skipped entirely. The explicit `X-Real-IP` line
pins the other header the service reads rather than leaving it to an implicit default,
and overwrites any `X-Real-IP` the client sent. `RequestHeader unset X-Auth-Service-Token`
strips whatever a client sent in that header, the same way the explicit `X-Real-IP` line
overwrites a client-supplied one: without it, `mod_proxy` forwards an unrecognized client
header unchanged, and a caller who has learned `AUTH_SERVICE_TOKEN` could present it
through this proxy and claim the game's loopback exemption remotely.

Also suppress access logging for these requests. The request line carries the
`login_nonce`, `?code=` and Steam's signed assertion, so this vhost's `CustomLog` would
record live credentials for their 10-minute lifetime — the same exposure nginx's
`access_log off` closes. Amend the vhost's existing `CustomLog`, rather than adding a
second one:

```apache
SetEnvIf Request_URI "^/auth/" auth_request
CustomLog /var/log/apache2/mud.example-access.log combined env=!auth_request
```

Enable the modules once, then validate and reload:

```bash
sudo a2enmod proxy proxy_http headers setenvif
sudo certbot --apache -d mud.example -d www.mud.example
sudo apache2ctl configtest && sudo systemctl reload apache2
```

[`../deploy/apache/mudauth.conf`](../deploy/apache/mudauth.conf) is the same snippet
with commentary on canonical hosts, access logging, rate limiting, and running a second
instance. Do not `Include` it as a vhost of its own.

## 5. Point the running game at the service

- Set `AUTH_SERVICE_URL=http://127.0.0.1:7700` in the game's environment, matching
  `AUTH_BIND`.
- LDMud games: `pip install "mudauth[ldmud]"` to register the
  `auth_service_request` efun, then restart the driver so it loads. It must go into
  the Python interpreter your driver was built against, not the `mudauth` user's
  pipx environment — those are separate installs and the efun is loaded by the driver,
  and an isolated pipx venv is invisible to it. A `pip install --user` is the usual
  choice; run it as the account the driver runs under, because the driver never
  searches another account's user site:

  ```bash
  sudo -u <driver-account> -H <driver-python> -m pip install --user "mudauth[ldmud]"
  sudo -u <driver-account> -H <driver-python> -c "import mudauth, mudauth.ldmud; print(mudauth.__version__)"
  ```

  Add `--break-system-packages` to the install on Debian 12+ (PEP 668) — it only
  affects the user site. The second command checks that the driver's account can
  import it. If the driver starts with a `HOME` other than the account's home, or
  with `PYTHONUSERBASE` set, pass the same value instead of `-H`; see
  [integrating.md](integrating.md#ldmud).
- Everything else: call the endpoints directly. See [integrating.md](integrating.md).

The browser-facing base URL can be **derived automatically**: `GET /auth/providers`
reports `public_base` (the service's `AUTH_PUBLIC_BASE`), so a game can adopt it and
need no URL configuration of its own.

### Identifying the game with `AUTH_SERVICE_TOKEN` (recommended)

By default, the service tells the game's own loopback poll apart from a browser
request by the **absence** of `X-Forwarded-For`/`X-Real-IP` — a real browser request
arrives through your reverse proxy, which adds those headers; the game's own poll
doesn't have them. That is evidence of absence, not evidence of presence: if the
proxy ever stops adding those headers (`ProxyAddHeaders Off`, a hand-rolled vhost, a
different front end), every internet request then looks exactly like the game's own
loopback poll, and the origin check is skipped entirely — silently, with nothing in
the log to say so.

`AUTH_SERVICE_TOKEN` closes that gap by identifying the game with something only it
can present: a shared secret, sent as `X-Auth-Service-Token` on every request the
client makes, checked with `hmac.compare_digest`. Once the service is configured
with a token, the exemption requires a loopback peer, a matching token, **and**
that same absence of forwarding headers — the token tightens the rule, it does not
replace it. Both shipped proxy configs also strip a client-supplied copy of this
header before proxying, but the service does not rely on that alone: the check
reads the request directly, so even a hand-rolled vhost that forgot to strip it
still cannot hand the exemption to a caller arriving through the proxy. A valid
token from a non-loopback peer is still refused regardless, defense in depth.

**The service must not start requiring the token before the game is sending it.**
Getting the order backwards (service restarted first) is what takes logins down:

1. Set **the same value** as `AUTH_SERVICE_TOKEN` in both `/etc/mudauth/.env` and
   the game's environment (generate one with
   `python3 -c "import secrets; print(secrets.token_urlsafe(32))"`), but restart
   neither process yet. The token must be `A-Z a-z 0-9 _ -` only, which
   `secrets.token_urlsafe` already guarantees; the game's client silently drops
   anything outside that charset instead of sending it, and the service refuses
   to start rather than expect a secret its only caller can never present.
   Surrounding whitespace is stripped on both sides, so a stray trailing space
   from a copy-paste is harmless.
2. **Restart the game** (or its driver) first. It now reads `AUTH_SERVICE_TOKEN`
   from its own environment at call time and sends `X-Auth-Service-Token` on every
   request. The service, still running its old process with the token unset,
   ignores the header and keeps using the legacy header-absence rule — this step is
   a no-op from the service's point of view, so logins are unaffected.
3. Confirm the game can still reach the service (`GET /auth/healthz` through
   whatever check your game exposes) before touching the service's config.
4. **Restart the service** (`sudo systemctl restart mudauth`). From this restart
   on, the loopback exemption requires the token; the game has been sending it
   since step 2, so nothing breaks. `journalctl -u mudauth` should show `auth
   service token: configured` in the startup line — confirm it.
5. Confirm end-to-end: start a login, complete it in a browser, and watch it
   resolve to an account exactly as before. Watch for any
   `[auth][security] ... loopback exemption denied` lines in the service's log,
   which would mean the game is *not* actually sending a valid token despite
   step 2 — investigate before considering the migration complete.

**If it goes wrong** (the service was restarted before the game, or the two
`AUTH_SERVICE_TOKEN` values don't match): every loopback poll from the game now
falls through to the ordinary origin-IP check, which it fails for a loopback-started
flow, so **players see logins hang and time out** rather than being compromised —
this fails closed, not open. Recovery is immediate and has no data-loss risk: unset
(or fix) `AUTH_SERVICE_TOKEN` in the service's `.env` and restart the service again;
that reinstates the legacy header-absence rule and logins resume. There is no
persistent state to repair — the service holds nothing but in-flight, short-TTL
login attempts, which simply time out and can be retried.

Unset is a fully supported, permanent option too, not just a rollback step: the
service keeps working exactly as it does today, with a startup warning reminding
you the gap exists.

## 6. Verify

`pipx install` puts the entry point in the installing user's home, so `mudauth` is on
the `mudauth` user's `PATH`, not yours. Call it by the absolute path the systemd unit
uses:

```bash
sudo -u mudauth /home/mudauth/.local/bin/mudauth check --env-file /etc/mudauth/.env
curl -fsS https://mud.example/auth/healthz      # public path via the proxy
curl -fsS http://127.0.0.1:7700/auth/providers  # loopback, on the server
```

`mudauth check` prints the public base, the bind address, and the enabled providers
with their callback URLs. It warns about:

- a public base that is not `https://` — including the unconfigured default
  `http://localhost:7700`, which is fine only while you are testing locally;
- a public base that already ends in `/auth` (which would produce `/auth/auth/*` URLs);
- an `AUTH_BIND` that is not a loopback address — the listener has no authentication
  of its own and must sit behind your proxy;
- no provider configured at all, which is an install nobody can sign in to;
- any provider with only one of its two credentials set;
- an `AUTH_BRAND_URL`, `AUTH_BRAND_LOGO_URL` or `AUTH_BRAND_ACCENT` that is set
  but unusable, which the browser page ignores;
- a mail setup that is partial or invalid, or complete without `AUTH_SERVICE_TOKEN`.
  Mail stays off in either case (see step 7);
- a Discord role lookup that is partial or invalid, or complete without
  `AUTH_SERVICE_TOKEN`. It stays off in either case; see
  [providers.md](providers.md#discord-roles-optional).

It also reports `AUTH_SERVICE_TOKEN: configured` or `AUTH_SERVICE_TOKEN: not set` —
informational, not a problem it counts, since unset is a supported default — so you
can confirm which state you are in before and after the migration in step 5.

It then probes `/auth/healthz` on `AUTH_SERVICE_URL` if that is set, otherwise on the
`AUTH_BIND` listener. It exits 0 when clean and 1 when it found problems, so it is
usable from a monitoring script.

| Symptom | Check |
|---------|-------|
| Logins hang/time out right after setting `AUTH_SERVICE_TOKEN` | The service was restarted before the game, or the two `AUTH_SERVICE_TOKEN` values don't match. See step 5's migration order; the immediate fix is to unset (or correct) the token in the service's `.env` and restart the service again. |
| `[auth][security] ... loopback exemption denied` in the service log | A loopback caller presented a missing or wrong token *and no forwarding header* — an ordinary browser request always carries one via your reverse proxy, so this line does not fire for those; it fires only for something calling the service directly, on-box. If this is the game itself, its `AUTH_SERVICE_TOKEN` does not match the service's; if it isn't, treat it as a genuine local probe worth investigating. |
| Mail stays off: `mudauth check` says `mail: off`, `/auth/providers` says `"mail": false`, or `mail-test` says 403 or 503 | 503 means the running service has mail off. Run `mudauth check` with the service's env file and fix each warning under `mail: off`, then restart the service: it reads the settings only at startup. 403 means the service refused `mail-test` as a caller. Run it on the service's host with `--env-file /etc/mudauth/.env`, so it sends the same `AUTH_SERVICE_TOKEN` as the running service, and with `AUTH_SERVICE_URL` unset or pointing at the loopback listener rather than at your proxy. See step 7. |
| Mail worked, then every message fails, and the log shows `token refresh failed: ... invalid_grant` | The refresh token expired or was revoked. If the consent screen's audience is External with publishing status Testing, Google expires the token after seven days: move it to In production first. Then run `mudauth mail-authorize` again, replace `MAIL_GMAIL_REFRESH_TOKEN` in the env file, and restart the service. See step 7. |

In game, the provider list should now offer your configured providers. Until then
the flow falls back to whatever login your game does with no providers configured.

## 7. Optional: sending mail

`mudauth` can send mail for the game, such as a code that confirms a player's address.
It sends through a Gmail mailbox with the Gmail API, over HTTPS; there is no SMTP
server to run. Nothing in steps 1-6 needs mail, and it stays off until every setting
below is in place.

Mail needs `AUTH_SERVICE_TOKEN` (step 5). The `/mail/` endpoints answer only the
trusted loopback caller, and without the token that caller is recognized only by the
absence of forwarding headers, so the service keeps mail off until the token is set.
Your reverse proxy needs no change, because the game calls `/mail/` over loopback.
A proxy that maps a prefix to the service root forwards `/mail/` like any other
path. The trusted-caller rule refuses such a request with 403: it arrives with a
forwarding header, and the caller does not hold the token.

Gmail sends as the mailbox that gave consent. `MAIL_FROM` must be that mailbox's
address or one of its "Send mail as" addresses. It holds exactly one address, with or
without a display name, such as `Example MUD <noreply@mud.example>`.

### Set up the Google project

Use a separate Google Cloud project just for mail. In a project of its own, any of the
three audiences in step 3 (Internal, Personal, or External with publishing status In
production) is safe. If you reuse the project that already serves Google sign-in, its
audience must stay **External** with publishing status **In production**. The audience
applies to the whole project: **Internal** would stop players outside your organization
from signing in, and **Personal** can only be chosen when a project is created.

1. In the Google Cloud console, select or create a project, open the API Library,
   find **Gmail API** and click **Enable**
   ([direct link](https://console.cloud.google.com/apis/enableflow;apiid=gmail.googleapis.com)).
2. Open **Google Auth platform** and fill in **Branding**.
3. Under **Audience**, pick a user type whose refresh tokens do not expire after
   seven days:
   - **Internal**, if the mailbox belongs to a Google Workspace organization. Only
     accounts in that organization can give consent.
   - **Personal**. Only the Google account that created the app can give consent.
     There is no verification, no unverified-app screen and no seven-day expiry.
     Google makes this a one-time choice: the app cannot later switch to or from
     External or Internal.
   - **External**, with publishing status **In production**. Until Google verifies
     the app, the consent screen shows an unverified-app warning, which the mailbox
     owner clicks past.

   Do not leave the app External with publishing status **Testing**. Google then
   issues refresh tokens that expire after seven days, and mail stops a week after
   you set it up.
4. Under **Data Access**, add the scope
   `https://www.googleapis.com/auth/gmail.send` ("Send email on your behalf"). Google
   classes it as Sensitive.
5. Under **Clients**, click **Create client** and choose the application type
   **Desktop app**. `mudauth mail-authorize` needs this type. Copy the client ID and
   the client secret.

### Authorize the mailbox

Add the client and the sender to `/etc/mudauth/.env`:

```bash
MAIL_GMAIL_CLIENT_ID=1234567890-abc.apps.googleusercontent.com
MAIL_GMAIL_CLIENT_SECRET=...
MAIL_FROM=noreply@mud.example
# MAIL_MAX_PER_HOUR=60
```

Then run the one-time consent on the server:

```bash
sudo -u mudauth /home/mudauth/.local/bin/mudauth mail-authorize --env-file /etc/mudauth/.env
```

`mail-authorize` listens on `127.0.0.1`, on a free port unless you pass `--port`,
and prints Google's consent URL and an `ssh -L` command for that port. Google
redirects your browser back to that loopback address, so the browser has to reach
the server's port: from your own machine, run the printed `ssh -L` command, then open
the URL there. (With `--port`, you know the port in advance and can open the tunnel
first.) Sign in as the mailbox that will send the mail and allow access. The command
waits up to five minutes, exchanges Google's answer for a refresh token, using PKCE,
and prints one line:

```text
MAIL_GMAIL_REFRESH_TOKEN=...
```

Put that line in `/etc/mudauth/.env`. The refresh token lets anyone who holds it,
together with the client secret, send mail as this mailbox, so keep it out of chat,
tickets and shell history.

### Turn it on and test it

```bash
sudo systemctl restart mudauth
sudo -u mudauth /home/mudauth/.local/bin/mudauth check --env-file /etc/mudauth/.env
sudo -u mudauth /home/mudauth/.local/bin/mudauth mail-test --env-file /etc/mudauth/.env you@mud.example
```

The startup line in `journalctl -u mudauth` ends in `mail: on`, and `mudauth check`
prints `mail: on, sending as noreply@mud.example`. `mail-test` sends one message
through the running service and waits up to 30 seconds for the result. It has to
run on the service's host with the service's `AUTH_SERVICE_TOKEN`, which the env file
supplies. `mail-test: sent` means Google accepted the message. To see that it
arrived, check the inbox, spam folder included.

`MAIL_MAX_PER_HOUR` (default 60) caps how many messages the service accepts in any
rolling hour. Over the cap, `/mail/send` answers 429.

### When the refresh token stops working

Google stops honoring a refresh token when it goes unused for six months, when the
mailbox's password changes, or when the mailbox owner revokes the app's access. Under
an External audience in Testing, it also expires after seven days. Every send then
fails, and the log shows `[auth] mail: token refresh failed: <status> invalid_grant`.
Run `mudauth mail-authorize` again, replace `MAIL_GMAIL_REFRESH_TOKEN` in the env
file, and restart the service.

### What the service logs about mail

- Each send: the recipient's domain and the outcome, as
  `[auth] mail: sent — domain=mud.example` or `[auth] mail: failed — domain=mud.example`.
- A failure: Google's HTTP status and machine-readable error code, as
  `[auth] mail: token refresh failed: <status> <code>` or
  `[auth] mail: send failed: <status> <code>`. If Google cannot be reached, only the
  error's class name.
- A token reply that holds no access token:
  `[auth] mail: token reply <status> had no access token`.
- An unexpected error while sending: `[auth] mail: send raised <Class>`, with only the
  exception's class name.
- A refused caller: `[auth][security] mail-send: refused — peer=<peer> claimed=<origin>`
  (or `mail-result`), with the peer address and the claimed origin.
- At startup: each missing or invalid `MAIL_*` setting by name, never its value, and
  `mail: on` or `mail: off` in the banner.

The service never logs the full address, the subject, the body, a code, the refresh
token, an access token, the client secret, or Google's free-text error messages.
