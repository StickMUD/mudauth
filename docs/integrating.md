# Integrating a game with mudauth

The contract is plain HTTP over loopback, so any game server can adopt it. The
sequence every integration implements:

1. On connect, send `Char.Login.Default {"version":2,"type":["oauth","password-credentials"]}`.
2. When the player picks a provider on *your* sign-in screen, generate a UUID `nonce`
   and call `GET /auth/login/<provider>/<nonce>`. Do **not** follow the 302 — read
   the `Location` header (or build `public_base + /auth/login/<provider>/<nonce>`
   from `GET /auth/providers`) and send it to the client as
   `Char.Login.URL {"url":..,"nonce":..,"provider":..}`. Print it as a clickable
   link for clients without GMCP.
3. Poll `GET /auth/token-poll?nonce=<nonce>` every 2 seconds. `202
   {"status":"pending"}` means keep waiting; `200 {"provider","provider_id","username"}`
   is the verified identity. Stop on your own 10-minute timer: an expired or
   already-consumed nonce also answers `202`, not an error.
4. Map `provider:provider_id` to an account in your own store. Mint a reconnect
   token if you support `Char.Login.Token` / `Char.Login.Reconnect`.
5. If the player cancels, `POST /auth/login-cancel {"nonce":..}`.

The `nonce` must be a real UUID; anything else is rejected with 400. Only providers
that appear in `GET /auth/providers` are configured; show nothing else on the menu.
The response also carries `public_base`, so the game needs no URL configuration of
its own.

Full status-code contract: [protocol.md](protocol.md).

If the service has `AUTH_SERVICE_TOKEN` configured (recommended; see
[deploy.md](deploy.md) for the migration order), every request your game makes must
carry that same value in the `X-Auth-Service-Token` header, or the loopback exemption
is refused and your poll falls through to the ordinary (and, for a loopback-started
flow, unsatisfiable) origin-IP check. `mudauth.client.request()` and the LDMud efun
below add this header automatically from the game's own environment; a from-scratch
HTTP integration must add it itself. The token must be `A-Z a-z 0-9 _ -` only —
`mudauth.client.request()` silently omits the header rather than send anything
outside that charset, and the service refuses to start on a token it would
never receive.

If the service has mail set up, `GET /auth/providers` reports `"mail": true`, and the
game can send a confirmation code. `POST /mail/send` with
`{"to":"player@mud.example","subject":"Your Example MUD code","text":"Your code is {code}.","code_digits":6}`
answers `202 {"id":..,"code":"042917"}`. The service has drawn the code, put it in
place of `{code}`, and started sending. Store `code` with the player's record and compare it
with what they type. Then poll `GET /mail/result?id=<id>` every second or two until
`status` is `"sent"` or `"failed"`; a result is kept for ten minutes. `"sent"` means
Google accepted the message, which does not confirm delivery. Mail requires
`AUTH_SERVICE_TOKEN`, so the game must send `X-Auth-Service-Token` on these calls too.
The other statuses (400, 403, 404, 429, 503) are in [protocol.md](protocol.md).

If the service has a Discord bot set up, `GET /auth/providers` reports
`"discord_roles": true`, and the game can ask which roles a player has in your Discord
server. Call `GET /discord/roles?user=<id>` with the `provider_id` of a player who signed
in with Discord:

1. `{"status":"pending"}` means that the service is asking Discord. Ask again every few
   seconds, and stop after ten tries or so; a later check can start over.
2. `{"status":"done","member":true,"roles":["<role id>",…]}` is the answer. Compare role
   **ids**, not names: a name can change. `"member":false` means that Discord says the
   player is not in the server.
3. `{"status":"failed"}` means that Discord did not say. **Never read it as "no roles".**
   Keep what you knew before and check again later. The same goes for giving up on
   `pending`, for any other HTTP status, and for a service that is down.

The service answers at once from memory, so a game whose HTTP call blocks can use it. An
answer is up to a minute old. Like mail, this needs `AUTH_SERVICE_TOKEN`. To set up the
bot, see [providers.md](providers.md#discord-roles-optional).

## LDMud

    pip install "mudauth[ldmud]"

registers the python efun `string auth_service_request(string method, string path, string body)`,
returning a JSON string `{"status": int, "body": string}` (status 0 when the service
is down — fall back to password login). Only `GET` and `POST` are accepted; any other
method also returns status 0. Set `AUTH_SERVICE_URL` in the driver's environment if
the listener is not on `http://127.0.0.1:7700`, and `AUTH_SERVICE_TOKEN` if the
service requires it (read at call time, so no particular process start order is
needed relative to the environment). Restart the driver after installing; efuns load
at start.

The package must go into the interpreter the **driver's own embedded Python**
imports from — an isolated installer such as pipx will not serve the efun even
though it works fine for running the service itself (see [deploy.md](deploy.md)).
A `pip install --user` is the usual choice, but it writes to the user site of
whichever account runs pip, so run it **as the account the driver process runs
under**, with the driver's interpreter. If you install as another account, the
driver never searches that site, `auth_service_request` fails to import at driver
start, and logins quietly fall back to whatever the game does without the efun:

    sudo -u <driver-account> -H <driver-python> -m pip install --user "mudauth[ldmud]"

On Debian 12+ (PEP 668), add `--break-system-packages`, which only affects the
user site. Then check that the driver's account can import it:

    sudo -u <driver-account> -H <driver-python> -c "import mudauth, mudauth.ldmud; print(mudauth.__version__)"

The user site comes from the environment, not only the account: `-H` sets `HOME`
to the account's home directory. If the driver starts with a different `HOME`, or
with `PYTHONUSERBASE` set, pass the same value to both commands instead of `-H`
(`sudo -u <driver-account> env HOME=/srv/mud <driver-python> ...`). Otherwise the
install and the check both use a site the driver never searches.
`<driver-python> -m site`, run with the driver's environment, prints the
`sys.path` and `USER_SITE` the driver uses. If it reports `ENABLE_USER_SITE: False`
(for example because `PYTHONNOUSERSITE` is set), the driver ignores the user site
entirely, so install into a directory on that `sys.path` instead.

## Anything with an HTTP client (Evennia, Node, Go, ...)

Call the endpoints directly. `mudauth.client.request()` is a thin `urllib` wrapper
you can read as a reference; it is not required. If you write your own client and the
service has `AUTH_SERVICE_TOKEN` set, send it as `X-Auth-Service-Token` on every
request — otherwise your game's own loopback polls are indistinguishable from an
ordinary remote caller and are bound by the origin-IP check like anyone else.

## Reference implementation

StickMUD (LDMud) implements the full flow including account linking and
reconnect tokens: <https://github.com/StickMUD/StickMUD> — see
`src/bin/daemons/oauth_d.c`, `src/bin/daemons/account_d.c`, `src/secure/login.c`.
