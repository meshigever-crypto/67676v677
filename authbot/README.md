# Cheat License Bot

Discord admin bot plus the HTTP auth API your cheat client calls. SQLite store, bcrypt passwords, HMAC-signed expiring tokens, HWID lock, heartbeat-based online list.

## Files

| File | Role |
|---|---|
| `main.py` | starts bot + API together |
| `bot.py` | `/createuser`, `/deleteuser`, `/activeusers` |
| `api.py` | `POST /api/auth`, `POST /api/heartbeat`, `GET /api/ping` |
| `db.py` | sqlite schema and queries |
| `security.py` | bcrypt, duration parser, token sign/verify |
| `config.py` | env settings |
| `client_example.py` | stdlib client smoke test |

## Setup

1. Create a Discord application at https://discord.com/developers/applications, add a bot, copy the token.
2. Invite it with scopes `bot` and `applications.commands`. No privileged intents needed.
3. Install deps and configure:

```
cd authbot
python -m pip install -r requirements.txt
copy .env.example .env
```

4. Fill `.env`:

- `DISCORD_TOKEN` — bot token
- `GUILD_ID` — your server id (instant command sync; omit for global)
- `ADMIN_IDS` — your Discord user id(s), comma separated
- `TOKEN_SECRET` — `python -c "import secrets; print(secrets.token_hex(32))"`

5. Run:

```
python main.py
```

## Commands

Only ids in `ADMIN_IDS` can run these. Responses are ephemeral.

- `/createuser username: password: expire:` — `expire` accepts `1d`, `12h`, `30d`, `2w`, `1mo`, combinations like `1d12h`, or `lifetime`.
- `/deleteuser username: password:` — deletes only if the password matches.
- `/activeusers` — licenses seen by the API within `ONLINE_WINDOW` seconds (default 300).

Passwords are typed as slash-command options. Discord does not post option values publicly, but run these from a private admin channel so they stay out of sight.

## API contract

### `POST /api/auth`

```json
{"username": "demo", "password": "demo123", "hwid": "machine-fingerprint"}
```

First success binds `hwid` to the account. Later logins from a different hwid get `403 hwid mismatch`.

```json
{"ok": true, "token": "...", "ttl": 3600, "expires_at": 1730000000}
```

Errors: `400` missing fields, `401` bad credentials, `403` expired or hwid mismatch.

### `POST /api/heartbeat`

```json
{"token": "..."}
```

Re-checks signature, account, expiry, and hwid; updates `last_seen` so the user shows in `/activeusers`. Send every 60s. When the token expires, the client calls `/api/auth` again.

## Client integration notes

- Build the hwid once at startup from stable machine data (volume serial, CPU id, motherboard uuid — hash them).
- Store the token in memory, heartbeat every 60s, re-auth on `401`.
- Point `BASE_URL` at your API host. For remote clients put the API behind TLS (Caddy/nginx/Cloudflare) — plain HTTP exposes the password on the wire.
- Reject `ok: false` at launch and gate the cheat features behind it.

## Operational notes

- `auth.db` is the whole license state; back it up.
- The audit table records create, delete, bind, and failed auth.
- SQLite here is single-process; plenty for a cheat license panel. If you scale past ~100 concurrent heartbeats, move to Postgres and a shared cache for `last_seen`.
- Add per-IP rate limiting on `/api/auth` if the endpoint is public; brute force is otherwise cheap.
