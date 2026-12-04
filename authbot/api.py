# language: Python 3.11, file: api.py
# HTTP surface the cheat client calls: POST /api/auth, POST /api/heartbeat
from aiohttp import web

import config
import db
import security


def _error(message: str, status: int) -> web.Response:
    return web.json_response({"ok": False, "error": message}, status=status)


async def _read_json(request: web.Request) -> dict | None:
    try:
        data = await request.json()
    except Exception:
        return None
    return data if isinstance(data, dict) else None


async def handle_auth(request: web.Request) -> web.Response:
    data = await _read_json(request)
    if data is None:
        return _error("invalid json", 400)

    username = str(data.get("username", "")).strip()
    password = str(data.get("password", ""))
    hwid = str(data.get("hwid", "")).strip()
    if not username or not password or not hwid:
        return _error("missing username, password or hwid", 400)

    row = db.get_user(username)
    if row is None or not security.verify_password(password, row["password_hash"]):
        db.audit("auth_fail", username, "api", "bad credentials")
        return _error("invalid credentials", 401)
    if db.is_expired(row):
        db.audit("auth_fail", row["username"], "api", "expired")
        return _error("license expired", 403)

    # first successful login locks the machine id
    if row["hwid"] is None:
        db.bind_hwid(row["username"], hwid)
        db.audit("hwid_bind", row["username"], "api", hwid[:16])
        row = db.get_user(row["username"])
    elif not security.compare_secret(row["hwid"], hwid):
        db.audit("auth_fail", row["username"], "api", "hwid mismatch")
        return _error("hwid mismatch", 403)

    db.touch(row["username"])
    token = security.sign_token(row["username"], hwid)
    return web.json_response(
        {
            "ok": True,
            "token": token,
            "ttl": config.TOKEN_TTL,
            "expires_at": row["expires_at"],
        }
    )


async def handle_heartbeat(request: web.Request) -> web.Response:
    data = await _read_json(request)
    if data is None:
        return _error("invalid json", 400)

    payload = security.verify_token(str(data.get("token", "")))
    if payload is None:
        return _error("invalid or expired token", 401)

    row = db.get_user(payload["u"])
    if row is None:
        return _error("unknown user", 401)
    if db.is_expired(row):
        return _error("license expired", 403)
    if not security.compare_secret(row["hwid"] or "", payload["h"]):
        return _error("hwid mismatch", 403)

    db.touch(row["username"])
    return web.json_response({"ok": True, "expires_at": row["expires_at"]})


async def handle_ping(request: web.Request) -> web.Response:
    return web.json_response({"ok": True})


def build_app() -> web.Application:
    app = web.Application()
    app.router.add_post("/api/auth", handle_auth)
    app.router.add_post("/api/heartbeat", handle_heartbeat)
    app.router.add_get("/api/ping", handle_ping)
    return app
