# language: Python 3.11, file: security.py
# password hashing, duration parsing, HMAC-signed license tokens
import base64
import hashlib
import hmac
import json
import re
import secrets
import time

import bcrypt

import config

# supported duration units, seconds each
_UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800, "mo": 2592000}
_TOKEN = re.compile(r"(\d+)(mo|[smhdw])")

_LIFETIME_WORDS = {"lifetime", "perm", "permanent", "forever", "inf", "infinite"}


def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")


def verify_password(password: str, password_hash: str) -> bool:
    try:
        return bcrypt.checkpw(password.encode("utf-8"), password_hash.encode("utf-8"))
    except (ValueError, TypeError):
        return False


def compare_secret(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def parse_duration(text: str) -> int | None:
    """Return seconds for the given spec, or None for lifetime. Raises ValueError."""
    normalized = text.strip().lower().replace(" ", "")
    if normalized in _LIFETIME_WORDS:
        return None

    total = 0
    position = 0
    for match in _TOKEN.finditer(normalized):
        if match.start() != position:
            raise ValueError("invalid duration")
        total += int(match.group(1)) * _UNITS[match.group(2)]
        position = match.end()

    if position != len(normalized) or total <= 0:
        raise ValueError("invalid duration")
    return total


def _b64_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64_decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def sign_token(username: str, hwid: str, ttl: int | None = None) -> str:
    """Token is base64(payload).base64(hmac) — stateless, verifiable, expires."""
    lifetime = config.TOKEN_TTL if ttl is None else ttl
    payload = {
        "u": username,
        "h": hwid,
        "e": int(time.time()) + lifetime,
        "n": secrets.token_hex(8),
    }
    raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    signature = hmac.new(config.TOKEN_SECRET.encode("utf-8"), raw, hashlib.sha256).digest()
    return f"{_b64_encode(raw)}.{_b64_encode(signature)}"


def verify_token(token: str) -> dict | None:
    """Validate signature and expiry, return payload on success."""
    if not token or token.count(".") != 1:
        return None

    raw_b64, sig_b64 = token.split(".", 1)
    try:
        raw = _b64_decode(raw_b64)
        signature = _b64_decode(sig_b64)
    except (ValueError, TypeError):
        return None

    expected = hmac.new(config.TOKEN_SECRET.encode("utf-8"), raw, hashlib.sha256).digest()
    if not hmac.compare_digest(signature, expected):
        return None

    try:
        payload = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None

    if not isinstance(payload, dict) or payload.get("e", 0) < int(time.time()):
        return None
    return payload
