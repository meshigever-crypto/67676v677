# language: Python 3.11, file: db.py
# sqlite persistence: licenses + audit trail
import sqlite3
import threading
import time

import config

_LOCK = threading.Lock()
_conn = sqlite3.connect(config.DB_PATH, check_same_thread=False)
_conn.row_factory = sqlite3.Row
_conn.execute("PRAGMA journal_mode=WAL")
_conn.execute("PRAGMA foreign_keys=ON")


def init() -> None:
    with _LOCK:
        _conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                username      TEXT COLLATE NOCASE PRIMARY KEY,
                password_hash TEXT NOT NULL,
                expires_at    INTEGER,
                hwid          TEXT,
                last_seen     INTEGER NOT NULL DEFAULT 0,
                created_at    INTEGER NOT NULL,
                created_by    TEXT
            );
            CREATE TABLE IF NOT EXISTS audit (
                id     INTEGER PRIMARY KEY AUTOINCREMENT,
                ts     INTEGER NOT NULL,
                action TEXT NOT NULL,
                target TEXT,
                actor  TEXT,
                detail TEXT
            );
            """
        )
        _conn.commit()


def _audit_locked(action: str, target: str, actor: str, detail: str) -> None:
    _conn.execute(
        "INSERT INTO audit (ts, action, target, actor, detail) VALUES (?, ?, ?, ?, ?)",
        (int(time.time()), action, target, actor, detail),
    )
    _conn.commit()


def audit(action: str, target: str, actor: str, detail: str = "") -> None:
    with _LOCK:
        _audit_locked(action, target, actor, detail)


def create_user(username: str, password_hash: str, expires_at: int | None, actor: str) -> bool:
    with _LOCK:
        try:
            _conn.execute(
                "INSERT INTO users (username, password_hash, expires_at, created_at, created_by)"
                " VALUES (?, ?, ?, ?, ?)",
                (username, password_hash, expires_at, int(time.time()), actor),
            )
            _conn.commit()
        except sqlite3.IntegrityError:
            return False
        _audit_locked("create", username, actor, f"expires_at={expires_at}")
        return True


def delete_user(username: str, actor: str) -> bool:
    with _LOCK:
        cursor = _conn.execute("DELETE FROM users WHERE username = ?", (username,))
        _conn.commit()
        if cursor.rowcount == 0:
            return False
        _audit_locked("delete", username, actor, "")
        return True


def get_user(username: str) -> sqlite3.Row | None:
    with _LOCK:
        return _conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()


def touch(username: str) -> None:
    with _LOCK:
        _conn.execute(
            "UPDATE users SET last_seen = ? WHERE username = ?",
            (int(time.time()), username),
        )
        _conn.commit()


def bind_hwid(username: str, hwid: str) -> None:
    with _LOCK:
        _conn.execute("UPDATE users SET hwid = ? WHERE username = ?", (hwid, username))
        _conn.commit()


def active_users(window: int) -> list[sqlite3.Row]:
    cutoff = int(time.time()) - window
    with _LOCK:
        return _conn.execute(
            "SELECT username, expires_at, last_seen FROM users"
            " WHERE last_seen >= ? ORDER BY last_seen DESC",
            (cutoff,),
        ).fetchall()


def is_expired(row: sqlite3.Row) -> bool:
    expires_at = row["expires_at"]
    return expires_at is not None and expires_at < int(time.time())
