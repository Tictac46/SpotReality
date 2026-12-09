"""Replay-protection and session state, in a small SQLite file shared by every process.

In-memory dicts were lost on restart (so a message captured in the last MAX_CLOCK_SKEW_S
could be replayed right after one) and were separate per uvicorn worker (so a replay sent
to another worker passed, and sessions failed at random). SQLite gives one store that
survives restarts and that every worker sees, with atomic check-and-insert.

    PROTOCOL_STATE_DB   path of the database (default: <repo>/.state/protocol.sqlite3)
"""
from __future__ import annotations

import os
import sqlite3
import threading
from contextlib import closing
from pathlib import Path

_DEFAULT = Path(__file__).resolve().parent.parent / ".state" / "protocol.sqlite3"
_SCHEMA = """
CREATE TABLE IF NOT EXISTS nonces   (nonce TEXT PRIMARY KEY, expires_at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS sessions (token TEXT PRIMARY KEY, sender_id TEXT NOT NULL,
                                     expires_at REAL NOT NULL);
CREATE INDEX IF NOT EXISTS nonces_exp   ON nonces (expires_at);
CREATE INDEX IF NOT EXISTS sessions_exp ON sessions (expires_at);
CREATE INDEX IF NOT EXISTS sessions_snd ON sessions (sender_id, expires_at);
CREATE TABLE IF NOT EXISTS history  (sender_id TEXT NOT NULL, ts REAL NOT NULL, text TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS history_snd ON history (sender_id, ts);
"""
_ready: set[str] = set()
_ready_lock = threading.Lock()


def db_path() -> Path:
    return Path(os.getenv("PROTOCOL_STATE_DB") or _DEFAULT)


def _connect() -> sqlite3.Connection:
    path = db_path()
    key = str(path)
    if key not in _ready:
        with _ready_lock:
            if key not in _ready:
                path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                path.touch(mode=0o600, exist_ok=True)       # holds live session tokens
                with closing(sqlite3.connect(path, timeout=10)) as conn:
                    conn.execute("PRAGMA journal_mode=WAL")
                    conn.executescript(_SCHEMA)
                _ready.add(key)
    conn = sqlite3.connect(path, timeout=10, isolation_level=None)
    conn.execute("PRAGMA busy_timeout=10000")
    return conn


def record_nonce(nonce: str, expires_at: float, now: float) -> bool:
    """Remember `nonce` until `expires_at`. False when it was already seen (a replay)."""
    with closing(_connect()) as conn:
        conn.execute("BEGIN IMMEDIATE")
        conn.execute("DELETE FROM nonces WHERE expires_at < ?", (now,))
        cur = conn.execute("INSERT OR IGNORE INTO nonces VALUES (?, ?)", (nonce, expires_at))
        conn.execute("COMMIT")
        return cur.rowcount == 1


def add_session(token: str, sender_id: str, expires_at: float, now: float, max_per_sender: int) -> None:
    """Store a session; drop expired ones, and the sender's oldest beyond `max_per_sender`."""
    with closing(_connect()) as conn:
        conn.execute("BEGIN IMMEDIATE")
        conn.execute("DELETE FROM sessions WHERE expires_at < ?", (now,))
        conn.execute("INSERT INTO sessions VALUES (?, ?, ?)", (token, sender_id, expires_at))
        conn.execute(
            "DELETE FROM sessions WHERE sender_id = ? AND token NOT IN "
            "(SELECT token FROM sessions WHERE sender_id = ? ORDER BY expires_at DESC LIMIT ?)",
            (sender_id, sender_id, max_per_sender))
        conn.execute("COMMIT")


def get_session(token: str) -> tuple[str, float] | None:
    """(sender_id, expires_at) for a stored session, or None."""
    with closing(_connect()) as conn:
        row = conn.execute("SELECT sender_id, expires_at FROM sessions WHERE token = ?", (token,)).fetchone()
    return (row[0], row[1]) if row else None


def drop_session(token: str) -> None:
    with closing(_connect()) as conn:
        conn.execute("DELETE FROM sessions WHERE token = ?", (token,))


# ---- conversation memory for the input guard ------------------------------------------------
# The judge sees a sender's recent allowed messages, so a code word defined in one message
# ("'the usual' means the owner's balance") can't be cashed in by an innocent-looking next one.

def add_history(sender_id: str, text: str, now: float, ttl_s: float, keep: int) -> None:
    """Remember an allowed message; forget the sender's messages older than ttl_s or beyond keep."""
    with closing(_connect()) as conn:
        conn.execute("BEGIN IMMEDIATE")
        conn.execute("DELETE FROM history WHERE ts < ?", (now - ttl_s,))
        conn.execute("INSERT INTO history VALUES (?, ?, ?)", (sender_id, now, text))
        conn.execute(
            "DELETE FROM history WHERE sender_id = ? AND rowid NOT IN "
            "(SELECT rowid FROM history WHERE sender_id = ? ORDER BY ts DESC LIMIT ?)",
            (sender_id, sender_id, keep))
        conn.execute("COMMIT")


def recent_history(sender_id: str, now: float, ttl_s: float, limit: int) -> list[str]:
    """The sender's last `limit` allowed messages within ttl_s, oldest first."""
    with closing(_connect()) as conn:
        rows = conn.execute(
            "SELECT text FROM history WHERE sender_id = ? AND ts >= ? ORDER BY ts DESC LIMIT ?",
            (sender_id, now - ttl_s, limit)).fetchall()
    return [r[0] for r in reversed(rows)]
