"""SQLite storage for the OAuth side. Codes, access tokens, refresh tokens and consent-request ids are stored ONLY as SHA-256 hashes.

(Registered client secrets are the one exception: the SDK compares the presented secret with the stored one, so it must be kept as issued.
A client secret alone gets nobody a token: the owner's passphrase + one-time code on the consent page is still required.)

Revoking a grant kills every access and refresh token that came from it, immediately, because every token check joins the grants table.
"""
import hashlib
import os
import sqlite3
import threading
import time
from contextlib import contextmanager
from datetime import datetime, timezone


def sha(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


class OAuthDB:
    def __init__(self, path: str):
        self.path = path
        os.makedirs(os.path.dirname(os.path.abspath(path)), mode=0o700, exist_ok=True)
        self._lock = threading.RLock()
        self._db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA synchronous=FULL")
        self._db.executescript(
            """
            CREATE TABLE IF NOT EXISTS clients (client_id TEXT PRIMARY KEY, info TEXT NOT NULL, created_at REAL NOT NULL, approved INTEGER NOT NULL DEFAULT 0);
            CREATE TABLE IF NOT EXISTS pending (req_hash TEXT PRIMARY KEY, client_id TEXT NOT NULL, params TEXT NOT NULL,
                                                created_at REAL NOT NULL, expires_at REAL NOT NULL, attempts INTEGER NOT NULL DEFAULT 0);
            CREATE TABLE IF NOT EXISTS grants (grant_id TEXT PRIMARY KEY, client_id TEXT NOT NULL, label TEXT NOT NULL, scopes TEXT NOT NULL,
                                               resource TEXT NOT NULL, created_at REAL NOT NULL, expires_at REAL NOT NULL, revoked_at REAL);
            CREATE TABLE IF NOT EXISTS codes (code_hash TEXT PRIMARY KEY, grant_id TEXT NOT NULL, data TEXT NOT NULL, expires_at REAL NOT NULL, used INTEGER NOT NULL DEFAULT 0);
            CREATE TABLE IF NOT EXISTS access (hash TEXT PRIMARY KEY, grant_id TEXT NOT NULL, expires_at REAL NOT NULL);
            CREATE TABLE IF NOT EXISTS refresh (hash TEXT PRIMARY KEY, grant_id TEXT NOT NULL, scopes TEXT NOT NULL, expires_at REAL NOT NULL, used_at REAL);
            CREATE TABLE IF NOT EXISTS failures (ts REAL NOT NULL);
            CREATE TABLE IF NOT EXISTS lockouts (id INTEGER PRIMARY KEY AUTOINCREMENT, started REAL NOT NULL, until REAL NOT NULL);
            CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, kind TEXT NOT NULL, detail TEXT NOT NULL);
            """
        )

    # ---- low level -----------------------------------------------------------
    def one(self, sql, args=()):
        with self._lock:
            return self._db.execute(sql, args).fetchone()

    def all(self, sql, args=()):
        with self._lock:
            return self._db.execute(sql, args).fetchall()

    def run(self, sql, args=()) -> int:
        with self._lock:
            return self._db.execute(sql, args).rowcount

    @contextmanager
    def tx(self):
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                yield self._db
                self._db.execute("COMMIT")
            except BaseException:
                self._db.execute("ROLLBACK")
                raise

    # ---- events (owner-readable record of OAuth activity; never any secret) --
    def event(self, kind: str, detail: str) -> None:
        ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        self.run("INSERT INTO events (ts, kind, detail) VALUES (?, ?, ?)", (ts, kind, detail[:300]))

    # ---- consent lockout (escalating) -------------------------------------------------------------
    LOCK_BASE = 900.0          # first lock: 15 minutes
    LOCK_CAP = 86400.0         # never longer than a day
    LOCK_AFTER = 5             # wrong answers inside the window
    LOCK_WINDOW = 900.0

    def record_failure(self, now: float):
        """Count one wrong answer. When five land inside the window, start a lock that is 4x longer than the previous one
        (15 min, 1 h, 4 h, 16 h, 24 h) if earlier locks happened in the last 24 h. Returns the lock's end time, or None."""
        with self.tx() as c:
            c.execute("INSERT INTO failures (ts) VALUES (?)", (now,))
            (n,) = c.execute("SELECT COUNT(*) FROM failures WHERE ts > ?", (now - self.LOCK_WINDOW,)).fetchone()
            if n < self.LOCK_AFTER:
                return None
            (earlier,) = c.execute("SELECT COUNT(*) FROM lockouts WHERE started > ?", (now - 86400,)).fetchone()
            until = now + min(self.LOCK_BASE * (4 ** earlier), self.LOCK_CAP)
            c.execute("INSERT INTO lockouts (started, until) VALUES (?, ?)", (now, until))
            c.execute("DELETE FROM failures")
            return until

    def locked_until(self, now: float):
        row = self.one("SELECT MAX(until) FROM lockouts WHERE until > ?", (now,))
        return row[0] if row and row[0] else None

    def clear_failures(self) -> None:
        self.run("DELETE FROM failures")

    def unlock(self) -> None:
        """Owner command: lift any lock and forget recent failures."""
        self.run("DELETE FROM lockouts")
        self.run("DELETE FROM failures")

    # ---- registration window (the owner opens it; it closes by itself) -------------------------------
    def arm_registration(self, now: float, minutes: int = 15, uses: int = 5) -> float:
        """Owner command: let new connectors register for a short while, a limited number of times. Returns the time the window closes."""
        until = now + minutes * 60
        with self.tx() as c:
            c.execute("INSERT INTO kv (k, v) VALUES ('reg_window', ?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (f"{until!r}|{int(uses)}",))
        return until

    def disarm_registration(self) -> None:
        self.run("DELETE FROM kv WHERE k='reg_window'")

    @staticmethod
    def _window(raw):
        try:
            until, uses = raw.split("|")
            return float(until), int(uses)
        except (ValueError, AttributeError):
            return None

    def registration_status(self, now: float):
        """(closes_at, uses_left) while a window is open; None when it is shut, used up or expired."""
        row = self.one("SELECT v FROM kv WHERE k='reg_window'")
        win = self._window(row[0]) if row else None
        return win if win and win[0] > now and win[1] > 0 else None

    def use_registration(self, now: float) -> bool:
        """Take one use from the open window, atomically (two connectors cannot both take the last one). False if there is nothing to take."""
        with self.tx() as c:
            row = c.execute("SELECT v FROM kv WHERE k='reg_window'").fetchone()
            win = self._window(row[0]) if row else None
            if not win or win[0] <= now or win[1] <= 0:
                return False
            c.execute("UPDATE kv SET v=? WHERE k='reg_window'", (f"{win[0]!r}|{win[1] - 1}",))
            return True

    # ---- one-time-code replay guard ----------------------------------------------
    def totp_last(self) -> int:
        row = self.one("SELECT v FROM kv WHERE k='totp_last'")
        return int(row[0]) if row else -1

    def advance_totp(self, counter: int) -> bool:
        """Atomically record a used time-step. False if it (or a newer one) was already used."""
        with self.tx() as c:
            row = c.execute("SELECT v FROM kv WHERE k='totp_last'").fetchone()
            if row and int(row[0]) >= counter:
                return False
            c.execute("INSERT INTO kv (k, v) VALUES ('totp_last', ?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (str(counter),))
            return True

    # ---- grants -------------------------------------------------------------------
    def active_grants(self, now: float = None):
        now = now if now is not None else time.time()
        return self.all("SELECT grant_id, client_id, label, scopes, created_at, expires_at FROM grants WHERE revoked_at IS NULL AND expires_at > ? ORDER BY created_at", (now,))

    def revoke_grant(self, grant_id: str, now: float = None) -> int:
        now = now if now is not None else time.time()
        n = self.run("UPDATE grants SET revoked_at=? WHERE grant_id=? AND revoked_at IS NULL", (now, grant_id))
        self.run("DELETE FROM access WHERE grant_id=?", (grant_id,))
        return n

    def revoke_label(self, label: str, now: float = None) -> int:
        now = now if now is not None else time.time()
        ids = [r[0] for r in self.all("SELECT grant_id FROM grants WHERE label=? AND revoked_at IS NULL", (label,))]
        return sum(self.revoke_grant(i, now) for i in ids)

    def revoke_all(self, now: float = None) -> int:
        """The panic button for OAuth: every grant, every token, every waiting consent request."""
        now = now if now is not None else time.time()
        n = self.run("UPDATE grants SET revoked_at=? WHERE revoked_at IS NULL", (now,))
        self.run("DELETE FROM access")
        self.run("DELETE FROM pending")
        self.run("DELETE FROM codes")
        self.disarm_registration()                   # and nobody can register a new connector until the owner opens a window again
        return n

    def purge(self, now: float) -> None:
        self.run("DELETE FROM pending WHERE expires_at < ?", (now,))
        self.run("DELETE FROM codes WHERE expires_at < ?", (now - 3600,))
        self.run("DELETE FROM access WHERE expires_at < ?", (now - 3600,))
        self.run("DELETE FROM refresh WHERE expires_at < ?", (now - 86400,))
        self.run("DELETE FROM failures WHERE ts < ?", (now - 86400,))
        self.run("DELETE FROM lockouts WHERE until < ?", (now - 2 * 86400,))
        self.run("DELETE FROM events WHERE id <= (SELECT COALESCE(MAX(id), 0) FROM events) - 5000")
        self.run("DELETE FROM clients WHERE approved=0 AND created_at < ?", (now - 86400,))
