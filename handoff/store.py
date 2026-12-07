"""SQLite storage for the handoff notebook.

Append-only: there is deliberately NO delete or edit-in-place function. Every save is a new version, so a bad or poisoned note
can be rolled back by the owner (handoffctl rollback). The audit table records who did what, never the note contents.
"""
import os
import re
import sqlite3
import threading
from datetime import datetime, timezone

from .guards import find_hidden, find_secrets, normalise_newlines

PROJECT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._ -]{0,63}$")
MAX_SUMMARY = 8000
MAX_NEXT = 4000
MAX_QUERY = 200
DAILY_WRITE_CAP = 200
MAX_PROJECTS = 200
MAX_DB_BYTES = 256 * 1024 * 1024        # refuse new notes beyond this (the owner can archive); bounds disk use by any client
AUDIT_KEEP = 100_000                    # newest audit rows kept
SEARCH_WINDOW = 2000                    # search looks at the newest saves only, so one query can never scan the whole file


class StoreError(ValueError):
    """A request the store refuses; the message is safe to show to the caller."""


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class Store:
    def __init__(self, path: str):
        self.path = path
        folder = os.path.dirname(os.path.abspath(path))
        os.makedirs(folder, mode=0o700, exist_ok=True)
        self._lock = threading.Lock()
        self._audit_inserts = 0
        self._db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA synchronous=FULL")
        self._db.executescript(
            """
            CREATE TABLE IF NOT EXISTS handoffs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                project TEXT NOT NULL,
                version INTEGER NOT NULL,
                summary TEXT NOT NULL,
                next_steps TEXT NOT NULL,
                client TEXT NOT NULL,
                created_at TEXT NOT NULL,
                UNIQUE (project, version)
            );
            CREATE TABLE IF NOT EXISTS audit (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts TEXT NOT NULL,
                client TEXT NOT NULL,
                tool TEXT NOT NULL,
                project TEXT,
                size INTEGER,
                ok INTEGER NOT NULL,
                note TEXT
            );
            """
        )

    # ---- validation -------------------------------------------------------
    @staticmethod
    def check_project(project: str) -> str:
        if not isinstance(project, str) or not PROJECT_RE.fullmatch(project):
            raise StoreError("Project names use letters, digits, spaces, dots, dashes and underscores (1-64 characters, starting with a letter or digit).")
        return project.strip()

    # ---- writes -----------------------------------------------------------
    def save(self, project: str, summary: str, next_steps: str, client: str):
        project = self.check_project(project)
        if not isinstance(summary, str) or not summary.strip():
            raise StoreError("The summary is empty.")
        next_steps = next_steps or ""
        if not isinstance(next_steps, str):
            raise StoreError("The next steps must be text.")
        summary, next_steps = normalise_newlines(summary), normalise_newlines(next_steps)
        hidden = find_hidden(summary + next_steps)
        if hidden:
            raise StoreError("Not saved: the text contains " + ", ".join(hidden) + ". Remove them (plain visible text only) and save again.")
        if len(summary) > MAX_SUMMARY:
            raise StoreError(f"The summary is too long ({len(summary)} characters; the limit is {MAX_SUMMARY}). Shorten it.")
        if len(next_steps) > MAX_NEXT:
            raise StoreError(f"The next steps are too long ({len(next_steps)} characters; the limit is {MAX_NEXT}). Shorten them.")
        with self._lock:
            if os.path.exists(self.path) and os.path.getsize(self.path) > MAX_DB_BYTES:
                raise StoreError("The notebook is full. Ask the owner to archive it.")
            today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
            (writes_today,) = self._db.execute("SELECT COUNT(*) FROM handoffs WHERE created_at >= ?", (today,)).fetchone()
            if writes_today >= DAILY_WRITE_CAP:
                raise StoreError("The daily write limit has been reached. Try again tomorrow.")
            (known,) = self._db.execute("SELECT COUNT(*) FROM (SELECT 1 FROM handoffs GROUP BY project)").fetchone()
            exists = self._db.execute("SELECT 1 FROM handoffs WHERE project = ? LIMIT 1", (project,)).fetchone()
            if not exists and known >= MAX_PROJECTS:
                raise StoreError("The project limit has been reached.")
            (last,) = self._db.execute("SELECT COALESCE(MAX(version), 0) FROM handoffs WHERE project = ?", (project,)).fetchone()
            ts = _now()
            self._db.execute(
                "INSERT INTO handoffs (project, version, summary, next_steps, client, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                (project, last + 1, summary.strip(), next_steps.strip(), client, ts),
            )
            return last + 1, ts

    def audit(self, client: str, tool: str, project, size: int, ok: bool, note: str = ""):
        project = project[:64] if isinstance(project, str) else None          # whatever a caller sent as a "project" is cut short: audit rows stay small
        if project and find_secrets(project, heuristics=False):                # a key typed into the project name is not copied into the log either
            project = "(withheld: looks like a secret)"
        size = size if isinstance(size, int) else 0
        with self._lock:
            self._db.execute(
                "INSERT INTO audit (ts, client, tool, project, size, ok, note) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (_now(), str(client)[:64], str(tool)[:40], project, size, 1 if ok else 0, str(note)[:200]),
            )
            self._audit_inserts += 1
            if self._audit_inserts % 500 == 0:                       # retention: keep only the newest rows
                self._db.execute("DELETE FROM audit WHERE id <= (SELECT MAX(id) FROM audit) - ?", (AUDIT_KEEP,))

    # ---- reads ------------------------------------------------------------
    def latest(self, project: str):
        project = self.check_project(project)
        with self._lock:
            row = self._db.execute(
                "SELECT project, version, summary, next_steps, client, created_at FROM handoffs WHERE project = ? ORDER BY version DESC LIMIT 1",
                (project,),
            ).fetchone()
        return dict(zip(("project", "version", "summary", "next_steps", "client", "created_at"), row)) if row else None

    def version(self, project: str, version: int):
        with self._lock:
            row = self._db.execute(
                "SELECT project, version, summary, next_steps, client, created_at FROM handoffs WHERE project = ? AND version = ?",
                (project, version),
            ).fetchone()
        return dict(zip(("project", "version", "summary", "next_steps", "client", "created_at"), row)) if row else None

    def history(self, project: str, n: int = 5):
        with self._lock:
            rows = self._db.execute(
                "SELECT version, created_at, client FROM handoffs WHERE project = ? ORDER BY version DESC LIMIT ?", (project, n)
            ).fetchall()
        return [{"version": v, "created_at": t, "client": c} for v, t, c in rows]

    def projects(self):
        with self._lock:
            rows = self._db.execute(
                "SELECT project, MAX(version), MAX(created_at) FROM handoffs GROUP BY project ORDER BY MAX(created_at) DESC LIMIT ?",
                (MAX_PROJECTS,),
            ).fetchall()
        return [{"project": p, "latest_version": v, "last_saved": t} for p, v, t in rows]

    def search(self, query: str, limit: int = 10):
        if not isinstance(query, str) or not query.strip():
            raise StoreError("The search text is empty.")
        if len(query) > MAX_QUERY:
            raise StoreError(f"The search text is too long (limit {MAX_QUERY} characters).")
        q = query.strip().lower()
        with self._lock:
            rows = self._db.execute(
                "SELECT project, version, created_at, client, summary, next_steps FROM "
                "(SELECT id, project, version, created_at, client, summary, next_steps FROM handoffs ORDER BY id DESC LIMIT ?) "
                "WHERE instr(lower(summary || ' ' || next_steps), ?) > 0 ORDER BY id DESC LIMIT ?",
                (SEARCH_WINDOW, q, max(1, min(limit, 20))),
            ).fetchall()
        out = []
        for project, version, ts, client, summary, nxt in rows:
            text = summary + " " + nxt
            i = text.lower().find(q)
            start = max(0, i - 80)
            out.append({"project": project, "version": version, "created_at": ts, "client": client,
                        "snippet": text[start:start + 240].replace("\n", " ")})
        return out
