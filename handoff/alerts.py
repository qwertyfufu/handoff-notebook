"""Owner alerts. Every message is appended to an events log and, if configured, piped to an alert command
(for example a script that forwards to Telegram, ntfy or e-mail; see examples/alerts). Messages never contain tokens, codes, passphrases or note contents.
"""
import json
import os
import re
import subprocess
import threading
from collections import deque
from datetime import datetime, timezone

_CLEAN = re.compile(r"[^\x20-\x7E]")


class Notifier:
    def __init__(self, log_path: str | None = None, cmd: list | None = None):
        self.log_path = log_path
        self.cmd = cmd or None
        self.history = deque(maxlen=100)            # in memory, for tests and diagnostics
        self._lock = threading.Lock()

    def notify(self, kind: str, message: str) -> None:
        message = _CLEAN.sub("?", str(message))[:500]
        ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        with self._lock:
            self.history.append((kind, message))
            if self.log_path:
                try:
                    os.makedirs(os.path.dirname(os.path.abspath(self.log_path)), mode=0o700, exist_ok=True)
                    fd = os.open(self.log_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0), 0o600)
                    os.fchmod(fd, 0o600)
                    with os.fdopen(fd, "a", encoding="utf-8") as fh:
                        fh.write(json.dumps({"ts": ts, "kind": kind, "message": message}) + "\n")
                except OSError:
                    pass
        if self.cmd:
            threading.Thread(target=self._run, args=(f"[handoff] {message}",), daemon=True).start()

    def _run(self, text: str) -> None:
        try:
            subprocess.run(self.cmd, input=text.encode(), timeout=15, check=False,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except Exception:
            pass
