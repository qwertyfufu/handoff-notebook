"""Bearer-token check (Phase A). Tokens are stored only as SHA-256 hashes in a small JSON file (mode 0600).

File format: [{"client": "claude-code", "sha256": "<hex>", "scopes": ["read", "write"], "created": "...", "expires": null}]
The file is re-read on every request, so revoking a client takes effect immediately without a restart.
"""
import hashlib
import hmac
import json
import os
import secrets
import time
from datetime import datetime, timezone, timedelta

from mcp.server.auth.provider import AccessToken

VALID_SCOPES = ("read", "write")
TOKEN_PREFIX = "hno_"


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def load_entries(path: str) -> list:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, list) else []
    except (FileNotFoundError, ValueError):
        return []


def save_entries(path: str, entries: list) -> None:
    folder = os.path.dirname(os.path.abspath(path))
    os.makedirs(folder, mode=0o700, exist_ok=True)
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
    os.fchmod(fd, 0o600)                                   # even if a leftover file with looser permissions was reused
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(entries, fh, indent=2)
    os.replace(tmp, path)
    os.chmod(path, 0o600)


def new_token(client: str, scopes: list, days: int | None):
    """Return (raw_token, entry). The raw token is shown to the owner ONCE and never stored."""
    bad = [s for s in scopes if s not in VALID_SCOPES]
    if bad or not scopes:
        raise ValueError(f"scopes must be a non-empty subset of {VALID_SCOPES}")
    raw = TOKEN_PREFIX + secrets.token_urlsafe(32)          # 256 bits of randomness
    now = datetime.now(timezone.utc)
    entry = {
        "client": client,
        "sha256": _hash(raw),
        "scopes": scopes,
        "created": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "expires": (now + timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ") if days else None,
    }
    return raw, entry


class HashedBearerVerifier:
    """Implements the SDK's TokenVerifier protocol."""

    def __init__(self, tokens_path: str, resource_url: str):
        self.tokens_path = tokens_path
        self.resource_url = resource_url

    async def verify_token(self, token: str):
        presented = _hash(token or "")
        match = None
        for entry in load_entries(self.tokens_path):          # no early exit: same work whether or not anything matches
            if hmac.compare_digest(presented, str(entry.get("sha256", ""))):
                match = entry
        if match is None:
            return None
        expires_at = None
        if match.get("expires"):
            expires_at = int(datetime.strptime(match["expires"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp())
            if expires_at <= time.time():
                return None
        return AccessToken(
            token=presented[:12],                              # never keep the raw token around
            client_id=str(match["client"]),
            scopes=[s for s in match.get("scopes", []) if s in VALID_SCOPES],
            expires_at=expires_at,
            resource=self.resource_url,
        )
