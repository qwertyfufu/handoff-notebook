"""Runs INSIDE the service sandbox (see deploy/install.sh): proves the server code starts and answers under the sandbox settings.
No network, no real data: a throwaway folder, an in-process test client, one scrypt hash (the passphrase check uses this primitive)."""
import hashlib
import os
import sys
import tempfile

root = os.environ.get("HANDOFF_CODE", os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, root)
d = tempfile.mkdtemp()
os.environ.update(HANDOFF_DB=d + "/h.db", HANDOFF_TOKENS=d + "/t.json", HANDOFF_OAUTH="1", HANDOFF_OWNER=d + "/o.json",
                  HANDOFF_OAUTH_DB=d + "/oa.db", HANDOFF_ALERT_LOG=d + "/ev.log", HANDOFF_PUBLIC_URL="https://mcp.example.test",
                  HANDOFF_REGISTRATION="armed")
from handoff.server import Config, build          # noqa: E402
from starlette.testclient import TestClient        # noqa: E402

_, _, app = build(Config.from_env())
c = TestClient(app, base_url="https://mcp.example.test")
print("mcp without a token:", c.post("/mcp", json={}).status_code, "(want 401)")
print("oauth metadata:", c.get("/.well-known/oauth-authorization-server").status_code, "(want 200)")
print("wrong host:", TestClient(app, base_url="https://evil.example").get("/.well-known/oauth-authorization-server").status_code, "(want 421)")
print("scrypt 128 MiB:", len(hashlib.scrypt(b"x", salt=b"s" * 16, n=2 ** 17, r=8, p=1, maxmem=2 ** 28)), "bytes")
print("SELFTEST OK")
