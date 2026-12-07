"""End to end over real HTTP against a real server process, driven by the MCP SDK's OWN OAuth client
(discovery, dynamic registration, PKCE, the consent page, token exchange, tool calls) plus the owner's command-line tool."""
import asyncio
import os
import socket
import subprocess
import sys
import time
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from pydantic import AnyUrl

from mcp.client.auth import AuthorizationCodeResult, OAuthClientProvider
from mcp.client.session import ClientSession
from mcp.client.streamable_http import streamable_http_client
from mcp.shared._httpx_utils import create_mcp_http_client
from mcp.shared.auth import OAuthClientMetadata

from handoff import owner, totp

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PW = "correct horse battery staple"


class MemStorage:
    def __init__(self):
        self.tokens = None
        self.client_info = None

    async def get_tokens(self):
        return self.tokens

    async def set_tokens(self, tokens):
        self.tokens = tokens

    async def get_client_info(self):
        return self.client_info

    async def set_client_info(self, client_info):
        self.client_info = client_info


@pytest.fixture(scope="module")
def live(tmp_path_factory):
    d = tmp_path_factory.mktemp("e2e")
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    secret = owner.enrol(str(d / "owner.json"), PW, n=1024)
    env = dict(os.environ, HANDOFF_OAUTH="1", HANDOFF_DB=str(d / "h.db"), HANDOFF_TOKENS=str(d / "tokens.json"), HANDOFF_OWNER=str(d / "owner.json"),
               HANDOFF_OAUTH_DB=str(d / "oauth.db"), HANDOFF_ALERT_LOG=str(d / "events.log"), HANDOFF_PORT=str(port),
               HANDOFF_PUBLIC_URL=f"http://127.0.0.1:{port}")
    proc = subprocess.Popen([sys.executable, "-m", "handoff.serve"], cwd=ROOT, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    base = f"http://127.0.0.1:{port}"
    for _ in range(80):
        try:
            httpx.get(base + "/.well-known/oauth-authorization-server", timeout=1)
            break
        except Exception:
            time.sleep(0.25)
    yield {"base": base, "secret": secret, "env": env, "dir": d}
    proc.terminate()
    proc.wait(timeout=10)


def ctl(live, *args):
    r = subprocess.run([sys.executable, "handoffctl.py", *args], cwd=ROOT, env=live["env"], capture_output=True, text=True, timeout=60)
    return r.returncode, r.stdout + r.stderr


async def _connect(live, storage, label, write=True):
    base = live["base"]
    holder = {}

    async def redirect_handler(url):                                        # stands in for the owner's browser
        async with httpx.AsyncClient(follow_redirects=False) as h:
            r = await h.get(url)
            assert r.status_code == 302, r.text
            consent = r.headers["location"]
            assert consent.startswith(base + "/consent?req=")
            assert "Approve" in (await h.get(consent)).text
            req = parse_qs(urlsplit(consent).query)["req"][0]
            data = {"req": req, "passphrase": PW, "code": totp.current_code(live["secret"]), "label": label, "action": "approve"}
            if write:
                data["write"] = "1"
            back = await h.post(base + "/consent", data=data)
            assert back.status_code == 303, back.text
            q = {k: v[0] for k, v in parse_qs(urlsplit(back.headers["location"]).query).items()}
            holder["result"] = AuthorizationCodeResult(code=q["code"], state=q.get("state"), iss=q.get("iss"))

    async def callback_handler():
        return holder["result"]

    meta = OAuthClientMetadata(client_name="E2E Claude", redirect_uris=[AnyUrl("http://localhost:3118/callback")], grant_types=["authorization_code", "refresh_token"],
                               response_types=["code"], token_endpoint_auth_method="none", scope="read write")
    return OAuthClientProvider(server_url=base + "/mcp", client_metadata=meta, storage=storage, redirect_handler=redirect_handler, callback_handler=callback_handler)


def text_of(result):
    return "".join(getattr(c, "text", "") for c in result.content)


def test_sdk_oauth_client_completes_the_whole_flow_and_owner_can_cut_it_off(live):
    storage = MemStorage()
    code, out = ctl(live, "open-registration", "--uses", "2")                                               # registration is shut by default: the owner opens a window
    assert code == 0 and "open until" in out

    async def run():
        oauth = await _connect(live, storage, "e2e-claude")
        async with create_mcp_http_client(auth=oauth) as client:
            async with streamable_http_client(live["base"] + "/mcp", http_client=client) as (read, write):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    names = {t.name for t in (await session.list_tools()).tools}
                    assert names == {"list_projects", "get_handoff", "save_handoff", "search_notes"}
                    saved = await session.call_tool("save_handoff", {"project": "e2e", "summary": "saved through real OAuth", "next_steps": "none"})
                    assert "Saved version 1" in text_of(saved)
                    got = text_of(await session.call_tool("get_handoff", {"project": "e2e"}))
                    assert "saved through real OAuth" in got and "written by: e2e-claude" in got
                    refused = await session.call_tool("save_handoff", {"project": "e2e", "summary": "the password: Tr0ub4dor&3xyz"})
                    assert refused.is_error and "Tr0ub4dor" not in text_of(refused)

    asyncio.run(run())
    assert storage.tokens.access_token.startswith("hna_") and storage.tokens.refresh_token.startswith("hnr_") and storage.tokens.scope == "read write"

    code, out = ctl(live, "grants")
    assert code == 0 and "e2e-claude" in out and "read" in out
    code, out = ctl(live, "oauth-events")
    assert "grant" in out and storage.tokens.access_token not in out and storage.tokens.refresh_token not in out
    code, out = ctl(live, "audit", "--last", "10")
    assert "save_handoff" in out and "e2e-claude" in out and "saved through real OAuth" not in out          # the audit log never holds note contents

    probe = httpx.post(live["base"] + "/mcp", headers={"Authorization": "Bearer " + storage.tokens.access_token, "Accept": "application/json, text/event-stream",
                                                         "Content-Type": "application/json"}, json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert probe.status_code == 200
    assert ctl(live, "revoke-grant", "--label", "e2e-claude")[1].startswith("Revoked 1")
    probe = httpx.post(live["base"] + "/mcp", headers={"Authorization": "Bearer " + storage.tokens.access_token, "Accept": "application/json, text/event-stream",
                                                         "Content-Type": "application/json"}, json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert probe.status_code == 401                                                                           # takes effect on the very next request


def test_read_only_approval_over_real_http(live):
    storage = MemStorage()
    assert ctl(live, "open-registration", "--uses", "2")[0] == 0

    time.sleep(31)                                                                                            # a fresh one-time-code step, as a person would wait for

    async def run():
        oauth = await _connect(live, storage, "e2e-readonly", write=False)
        async with create_mcp_http_client(auth=oauth) as client:
            async with streamable_http_client(live["base"] + "/mcp", http_client=client) as (read, write):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    res = await session.call_tool("save_handoff", {"project": "e2e", "summary": "should not be stored"})
                    assert res.is_error and "not allowed to write" in text_of(res)
                    assert "Saved" not in text_of(await session.call_tool("list_projects", {}))

    asyncio.run(run())
    assert storage.tokens.scope == "read"


def test_revoke_all_command_kills_everything(live):
    code, out = ctl(live, "revoke-all")
    assert code == 0 and "OAuth grant" in out
    assert "No active connections" in ctl(live, "grants")[1]
