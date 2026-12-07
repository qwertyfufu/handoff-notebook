"""Live robustness tests: the real server as a separate process (python -m handoff.serve) on a random loopback port, attacked with raw sockets.

Covers what in-process tests cannot: the HTTP parser, connection handling, process-level logging, bind address, signals.
Everything stays on 127.0.0.1; nothing here touches any other machine.
"""
import json
import os
import signal
import socket
import sqlite3
import subprocess
import sys
import time

import httpx
import pytest

from handoff import owner, totp
from tests.test_oauth_flow import CLAUDE, PW, pkce, query

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def raw(port, payload, wait=1.5, limit=65536):
    """Send raw bytes, return whatever comes back before the server closes or `wait` seconds pass."""
    data = b""
    try:
        s = socket.create_connection(("127.0.0.1", port), timeout=wait)
    except OSError:
        return data
    try:
        s.sendall(payload)
        s.settimeout(wait)
        while len(data) < limit:
            chunk = s.recv(65536)
            if not chunk:
                break
            data += chunk
    except OSError:
        pass
    finally:
        s.close()
    return data


def alive(port):
    r = httpx.get(f"http://127.0.0.1:{port}/.well-known/oauth-authorization-server", timeout=5)
    assert r.status_code == 200 and r.json()["issuer"] == f"http://127.0.0.1:{port}"
    return True


@pytest.fixture(scope="module")
def live(tmp_path_factory):
    d = tmp_path_factory.mktemp("live")
    port = free_port()
    paths = {"db": str(d / "h.db"), "tokens": str(d / "t.json"), "owner": str(d / "o.json"), "oauth_db": str(d / "oa.db"),
             "events": str(d / "events.log"), "log": str(d / "server.log")}
    secret = owner.enrol(paths["owner"], PW, n=1024)
    env = dict(os.environ, HANDOFF_PORT=str(port), HANDOFF_PUBLIC_URL=f"http://127.0.0.1:{port}", HANDOFF_OAUTH="1", HANDOFF_DB=paths["db"],
               HANDOFF_TOKENS=paths["tokens"], HANDOFF_OWNER=paths["owner"], HANDOFF_OAUTH_DB=paths["oauth_db"], HANDOFF_ALERT_LOG=paths["events"],
               HANDOFF_REGISTRATION="open", PYTHONUNBUFFERED="1")
    logfh = open(paths["log"], "wb")
    proc = subprocess.Popen([sys.executable, "-m", "handoff.serve"], cwd=ROOT, env=env, stdout=logfh, stderr=logfh)
    try:
        deadline = time.time() + 90
        while time.time() < deadline:
            if proc.poll() is not None:
                raise RuntimeError("the server exited at start-up:\n" + open(paths["log"]).read()[-1500:])
            try:
                if httpx.get(f"http://127.0.0.1:{port}/.well-known/oauth-authorization-server", timeout=2).status_code == 200:
                    break
            except httpx.HTTPError:
                time.sleep(0.3)
        else:
            raise RuntimeError("the server did not start in time")
        yield {"port": port, "base": f"http://127.0.0.1:{port}", "proc": proc, "secret": secret, **paths}
    finally:
        if proc.poll() is None:
            proc.send_signal(signal.SIGTERM)
            try:
                proc.wait(10)
            except subprocess.TimeoutExpired:
                proc.kill()
        logfh.close()


# ===== the basics ============================================================================================
def test_the_server_does_not_announce_what_it_is_made_of(live):
    r = httpx.get(live["base"] + "/.well-known/oauth-authorization-server")
    names = {k.lower() for k in r.headers}
    assert "server" not in names and "x-powered-by" not in names
    assert r.headers["x-content-type-options"] == "nosniff"
    assert "strict-transport-security" not in names                      # plain http on loopback
    r = httpx.get(live["base"] + "/definitely-not-here")
    assert r.status_code == 404 and "uvicorn" not in r.text.lower() and "starlette" not in r.text.lower() and "python" not in r.text.lower()


def test_it_listens_on_loopback_only(live):
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        probe.connect(("192.0.2.1", 9))                                  # picks the outgoing interface address without sending anything
        mine = probe.getsockname()[0]
    except OSError:
        mine = "127.0.0.1"
    finally:
        probe.close()
    if mine.startswith("127."):
        pytest.skip("this machine has no non-loopback IPv4 address to test with")
    with pytest.raises(OSError):
        socket.create_connection((mine, live["port"]), timeout=3)


# ===== hostile connections ====================================================================================
def test_garbage_and_malformed_requests_get_a_refusal_and_the_server_lives(live):
    p, host = live["port"], f"Host: 127.0.0.1:{live['port']}\r\n"
    cases = {
        "binary junk": b"\x00\x01\x02 GARBAGE \xff\xfe\r\n\r\n",
        "no version": b"GET /\r\n\r\n",
        "bad version": b"GET / HTTP/9.9\r\n" + host.encode() + b"\r\n",
        "bad method chars": b"G\x00T / HTTP/1.1\r\n" + host.encode() + b"Connection: close\r\n\r\n",
        "lowercase method": b"get / http/1.1\r\n" + host.encode() + b"Connection: close\r\n\r\n",
        "space in target": b"GET /a b HTTP/1.1\r\n" + host.encode() + b"Connection: close\r\n\r\n",
        "header without colon": b"GET / HTTP/1.1\r\n" + host.encode() + b"NoColonHere\r\nConnection: close\r\n\r\n",
        "header with NUL": b"GET / HTTP/1.1\r\n" + host.encode() + b"X-A: a\x00b\r\nConnection: close\r\n\r\n",
        "bare LF": b"GET / HTTP/1.1\n" + host.encode().replace(b"\r\n", b"\n") + b"Connection: close\n\n",
        "duplicate Host": b"GET / HTTP/1.1\r\n" + host.encode() + host.encode() + b"Connection: close\r\n\r\n",
        "no Host": b"GET /.well-known/oauth-authorization-server HTTP/1.1\r\nConnection: close\r\n\r\n",
        "evil Host": b"GET /.well-known/oauth-authorization-server HTTP/1.1\r\nHost: evil.example\r\nConnection: close\r\n\r\n",
        "absolute target": b"GET http://evil.example/ HTTP/1.1\r\n" + host.encode() + b"Connection: close\r\n\r\n",
        "bad chunk size": b"POST /register HTTP/1.1\r\n" + host.encode() + b"Transfer-Encoding: chunked\r\nConnection: close\r\n\r\nZZZ\r\nabc\r\n0\r\n\r\n",
        "negative length": b"POST /register HTTP/1.1\r\n" + host.encode() + b"Content-Length: -5\r\nConnection: close\r\n\r\n",
        "huge length": b"POST /token HTTP/1.1\r\n" + host.encode() + b"Content-Length: 99999999999\r\nConnection: close\r\n\r\nxxxxx",
        "20 KB header": b"GET / HTTP/1.1\r\n" + host.encode() + b"X-Big: " + b"A" * 20000 + b"\r\nConnection: close\r\n\r\n",
        "5000 headers": b"GET / HTTP/1.1\r\n" + host.encode() + b"".join(b"X-%d: y\r\n" % i for i in range(5000)) + b"Connection: close\r\n\r\n",
        "websocket upgrade": b"GET /mcp HTTP/1.1\r\n" + host.encode() + b"Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
        "h2c upgrade": b"GET / HTTP/1.1\r\n" + host.encode() + b"Connection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAARAAAAAAAIAAAAA\r\n\r\n",
        "http/2 preface": b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n",
        "expect continue": b"POST /register HTTP/1.1\r\n" + host.encode() + b"Expect: 100-continue\r\nContent-Length: 5\r\nConnection: close\r\n\r\n",
    }
    for name, payload in cases.items():
        reply = raw(p, payload)
        assert b"HTTP/1.1 101" not in reply, name                       # nothing ever switches protocol
        assert b"HTTP/1.1 200" not in reply or name in ("lowercase method", "bare LF", "duplicate Host", "absolute target"), (name, reply[:200])
        assert b"Traceback" not in reply and b'File "/' not in reply, name
        assert alive(p), name


def test_smuggling_attempts_do_not_split_into_two_requests(live):
    p, host = live["port"], f"Host: 127.0.0.1:{live['port']}\r\n".encode()
    inner = b"GET /smuggled HTTP/1.1\r\n" + host + b"Connection: close\r\n\r\n"
    attempts = {
        "CL.TE": b"POST /register HTTP/1.1\r\n" + host + b"Content-Type: application/json\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n"
                 + b"%x\r\n" % len(inner) + inner + b"\r\n0\r\n\r\n",
        "TE.CL": b"POST /register HTTP/1.1\r\n" + host + b"Content-Type: application/json\r\nTransfer-Encoding: chunked\r\nContent-Length: 4\r\n\r\n0\r\n\r\n" + inner,   # RFC 9112: chunked wins
        "TE obfuscated": b"POST /register HTTP/1.1\r\n" + host + b"Transfer-Encoding : chunked\r\nContent-Length: 4\r\n\r\n0\r\n\r\n" + inner,
        "two Content-Length": b"POST /register HTTP/1.1\r\n" + host + b"Content-Length: 4\r\nContent-Length: 5\r\n\r\n12345" + inner,
        "pipelined": b"GET /.well-known/oauth-authorization-server HTTP/1.1\r\n" + host + b"\r\n" + inner,
    }
    for name, payload in attempts.items():
        reply = raw(p, payload, wait=2)
        statuses = reply.count(b"HTTP/1.1 ")
        if name == "pipelined":
            assert statuses == 2, (name, statuses)                      # genuine pipelining: two requests, two answers
        elif name == "TE.CL":
            assert statuses in (1, 2), (name, reply[:300])               # the parser follows Transfer-Encoding as RFC 9112 requires; Caddy normalises both headers before us
        else:
            assert statuses <= 1, (name, reply[:300])                    # a smuggled second request never gets its own answer
        assert alive(p), name


def test_many_idle_and_half_open_connections_do_not_take_the_server_down(live):
    p = live["port"]
    socks = []
    try:
        for i in range(40):                                              # silent connections
            socks.append(socket.create_connection(("127.0.0.1", p), timeout=2))
        for i in range(20):                                              # slow-header connections
            s = socket.create_connection(("127.0.0.1", p), timeout=2)
            s.sendall(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Slow: ")
            socks.append(s)
        assert alive(p)                                                  # still served while 60 connections hold their seats
    finally:
        for s in socks:
            s.close()
    time.sleep(0.5)
    assert alive(p)


def test_a_connection_flood_is_shed_and_the_server_recovers(live):
    p = live["port"]
    socks = []
    try:
        for _ in range(250):
            try:
                socks.append(socket.create_connection(("127.0.0.1", p), timeout=1))
            except OSError:
                break
        try:
            r = httpx.get(live["base"] + "/.well-known/oauth-authorization-server", timeout=5)
            assert r.status_code in (200, 503)                          # served, or politely told to wait: never a crash
        except httpx.HTTPError:
            pass
    finally:
        for s in socks:
            s.close()
    for _ in range(30):                                                  # give it a moment to notice the closed connections
        try:
            if httpx.get(live["base"] + "/.well-known/oauth-authorization-server", timeout=3).status_code == 200:
                break
        except httpx.HTTPError:
            pass
        time.sleep(0.3)
    assert alive(p) and live["proc"].poll() is None


def test_a_rapid_burst_of_requests_never_produces_a_server_error(live):
    with httpx.Client(base_url=live["base"], timeout=10) as c:
        codes = [c.get("/consent", params={"req": "x" * 43}).status_code for _ in range(200)]
        codes += [c.post("/token", data={"grant_type": "authorization_code"}).status_code for _ in range(100)]
        codes += [c.post("/register", json={"redirect_uris": ["https://evil.example/cb"]}).status_code for _ in range(100)]
    assert max(codes) < 500 and set(codes) <= {400, 401, 413, 429, 503}, sorted(set(codes))


# ===== a whole flow over real HTTP, and what it leaves behind ==============================================================
def test_the_whole_flow_over_real_http_leaves_no_secret_behind(live):
    c = httpx.Client(base_url=live["base"], follow_redirects=False, timeout=15)
    reg = c.post("/register", json={"redirect_uris": [CLAUDE], "client_name": "Live test", "token_endpoint_auth_method": "none",
                                    "grant_types": ["authorization_code", "refresh_token"], "response_types": ["code"], "scope": "read write"}).json()
    verifier, challenge = pkce()
    r = c.get("/authorize", params={"client_id": reg["client_id"], "redirect_uri": CLAUDE, "response_type": "code", "code_challenge": challenge,
                                    "code_challenge_method": "S256", "state": "st8", "scope": "read write"})
    assert r.status_code == 302
    req = query(r.headers["location"])["req"]
    one_time = totp.current_code(live["secret"])
    r = c.post("/consent", data={"req": req, "passphrase": PW, "code": one_time, "label": "live-test", "action": "approve", "write": "1"})
    assert r.status_code == 303
    code = query(r.headers["location"])["code"]
    tokens = c.post("/token", data={"grant_type": "authorization_code", "code": code, "redirect_uri": CLAUDE, "client_id": reg["client_id"],
                                    "code_verifier": verifier}).json()
    headers = {"Authorization": "Bearer " + tokens["access_token"], "Accept": "application/json, text/event-stream", "Content-Type": "application/json"}

    def call(name, args):
        r = c.post("/mcp", headers=headers, json={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": args}})
        assert r.status_code == 200, r.text
        body = [json.loads(line[5:]) for line in r.text.splitlines() if line.startswith("data:")][0]
        return "".join(x.get("text", "") for x in body["result"]["content"])

    canary = "CANARY-NOTE-CONTENT-7731"
    assert "Saved version 1" in call("save_handoff", {"project": "live-demo", "summary": f"status {canary}", "next_steps": "carry on"})
    assert canary in call("get_handoff", {"project": "live-demo"})
    assert "live-demo" in call("list_projects", {})
    rotated = c.post("/token", data={"grant_type": "refresh_token", "refresh_token": tokens["refresh_token"], "client_id": reg["client_id"]}).json()
    assert c.post("/token", data={"grant_type": "refresh_token", "refresh_token": tokens["refresh_token"], "client_id": reg["client_id"]}).status_code == 400   # reuse
    assert c.post("/mcp", headers={**headers, "Authorization": "Bearer " + rotated["access_token"]},
                  json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).status_code == 401                                       # reuse revoked the whole grant
    secrets_seen = [PW, one_time, tokens["access_token"], tokens["refresh_token"], rotated["access_token"], rotated["refresh_token"], code, req, verifier, canary]
    time.sleep(0.5)
    server_log = open(live["log"], errors="replace").read()
    alert_log = open(live["events"], errors="replace").read() if os.path.exists(live["events"]) else ""
    for needle in secrets_seen[:-1]:
        assert needle not in server_log and needle not in alert_log, needle[:8]
    assert canary not in server_log and canary not in alert_log
    assert "Traceback" not in server_log
    db = sqlite3.connect("file:" + live["db"] + "?mode=ro", uri=True)                                                                  # the audit trail keeps no note text
    assert canary not in json.dumps(db.execute("SELECT * FROM audit").fetchall())
    assert "approved" in alert_log.lower() or "Approved" in alert_log                                                                 # the owner was told about the grant


# ===== shutdown ====================================================================================================
def test_sigterm_stops_it_cleanly_and_the_log_has_no_traceback(live):
    proc = live["proc"]
    assert proc.poll() is None
    proc.send_signal(signal.SIGTERM)
    proc.wait(15)
    assert proc.returncode in (0, -signal.SIGTERM)
    log = open(live["log"], errors="replace").read()
    assert "Traceback" not in log
