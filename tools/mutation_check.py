"""Mutation check: break each security control one at a time in a throwaway copy of the project; every break must make at least one test fail.
A mutation that SURVIVES means a control nobody is checking (or an equivalent change that needs an explicit test of its early exit).

  .venv/bin/python tools/mutation_check.py [name-fragment ...]        (no argument = all; results print one line each)

  MUT_SHARD=i/n   run only every n-th mutation (start n copies in parallel; mind your memory)
  MUT_REVERSE=1   go through the list from the end
  MUT_TESTS="tests/a.py tests/b.py"   which test files to run (default: the fast, in-process set)
  MUT_MEM_MB=4096   address-space cap for each mutation's test run; hitting it is reported as "CAUGHT (memory limit hit: look at it)"
  MUT_TIMEOUT=900   seconds one mutation may take; a run that hits it is reported as "CAUGHT (timeout)" and should be looked at by hand
                    (a hang is a weak way to "catch" something; on a starved machine it can also be a false alarm)

The list holds exact text patterns of the CURRENT code: a pattern that no longer matches is reported as "PATTERN NOT UNIQUE/FOUND" and must be updated.
Results are worth keeping in audit/ (a temp folder may be wiped by a reboot).
"""
import os
import re
import shutil
import subprocess
import sys
import tempfile

SRC = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PY = sys.executable
FAST = ["tests/test_oauth_flow.py", "tests/test_oauth_units.py", "tests/test_oauth_layers.py", "tests/test_guards_store.py", "tests/test_pentest.py"]
SLOW = ["tests/test_server.py", "tests/test_oauth_e2e.py", "tests/test_live.py"]

OA, DB, GU, ST, SV, OW, AL, CT, TP = ("handoff/oauth.py", "handoff/oauthdb.py", "handoff/guards.py", "handoff/store.py", "handoff/server.py",
                                      "handoff/owner.py", "handoff/alerts.py", "handoffctl.py", "handoff/totp.py")

M = [
    # ---- lockout and credential checking ------------------------------------------------------------------------
    ("lock never escalates", DB, "until = now + min(self.LOCK_BASE * (4 ** earlier), self.LOCK_CAP)", "until = now + self.LOCK_BASE"),
    ("lock has no cap", DB, "min(self.LOCK_BASE * (4 ** earlier), self.LOCK_CAP)", "self.LOCK_BASE * (4 ** earlier)"),
    ("lock after six not five", DB, "LOCK_AFTER = 5", "LOCK_AFTER = 6"),
    ("failure window ignored", DB, '"SELECT COUNT(*) FROM failures WHERE ts > ?", (now - self.LOCK_WINDOW,)', '"SELECT COUNT(*) FROM failures WHERE ts > ?", (0,)'),
    ("earlier-lock memory unbounded", DB, '"SELECT COUNT(*) FROM lockouts WHERE started > ?", (now - 86400,)', '"SELECT COUNT(*) FROM lockouts WHERE started > ?", (0,)'),
    ("locks never expire", DB, '"SELECT MAX(until) FROM lockouts WHERE until > ?", (now,)', '"SELECT MAX(until) FROM lockouts WHERE until > ?", (0,)'),
    ("unlock does nothing", DB, '"""Owner command: lift any lock and forget recent failures."""\n        self.run("DELETE FROM lockouts")', '"""Owner command: lift any lock and forget recent failures."""\n        pass'),
    ("approval does not clear failures", OA, "        self.db.clear_failures()\n        self._alert(\"grant\"", "        self._alert(\"grant\""),
    ("credential lock removed", OA, "async with self._cred_lock:", "if True:"),
    ("lock not consulted", OA, "locked = self.db.locked_until(now)\n            if locked:", "locked = None\n            if locked:"),
    ("failure not recorded", OA, "locked = self.db.record_failure(now)", "locked = None"),
    ("attempts per request not counted", OA, 'attempts = pend["attempts"] + 1', "attempts = 1"),
    ("a lock leaves the request alive", OA, "if attempts >= MAX_ATTEMPTS_PER_REQUEST or locked:", "if attempts >= MAX_ATTEMPTS_PER_REQUEST:"),
    ("pepper not given to the check", OA, 'str(form.get("passphrase", "")), rec["passphrase"], self.pepper)', 'str(form.get("passphrase", "")), rec["passphrase"], None)'),
    ("pepper not given to the owner file loader", OA, "rec = owner_mod.load(self.owner_path, self.pepper)", "rec = owner_mod.load(self.owner_path, None)"),
    ("pepper never loaded by the server", SV, "pepper = owner_mod.load_pepper(cfg.pepper_file)", "pepper = None"),
    ("passphrase not normalised", OW, 'return unicodedata.normalize("NFKC", pw).encode("utf-8")', 'return pw.encode("utf-8")'),
    ("pepper not mixed into the hash", OW, "return hmac.new(pepper, base, hashlib.sha256).digest() if pepper else base", "return base"),
    ("scrypt cost from a tampered file accepted", OW, "if not (2 ** 10 <= n <= 2 ** 20 and n & (n - 1) == 0 and 1 <= r <= 32 and 1 <= p <= 16):", "if False:"),
    ("pepper-needing record accepted without a pepper", OW, 'if rec.get("pepper") and not pepper:', "if False:"),
    ("passphrase length cap removed", OW, "if not isinstance(pw, str) or len(pw) > MAX_LEN:", "if not isinstance(pw, str):"),
    ("weak passphrase accepted", OW, "if len(set(pw)) < 6:", "if False:"),
    ("one-time code window widened", TP, "def verify(secret_b32: str, presented: str, now: float | None = None, last_counter: int = -1, window: int = 1):", "def verify(secret_b32: str, presented: str, now: float | None = None, last_counter: int = -1, window: int = 40):"),
    ("code letters accepted", TP, "if len(code) != 6 or not code.isascii() or not code.isdigit():", "if len(code) != 6:"),
    # ---- registration window ------------------------------------------------------------------------------------
    ("registration always open", OA, 'if self.registration == "closed" or (self.registration == "armed" and self.db.registration_status(now) is None):', 'if self.registration == "closed":'),
    ("closed mode ignored", OA, 'if self.registration == "closed" or (self.registration == "armed"', 'if False or (self.registration == "armed"'),
    ("window uses never consumed", OA, 'if self.registration == "armed" and not self.db.use_registration(now):', "if False:"),
    ("window never expires (status)", DB, "return win if win and win[0] > now and win[1] > 0 else None", "return win if win and win[1] > 0 else None"),
    ("window never expires (use)", DB, "if not win or win[0] <= now or win[1] <= 0:", "if not win or win[1] <= 0:"),
    ("window uses unlimited", DB, """c.execute("UPDATE kv SET v=? WHERE k='reg_window'", (f"{win[0]!r}|{win[1] - 1}",))""", "pass"),
    ("revoke-all leaves registration open", DB, "self.disarm_registration()                   # and nobody", "pass                   # and nobody"),
    ("refused-registration log not limited", OA, 'if self.limiter.allow("reg-refused", 1, 60, now=now):', "if True:"),
    ("registration no longer alerts", OA, 'self._alert("registered", f"A connector', 'self.db.event("registered", f"A connector'),
    ("unknown registration mode accepted", OA, "if registration not in REGISTRATION_MODES:", "if False:"),
    ("expired refresh tokens accepted", OA, "if expires_at <= self.clock():               # past its 30 days", "if False:               # past its 30 days"),
    ("CLI window limits removed (minutes)", CT, "if not 1 <= a.minutes <= 120:", "if False:"),
    ("CLI window limits removed (uses)", CT, "if not 1 <= a.uses <= 20:", "if False:"),
    # ---- authorize, headers, bodies -----------------------------------------------------------------------------
    ("challenge format unchecked", OA, 'if not CHALLENGE_RE.fullmatch(params.code_challenge or ""):', "if False:"),
    ("challenge may be longer", OA, 'CHALLENGE_RE = re.compile(r"[A-Za-z0-9_-]{43}")', 'CHALLENGE_RE = re.compile(r"[A-Za-z0-9_-]{43,}")'),
    ("per-client waiting cap removed", OA, "(client.client_id, MAX_PENDING_PER_CLIENT - 1))", "(client.client_id, 10 ** 6))"),
    ("global waiting cap removed", OA, "(MAX_PENDING - 1,))", "(10 ** 6,))"),
    ("newest waiting request dropped instead of oldest", OA, "WHERE client_id=? ORDER BY created_at DESC, rowid DESC", "WHERE client_id=? ORDER BY created_at ASC, rowid ASC"),
    ("security headers missing", OA, 'extra = [(b"x-content-type-options", b"nosniff"), (b"referrer-policy", b"no-referrer")]', "extra = []"),
    ("HSTS missing", OA, "                if self.https:\n                    extra.append", "                if False:\n                    extra.append"),
    ("no-store missing", OA, "if path.startswith(self.NO_STORE):", "if False:"),
    ("body limits off", OA, 'await RequestBodyLimitMiddleware(self.app, self.LIMITS.get(scope.get("path", ""), self.DEFAULT))(scope, receive, send)', "await self.app(scope, receive, send)"),
    ("register body limit huge", OA, '"/register": 16384', '"/register": 10 ** 9'),
    ("token body limit huge", OA, '"/token": 8192', '"/token": 10 ** 9'),
    ("consent answers 302", OA, "return RedirectResponse(url, status_code=303", "return RedirectResponse(url, status_code=302"),
    ("iss missing from consent redirect", OA, 'state=params.get("state"), iss=self.issuer)', 'state=params.get("state"))'),
    ("quiet disconnect removed", OA, "except ClientDisconnect:\n            return", "except ZeroDivisionError:\n            return"),
    # ---- notebook side -----------------------------------------------------------------------------------------
    ("hidden characters accepted on write", ST, "hidden = find_hidden(summary + next_steps)", "hidden = []"),
    ("noncharacters not flagged", GU, "(o & 0xFFFE) == 0xFFFE or 0xFDD0 <= o <= 0xFDEF", "False"),
    ("tag characters not flagged", GU, 'if cat == "Cf" or 0xFE00 <= o <= 0xFE0F', 'if 0xFE00 <= o <= 0xFE0F'),
    ("output not scrubbed", GU, "clean = _neutralise(sanitise_output(text))", "clean = _neutralise(text)"),
    ("header fields not sanitised", GU, "project, created_at, client = (_neutralise(sanitise_output(x))[:100].replace(\"\\n\", \" \") for x in (project, created_at, client))", "pass"),
    ("markers can be forged", GU, 'text = re.sub(r"<{2,}", lambda m: " ".join(m.group(0)), text)', "pass"),
    ("search unbounded", ST, "SEARCH_WINDOW = 2000", "SEARCH_WINDOW = 10 ** 9"),
    ("audit project not truncated", ST, 'project = project[:64] if isinstance(project, str) else None', "project = project if isinstance(project, str) else None"),
    ("audit client not truncated", ST, "str(client)[:64]", "str(client)"),
    ("audit note not truncated", ST, "str(note)[:200]", "str(note)"),
    ("audit keeps a secret project name", ST, "if project and find_secrets(project, heuristics=False):", "if False:"),
    ("project name not scanned for keys", SV, "problems += [k for k in find_secrets(str(project)[:200], heuristics=False) if k not in problems]", "pass"),
    ("next steps not scanned for secrets", SV, 'problems = find_secrets(f"{summary}\\n{next_steps}")', 'problems = find_secrets(f"{summary}")'),
    ("event stream not switched off", SV, "app.add_middleware(NoEventStream)", "pass"),
    ("event stream block misses the trailing slash", SV, 'scope["path"].rstrip("/") == "/mcp"', 'scope["path"] == "/mcp"'),
    ("event stream block needs no credentials", SV, 'and any(k == b"authorization" for k, _ in scope["headers"])', "and True"),
    ("event stream block also stops POST", SV, 'scope["method"] == "GET"', 'scope["method"] in ("GET", "POST")'),
    ("daily write cap removed", ST, "if writes_today >= DAILY_WRITE_CAP:", "if False:"),
    ("project cap removed", ST, "if not exists and known >= MAX_PROJECTS:", "if False:"),
    ("database size cap removed", ST, "if os.path.exists(self.path) and os.path.getsize(self.path) > MAX_DB_BYTES:", "if False:"),
    ("summary size cap removed", ST, "if len(summary) > MAX_SUMMARY:", "if False:"),
    ("project name pattern loosened", ST, 'PROJECT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._ -]{0,63}$")', 'PROJECT_RE = re.compile(r"^.{0,64}$")'),
    # ---- files, terminal output --------------------------------------------------------------------------------
    ("alert log not tightened", AL, "os.fchmod(fd, 0o600)", "pass"),
    ("alert log follows links", AL, 'os.O_APPEND | getattr(os, "O_NOFOLLOW", 0)', "os.O_APPEND"),
    ("owner file not tightened", OW, "os.fchmod(fd, 0o600)                                   # before anything is written", "pass                                   # before anything is written"),
    ("token file not tightened", "handoff/auth.py", "os.fchmod(fd, 0o600)", "pass"),
    ("new-token output not tightened", CT, "os.fchmod(fd, 0o600)                                   # before the token", "pass                                   # before the token"),
    ("notes printed raw", CT, 'print(_safe(f"=== {p} v{v}  {t}  by {c}\\n{s}\\n--- next steps:\\n{n or \'(none)\'}\\n"))', 'print(f"=== {p} v{v}  {t}  by {c}\\n{s}\\n--- next steps:\\n{n or \'(none)\'}\\n")'),
    ("owner enrol allowed through a pipe", CT, "if not (sys.stdin.isatty() and sys.stdout.isatty()):", "if False:"),
    # ---- the six survivors of the first batch ----------------------------------------------------------------------------
    ("authorization code reusable", OA, "UPDATE codes SET used=1 WHERE code_hash=? AND used=0 AND expires_at > ?", "UPDATE codes SET used=1 WHERE code_hash=? AND expires_at > ?"),
    ("audience not checked", OA, 'or g["resource"].rstrip("/") != self.resource', "or False"),
    ("consent page not escaped", OA, "return html.escape(str(value), quote=True)", "return str(value)"),
    ("client may take another client's code", OA, 'if d["client_id"] != client.client_id or self._grant(grant_id) is None:', "if self._grant(grant_id) is None:"),
    ("passphrase policy removed", OW, "if not isinstance(pw, str) or len(pw) < MIN_LEN:", "if not isinstance(pw, str):"),
    ("junk tokens reach the static verifier", OA, 'if not token.startswith("hna_"):\n            return None', "if False:\n            return None"),
]


def _memory_cap():
    """Runs in the child before pytest starts: a mutation that removes a bound must fail a test, never eat the machine
    (a test that sized its data from a mutated constant once built a billion rows and took the test machine down twice)."""
    import resource
    mb = int(os.environ.get("MUT_MEM_MB", "4096"))
    resource.setrlimit(resource.RLIMIT_AS, (mb << 20, mb << 20))


def one(name, rel, old, new, tests):
    d = tempfile.mkdtemp(prefix="mut-")
    try:
        shutil.copytree(SRC, d + "/p", ignore=shutil.ignore_patterns(".venv", ".pytest_cache", "__pycache__", "data", "audit"))
        path = f"{d}/p/{rel}"
        src = open(path, encoding="utf-8").read()
        if src.count(old) != 1:
            return (name, f"PATTERN NOT UNIQUE/FOUND ({src.count(old)})", "")
        open(path, "w", encoding="utf-8").write(src.replace(old, new))
        r = subprocess.run([PY, "-m", "pytest", *tests, "-x", "-q", "-rf", "-p", "no:cacheprovider"], cwd=d + "/p", capture_output=True, text=True, timeout=int(os.environ.get("MUT_TIMEOUT", "900")),
                           env=dict(os.environ, FUZZ_ITER="60"), preexec_fn=_memory_cap)
        failed = re.findall(r"^FAILED (\S+)", r.stdout, re.M)
        tail = (r.stdout.strip().splitlines() or ["?"])[-1]
        if r.returncode == 0:
            return (name, "*** SURVIVED ***", tail)
        if "MemoryError" in r.stdout or "Cannot allocate memory" in r.stdout:
            return (name, "CAUGHT (memory limit hit: look at it)", (failed[0].split("::")[-1][:70] if failed else tail))
        return (name, "CAUGHT", (failed[0].split("::")[-1][:70] if failed else tail))
    except subprocess.TimeoutExpired:
        return (name, "CAUGHT (timeout)", "")
    finally:
        shutil.rmtree(d, ignore_errors=True)


def main():
    only = sys.argv[1:]
    tests = os.environ.get("MUT_TESTS", "").split() or FAST
    shard, shards = (int(x) for x in os.environ.get("MUT_SHARD", "0/1").split("/"))
    order = list(enumerate(M))
    if os.environ.get("MUT_REVERSE"):
        order.reverse()
    results = []
    for idx, (name, rel, old, new) in order:
        if idx % shards != shard or (only and not any(o in name for o in only)):
            continue
        results.append(one(name, rel, old, new, tests))
        print(results[-1], flush=True)
    bad = [r for r in results if "SURVIVED" in r[1] or "NOT" in r[1]]
    print(f"\n{len(results)} mutations, {len(bad)} survived or invalid")
    for r in bad:
        print("  ", r)


if __name__ == "__main__":
    main()
