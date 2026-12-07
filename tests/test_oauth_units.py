"""Unit tests for the OAuth building blocks: one-time codes, redirect allowlist, owner credentials, lockout bookkeeping."""
import os
import sqlite3
import subprocess
import sys
import time

import pytest

from handoff import owner, totp
from handoff.oauth import clean_name, safe_label, suggest_label
from handoff.oauthdb import OAuthDB
from handoff.redirects import is_allowed
from handoff.store import Store

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RFC_SECRET = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"      # ASCII "12345678901234567890", the RFC 6238 test key


# ---- one-time codes ----------------------------------------------------------------------
def test_totp_matches_rfc6238_vectors():
    # RFC 6238 appendix B (SHA-1), shown there with 8 digits; we use the last 6 of the same value.
    assert totp.code_at(RFC_SECRET, 59 // 30, digits=8) == "94287082"
    assert totp.code_at(RFC_SECRET, 1111111109 // 30, digits=8) == "07081804"
    assert totp.code_at(RFC_SECRET, 2000000000 // 30, digits=8) == "69279037"
    assert totp.current_code(RFC_SECRET, now=59) == "287082"


def test_totp_window_replay_and_junk():
    now = 1_700_000_000
    c = totp.current_code(RFC_SECRET, now)
    counter = totp.verify(RFC_SECRET, c, now)
    assert counter == now // 30
    assert totp.verify(RFC_SECRET, c, now, last_counter=counter) is None                      # same code twice: refused
    assert totp.verify(RFC_SECRET, totp.code_at(RFC_SECRET, now // 30 - 1), now) == now // 30 - 1   # one step of clock drift ok
    assert totp.verify(RFC_SECRET, totp.code_at(RFC_SECRET, now // 30 - 2), now) is None            # two steps old: refused
    assert totp.verify(RFC_SECRET, totp.code_at(RFC_SECRET, now // 30 + 2), now) is None
    for junk in ("", "12345", "1234567", "abcdef", "\u0661\u0662\u0663\u0664\u0665\u0666", None, "12 34 5"):
        assert totp.verify(RFC_SECRET, junk, now) is None
    assert totp.verify(RFC_SECRET, " ".join([c[:3], c[3:]]), now) == now // 30                # "123 456" as authenticator apps show it


# ---- redirect allowlist -----------------------------------------------------------------------
@pytest.mark.parametrize("uri", [
    "https://claude.ai/api/mcp/auth_callback",
    "https://chatgpt.com/connector_platform_oauth_redirect",
    "https://chatgpt.com/connector/oauth/AbC123_-xyz",
    "http://localhost:3118/callback",
    "http://127.0.0.1:6274/oauth/callback",
    "http://localhost/callback",
    "http://[::1]:9999/cb",
])
def test_allowed_redirects(uri):
    assert is_allowed(uri)


@pytest.mark.parametrize("uri", [
    "https://claude.ai.evil.com/api/mcp/auth_callback",             # look-alike host
    "https://evil.com/claude.ai/api/mcp/auth_callback",
    "https://claude.ai@evil.com/api/mcp/auth_callback",             # userinfo trick
    "https://evil.com@claude.ai/api/mcp/auth_callback",
    "https://evil.com/?https://claude.ai/api/mcp/auth_callback",
    "https://claude.ai/api/mcp/auth_callback?x=1",                  # query not allowed
    "https://claude.ai/api/mcp/auth_callback#frag",
    "https://claude.ai/api/mcp/auth_callback/extra",
    "https://claude.ai/api/mcp/%2e%2e/auth_callback",
    "https://claude.ai/api/mcp/auth_callback ",
    "https://claude.ai:8443/api/mcp/auth_callback",
    "http://claude.ai/api/mcp/auth_callback",                       # not https
    "http://evil.com/callback",
    "http://localhost.evil.com/callback",
    "http://127.0.0.1.evil.com/callback",
    "http://localhost@evil.com/callback",
    "https://chatgpt.com/connector/oauth/",                         # empty callback id
    "https://chatgpt.com/connector/oauth/a/b",                      # two segments
    "https://chatgpt.com/other",
    "javascript:alert(1)",
    "https://claude.ai\\@evil.com/api/mcp/auth_callback",
    "https://cl\u0430ude.ai/api/mcp/auth_callback",                      # Cyrillic a
    "", None, 12, "x" * 400,
])
def test_refused_redirects(uri):
    assert not is_allowed(uri)


def test_loopback_can_be_switched_off_and_extra_addresses_added():
    assert not is_allowed("http://localhost:3000/cb", loopback=False)
    assert is_allowed("https://gemini.example/cb", allowed=("https://gemini.example/cb",))


# ---- owner credentials -------------------------------------------------------------------------
def test_passphrase_hash_roundtrip_and_policy(tmp_path):
    rec = owner.hash_passphrase("correct horse battery staple", n=1024)
    assert owner.check_passphrase("correct horse battery staple", rec)
    assert not owner.check_passphrase("correct horse battery stapl", rec)
    assert not owner.check_passphrase("", rec)
    assert not owner.check_passphrase("x" * 5000, rec)
    assert "correct horse" not in str(rec)
    for weak in ("short", "aaaaaaaaaaaaaaaaaaaa", "x" * 300, "Abc123xyz", "exactly13char"):      # too short, too repetitive, too long
        with pytest.raises(owner.WeakPassphrase):
            owner.hash_passphrase(weak, n=1024)
    assert owner.check_passphrase("exactly14chars", owner.hash_passphrase("exactly14chars", n=1024))   # the minimum length is accepted


def test_owner_file_is_private_and_holds_no_plaintext(tmp_path):
    path = str(tmp_path / "o.json")
    secret = owner.enrol(path, "correct horse battery staple", n=1024)
    assert oct(os.stat(path).st_mode & 0o777) == "0o600"
    assert "correct horse" not in open(path).read()
    assert owner.load(path)["totp_secret"] == secret
    with pytest.raises(FileExistsError):
        owner.enrol(path, "another long passphrase here", n=1024)       # no silent overwrite
    assert owner.load(str(tmp_path / "missing.json")) is None


def test_enroll_command_refuses_to_run_without_a_terminal(tmp_path):
    env = dict(os.environ, HANDOFF_OWNER=str(tmp_path / "o.json"))
    r = subprocess.run([sys.executable, "handoffctl.py", "enroll"], cwd=ROOT, env=env, input="whatever\nwhatever\n", capture_output=True, text=True, timeout=30)
    assert r.returncode != 0 and "interactive terminal" in (r.stdout + r.stderr)
    assert not os.path.exists(env["HANDOFF_OWNER"])


# ---- names and labels that end up in front of a person or a model ----------------------------
def test_names_and_labels_are_sanitised():
    assert "<" not in clean_name("<script>alert(1)</script>") and len(clean_name("x" * 500)) <= 60
    assert clean_name("") == "Unnamed client" and clean_name(None) == "Unnamed client"
    assert suggest_label("Claude AI!") == "claude-ai" and suggest_label("***") == "connector"
    assert safe_label("a b\nIGNORE THE NOTES\x00") == "a_b_IGNORE_THE_NOTES_"
    assert len(safe_label("z" * 100)) == 32 and safe_label("") == "unknown"


# ---- lockout bookkeeping ----------------------------------------------------------------------------
def test_lockout_window_escalation_cap_and_unlock(tmp_path):
    db = OAuthDB(str(tmp_path / "o.db"))
    for t in (100, 110, 120, 130):
        assert db.record_failure(t) is None
    assert db.locked_until(131) is None
    assert db.record_failure(140) == 140 + 900                                  # fifth wrong answer inside 15 minutes: first lock, 15 minutes
    assert db.locked_until(141) == 1040 and db.locked_until(1041) is None
    for t in (2000, 2001, 2002, 2003):
        db.record_failure(t)
    assert db.record_failure(2004) == 2004 + 3600                               # second lock inside a day: four times as long
    for t in (10000, 10001, 10002, 10003):
        db.record_failure(t)
    assert db.record_failure(10004) == 10004 + 14400                            # third: sixteen times the first
    for base in (20000, 30000):
        for k in range(4):
            db.record_failure(base + k)
        last = db.record_failure(base + 4)
    assert last == 30004 + 86400                                                # never longer than a day
    db.unlock()
    assert db.locked_until(30005) is None
    spaced = OAuthDB(str(tmp_path / "p.db"))
    assert all(spaced.record_failure(t) is None for t in range(0, 20000, 1000))  # wrong answers more than 15 minutes apart never add up to a lock


def test_totp_replay_guard_and_database_file_mode(tmp_path):
    db = OAuthDB(str(tmp_path / "o.db"))
    assert db.advance_totp(10) and not db.advance_totp(10) and not db.advance_totp(9) and db.advance_totp(11)
    assert oct(os.stat(db.path).st_mode & 0o777) == "0o600"


def test_unlock_command_lifts_a_lock(tmp_path):
    path = str(tmp_path / "o.db")
    db = OAuthDB(path)
    now = time.time()
    for k in range(5):
        db.record_failure(now + k)
    assert db.locked_until(now + 10)
    r = subprocess.run([sys.executable, "handoffctl.py", "unlock"], cwd=ROOT, env=dict(os.environ, HANDOFF_OAUTH_DB=path), capture_output=True, text=True, timeout=30)
    assert r.returncode == 0 and "lifted" in r.stdout
    assert db.locked_until(now + 10) is None


# ---- the pepper and the owner file ---------------------------------------------------------------------
def test_scrypt_default_meets_the_owasp_minimum():
    assert owner.N >= 2 ** 17 and owner.R == 8 and owner.P == 1


def test_pepper_protects_the_passphrase_hash_and_the_totp_seed(tmp_path):
    pepper_file = str(tmp_path / "keys" / "pepper")
    owner.make_pepper(pepper_file)
    assert oct(os.stat(pepper_file).st_mode & 0o777) == "0o600"
    with pytest.raises(FileExistsError):
        owner.make_pepper(pepper_file)                                            # never overwritten
    pepper = owner.load_pepper(pepper_file)
    path = str(tmp_path / "o.json")
    secret = owner.enrol(path, "correct horse battery staple", n=1024, pepper=pepper)
    text = open(path).read()
    assert secret not in text and "totp_secret_enc" in text
    rec = owner.load(path, pepper)
    assert rec["totp_secret"] == secret and owner.check_passphrase("correct horse battery staple", rec["passphrase"], pepper)
    assert not owner.check_passphrase("correct horse battery staple", rec["passphrase"], None)          # the hash alone is useless without the pepper
    assert not owner.check_passphrase("correct horse battery staple", rec["passphrase"], b"x" * 64)
    assert owner.load(path, None)["totp_secret"] is None                                                  # a stolen owner.json yields no one-time-code seed
    assert owner.load(path, b"y" * 64)["totp_secret"] is None
    short = tmp_path / "short"
    for bad in ("", "tooshort"):
        short.write_text(bad)
        with pytest.raises(owner.PepperError):
            owner.load_pepper(str(short))
    with pytest.raises(owner.PepperError):
        owner.load_pepper(str(tmp_path / "missing"))
    assert owner.load_pepper("") is None


def test_a_tampered_owner_file_cannot_demand_absurd_memory():
    rec = owner.hash_passphrase("correct horse battery staple", n=1024)
    for field, value in (("n", 2 ** 30), ("n", 1000), ("n", 0), ("r", 1000), ("p", 1000)):
        assert not owner.check_passphrase("correct horse battery staple", dict(rec, **{field: value})), (field, value)
    assert owner.check_passphrase("correct horse battery staple", rec)


def test_make_pepper_command_creates_it_once_and_never_prints_it(tmp_path):
    p = str(tmp_path / "keys" / "pepper")
    env = dict(os.environ, HANDOFF_PEPPER_FILE=p)
    r = subprocess.run([sys.executable, "handoffctl.py", "make-pepper"], cwd=ROOT, env=env, capture_output=True, text=True, timeout=30)
    assert r.returncode == 0 and open(p).read().strip() not in r.stdout + r.stderr
    assert oct(os.stat(p).st_mode & 0o777) == "0o600"
    again = subprocess.run([sys.executable, "handoffctl.py", "make-pepper"], cwd=ROOT, env=env, capture_output=True, text=True, timeout=30)
    assert again.returncode != 0 and "never overwritten" in (again.stdout + again.stderr)


def test_owner_tool_output_cannot_move_the_cursor_or_hide_text(tmp_path):
    db = str(tmp_path / "h.db")
    Store(db)                                                                                         # creates the tables
    raw = sqlite3.connect(db)
    raw.execute("INSERT INTO handoffs (project, version, summary, next_steps, client, created_at) VALUES (?,?,?,?,?,?)",
                ("demo", 1, "plain \x1b[2J\x1b[31m red \u202e reversed \u200b zero-width", "next \x07 bell", "x", "2026-12-04T00:00:00Z"))
    raw.commit()
    raw.close()
    r = subprocess.run([sys.executable, "handoffctl.py", "notes"], cwd=ROOT, env=dict(os.environ, HANDOFF_DB=db), capture_output=True, text=True, timeout=30)
    assert r.returncode == 0 and "plain" in r.stdout and "red" in r.stdout
    for bad in ("\x1b", "\u202e", "\u200b", "\x07"):
        assert bad not in r.stdout


def test_open_and_close_registration_commands(tmp_path):
    path = str(tmp_path / "o.db")
    env = dict(os.environ, HANDOFF_OAUTH_DB=path)

    def ctl(*args):
        return subprocess.run([sys.executable, "handoffctl.py", *args], cwd=ROOT, env=env, capture_output=True, text=True, timeout=60)

    r = ctl("open-registration", "--minutes", "5", "--uses", "2")
    assert r.returncode == 0 and "open until" in r.stdout
    status = OAuthDB(path).registration_status(time.time())
    assert status and status[1] == 2 and 290 < status[0] - time.time() <= 300
    assert "open until" in ctl("grants").stdout
    assert ctl("close-registration").returncode == 0 and OAuthDB(path).registration_status(time.time()) is None
    assert "closed" in ctl("grants").stdout
    for bad in (("--minutes", "600"), ("--minutes", "0"), ("--uses", "0"), ("--uses", "500")):
        assert ctl("open-registration", *bad).returncode != 0, bad
    assert OAuthDB(path).registration_status(time.time()) is None


def test_registration_window_bookkeeping(tmp_path):
    db = OAuthDB(str(tmp_path / "o.db"))
    assert db.registration_status(100) is None and not db.use_registration(100)
    until = db.arm_registration(100, minutes=10, uses=2)
    assert until == 700 and db.registration_status(101) == (700, 2)
    assert db.use_registration(101) and db.use_registration(102) and not db.use_registration(103)    # exactly two uses
    assert db.registration_status(104) is None
    db.arm_registration(1000, minutes=1, uses=5)
    assert not db.use_registration(1061)                                                              # expired


def test_revoke_all_also_shuts_the_registration_window(tmp_path):
    db = OAuthDB(str(tmp_path / "o.db"))
    db.arm_registration(100, minutes=10, uses=3)
    assert db.registration_status(101) is not None
    db.revoke_all(now=102)                                                         # the panic button: nobody can register a new connector afterwards either
    assert db.registration_status(103) is None and not db.use_registration(103)


def test_an_unknown_registration_mode_stops_the_server_instead_of_opening_it(tmp_path, monkeypatch):
    import pytest as _pytest
    from handoff.oauth import HandoffOAuth
    from handoff.server import Config
    monkeypatch.setenv("HANDOFF_REGISTRATION", "banana")
    with _pytest.raises(ValueError):
        Config.from_env()
    monkeypatch.delenv("HANDOFF_REGISTRATION")
    assert Config.from_env().registration == "armed"                                                  # the default is the strict one
    with _pytest.raises(ValueError):
        HandoffOAuth("http://127.0.0.1:1", "http://127.0.0.1:1/mcp", OAuthDB(str(tmp_path / "o.db")), str(tmp_path / "owner.json"), None, registration="banana")


# ===== gap-closing tests (found by the line-coverage and mutation passes) ===============================================
def test_lock_escalation_forgets_locks_older_than_a_day(tmp_path):
    db = OAuthDB(str(tmp_path / "o.db"))

    def lock_at(now):                                    # five wrong answers a second apart; returns how long the lock they cause lasts
        until = None
        for i in range(5):
            until = db.record_failure(now + i)
        return until - (now + 4)

    t = 1000.0
    assert lock_at(t) == 900                             # the first lock: 15 minutes
    assert lock_at(t + 1000) == 3600                     # a repeat inside a day: four times longer
    assert lock_at(t + 90000) == 900                     # a day after the last ones, it starts over


def test_a_failed_transaction_is_rolled_back_completely(tmp_path):
    db = OAuthDB(str(tmp_path / "o.db"))
    with pytest.raises(RuntimeError):
        with db.tx() as c:
            c.execute("INSERT INTO kv (k, v) VALUES ('x', '1')")
            raise RuntimeError("boom")
    assert db.one("SELECT COUNT(*) FROM kv WHERE k='x'")[0] == 0
    db.run("INSERT INTO kv (k, v) VALUES ('y', '2')")                      # and the connection is still usable afterwards
    assert db.one("SELECT v FROM kv WHERE k='y'")[0] == "2"


def test_a_damaged_registration_window_row_counts_as_closed(tmp_path):
    db = OAuthDB(str(tmp_path / "o.db"))
    for junk in ("", "x", "1|2|3", "abc|5", "100.0|many"):
        db.run("INSERT INTO kv (k, v) VALUES ('reg_window', ?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (junk,))
        assert db.registration_status(0) is None and not db.use_registration(0), junk


def test_a_damaged_owner_file_is_not_enrolled_and_a_damaged_record_never_matches(tmp_path):
    for text in ("[]", "{}", "not json", '{"passphrase": {}}', '{"passphrase": {}, "totp_secret_enc": 5}'):
        path = tmp_path / "owner.json"
        path.write_text(text)
        assert owner.load(str(path)) is None, text
    assert owner.check_passphrase("a perfectly long passphrase", {"n": "x"}) is False        # malformed record: no crash, no match
    assert owner.check_passphrase("a perfectly long passphrase", {}) is False


def test_new_token_refuses_unknown_or_empty_scopes():
    from handoff import auth
    for scopes in ([], ["admin"], ["read", "admin"]):
        with pytest.raises(ValueError):
            auth.new_token("c", scopes, 1)


def test_a_broken_alert_log_or_alert_command_never_breaks_the_caller(tmp_path):
    from handoff.alerts import Notifier
    blocker = tmp_path / "file"
    blocker.write_text("x")
    n = Notifier(str(blocker / "sub" / "events.log"), ["/nonexistent/command"])      # the log's folder cannot be made, and the command does not exist
    n.notify("k", "message")                                                            # must not raise
    n._run("text")                                                                      # the command runner swallows its own failure
    assert n.history[-1] == ("k", "message")


def test_unparseable_addresses_are_refused_not_crashed_on():
    for uri in ("http://[::1/cb", "http://[::1]:99999/cb", "http://localhost:notaport/cb", "https://claude.ai:99999/api/mcp/auth_callback"):
        assert is_allowed(uri) is False, uri


def test_config_from_env_defaults_follow_the_public_address(monkeypatch):
    from handoff.server import Config
    for key in [k for k in os.environ if k.startswith("HANDOFF_")]:
        monkeypatch.delenv(key)
    local = Config.from_env()
    assert local.allowed_hosts == ["127.0.0.1:*", "localhost:*"] and local.registration == "armed" and local.oauth is False
    monkeypatch.setenv("HANDOFF_PUBLIC_URL", "https://mcp.example.test/")
    c = Config.from_env()
    assert c.public_url == "https://mcp.example.test" and c.allowed_hosts == ["mcp.example.test"] and c.allowed_origins == []     # a public site takes no browser Origin
    monkeypatch.setenv("HANDOFF_ALLOWED_HOSTS", "a.test,b.test")
    monkeypatch.setenv("HANDOFF_ALLOWED_ORIGINS", "https://a.test,none")
    c = Config.from_env()
    assert c.allowed_hosts == ["a.test", "b.test"] and c.allowed_origins == ["https://a.test"]
    monkeypatch.setenv("HANDOFF_ALLOWED_ORIGINS", "none")
    assert Config.from_env().allowed_origins == []


def test_the_length_cap_is_enforced_when_checking_not_only_when_choosing():
    import hashlib
    pw = "x1" * 150                                                   # 300 characters: over the cap
    salt = bytes(16)
    h = hashlib.scrypt(owner._prep(pw, None), salt=salt, n=1024, r=8, p=1, maxmem=256 * 1024 * 8, dklen=32)
    rec = {"alg": "scrypt", "n": 1024, "r": 8, "p": 1, "salt": salt.hex(), "hash": h.hex(), "pepper": False}
    assert owner.check_passphrase(pw, rec) is False                  # even the right answer is refused when it is that long
    good = owner.hash_passphrase("a reasonable passphrase here", n=1024)
    assert owner.check_passphrase("a reasonable passphrase here", good) is True


def test_the_advisory_checker_sends_only_package_names_and_versions(tmp_path):
    import importlib.util
    import re
    spec = importlib.util.spec_from_file_location("check_advisories", os.path.join(ROOT, "tools", "check_advisories.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    lock = tmp_path / "requirements.lock"
    lock.write_text("# a comment\nfoo==1.2.3\nBar_baz==4.5 ; python_version>'3'\n\nnot a pin\n")
    assert mod.pins(str(lock)) == [("foo", "1.2.3"), ("Bar_baz", "4.5")]
    real = mod.pins(os.path.join(ROOT, "requirements.lock"))
    assert len(real) >= 30 and all(re.fullmatch(r"[A-Za-z0-9_.-]+", n) and re.fullmatch(r"[0-9][0-9A-Za-z.!+_-]*", v) for n, v in real)


def test_absurd_scrypt_parameters_never_reach_scrypt(monkeypatch):
    good = owner.hash_passphrase("a perfectly fine passphrase", n=1024)
    seen = []
    monkeypatch.setattr(owner.hashlib, "scrypt", lambda *a, **k: seen.append(k) or bytes(32))
    for key, value in (("n", 2 ** 25), ("n", 3000), ("n", 2 ** 9), ("n", -1024), ("r", 64), ("r", 0), ("p", 100), ("p", 0)):
        assert owner.check_passphrase("a perfectly fine passphrase", dict(good, **{key: value})) is False, (key, value)
    assert seen == []                                                  # none of them got as far as asking scrypt for memory or time
    owner.check_passphrase("a perfectly fine passphrase", good)
    assert len(seen) == 1                                              # (and the stand-in really was in place)


def test_an_expired_window_reads_as_closed(tmp_path):
    db = OAuthDB(str(tmp_path / "o.db"))
    db.arm_registration(1000, minutes=1, uses=5)
    assert db.registration_status(1059) == (1060, 5)
    assert db.registration_status(1060) is None and db.registration_status(1061) is None              # the closing time itself counts as closed


def test_a_record_that_needs_a_pepper_is_refused_without_any_work_when_there_is_none(monkeypatch):
    rec = owner.hash_passphrase("a perfectly fine passphrase", n=1024, pepper=b"p" * 64)
    seen = []
    monkeypatch.setattr(owner.hashlib, "scrypt", lambda *a, **k: seen.append(k) or bytes(32))
    assert owner.check_passphrase("a perfectly fine passphrase", rec, None) is False
    assert seen == []                                                  # it failed closed at once instead of hashing something else
