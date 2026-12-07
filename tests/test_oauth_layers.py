"""Races, and defence in depth: two requests that BOTH loaded a code / refresh token before either used it (the database's atomic update must let only one
through), and each protective layer proven on its own, with the layer in front of it bypassed."""
import asyncio

import pytest
from mcp.server.auth.provider import TokenError

from tests.test_oauth_flow import LOOP, env  # noqa: F401  (env is a pytest fixture)


def run(coro):
    return asyncio.run(coro)


def test_a_code_loaded_twice_can_only_be_exchanged_once(env):
    g = env.grant(exchange=False)
    client = run(env.prov.get_client(g["reg"]["client_id"]))
    first = run(env.prov.load_authorization_code(client, g["code"]))
    second = run(env.prov.load_authorization_code(client, g["code"]))          # both requests got past the "not used yet" check
    assert first is not None and second is not None
    tokens = run(env.prov.exchange_authorization_code(client, first))
    with pytest.raises(TokenError):
        run(env.prov.exchange_authorization_code(client, second))
    assert tokens.access_token.startswith("hna_")


def test_a_refresh_token_loaded_twice_can_only_be_rotated_once_and_then_the_family_dies(env):
    g = env.grant()
    client = run(env.prov.get_client(g["reg"]["client_id"]))
    token = g["tokens"]["refresh_token"]
    a = run(env.prov.load_refresh_token(client, token))
    b = run(env.prov.load_refresh_token(client, token))
    assert a is not None and b is not None
    rotated = run(env.prov.exchange_refresh_token(client, a, a.scopes))
    assert env.rpc(rotated.access_token, "tools/list")[0] == 200
    with pytest.raises(TokenError):
        run(env.prov.exchange_refresh_token(client, b, b.scopes))
    assert env.rpc(rotated.access_token, "tools/list")[0] == 401                  # the losing race revoked everything from this grant
    assert env.rpc(g["tokens"]["access_token"], "tools/list")[0] == 401


def test_the_provider_itself_refuses_a_token_for_another_audience(env):
    """The SDK's bearer middleware also checks the audience; this proves OUR layer does too, independently of it."""
    token = env.grant()["tokens"]["access_token"]
    assert run(env.prov.load_access_token(token)) is not None
    env.prov.db.run("UPDATE grants SET resource='https://other.example/mcp'")
    assert run(env.prov.load_access_token(token)) is None


def test_the_one_time_code_step_is_claimed_atomically(env):
    reg = env.register()
    _, req1 = env.start(reg)
    _, req2 = env.start(reg)
    code = env.fresh_code()
    assert env.approve(req1, code=code, label="first").status_code == 303
    assert env.approve(req2, code=code, label="second").status_code == 401        # same code, same step: refused


def test_the_consent_page_escapes_even_if_a_hostile_name_got_past_the_cleaner(env):
    """clean_name() strips markup at registration; this plants raw markup straight into storage to prove the page escapes it by itself."""
    reg = env.register()
    _, req = env.start(reg)
    evil = '<script>alert(1)</script><img src=x onerror=alert(2)>'
    env.prov.db.run("UPDATE clients SET info = json_set(info, '$.client_name', ?) WHERE client_id = ?", (evil, reg["client_id"]))
    page = env.c.get("/consent", params={"req": req}).text
    assert "<script>" not in page and "<img" not in page and "&lt;script&gt;" in page
    wrong = env.approve(req, passphrase="not the passphrase at all").text                # the error page re-renders the name too
    assert "<script>" not in wrong and "<img" not in wrong


def test_the_provider_itself_refuses_another_clients_code_and_refresh_token(env):
    """The SDK's token endpoint also compares client ids; this proves OUR layer does too, with that comparison out of the way."""
    g = env.grant(exchange=False)
    owner_client = run(env.prov.get_client(g["reg"]["client_id"]))
    other = run(env.prov.get_client(env.register(redirect=LOOP)["client_id"]))
    assert run(env.prov.load_authorization_code(other, g["code"])) is None
    assert run(env.prov.load_authorization_code(owner_client, g["code"])) is not None
    h = env.grant()
    h_client = run(env.prov.get_client(h["reg"]["client_id"]))
    assert run(env.prov.load_refresh_token(other, h["tokens"]["refresh_token"])) is None
    loaded = run(env.prov.load_refresh_token(h_client, h["tokens"]["refresh_token"]))
    assert loaded is not None and loaded.client_id == h["reg"]["client_id"]


def test_issue_refuses_a_vanished_grant_and_a_scope_without_read(env):
    env.grant(exchange=False)
    grant_id = env.prov.db.one("SELECT grant_id FROM grants")[0]
    for gid, scopes in (("no-such-grant", ["read"]), (grant_id, ["write"]), (grant_id, [])):
        with pytest.raises(TokenError):
            env.prov._issue(gid, scopes)
    assert env.prov.db.one("SELECT COUNT(*) FROM access")[0] == 0                # none of the refusals issued anything


def test_junk_tokens_are_refused_before_any_database_lookup(env):
    def boom(*args, **kwargs):
        raise AssertionError("the database must not be consulted for a token that cannot be ours")
    env.prov.db.one = boom
    for junk in ("", "x", "Bearer abc", "hnx_abc", "hna", "hno", "A" * 150, "A" * 5000, None, 5):
        assert run(env.prov.load_access_token(junk)) is None, junk


def test_a_client_that_hangs_up_mid_request_is_quiet_but_real_errors_are_not():
    from starlette.requests import ClientDisconnect
    from handoff.oauth import QuietDisconnect

    async def hangs_up(scope, receive, send):
        raise ClientDisconnect()

    async def breaks(scope, receive, send):
        raise ValueError("a real bug stays loud")

    run(QuietDisconnect(hangs_up)({"type": "http"}, None, None))               # no exception, so no traceback in the log
    with pytest.raises(ValueError):
        run(QuietDisconnect(breaks)({"type": "http"}, None, None))
