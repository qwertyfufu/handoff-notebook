"""OAuth 2.1 authorization server for the handoff notebook (one owner, built on the MCP SDK's provider protocol).

How a connector gets in:
  1. It discovers us (/.well-known/...), registers itself (/register) with a redirect address that must be on our allowlist,
     and sends the owner's browser to /authorize (PKCE S256 is mandatory).
  2. We park the request and send the browser to /consent. NOTHING is granted until the owner types their passphrase AND a
     current one-time code there. The owner also picks the scopes (read, optionally write) and a short label shown as "written by".
  3. We redirect back with a one-minute, single-use code; the connector swaps it (with its PKCE verifier) for a 1-hour access token
     and a rotating refresh token. Re-using a code or a refresh token revokes the whole grant and alerts the owner.
Every token is bound to this server's address and every grant can be revoked at once (handoffctl revoke-all).
"""
import asyncio
import html
import json
import re
import secrets
import time
from urllib.parse import urlsplit

from pydantic import AnyHttpUrl, BaseModel, ConfigDict
from starlette.requests import ClientDisconnect, Request
from starlette.responses import HTMLResponse, RedirectResponse, Response

from mcp.server.auth.handlers.metadata import MetadataHandler, ProtectedResourceMetadataHandler
from mcp.server.auth.provider import (
    AccessToken, AuthorizationCode, AuthorizationParams, AuthorizeError, RefreshToken, RegistrationError, TokenError,
    construct_redirect_uri,
)
from mcp.server.auth.routes import build_metadata, build_resource_metadata_url, cors_middleware
from mcp.server.auth.settings import ClientRegistrationOptions, RevocationOptions
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken, ProtectedResourceMetadata
from starlette.routing import Route, request_response

from mcp.server.transport_security import RequestBodyLimitMiddleware

from . import owner as owner_mod
from . import totp
from .alerts import Notifier
from .guards import RateLimiter
from .oauthdb import OAuthDB, sha
from .redirects import DEFAULT_ALLOWED, is_allowed

SCOPES = ("read", "write")
ACCESS_TTL = 3600                 # 1 hour
REFRESH_TTL = 30 * 86400          # 30 days, rotated on every use
GRANT_TTL = 90 * 86400            # the owner re-confirms with passphrase + code at least every 90 days
CODE_TTL = 60
PENDING_TTL = 600
MAX_PENDING = 20
MAX_CLIENTS = 50
MAX_GRANTS = 10
MAX_ATTEMPTS_PER_REQUEST = 3
LABEL_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,23}")                  # always used with fullmatch
REQ_RE = re.compile(r"[A-Za-z0-9_-]{40,60}")
CHALLENGE_RE = re.compile(r"[A-Za-z0-9_-]{43}")                    # a PKCE S256 challenge is BASE64URL(SHA-256) without padding: always exactly 43 characters
MAX_PENDING_PER_CLIENT = 3
REGISTRATION_MODES = ("armed", "open", "closed")                    # armed: only while the owner has opened a window (handoffctl open-registration)

_HEADERS = {
    "Cache-Control": "no-store", "Pragma": "no-cache", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
    "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'",
}
_STYLE = ("body{font:16px/1.5 system-ui,sans-serif;margin:0;background:#f6f6f4;color:#1b1b1b}"
          "main{max-width:34rem;margin:0 auto;padding:1.5rem 1rem}"
          "h1{font-size:1.3rem}.box{background:#fff;border:1px solid #d6d6d0;border-radius:8px;padding:1rem;margin:1rem 0}"
          "label{display:block;margin:.8rem 0 .2rem;font-weight:600}input[type=text],input[type=password]{width:100%;box-sizing:border-box;padding:.6rem;font-size:1rem}"
          "button{font-size:1rem;padding:.6rem 1.2rem;margin:.8rem .5rem 0 0;cursor:pointer}.err{color:#a40000;font-weight:600}"
          "code{background:#eee;padding:0 .25rem;border-radius:3px}.muted{color:#555;font-size:.9rem}"
          "@media(prefers-color-scheme:dark){body{background:#161616;color:#eee}.box{background:#222;border-color:#444}code{background:#333}.err{color:#ff8a8a}.muted{color:#aaa}}")


class _Url(BaseModel):
    """AnyHttpUrl that keeps a path-less address exactly as written (no added trailing slash): RFC 9207 compares `iss` to the issuer byte for byte."""
    model_config = ConfigDict(url_preserve_empty_path=True)
    u: AnyHttpUrl


def _url(value: str) -> AnyHttpUrl:
    return _Url(u=value).u


def _esc(value) -> str:
    return html.escape(str(value), quote=True)


def _page(title: str, body: str, status: int = 200) -> HTMLResponse:
    doc = (f'<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
           f"<title>{_esc(title)}</title><style>{_STYLE}</style></head><body><main>{body}</main></body></html>")
    return HTMLResponse(doc, status_code=status, headers=dict(_HEADERS))


def clean_name(name) -> str:
    cleaned = re.sub(r"[^\w .,'()-]", "", str(name or ""))[:60].strip()
    return cleaned or "Unnamed client"


def suggest_label(name) -> str:
    s = re.sub(r"[^a-z0-9]+", "-", str(name or "").lower()).strip("-")[:24].strip("-")
    return s if LABEL_RE.fullmatch(s or "-") else "connector"


def safe_label(label) -> str:
    """Provenance label shown to models. Only a restricted charset ever reaches a stored note."""
    s = re.sub(r"[^A-Za-z0-9._-]", "_", str(label or ""))[:32]
    return s or "unknown"


class HCode(AuthorizationCode):
    grant_id: str


class HRefresh(RefreshToken):
    grant_id: str


class HandoffOAuth:
    def __init__(self, issuer: str, resource: str, db: OAuthDB, owner_path: str, static_verifier, notifier: Notifier | None = None,
                 redirect_allow=DEFAULT_ALLOWED, loopback: bool = True, clock=time.time, pepper=None, registration: str = "armed"):
        if registration not in REGISTRATION_MODES:
            raise ValueError("registration must be one of: " + ", ".join(REGISTRATION_MODES))
        self.registration = registration
        self.issuer = issuer.rstrip("/")
        self.resource = resource.rstrip("/")
        self.db = db
        self.owner_path = owner_path
        self.static = static_verifier
        self.notifier = notifier or Notifier()
        self.redirect_allow = tuple(redirect_allow)
        self.loopback = loopback
        self.clock = clock
        self.pepper = pepper
        self.limiter = RateLimiter()
        self._cred_lock = asyncio.Lock()      # credential checks run one at a time: no parallel guessing past the lockout, one 128 MiB hash in memory at once

    # ---- helpers ---------------------------------------------------------------
    def _alert(self, kind: str, message: str) -> None:
        self.db.event(kind, message)
        self.notifier.notify(kind, message)

    def _resource_ok(self, resource) -> bool:
        if resource is None:
            return True
        r = str(resource).rstrip("/")
        return r in (self.resource, self.issuer)

    # ---- client registration -----------------------------------------------------
    async def get_client(self, client_id: str):
        row = self.db.one("SELECT info FROM clients WHERE client_id=?", (client_id,))
        return OAuthClientInformationFull.model_validate_json(row[0]) if row else None

    def _refuse_registration(self, now: float):
        if self.limiter.allow("reg-refused", 1, 60, now=now):          # one log line a minute at most: strangers cannot fill the log
            self.db.event("registration-refused", "a client tried to register while registration is closed")
        raise RegistrationError("invalid_client_metadata", "Registration is closed. The owner opens it for a few minutes with: handoffctl open-registration")

    async def register_client(self, info: OAuthClientInformationFull) -> None:
        now = self.clock()
        if self.registration == "closed" or (self.registration == "armed" and self.db.registration_status(now) is None):
            self._refuse_registration(now)                              # no window, no work: nothing below even runs
        uris = [str(u) for u in (info.redirect_uris or [])]
        if not uris or len(uris) > 5 or not all(is_allowed(u, self.redirect_allow, self.loopback) for u in uris):
            raise RegistrationError("invalid_redirect_uri", "That redirect address is not on this server's allowed list.")
        if set(info.grant_types) - {"authorization_code", "refresh_token"}:
            raise RegistrationError("invalid_client_metadata", "Only the authorization_code and refresh_token grants are supported.")
        if set(info.response_types) - {"code"}:
            raise RegistrationError("invalid_client_metadata", "Only the code response type is supported.")
        if info.token_endpoint_auth_method not in (None, "none", "client_secret_post", "client_secret_basic"):
            raise RegistrationError("invalid_client_metadata", "Unsupported token endpoint authentication method.")
        if info.scope and not set(info.scope.split()) <= set(SCOPES):
            raise RegistrationError("invalid_client_metadata", "Unknown scope requested.")
        if not self.limiter.allow("register", 10, 3600, now=now):        # only well-formed registrations use up the budget
            raise RegistrationError("invalid_client_metadata", "Too many registrations. Try again later.")
        if self.registration == "armed" and not self.db.use_registration(now):      # the use is taken only now, so a malformed request never costs the owner one
            self._refuse_registration(now)
        cleaned = info.model_copy(update={
            "client_name": clean_name(info.client_name), "logo_uri": None, "jwks_uri": None, "jwks": None, "tos_uri": None,
            "policy_uri": None, "client_uri": None, "contacts": None, "software_id": None, "software_version": None,
        })
        self.db.purge(now)
        full = False
        with self.db.tx() as c:                       # (errors are raised after the block: they are frozen dataclasses, which contextlib cannot re-raise)
            (count,) = c.execute("SELECT COUNT(*) FROM clients").fetchone()
            if count >= MAX_CLIENTS:              # make room by dropping the oldest never-approved clients (junk can never lock the owner out of registering)
                c.execute("DELETE FROM clients WHERE client_id IN (SELECT client_id FROM clients WHERE approved=0 ORDER BY created_at, rowid LIMIT ?)", (count - MAX_CLIENTS + 1,))
                (count,) = c.execute("SELECT COUNT(*) FROM clients").fetchone()
            full = count >= MAX_CLIENTS
            if not full:
                c.execute("INSERT INTO clients (client_id, info, created_at, approved) VALUES (?, ?, ?, 0)",
                          (cleaned.client_id, cleaned.model_dump_json(), now))
        if full:
            raise RegistrationError("invalid_client_metadata", "Too many registered clients.")
        self._alert("registered", f"A connector registered itself: '{cleaned.client_name}' (client {cleaned.client_id[:8]}). It gets no access without your passphrase and code.")

    # ---- /authorize: park the request, send the browser to the consent page --------
    async def authorize(self, client: OAuthClientInformationFull, params: AuthorizationParams) -> str:
        if not CHALLENGE_RE.fullmatch(params.code_challenge or ""):          # the SDK only checks that one is present; a malformed one could never be redeemed
            raise AuthorizeError("invalid_request", "code_challenge must be an unpadded base64url SHA-256 value (43 characters).")
        if not self._resource_ok(params.resource):
            raise AuthorizeError("invalid_target", "The resource is not this server.")
        now = self.clock()
        self.db.purge(now)
        req = secrets.token_urlsafe(32)
        data = {
            "state": params.state, "scopes": params.scopes, "code_challenge": params.code_challenge,
            "redirect_uri": str(params.redirect_uri), "explicit": params.redirect_uri_provided_explicitly,
        }
        with self.db.tx() as c:                  # waiting requests are capped per client and overall; the OLDEST is dropped, so a flood cannot block a real one
            c.execute("DELETE FROM pending WHERE req_hash IN (SELECT req_hash FROM pending WHERE client_id=? ORDER BY created_at DESC, rowid DESC LIMIT -1 OFFSET ?)",
                      (client.client_id, MAX_PENDING_PER_CLIENT - 1))
            c.execute("DELETE FROM pending WHERE req_hash IN (SELECT req_hash FROM pending ORDER BY created_at DESC, rowid DESC LIMIT -1 OFFSET ?)", (MAX_PENDING - 1,))
            c.execute("INSERT INTO pending (req_hash, client_id, params, created_at, expires_at) VALUES (?, ?, ?, ?, ?)",
                      (sha(req), client.client_id, json.dumps(data), now, now + PENDING_TTL))
        return f"{self.issuer}/consent?req={req}"

    # ---- tokens ------------------------------------------------------------------------
    def _grant(self, grant_id: str):
        row = self.db.one("SELECT client_id, label, scopes, resource, expires_at, revoked_at FROM grants WHERE grant_id=?", (grant_id,))
        if not row:
            return None
        client_id, label, scopes, resource, expires_at, revoked_at = row
        if revoked_at is not None or expires_at <= self.clock():
            return None
        return {"client_id": client_id, "label": label, "scopes": json.loads(scopes), "resource": resource, "expires_at": expires_at}

    def _issue(self, grant_id: str, scopes: list) -> OAuthToken:
        g = self._grant(grant_id)
        if g is None:
            raise TokenError("invalid_grant", "This authorization is no longer valid.")
        now = self.clock()
        granted = [s for s in scopes if s in g["scopes"]]
        if "read" not in granted:
            raise TokenError("invalid_scope", "No valid scope.")
        access = "hna_" + secrets.token_urlsafe(32)
        refresh = "hnr_" + secrets.token_urlsafe(32)
        self.db.run("INSERT INTO access (hash, grant_id, expires_at) VALUES (?, ?, ?)", (sha(access), grant_id, now + ACCESS_TTL))
        self.db.run("INSERT INTO refresh (hash, grant_id, scopes, expires_at) VALUES (?, ?, ?, ?)",
                    (sha(refresh), grant_id, json.dumps(granted), min(now + REFRESH_TTL, g["expires_at"])))
        return OAuthToken(access_token=access, expires_in=ACCESS_TTL, scope=" ".join(granted), refresh_token=refresh)

    async def load_authorization_code(self, client, authorization_code: str):
        row = self.db.one("SELECT grant_id, data, expires_at, used FROM codes WHERE code_hash=?", (sha(authorization_code),))
        if not row:
            return None
        grant_id, data, expires_at, used = row
        d = json.loads(data)
        if used:                                     # a code was presented twice: assume it leaked, kill everything it produced
            if self.db.revoke_grant(grant_id):
                self._alert("code-replay", f"An authorization code was used twice. The connection '{(self._label(grant_id))}' was revoked.")
            return None
        if d["client_id"] != client.client_id or self._grant(grant_id) is None:
            return None
        return HCode(code=authorization_code, scopes=d["scopes"], expires_at=expires_at, client_id=d["client_id"],
                     code_challenge=d["code_challenge"], redirect_uri=d["redirect_uri"],
                     redirect_uri_provided_explicitly=d["explicit"], resource=d["resource"], subject="owner", grant_id=grant_id)

    def _label(self, grant_id: str) -> str:
        row = self.db.one("SELECT label FROM grants WHERE grant_id=?", (grant_id,))
        return row[0] if row else "?"

    async def exchange_authorization_code(self, client, authorization_code: HCode) -> OAuthToken:
        with self.db.tx() as c:
            n = c.execute("UPDATE codes SET used=1 WHERE code_hash=? AND used=0 AND expires_at > ?",
                          (sha(authorization_code.code), self.clock())).rowcount
        if n != 1:
            raise TokenError("invalid_grant", "The authorization code is no longer valid.")
        return self._issue(authorization_code.grant_id, authorization_code.scopes)

    async def load_refresh_token(self, client, refresh_token: str):
        row = self.db.one("SELECT grant_id, scopes, expires_at, used_at FROM refresh WHERE hash=?", (sha(refresh_token),))
        if not row:
            return None
        grant_id, scopes, expires_at, used_at = row
        g = self._grant(grant_id)
        if g is None or g["client_id"] != client.client_id:
            return None
        if used_at is not None:                      # an already-rotated refresh token came back: someone kept a copy
            self.db.revoke_grant(grant_id)
            self._alert("refresh-reuse", f"A used refresh token was presented again. The connection '{g['label']}' was revoked; approve it again if it was really you.")
            return None
        if expires_at <= self.clock():               # past its 30 days: simply refused (not theft, so the grant stays and the connector can be approved again)
            return None
        return HRefresh(token=refresh_token, client_id=g["client_id"], scopes=json.loads(scopes), expires_at=int(expires_at),
                        resource=self.resource, subject="owner", grant_id=grant_id)

    async def exchange_refresh_token(self, client, refresh_token: HRefresh, scopes: list) -> OAuthToken:
        with self.db.tx() as c:
            n = c.execute("UPDATE refresh SET used_at=? WHERE hash=? AND used_at IS NULL", (self.clock(), sha(refresh_token.token))).rowcount
        if n != 1:
            self.db.revoke_grant(refresh_token.grant_id)
            raise TokenError("invalid_grant", "The refresh token is no longer valid.")
        return self._issue(refresh_token.grant_id, [s for s in scopes if s in refresh_token.scopes])

    async def load_access_token(self, token: str):
        if not isinstance(token, str) or len(token) > 200:
            return None
        if token.startswith("hno_"):                 # Phase A static bearer tokens keep working beside OAuth
            return await self.static.verify_token(token)
        if not token.startswith("hna_"):
            return None
        row = self.db.one("SELECT grant_id, expires_at FROM access WHERE hash=?", (sha(token),))
        if not row or row[1] <= self.clock():
            return None
        g = self._grant(row[0])
        if g is None or g["resource"].rstrip("/") != self.resource:
            return None
        return AccessToken(token=sha(token)[:12], client_id=g["client_id"], scopes=g["scopes"], expires_at=int(row[1]),
                           resource=g["resource"], subject="owner", claims={"label": g["label"], "grant": row[0], "iss": self.issuer})

    async def revoke_token(self, token) -> None:
        grant_id = getattr(token, "grant_id", None) or (getattr(token, "claims", None) or {}).get("grant")
        if grant_id:
            self.db.revoke_grant(grant_id)
            self.db.event("revoked", f"grant {grant_id[:8]} revoked by its client")

    # ---- the consent page -----------------------------------------------------------------
    def _pending(self, req: str):
        if not isinstance(req, str) or not REQ_RE.fullmatch(req):
            return None
        row = self.db.one("SELECT client_id, params, expires_at, attempts FROM pending WHERE req_hash=?", (sha(req),))
        if not row or row[2] <= self.clock():
            return None
        return {"client_id": row[0], "params": json.loads(row[1]), "expires_at": row[2], "attempts": row[3]}

    def _form(self, req: str, pend: dict, client, error: str = "", status: int = 200, label: str = ""):
        wanted = pend["params"].get("scopes") or []
        host = urlsplit(pend["params"]["redirect_uri"])
        dest = f"{host.scheme}://{host.netloc}{host.path}"
        label = label or suggest_label(client.client_name)
        err = f'<p class="err">{_esc(error)}</p>' if error else ""
        left = max(0, int((pend["expires_at"] - self.clock()) // 60))
        body = f"""
<h1>Allow a connection to the handoff notebook?</h1>
<div class="box">
<p><b>{_esc(client.client_name or 'Unnamed client')}</b> <span class="muted">(id {_esc(client.client_id[:8])})</span> is asking to connect.</p>
<p class="muted">After you approve, your browser goes back to:<br><code>{_esc(dest)}</code></p>
<p class="muted">It asked for: {_esc(', '.join(wanted) if wanted else 'no particular scope (read only unless you tick write)')}. About {left} min left.</p>
</div>
{err}
<form method="post" action="/consent" autocomplete="off">
<input type="hidden" name="req" value="{_esc(req)}">
<label for="label">Name for this connection (shown as "written by")</label>
<input type="text" id="label" name="label" value="{_esc(label)}" maxlength="24" required>
<label><input type="checkbox" checked disabled> Read the notebook (always)</label>
<label><input type="checkbox" name="write" value="1" {'checked' if 'write' in wanted else ''}> Also allow it to save notes (write)</label>
<label for="passphrase">Your passphrase</label>
<input type="password" id="passphrase" name="passphrase" autocomplete="current-password" required>
<label for="code">Code from your authenticator app</label>
<input type="text" id="code" name="code" inputmode="numeric" autocomplete="off" maxlength="7" required>
<button type="submit" name="action" value="approve">Approve</button>
<button type="submit" name="action" value="deny" formnovalidate>Deny</button>
</form>
<p class="muted">Only approve if you just started this connection yourself, and the address above is the app you expect.</p>"""
        return _page("Approve connection", body, status)

    async def consent(self, request: Request) -> Response:
        if request.method == "GET":
            req = request.query_params.get("req", "")
            pend = self._pending(req)
            client = await self.get_client(pend["client_id"]) if pend else None
            if not pend or not client:
                return _page("Request expired", "<h1>This request has expired</h1><p>Start the connection again from the app.</p>", 400)
            return self._form(req, pend, client)

        form = await request.form()
        req = str(form.get("req", ""))
        pend = self._pending(req)
        client = await self.get_client(pend["client_id"]) if pend else None
        if not pend or not client:
            return _page("Request expired", "<h1>This request has expired</h1><p>Start the connection again from the app.</p>", 400)
        params = pend["params"]

        if form.get("action") == "deny":
            self.db.run("DELETE FROM pending WHERE req_hash=?", (sha(req),))
            self.db.event("denied", f"client {client.client_id[:8]}")
            return self._redirect(params, error="access_denied", description="The owner declined.")

        label = str(form.get("label", "")).strip().lower()
        if not LABEL_RE.fullmatch(label):            # a typo here must not burn a one-time code or count as an attack
            return self._form(req, pend, client, "The name may use lowercase letters, digits and dashes (1-24 characters).", 400, label=suggest_label(client.client_name))

        async with self._cred_lock:
            now = self.clock()
            locked = self.db.locked_until(now)
            if locked:                                # while locked, credentials are not even evaluated
                minutes = max(1, int((locked - now) // 60) + 1)
                return _page("Locked", f"<h1>Too many wrong attempts</h1><p>Approval is locked for about {minutes} more minutes. Connections that are already approved keep working.</p>", 429)

            rec = owner_mod.load(self.owner_path, self.pepper)
            if rec is None or rec.get("totp_secret") is None:
                return _page("Not set up", "<h1>Not set up yet</h1><p>The owner passphrase and authenticator have not been enrolled on this server.</p>", 503)

            pw_ok = await asyncio.to_thread(owner_mod.check_passphrase, str(form.get("passphrase", "")), rec["passphrase"], self.pepper)
            counter = totp.verify(rec["totp_secret"], str(form.get("code", ""))[:12], now=now, last_counter=self.db.totp_last())
            if not (pw_ok and counter is not None and self.db.advance_totp(counter)):
                return self._failed(req, pend, client, now)

            return self._approve(req, pend, client, form, label, now)

    def _approve(self, req: str, pend: dict, client, form, label: str, now: float) -> Response:
        params = pend["params"]
        granted = ["read"]
        registered = set((client.scope or "").split())
        if form.get("write") == "1" and "write" in registered:
            granted.append("write")
        with self.db.tx() as c:
            (active,) = c.execute("SELECT COUNT(*) FROM grants WHERE revoked_at IS NULL AND expires_at > ?", (now,)).fetchone()
            if active >= MAX_GRANTS:
                return self._form(req, pend, client, "There are already too many active connections. Revoke one with handoffctl first.", 409)
            grant_id = secrets.token_hex(8)
            c.execute("INSERT INTO grants (grant_id, client_id, label, scopes, resource, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                      (grant_id, client.client_id, label, json.dumps(granted), self.resource, now, now + GRANT_TTL))
            code = secrets.token_urlsafe(32)
            c.execute("INSERT INTO codes (code_hash, grant_id, data, expires_at) VALUES (?, ?, ?, ?)",
                      (sha(code), grant_id, json.dumps({"client_id": client.client_id, "scopes": granted, "code_challenge": params["code_challenge"],
                                                        "redirect_uri": params["redirect_uri"], "explicit": params["explicit"], "resource": self.resource}),
                       now + CODE_TTL))
            c.execute("DELETE FROM pending WHERE req_hash=?", (sha(req),))
            c.execute("UPDATE clients SET approved=1 WHERE client_id=?", (client.client_id,))
        self.db.clear_failures()
        self._alert("grant", f"Approved connection '{label}' ({'+'.join(granted)}) for {clean_name(client.client_name)}, going back to {urlsplit(params['redirect_uri']).netloc}.")
        return self._redirect(params, code=code)

    def _failed(self, req: str, pend: dict, client, now: float) -> Response:
        locked = self.db.record_failure(now)
        attempts = pend["attempts"] + 1
        self.db.run("UPDATE pending SET attempts=? WHERE req_hash=?", (attempts, sha(req)))
        if locked:
            minutes = int((locked - now) // 60)
            self._alert("lockout", f"Several wrong passphrase or code attempts. Approval is locked for {minutes} minutes. If this was not you, someone is guessing. (handoffctl unlock lifts it.)")
        elif self.limiter.allow("fail-alert", 1, 900, now=now):
            self._alert("bad-attempt", "A wrong passphrase or code was entered on the consent page.")
        if attempts >= MAX_ATTEMPTS_PER_REQUEST or locked:
            self.db.run("DELETE FROM pending WHERE req_hash=?", (sha(req),))
            return _page("Start again", "<h1>That did not work</h1><p>Too many wrong attempts on this request. Start the connection again from the app.</p>", 401)
        return self._form(req, pend, client, "The passphrase or the code was not accepted.", 401)

    def _redirect(self, params: dict, code: str | None = None, error: str | None = None, description: str | None = None) -> Response:
        url = construct_redirect_uri(params["redirect_uri"], code=code, error=error, error_description=description, state=params.get("state"), iss=self.issuer)
        return RedirectResponse(url, status_code=303, headers={"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"})   # 303: the browser must GET it, never re-send the POST


# ---- wiring ------------------------------------------------------------------------------------
class HostGuard:
    """Refuse any request whose Host header is not one we serve (covers the OAuth and consent pages, not just /mcp)."""

    def __init__(self, app, allowed: list):
        self.app = app
        self.allowed = [a.lower() for a in allowed]

    def _ok(self, host: str) -> bool:
        from fnmatch import fnmatchcase
        host = host.lower()
        return any(fnmatchcase(host, pattern) for pattern in self.allowed)

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http":
            host = dict(scope["headers"]).get(b"host", b"").decode("latin-1")
            if not self._ok(host):
                await send({"type": "http.response.start", "status": 421, "headers": [(b"content-type", b"text/plain"), (b"content-length", b"19")]})
                await send({"type": "http.response.body", "body": b"Misdirected request"})
                return
        await self.app(scope, receive, send)


class QuietDisconnect:
    """A client that hangs up in the middle of its own request is not an error: no 500, no stack trace in the log (a cheap way to flood a log otherwise)."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        try:
            await self.app(scope, receive, send)
        except ClientDisconnect:
            return


class BodyLimits:
    """Cap request bodies per path. The SDK's OAuth endpoints read a whole body into memory, so without a cap one POST could hold gigabytes."""
    LIMITS = {"/register": 16384, "/token": 8192, "/revoke": 8192, "/authorize": 8192, "/consent": 8192}
    DEFAULT = 65536                                   # /mcp has the same cap of its own

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        await RequestBodyLimitMiddleware(self.app, self.LIMITS.get(scope.get("path", ""), self.DEFAULT))(scope, receive, send)


class SecurityHeaders:
    """Headers that every response carries, whichever route produced it (the SDK's own endpoints and the host-refusal page included)."""
    NO_STORE = ("/authorize", "/token", "/register", "/revoke", "/consent", "/mcp")

    def __init__(self, app, https: bool):
        self.app = app
        self.https = https

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        path = scope.get("path", "")

        async def wrapped(message):
            if message["type"] == "http.response.start":
                have = {k.lower() for k, _ in message["headers"]}
                extra = [(b"x-content-type-options", b"nosniff"), (b"referrer-policy", b"no-referrer")]
                if self.https:
                    extra.append((b"strict-transport-security", b"max-age=31536000"))
                if path.startswith(self.NO_STORE):
                    extra.append((b"cache-control", b"no-store"))
                message = dict(message, headers=list(message["headers"]) + [(k, v) for k, v in extra if k not in have])
            await send(message)

        await self.app(scope, receive, wrapped)


class IssOnAuthorize:
    """RFC 9207: every authorization response that sends the browser back to a connector carries `iss` (ChatGPT requires it)."""

    def __init__(self, app, issuer: str):
        self.app = app
        self.issuer = issuer.rstrip("/")

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope.get("path") != "/authorize":
            await self.app(scope, receive, send)
            return

        async def wrapped(message):
            if message["type"] == "http.response.start" and message["status"] in (301, 302, 303, 307):
                headers = []
                for k, v in message["headers"]:
                    if k.lower() == b"location":
                        loc = v.decode("latin-1")
                        if not loc.startswith(self.issuer + "/") and "iss=" not in loc:
                            loc = construct_redirect_uri(loc, iss=self.issuer)
                        v = loc.encode("latin-1")
                    headers.append((k, v))
                message = dict(message, headers=headers)
            await send(message)

        await self.app(scope, receive, wrapped)


def registration_options() -> ClientRegistrationOptions:
    return ClientRegistrationOptions(enabled=True, valid_scopes=list(SCOPES), default_scopes=list(SCOPES))


def revocation_options() -> RevocationOptions:
    return RevocationOptions(enabled=True)


def install(app, provider: HandoffOAuth, allowed_hosts: list) -> None:
    """Put our own discovery documents in front of the SDK's, and add the host and `iss` guards."""
    issuer = _url(provider.issuer)
    as_meta = build_metadata(issuer, None, registration_options(), revocation_options()).model_copy(
        update={"authorization_response_iss_parameter_supported": True})
    resource = _url(provider.resource)
    prm = ProtectedResourceMetadata(resource=resource, authorization_servers=[issuer], scopes_supported=list(SCOPES), resource_name="Handoff notebook")
    prm_handler = ProtectedResourceMetadataHandler(prm)
    prm_paths = {"/.well-known/oauth-protected-resource", urlsplit(str(build_resource_metadata_url(resource))).path}
    routes = [Route("/.well-known/oauth-authorization-server", endpoint=cors_middleware(MetadataHandler(as_meta).handle, ["GET", "OPTIONS"]), methods=["GET", "OPTIONS"])]
    routes += [Route(p, endpoint=cors_middleware(prm_handler.handle, ["GET", "OPTIONS"]), methods=["GET", "OPTIONS"]) for p in sorted(prm_paths)]
    routes.append(Route("/consent", endpoint=RequestBodyLimitMiddleware(request_response(provider.consent), 8192), methods=["GET", "POST"]))
    app.router.routes[0:0] = routes
    app.state.oauth = provider
    app.add_middleware(QuietDisconnect)
    app.add_middleware(BodyLimits)                    # next to innermost: the host check and the headers wrap its 413 answers too
    app.add_middleware(IssOnAuthorize, issuer=provider.issuer)
    app.add_middleware(HostGuard, allowed=allowed_hosts)
    app.add_middleware(SecurityHeaders, https=provider.issuer.startswith("https://"))      # added last = outermost: even a refused Host gets them
