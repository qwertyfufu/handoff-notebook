# Handoff notebook: design and threat model

A self-hosted MCP server for one person. This document says what it does, what it protects against, how it was tested, and what it does not protect against.

## What it is

A small shared notebook that Claude and ChatGPT can both read and write over MCP, so one can pick up where the other left off.
It is a NOTEBOOK, not an agent: it stores text and returns text. It never runs commands, reads files, fetches URLs or calls other services.

Nothing is automatic: each model has to be told to read the handoff at the start of a session and save one at the end.

## Tools (v1, deliberately few)

| Tool | Does | Notes |
|---|---|---|
| `list_projects` | project names + date of last handoff | read-only |
| `get_handoff(project)` | latest handoff for a project, plus the last few versions' dates | read-only; output is wrapped (see below) |
| `save_handoff(project, summary, next_steps)` | stores a NEW version (append-only) | size-limited, secret-scanned, tagged with which client wrote it |
| `search_notes(query)` | plain text search over saved handoffs | read-only, limited result count |

Not in v1 and not planned: delete, edit-in-place, file access, URL fetch, shell, email, anything that touches the host or other systems.
Old versions are kept, so a bad or poisoned note can be rolled back by the owner from the command line.

## Authentication

- **Phase A (static tokens, for Claude Code, scripts and local models):** one long random bearer token (256 bits), stored hashed on the server, compared in constant time,
  sent as `Authorization: Bearer ...`. Every request needs it; there is no anonymous tool call.
- **Phase B (claude.ai and ChatGPT connectors):** OAuth 2.1 built into the same process using the SDK's authorization-server provider:
  - PKCE required, redirect URIs on an allowlist (the known claude.ai and chatgpt.com callback addresses), dynamic client registration allowed
    but a new client cannot get a token without the owner's consent.
  - The consent page asks for the owner's passphrase AND a 6-digit TOTP code (not just a click). An alert goes out on every grant.
  - Access tokens live 1 hour, refresh tokens rotate on use, everything is stored hashed, tokens are bound to this server's address (audience / RFC 8707),
    and a token for another service is never accepted (no token passthrough).
  - One command revokes every client and token at once ("panic button").

### Phase B in detail

Code: `handoff/oauth.py` (provider + consent page + discovery documents + guards), `oauthdb.py`, `owner.py`, `totp.py`, `redirects.py`, `alerts.py`.
Switched on with `HANDOFF_OAUTH=1`. Phase A static tokens (`hno_...`) keep working beside it, so scripts and local models need no OAuth.

**Flow.** Connector discovers `/.well-known/oauth-protected-resource[/mcp]` and `/.well-known/oauth-authorization-server`, registers itself at `/register`
(dynamic registration), sends the owner's browser to `/authorize` (PKCE S256 only), which parks the request and redirects to `/consent`.
Nothing is granted until the owner types the passphrase AND a current authenticator code there.

| Control | Detail |
|---|---|
| Redirect allowlist | Registration is refused unless every redirect address is exactly one of: `https://claude.ai/api/mcp/auth_callback`, `https://chatgpt.com/connector_platform_oauth_redirect`, `https://chatgpt.com/connector/oauth/<id>`, or a loopback address (`http://localhost`, `127.0.0.1`, `[::1]`, any port; for Claude Code, Gemini CLI, MCP Inspector). Matched on the parsed address, not by prefix. Extra addresses via `HANDOFF_REDIRECT_ALLOW`. |
| Consent credentials | Passphrase (14+ characters, Unicode-normalised, scrypt using 128 MiB of memory; optionally mixed with a server-side "pepper" file kept outside the data folder and the backups) + RFC 6238 one-time code (±1 step of drift, a used step can never be used again, a mistyped passphrase does not burn the code; the authenticator seed is encrypted on disk when a pepper is set). Both are always evaluated; the error never says which was wrong. Checks run one at a time and off the main loop, so guessing cannot be run in parallel past the lock and the server stays responsive. |
| Brute-force lock | 3 wrong tries kill that request; 5 wrong tries in 15 minutes lock approval for 15 minutes, during which credentials are not even evaluated. A repeat lock within 24 hours is 4 times longer (15 min, 1 h, 4 h, 16 h, then 24 h at most); `handoffctl.py unlock` lifts it. alert on lock and (rate-limited) on a first bad try. Existing connections keep working while locked. |
| Owner picks the access | The consent page shows the client name and where the browser will go back to. The owner ticks write or not (read is always included), and names the connection (`[a-z0-9-]`, 24 chars). That name, not the client's self-chosen name, is what appears as "written by" in notes. |
| Tokens | Access 1 h, refresh 30 d and rotated on every use (an expired one is refused), grant ends after 90 d (owner re-approves), at most 10 live grants. Codes live 60 s and work once. A PKCE challenge must be well-formed (43 base64url characters) or `/authorize` refuses it. All stored only as SHA-256. Tokens carry the audience `https://<host>/mcp` and are refused for any other. |
| Theft detection | A code used twice, or a rotated refresh token presented again, revokes the whole grant and sends an alert. |
| `iss` (RFC 9207) | Every authorization response carries `iss` equal to the metadata issuer, byte for byte (ChatGPT requires this to use its stable callback address). |
| Registration is shut by default | A new connector can register only while you have opened a window: `handoffctl.py open-registration` (default 15 minutes and 5 registrations; at most 120 and 20), shut at once by `close-registration` and by `revoke-all`. Outside a window `/register` answers "closed" and writes at most one log line a minute. `HANDOFF_REGISTRATION` is `armed` (default), `open` (tests only) or `closed`. A stranger therefore cannot even create a client to hang a phishing consent page on. Connectors you already approved keep working. Every registration alerts you. |
| Registration limits | Even inside a window: 10 registrations/hour, 50 clients (never-approved junk is evicted first, so it can never crowd you out), 3 waiting requests per client and 20 overall (the oldest is dropped), unapproved clients purged after 24 h, client name stripped to a safe charset, logo/jwks/contact fields dropped. |
| Page and transport hardening | Strict CSP, no framing, no caching, no referrer, nosniff, HSTS when served over https, everything HTML-escaped. The consent POST answers 303 so a browser never re-sends the form. Per-route body caps (the consent form 8 KB). Host header checked on every route (421), browser Origin on `/mcp` (403). The server announces nothing about itself (no Server or Date header), request lines are not logged (they would hold one-time ids), header size, connection count, backlog and keep-alive are capped, and a client that hangs up mid-request leaves no traceback. |
| No event stream | The optional GET event stream of the streamable HTTP transport is switched off: a GET to `/mcp` that carries credentials is answered 405 (`Allow: POST`). The notebook never pushes anything, and left on, such a stream never ended, held one of the 64 connection slots for as long as a token holder liked and outlived the revoking of that token. A GET without credentials still gets the normal 401 with its sign-in pointer. Found by the long random-input soak, see "How it was tested". |
| Owner tools | `handoffctl.py enroll` (interactive terminal only), `make-pepper`, `open-registration`, `close-registration`, `unlock`, `grants`, `revoke-grant --id/--label`, `oauth-events`, `revoke-all` (kills static tokens and all grants and shuts registration). Anything read back from a store is cleaned of control and hidden characters before it is printed, so a stored note cannot repaint your terminal. |

**Notebook side.** Hidden, control, bidirectional, tag and noncharacter Unicode is refused at write and scrubbed on read. Every stored line is shown prefixed `> `, runs of `<<<` or `>>>` are spaced out, and author, project and time in a note's header are cleaned, so a note cannot forge the wrapper. The secret guard also checks the project name (known key shapes only), and the audit log never copies a name that looks like a key. Search reads only the newest 2000 saves, audit rows are length-bounded (newest 100,000 kept), and the database stops taking notes at 256 MB. Every file that holds a secret is created through a file descriptor that refuses links and is set to mode 0600 before anything is written.

**Known limits, accepted.** Client secrets for registered confidential clients are stored as issued (the SDK compares them directly); they cannot get a token
without the owner's consent. A legitimate client that loses a refresh response and retries will have its grant revoked (strict rotation) and need re-approval.
Someone who can reach `/consent` can lock approval for 15 minutes (longer if repeated) by guessing, which also tells the owner someone is guessing; `handoffctl.py unlock` is the cure.
The secret guard is best-effort pattern matching, not a promise. A person can still be tricked into approving a consent page they did not start: the page names the client and the address it will return to, registration is shut unless the owner opened it, and the owner is told every time. There is no per-address rate limiting inside the program (the proxy and fail2ban do that at the edge). A PKCE challenge that is well-formed but a constant is not rejected (it only weakens that client's own protection).

**Client trust levels.** Connectors differ in how much to trust them: claude.ai and ChatGPT go through OAuth; scripts, Gemini API clients and local models
(including "abliterated" ones with no refusal training, which are far easier to push around with a poisoned note) use static tokens. Give low-trust clients
**read-only** tokens by default; the guards (secret refusal, untrusted-data wrapping, rate limits, scopes) are server-side and do not depend on the model behaving.

## Threat model

| Threat | Control |
|---|---|
| Stranger reaches the server | HTTPS only (reverse proxy), auth on every call, rate limit, optional fail2ban jail on repeated refusals at the sign-in endpoints, nothing listens publicly except through the reverse proxy |
| Stolen or guessed token | 256-bit random token, hashed at rest, short-lived OAuth tokens, rotation, audience check, panic-button revoke |
| Rogue connector registration (OAuth) | consent needs passphrase + TOTP; redirect allowlist; alert on every grant; unknown clients cannot reach any tool |
| **Prompt injection through stored notes** (text one model saved gets read by the other as if it were an instruction) | every read is wrapped as clearly labelled UNTRUSTED DATA with the author, time and client; no tool can act on note contents; writes are size-limited and tagged with provenance; versions are kept for rollback; the owner can read everything in a plain listing |
| Secrets or personal details end up in the notebook (and then go to OpenAI/Anthropic) | `save_handoff` REFUSES notes that look like secrets (private key blocks, API-key and token patterns, "password:" lines, long high-entropy strings) and tells the model why; written rule: no passwords, tokens, home address |
| Over-privileged server | no shell/file/URL tools; runs as its own unprivileged user in a sandboxed systemd service (read-only system, no new privileges, no memory that is both writable and executable, system calls cut down, network limited to localhost, 768 MB cap, only its own data folder writable); binds to 127.0.0.1 only. The Docker setup applies the equivalent limits (read-only root, all capabilities dropped, no new privileges, memory cap, a network with no route out) |
| DNS rebinding / wrong-origin calls | Host and Origin checks as the MCP transport spec asks |
| Supply chain | few dependencies, pinned exact versions (`requirements.lock`), no auto-update; `tools/check_advisories.py` looks every pin up in the OSV database |
| Abuse and floods | per-token rate limits, per-field and per-note size limits, daily write cap |
| No visibility | audit log of every call (time, client, tool, sizes; never note contents), health check, alert on failures, back up the two databases yourself (never the owner file or the pepper) |
| Data loss | append-only versions; your own backups of `handoff.db` and `oauth.db` |

## What stays out of the notebook (written rule, also in each tool description)

No passwords, API keys, tokens, one-time codes, recovery codes, home address, ID numbers or financial details. Project status, decisions,
open questions, file locations and next steps only.

## How it was tested

Every control above has a test that fails when the control is removed. That claim is itself tested (mutation checking, below).

1. **Test suite: 459 tests.** Storage, versioning, size limits, secret guard, output wrapping, every OAuth rule (PKCE, redirect allowlist, audience, replay and reuse detection, lock-out, rotation), the consent page, and end-to-end runs with the official SDK client against the real server (OAuth sign-in, save, read back).
2. **Penetration and fuzz tests (`tests/test_pentest.py`).** Wrong, expired and replayed tokens, injection through notes, forged wrappers, hidden Unicode, oversized and malformed requests, Host and Origin tricks, symlink attacks on every secret file, thousands of random requests, tool-argument fuzzing. The everyday run uses 250 random rounds, the soak 5000.
3. **Mutation checking (`tools/mutation_check.py`).** Each security rule is broken once, one at a time, in a throwaway copy, and the suite must notice. 39 breakages in the first batch left 6 survivors and 16 more survived in the second; each survivor became a new test. The list is now 86 breakages. Each run is memory-capped and time-limited.
4. **Dependencies.** Every pinned package was looked up in the public OSV vulnerability database (`tools/check_advisories.py`); none was affected at release.
5. **Sandbox.** The systemd hardening in `deploy/handoff.service` was checked with `systemd-run` (no writable-and-executable memory, system-call filter) and `deploy/sandbox-selftest.py` proves the code still starts under it.
6. **A real deployment.** The author's own copy runs behind Caddy with a public certificate. It was checked from outside (discovery documents, `/mcp` answering 401 with its `WWW-Authenticate` pointer, `/register` refusing while shut, no query strings or Referer in the access log, only the intended ports public), and claude.ai, the Claude phone app and ChatGPT each connected, saved and read back a note.

**What the tests found along the way.** A test sized its data from a constant that a mutation had rewritten to a billion and ran the test machine out of memory: fixed (the test now asserts a sane bound first, and every mutation run has a memory cap). The long soak found that a GET to `/mcp` with a good token opened a stream that never ends: the server now refuses it (405), with two tests and four more mutations. A deployment gate found that no test covered the secret scan of the `next_steps` field; it has one now.

**Results on the released code:** the full suite (459 tests) passed three times in a row, all 86 mutation checks were caught, the attack and fuzz file passed including the 5000-round soak, and line coverage was 96%. Run them yourself with the commands in `docs/USAGE.md`.

## Residual risks (accepted)

- A person can still be tricked into approving a consent page they did not start; mitigated by the shut-by-default registration window, the client name and return address on the page, and an alert on every registration and approval.
- Strict refresh-token rotation means a client that loses a refresh response needs re-approval.
- Anyone who can reach `/consent` can lock approval by guessing (and thereby alerts the owner); `handoffctl unlock` is the cure.
- Enrolment cannot check an authenticator code; a mistyped setup key shows up at the first approval.
- If your authenticator app and your password manager live in the same account, losing that account weakens both factors.
- The secret guard is best-effort pattern matching. Anything a model writes is untrusted data to the next reader, by design.

## Not done

- No independent third-party security review. Reports are welcome, see `SECURITY.md`.
