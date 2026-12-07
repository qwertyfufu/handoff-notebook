# Handoff notebook

A small, self-hosted MCP server that lets different AI assistants pick up each other's work. Claude, ChatGPT, Claude Code, Gemini CLI or a local
model can save a short handoff (what was done, what was decided, what is next) for a project, and any of the others can read it later.

It is a **notebook, not an agent**. It has four tools and nothing else:

| Tool | Does |
|---|---|
| `list_projects` | project names and the date of the last handoff |
| `get_handoff(project)` | the latest handoff for a project |
| `save_handoff(project, summary, next_steps)` | stores a new version (old versions are kept) |
| `search_notes(query)` | plain text search |

It never runs commands, reads files, fetches URLs or touches other systems.

## How it works

![One app saves a briefing and the other picks it up](docs/handoff-flow.png)

You tell one app to **hand off** and it saves a briefing for a project. Later you tell another app to **pick up** and it reads that briefing and carries on.
Every save is a new version, and older versions stay on the server and can be restored. Reading shows only the latest version, so each handoff is written
as a complete briefing (summary up to 8,000 characters, next steps up to 4,000).

## Apps that can use it

| App | How it signs in | Suggested access |
|---|---|---|
| claude.ai and the Claude apps | OAuth, approved with passphrase + authenticator code | read + write |
| ChatGPT | OAuth, approved with passphrase + authenticator code | read + write |
| Claude Code | static token made with `handoffctl new-token` | read + write |
| Gemini CLI and other MCP clients | OAuth where supported, otherwise a static token | read-only |
| Local or uncensored models | static token | read-only |

## What it does not do

- **No chat sync.** Only saved handoffs are shared. Chat histories stay inside each app.
- **Nothing automatic.** An app reads or saves only when told to. A standing instruction in each app turns that into one short request, such as "pickup my-project" (text in [docs/USAGE.md](docs/USAGE.md)).
- **No protection from approving the wrong page.** If you approve a consent page you did not start, that app gets in. Approve only connections you just began.
- **Notes go to the AI providers.** Whatever is saved is sent to the next assistant that reads it. Never store passwords, keys, addresses, ID or financial details.

## Security, in short

It is meant to sit on the public internet for **one owner**, so it is built defensively:

- **Sign-in:** OAuth 2.1 with PKCE for claude.ai and ChatGPT. Every new connection needs your passphrase **and** an authenticator code on the consent page.
- **Registration shut by default:** new connectors can only register during a short window you open from the command line.
- **Short-lived tokens:** access tokens last 1 hour and refresh tokens rotate on every use. Reuse of a code or refresh token revokes the grant.
- **Brute-force lock-out** and **alerts** for every registration, approval and suspicious event.
- **Notes are treated as untrusted data** (a prompt-injection channel): they are wrapped and labelled when read, and hidden Unicode is refused.
- **Secret refusal:** a note that looks like a password, key or token is refused, so it never goes to the next AI provider.
- **Sandboxed:** a systemd sandbox (or locked-down container) with no route to the internet, loopback-only listening and a memory cap.

The design, threat model, accepted risks and test method are in [docs/DESIGN.md](docs/DESIGN.md). The suite has 459 tests, including penetration
and fuzz tests, and every security rule is mutation-checked: each one is broken on purpose, and a test must fail.

**No warranty.** It has not had an independent security review. Read [SECURITY.md](SECURITY.md) before you put it on the internet.

## Requirements

- A Linux server you control, reachable from the internet with HTTPS (claude.ai and ChatGPT connect from their own servers). A small VPS is plenty (give it at least 512 MB of memory: checking a passphrase needs 128 MB for a moment).
- A domain or sub-domain pointing at that server.
- Python 3.12+ with systemd, **or** Docker.
- An authenticator app (any TOTP app).

## Install (systemd)

```bash
git clone https://github.com/qwertyfufu/handoff-notebook.git
cd handoff-notebook
sudo bash deploy/install.sh notebook.example.com
```

Then:

1. Put HTTPS in front of it. [deploy/Caddyfile.example](deploy/Caddyfile.example) is a ready Caddy block that also keeps one-time codes out of the access log.
2. Optional: install the fail2ban filter and jail from `deploy/fail2ban/`.
3. Enrol yourself: `sudo handoffctl enroll` (passphrase + authenticator key; it refuses to run through a pipe, so only you see them).
4. `sudo handoffctl open-registration`, then add `https://notebook.example.com/mcp` as a custom connector in Claude or ChatGPT and approve it.

## Install (Docker)

```bash
cp docker/.env.example docker/.env       # set HANDOFF_NAME to your domain
docker compose -f docker/compose.yml up -d --build
docker compose -f docker/compose.yml exec handoff python handoffctl.py enroll
docker compose -f docker/compose.yml exec handoff python handoffctl.py open-registration
```

This starts the notebook plus Caddy, which gets the certificate for you. Ports 80 and 443 must be free.

## Try it locally first

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.lock
.venv/bin/python handoffctl.py new-token --client me --scopes read,write --out ./my-token
.venv/bin/python -m handoff.serve       # http://127.0.0.1:8765/mcp, static tokens only (OAuth off)
```

Then connect any MCP client with the header `Authorization: Bearer <contents of my-token>`.

## Documentation

- [docs/USAGE.md](docs/USAGE.md): settings, owner commands, connecting each client, alerts, backups, troubleshooting, running the tests
- [docs/DESIGN.md](docs/DESIGN.md): design, threat model, how it was tested, residual risks
- [SECURITY.md](SECURITY.md): what to expect and how to report a problem

## License

MIT, see [LICENSE](LICENSE).
