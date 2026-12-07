# Security

## What this is, and what it is not

The handoff notebook is a personal project shared as-is, under the MIT license, with **no warranty and no promise of support or fixes**.
It was built carefully and tested hard (see [docs/DESIGN.md](docs/DESIGN.md)), but it has **not** had an independent security review.
You are responsible for your own server: keep the operating system, Python and the reverse proxy up to date, and check the pinned
dependencies now and then with `tools/check_advisories.py`.

Things it cannot protect you from (also listed in the design document):

- Approving a consent page you did not start. Approve only connections you just began yourself.
- What the AI providers do with notes. Anything saved is sent to whichever assistant reads it later. Never store passwords, keys, tokens, addresses, ID or financial details. The secret guard is pattern matching, not a guarantee.
- Text in a note that tries to instruct the next assistant (prompt injection). Notes are wrapped and labelled as untrusted data, but how a model treats them is up to the model.
- A compromised server. Someone with root on the host can read everything.

## Reporting a problem

Please report security problems privately, using GitHub's **"Report a vulnerability"** button on this repository's Security tab
(private vulnerability reporting), not in a public issue. Include what you did, what happened, and the version or commit.
Reports are read when time allows. There is no bug bounty.

Please test only against your own installation, never against someone else's server.
