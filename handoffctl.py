#!/usr/bin/env python3
"""Owner's command-line tool. Run it on the machine that holds the data. It never prints a token to the screen.

  handoffctl.py new-token --client claude-code --scopes read,write --out FILE [--days 90]   (the token is written to FILE, mode 0600)
  handoffctl.py list-tokens
  handoffctl.py revoke --client NAME
  handoffctl.py revoke-all                                                              (the panic button)
  handoffctl.py notes [--project NAME]       read everything that is stored, in plain text
  handoffctl.py rollback PROJECT VERSION     make an older version the newest again (the bad one stays in the history)
  handoffctl.py audit [--last N]

  OAuth (for claude.ai / ChatGPT / Gemini CLI style connectors):
  handoffctl.py enroll [--replace]           set your consent passphrase + authenticator code. INTERACTIVE ONLY: run it yourself in a terminal
  handoffctl.py grants                       list the connections you have approved
  handoffctl.py revoke-grant (--id ID | --label NAME)
  handoffctl.py oauth-events [--last N]      registrations, approvals, denials, replay detections (never any secret)
  handoffctl.py revoke-all                   also revokes every OAuth grant and waiting consent request
  handoffctl.py unlock                       lift the approval lock (it starts after five wrong passphrase/code entries and grows if repeated)
  handoffctl.py make-pepper                  create the optional server-side secret (path in HANDOFF_PEPPER_FILE) BEFORE `enroll`; keep it out of backups
  handoffctl.py open-registration [--minutes 15] [--uses 5]   let a NEW connector register itself, for a short while (the default: registration is shut)
  handoffctl.py close-registration           shut it again at once
"""
import argparse
import getpass
import os
import sqlite3
import sys
import time
from datetime import datetime, timezone

from handoff import guards, owner, totp
from handoff.oauthdb import OAuthDB
from handoff.store import Store

DB = os.environ.get("HANDOFF_DB", "data/handoff.db")
TOKENS = os.environ.get("HANDOFF_TOKENS", "data/tokens.json")
OWNER = os.environ.get("HANDOFF_OWNER", "data/owner.json")
OAUTH_DB = os.environ.get("HANDOFF_OAUTH_DB", "data/oauth.db")
PEPPER = os.environ.get("HANDOFF_PEPPER_FILE", "")
ISSUER_NAME = "Handoff notebook"


def _safe(text) -> str:
    """Anything read back from the stores is shown with control and hidden characters replaced, so a stored note cannot move your cursor,
    recolour the screen or hide text in this terminal."""
    return guards.sanitise_output(str(text))


def _auth():
    """handoff.auth pulls in the whole MCP SDK (about 6 seconds), so only the token commands load it."""
    from handoff import auth
    return auth


def cmd_new_token(a):
    auth = _auth()
    scopes = [s for s in a.scopes.split(",") if s]
    raw, entry = auth.new_token(a.client, scopes, a.days)
    entries = [e for e in auth.load_entries(TOKENS) if e.get("client") != a.client]    # one token per client name
    entries.append(entry)
    auth.save_entries(TOKENS, entries)
    fd = os.open(a.out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
    os.fchmod(fd, 0o600)                                   # before the token is written, even if the file already existed with looser permissions
    with os.fdopen(fd, "w") as fh:
        fh.write(raw + "\n")
    os.chmod(a.out, 0o600)
    print(f"Token for '{a.client}' (scopes {','.join(scopes)}, expires {entry['expires'] or 'never'}) written to {a.out}. It is not shown here and not stored on the server, only its hash is.")


def cmd_list_tokens(_a):
    auth = _auth()
    for e in auth.load_entries(TOKENS):
        print(_safe(f"{e['client']:<20} scopes={','.join(e['scopes']):<12} created={e['created']} expires={e['expires'] or 'never'} fingerprint={e['sha256'][:8]}"))


def cmd_revoke(a):
    auth = _auth()
    entries = auth.load_entries(TOKENS)
    keep = [e for e in entries if e.get("client") != a.client]
    auth.save_entries(TOKENS, keep)
    print(f"Revoked {len(entries) - len(keep)} token(s) for '{a.client}'.")


def cmd_revoke_all(_a):
    auth = _auth()
    n = len(auth.load_entries(TOKENS))
    auth.save_entries(TOKENS, [])
    g = 0
    if os.path.exists(OAUTH_DB):
        g = OAuthDB(OAUTH_DB).revoke_all()
    print(f"Revoked {n} static token(s) and {g} OAuth grant(s). Nobody can reach the tools until you create a new token or approve a connection again.")


def cmd_enroll(a):
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        sys.exit("Run this yourself in an interactive terminal. It asks for your passphrase and shows your authenticator setup key, so it refuses to run through a pipe or another program.")
    try:
        pepper = owner.load_pepper(PEPPER)
    except owner.PepperError as e:
        sys.exit(f"{e}. Create it first with: handoffctl.py make-pepper (or unset HANDOFF_PEPPER_FILE to run without one).")
    pw = getpass.getpass(f"Choose a passphrase (at least {owner.MIN_LEN} characters; it is not shown): ")
    if getpass.getpass("Type it again: ") != pw:
        sys.exit("The two entries did not match. Nothing was changed.")
    try:
        secret = owner.enrol(OWNER, pw, replace=a.replace, pepper=pepper)
    except (owner.WeakPassphrase, FileExistsError) as e:
        sys.exit(str(e))
    print("\nEnrolled. In your authenticator app choose 'Enter a setup key' and use:")
    print(f"  Account: {ISSUER_NAME}\n  Key:     {secret}\n  Type:    time-based (30 s, 6 digits)")
    print("\nOr add this address in apps that accept it:\n  " + totp.otpauth_uri(secret, "owner", ISSUER_NAME))
    print("\nClear the terminal afterwards (the key is the second half of your login). The passphrase itself is stored only as a hash.")


def cmd_make_pepper(_a):
    if not PEPPER:
        sys.exit("Set HANDOFF_PEPPER_FILE to the path where the pepper should live (outside the data folder and outside your backups).")
    try:
        owner.make_pepper(PEPPER)
    except FileExistsError:
        sys.exit("That pepper file already exists and is never overwritten (replacing it would lock you out until you enrol again).")
    print(f"Pepper created at {PEPPER} (mode 0600, value not shown). Keep it OUT of backups and out of the data folder, then run: handoffctl.py enroll")


def cmd_unlock(_a):
    if not os.path.exists(OAUTH_DB):
        return print("No OAuth data yet.")
    OAuthDB(OAUTH_DB).unlock()
    print("The approval lock is lifted and the failed-attempt counter is cleared.")


def _utc(t) -> str:
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def cmd_open_registration(a):
    if not 1 <= a.minutes <= 120:
        sys.exit("--minutes must be between 1 and 120.")
    if not 1 <= a.uses <= 20:
        sys.exit("--uses must be between 1 and 20.")
    until = OAuthDB(OAUTH_DB).arm_registration(time.time(), a.minutes, a.uses)
    print(f"Registration is open until {_utc(until)} ({a.uses} registration(s) at most). Start the connection now; it shuts by itself afterwards, "
          "or at once with: handoffctl.py close-registration")


def cmd_close_registration(_a):
    if os.path.exists(OAUTH_DB):
        OAuthDB(OAUTH_DB).disarm_registration()
    print("Registration is closed.")


def cmd_grants(_a):
    if not os.path.exists(OAUTH_DB):
        return print("No OAuth data yet.")
    fmt = lambda t: datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%d")
    db = OAuthDB(OAUTH_DB)
    rows = db.active_grants()
    for gid, cid, label, scopes, created, expires in rows:
        print(f"{gid}  {label:<24} scopes={scopes}  client={cid[:8]}  approved={fmt(created)}  re-approve-by={fmt(expires)}")
    if not rows:
        print("No active connections.")
    window = db.registration_status(time.time())
    print(f"Registration: open until {_utc(window[0])}, {window[1]} use(s) left" if window
          else "Registration: closed (open a window for a new connector with: handoffctl.py open-registration)")


def cmd_revoke_grant(a):
    db = OAuthDB(OAUTH_DB)
    n = db.revoke_grant(a.id) if a.id else db.revoke_label(a.label)
    print(f"Revoked {n} connection(s).")


def cmd_oauth_events(a):
    for ts, kind, detail in OAuthDB(OAUTH_DB).all("SELECT ts, kind, detail FROM events ORDER BY id DESC LIMIT ?", (a.last,)):
        print(_safe(f"{ts} | {kind} | {detail}"))


def cmd_notes(a):
    db = sqlite3.connect(f"file:{DB}?mode=ro", uri=True)
    q = "SELECT project, version, created_at, client, summary, next_steps FROM handoffs"
    args = ()
    if a.project:
        q += " WHERE project = ?"
        args = (a.project,)
    for p, v, t, c, s, n in db.execute(q + " ORDER BY project, version", args):
        print(_safe(f"=== {p} v{v}  {t}  by {c}\n{s}\n--- next steps:\n{n or '(none)'}\n"))


def cmd_rollback(a):
    store = Store(DB)
    old = store.version(a.project, a.version)
    if not old:
        sys.exit("No such project/version.")
    v, ts = store.save(old["project"], old["summary"], old["next_steps"], f"owner-rollback-of-v{a.version}")
    print(f"'{a.project}' v{a.version} is now the newest again, saved as v{v} at {ts}.")


def cmd_audit(a):
    db = sqlite3.connect(f"file:{DB}?mode=ro", uri=True)
    for row in db.execute("SELECT ts, client, tool, project, size, ok, note FROM audit ORDER BY id DESC LIMIT ?", (a.last,)):
        print(_safe(" | ".join(str(x) for x in row)))


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("new-token"); s.add_argument("--client", required=True); s.add_argument("--scopes", default="read,write")
    s.add_argument("--out", required=True); s.add_argument("--days", type=int, default=90); s.set_defaults(fn=cmd_new_token)
    sub.add_parser("list-tokens").set_defaults(fn=cmd_list_tokens)
    s = sub.add_parser("revoke"); s.add_argument("--client", required=True); s.set_defaults(fn=cmd_revoke)
    sub.add_parser("revoke-all").set_defaults(fn=cmd_revoke_all)
    s = sub.add_parser("notes"); s.add_argument("--project"); s.set_defaults(fn=cmd_notes)
    s = sub.add_parser("rollback"); s.add_argument("project"); s.add_argument("version", type=int); s.set_defaults(fn=cmd_rollback)
    s = sub.add_parser("audit"); s.add_argument("--last", type=int, default=30); s.set_defaults(fn=cmd_audit)
    s = sub.add_parser("enroll"); s.add_argument("--replace", action="store_true"); s.set_defaults(fn=cmd_enroll)
    sub.add_parser("unlock").set_defaults(fn=cmd_unlock)
    sub.add_parser("make-pepper").set_defaults(fn=cmd_make_pepper)
    sub.add_parser("grants").set_defaults(fn=cmd_grants)
    s = sub.add_parser("open-registration"); s.add_argument("--minutes", type=int, default=15); s.add_argument("--uses", type=int, default=5)
    s.set_defaults(fn=cmd_open_registration)
    sub.add_parser("close-registration").set_defaults(fn=cmd_close_registration)
    s = sub.add_parser("revoke-grant"); g = s.add_mutually_exclusive_group(required=True)
    g.add_argument("--id"); g.add_argument("--label"); s.set_defaults(fn=cmd_revoke_grant)
    s = sub.add_parser("oauth-events"); s.add_argument("--last", type=int, default=30); s.set_defaults(fn=cmd_oauth_events)
    a = p.parse_args()
    a.fn(a)


if __name__ == "__main__":
    main()
