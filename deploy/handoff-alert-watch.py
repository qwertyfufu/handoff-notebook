#!/usr/bin/env python3
"""Forwards the handoff server's alerts to your phone or inbox through a sender command of your choice (HW_NOTIFY, default
/usr/local/bin/handoff-notify; see examples/alerts/ for Telegram and ntfy senders). The command gets the message as its one argument.

Why a separate watcher: the sandboxed server may not reach the internet at all (IPAddressDeny), so it only writes alerts to its events
log, and this small process, which may hold the sender's credentials, forwards them. Standard library only.
It follows the server's events log (JSON lines written by handoff/alerts.py: time, kind, message; the server never writes secrets there),
starts at the END of the file (old events are not replayed), survives log rotation or truncation, and rate-limits:
at most 6 messages a minute, anything beyond that is counted and reported once as "(+N more)".

Test without root or a real sender:   HW_LOG=/tmp/x.log HW_NOTIFY=echo python3 handoff-alert-watch.py
"""
import json
import os
import subprocess
import sys
import time

LOG = os.environ.get("HW_LOG", "/var/lib/handoff/events.log")
NOTIFY = os.environ.get("HW_NOTIFY", "/usr/local/bin/handoff-notify")
PER_MINUTE = int(os.environ.get("HW_PER_MINUTE", "6"))
POLL = float(os.environ.get("HW_POLL", "1.0"))


def text_of(line: str) -> str | None:
    try:
        d = json.loads(line)
        kind = str(d.get("kind", "event"))[:40]
        msg = str(d.get("message", ""))[:300]
    except (ValueError, AttributeError):
        return None
    clean = "".join(ch if 32 <= ord(ch) < 127 else "?" for ch in f"Handoff notebook: {kind}: {msg}")
    return clean


def send(text: str) -> None:
    try:
        subprocess.run([NOTIFY, text], timeout=30, check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except Exception as e:                                   # never let a failed message stop the watcher
        print(f"could not send: {e}", file=sys.stderr, flush=True)


def follow():
    inode, pos, buf = None, 0, b""
    first = True
    while True:
        try:
            st = os.stat(LOG)
        except FileNotFoundError:
            inode, pos, buf, first = None, 0, b"", False   # a file that appears later is read from its start
            time.sleep(POLL)
            continue
        if st.st_ino != inode or st.st_size < pos:         # first look, rotated, or truncated
            inode = st.st_ino
            pos = st.st_size if first else 0
            buf = b""
        first = False
        if st.st_size > pos:
            with open(LOG, "rb") as fh:
                fh.seek(pos)
                data = fh.read(1 << 20)
                pos += len(data)
            buf += data
            *lines, buf = buf.split(b"\n")
            for raw in lines:
                yield raw.decode("utf-8", "replace")
        else:
            time.sleep(POLL)


def main() -> None:
    sent_at, held = [], 0
    for line in follow():
        t = text_of(line)
        if not t:
            continue
        now = time.time()
        sent_at = [x for x in sent_at if now - x < 60]
        if len(sent_at) >= PER_MINUTE:
            held += 1
            continue
        if held:
            send(f"Handoff notebook: (+{held} more alerts in the last minute were held back)")
            held = 0
        sent_at.append(now)
        send(t)


if __name__ == "__main__":
    main()
