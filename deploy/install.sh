#!/usr/bin/env bash
# Installs the handoff notebook as a sandboxed systemd service on a Linux server (tested on Ubuntu 24.04; any systemd distribution with
# Python 3.12+ should work). Run it from the repository folder:
#
#   sudo bash deploy/install.sh notebook.example.com            (optional: --port 8765)
#
# What it does: creates the unprivileged user `handoff`, copies the code to /opt/handoff, builds a virtual environment from the pinned
# requirements.lock, writes /etc/handoff.env, creates the pepper, installs and starts handoff.service (listening on 127.0.0.1 only), and
# checks that it answers. It does NOT touch your reverse proxy, firewall or DNS, and it does NOT enrol you: you type your passphrase and
# authenticator key yourself afterwards (instructions at the end). Safe to run again to update the code; your data is kept.
set -euo pipefail

NAME=""; PORT=8765
while [ $# -gt 0 ]; do
  case "$1" in
    --port) PORT="$2"; shift 2 ;;
    -h|--help) sed -n '2,11p' "$0"; exit 0 ;;
    *) NAME="$1"; shift ;;
  esac
done
[ -n "$NAME" ] || { echo "Usage: sudo bash deploy/install.sh YOUR.DOMAIN.NAME [--port 8765]"; exit 1; }
[ "$(id -u)" = 0 ] || { echo "STOP: run with sudo."; exit 1; }
echo "$NAME" | grep -Eq '^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$' || { echo "STOP: '$NAME' does not look like a host name."; exit 1; }
echo "$PORT" | grep -Eq '^[0-9]{2,5}$' || { echo "STOP: bad port."; exit 1; }

SRC="$(cd "$(dirname "$0")/.." && pwd)"
KIT="$SRC/deploy"
PY="${PYTHON:-python3}"

echo "0) Checks before anything changes"
for c in systemctl setpriv curl "$PY"; do command -v "$c" >/dev/null || { echo "STOP: '$c' is missing."; exit 1; }; done
"$PY" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 12) else 1)' || { echo "STOP: Python 3.12 or newer is needed ($("$PY" -V 2>&1))."; exit 1; }
"$PY" -c 'import venv, ensurepip' 2>/dev/null || { echo "STOP: the Python venv module is missing (Debian/Ubuntu: apt install python3-venv)."; exit 1; }
[ -f "$SRC/handoff/server.py" ] && [ -f "$SRC/requirements.lock" ] || { echo "STOP: run this from the repository folder."; exit 1; }
if command -v ss >/dev/null && ss -ltnH "( sport = :$PORT )" | grep -q . && [ "$(systemctl is-active handoff 2>/dev/null || true)" != active ]; then
  echo "STOP: something else already listens on port $PORT (choose another with --port)."; exit 1
fi
echo "   ok"

echo "1) User, folders, code"
id handoff >/dev/null 2>&1 || useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin handoff
install -d -m 0755 -o root -g root /opt/handoff
install -d -m 0700 -o handoff -g handoff /etc/handoff-secret
rm -rf /opt/handoff/handoff /opt/handoff/handoffctl.py /opt/handoff/requirements.lock
cp -a "$SRC/handoff" "$SRC/handoffctl.py" "$SRC/requirements.lock" /opt/handoff/
find /opt/handoff -name __pycache__ -prune -exec rm -rf {} + 2>/dev/null || true
if [ ! -x /opt/handoff/.venv/bin/python ] || ! cmp -s "$SRC/requirements.lock" /opt/handoff/.venv/requirements.lock; then
  echo "   building the virtual environment from requirements.lock (a minute or two)"
  rm -rf /opt/handoff/.venv
  "$PY" -m venv /opt/handoff/.venv
  /opt/handoff/.venv/bin/pip install --quiet --disable-pip-version-check --no-input -r /opt/handoff/requirements.lock
  cp /opt/handoff/requirements.lock /opt/handoff/.venv/requirements.lock
fi
chown -R root:root /opt/handoff; chmod -R go-w /opt/handoff
/opt/handoff/.venv/bin/python -m compileall -q /opt/handoff/handoff /opt/handoff/handoffctl.py >/dev/null 2>&1 || true
echo "   code in /opt/handoff (read-only to the service), Python $(/opt/handoff/.venv/bin/python -V 2>&1 | cut -d' ' -f2)"

echo "2) Settings, pepper, sandboxed service"
sed -e "s/__NAME__/$NAME/g" -e "s/__PORT__/$PORT/g" "$KIT/handoff.env.example" > /etc/handoff.env
chmod 644 /etc/handoff.env
install -m 755 "$KIT/handoffctl-wrapper.sh" /usr/local/sbin/handoffctl
if [ ! -e /etc/handoff-secret/pepper ]; then /usr/local/sbin/handoffctl make-pepper >/dev/null; fi
pep="$(stat -c '%U:%G %a' /etc/handoff-secret/pepper)"
[ "$pep" = "handoff:handoff 600" ] || { echo "STOP: the pepper file has owner/mode '$pep' (want handoff:handoff 600)."; exit 1; }
echo "   pepper created in /etc/handoff-secret (keep it OUT of your backups)"
install -m 644 "$KIT/handoff.service" /etc/systemd/system/handoff.service
systemctl daemon-reload
systemctl enable handoff >/dev/null 2>&1
systemctl restart handoff

ready=000
for _ in $(seq 1 25); do
  ready="$(curl -s -o /dev/null -w '%{http_code}' --max-time 4 -H "Host: $NAME" "http://127.0.0.1:$PORT/.well-known/oauth-authorization-server" || true)"
  [ "$ready" = 200 ] && break; sleep 1
done
if [ "$ready" != 200 ]; then
  echo "STOP: the service did not answer (HTTP $ready). Its log:"; journalctl -u handoff --no-pager -n 20 | sed 's/^/   /'; exit 1
fi
unauth="$(curl -s -o /dev/null -w '%{http_code}' --max-time 4 -H "Host: $NAME" -X POST "http://127.0.0.1:$PORT/mcp" || true)"
wrong="$(curl -s -o /dev/null -w '%{http_code}' --max-time 4 -H "Host: wrong.example" "http://127.0.0.1:$PORT/.well-known/oauth-authorization-server" || true)"
echo "   service answers on 127.0.0.1:$PORT: metadata $ready (want 200), /mcp without a token $unauth (want 401), wrong Host $wrong (want 421)"
[ "$unauth" = 401 ] && [ "$wrong" = 421 ] || { echo "STOP: unexpected answers; check 'journalctl -u handoff'."; exit 1; }
command -v systemd-analyze >/dev/null && echo "   sandbox score from systemd (lower is tighter): $(systemd-analyze security handoff --no-pager 2>/dev/null | tail -1 | sed 's/^[^A-Za-z]*//')"

echo "3) Alerts"
if [ -x /usr/local/bin/handoff-notify ]; then
  install -m 755 "$KIT/handoff-alert-watch.py" /usr/local/sbin/handoff-alert-watch
  install -m 644 "$KIT/handoff-alert-watch.service" /etc/systemd/system/handoff-alert-watch.service
  systemctl daemon-reload; systemctl enable --now handoff-alert-watch >/dev/null 2>&1; systemctl restart handoff-alert-watch
  echo "   alert forwarder running (sends through /usr/local/bin/handoff-notify)"
else
  echo "   skipped: no /usr/local/bin/handoff-notify. Alerts are still written to /var/lib/handoff/events.log."
  echo "   To get them on your phone, install a sender from examples/alerts/ as /usr/local/bin/handoff-notify and run this again."
fi

cat <<EOF

DONE. The notebook runs on 127.0.0.1:$PORT. Nothing can use it yet: you have not enrolled and registration is shut.
Next steps:
  1) Put HTTPS in front of it: add deploy/Caddyfile.example (with your name $NAME) to your Caddy config, or use another
     reverse proxy that strips query strings from its access log. Your DNS record for $NAME must point at this server.
  2) Optional: install the fail2ban filter and jail from deploy/fail2ban/.
  3) Enrol, in a real terminal (it refuses pipes on purpose):   sudo handoffctl enroll
  4) Before adding a connector in Claude or ChatGPT:              sudo handoffctl open-registration
     then add https://$NAME/mcp as a custom connector and approve it with your passphrase and authenticator code.
EOF
