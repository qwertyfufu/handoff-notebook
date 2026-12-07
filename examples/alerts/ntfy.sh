#!/bin/sh
# Alert sender for ntfy (https://ntfy.sh or your own ntfy server). Install as /usr/local/bin/handoff-notify (mode 755, owned by root).
# Choose a long, unguessable topic name: anyone who knows it can read your alerts. Keep it in /etc/handoff-alerts/ntfy.env (mode 600):
#   NTFY_URL=https://ntfy.sh/your-long-random-topic-name
set -eu
. /etc/handoff-alerts/ntfy.env
curl -fsS --max-time 20 -H "Title: Handoff notebook" -d "$1" "$NTFY_URL" -o /dev/null
