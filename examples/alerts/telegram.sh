#!/bin/sh
# Alert sender for Telegram. Install as /usr/local/bin/handoff-notify (mode 755, owned by root).
# Put your bot token and chat id in /etc/handoff-alerts/telegram.env (mode 600, owned by root), never in this script:
#   TG_TOKEN=123456:ABC...
#   TG_CHAT=123456789
# The message arrives as the first argument. The token is passed to curl in a config on stdin, so it never shows in `ps`.
set -eu
. /etc/handoff-alerts/telegram.env
printf 'url = "https://api.telegram.org/bot%s/sendMessage"\n' "$TG_TOKEN" \
  | curl -fsS --max-time 20 -K - --data-urlencode "chat_id=$TG_CHAT" --data-urlencode "text=$1" -o /dev/null
