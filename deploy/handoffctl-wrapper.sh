#!/bin/sh
# Installed as /usr/local/sbin/handoffctl. Runs the owner tool as the service's own user with the service's settings, so it sees the same
# data files:   sudo handoffctl grants | open-registration | enroll | revoke-all | ...
# `enroll` must be typed in a real terminal (it refuses pipes), for example:   ssh -t you@your-server 'sudo handoffctl enroll'
set -eu
[ "$(id -u)" = 0 ] || exec sudo "$0" "$@"
set -a
. /etc/handoff.env
set +a
cd /opt/handoff
exec setpriv --reuid=handoff --regid=handoff --clear-groups --no-new-privs /opt/handoff/.venv/bin/python -B /opt/handoff/handoffctl.py "$@"
