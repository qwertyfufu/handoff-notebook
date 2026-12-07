# The handoff notebook in a container. Build from the repository root:  docker compose -f docker/compose.yml build
# For a reproducible build, pin the base image by digest (docker pull python:3.12-slim-bookworm, then use python@sha256:...).
FROM python:3.12-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /app
COPY requirements.lock /app/requirements.lock
RUN python -m pip install --no-input -r /app/requirements.lock \
 && useradd --system --uid 10001 --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin handoff \
 && install -d -m 0700 -o handoff -g handoff /data /secret
COPY handoff /app/handoff
COPY handoffctl.py /app/handoffctl.py
RUN python -m compileall -q /app/handoff /app/handoffctl.py

USER handoff
EXPOSE 8765
# The pepper is created once, on first start, in its own volume (kept apart from the data volume so a data backup never holds it).
CMD ["sh", "-c", "[ -e \"$HANDOFF_PEPPER_FILE\" ] || python handoffctl.py make-pepper >/dev/null; exec python -m handoff.serve"]
