"""Which redirect (callback) addresses a connector may register. Everything else is refused at registration time.

Matching is done on the PARSED address, never by prefix, so look-alikes such as https://claude.ai.evil.com/..., https://claude.ai@evil.com/...
or https://evil.com/?https://claude.ai/... do not pass.

Defaults: Claude (claude.ai web, desktop, mobile), ChatGPT (stable address, plus the per-connector form
https://chatgpt.com/connector/oauth/<id>), and local loopback addresses (Claude Code, Gemini CLI, MCP Inspector, scripts) on any port.
"""
import re
from urllib.parse import urlsplit

DEFAULT_ALLOWED = (
    "https://claude.ai/api/mcp/auth_callback",
    "https://chatgpt.com/connector_platform_oauth_redirect",
    "https://chatgpt.com/connector/oauth/*",        # one extra path segment: the per-connector callback id
)
_LOOPBACK = {"localhost", "127.0.0.1", "::1"}
_SEGMENT = re.compile(r"[A-Za-z0-9_-]{1,128}")        # always used with fullmatch (an end anchor "$" would also accept a trailing newline)


def is_allowed(uri, allowed=DEFAULT_ALLOWED, loopback: bool = True) -> bool:
    if not isinstance(uri, str) or not (8 <= len(uri) <= 300):
        return False
    if any(ord(c) <= 32 or ord(c) >= 127 for c in uri) or "\\" in uri or "%" in uri or "#" in uri:
        return False
    try:
        p = urlsplit(uri)
        port = p.port
    except ValueError:
        return False
    if p.username is not None or p.password is not None:
        return False
    host = p.hostname or ""
    if loopback and p.scheme == "http" and host in _LOOPBACK:
        return "?" not in uri
    if p.scheme != "https" or not host or "?" in uri or port not in (None, 443):
        return False
    for pattern in allowed:
        pp = urlsplit(pattern)
        if host != pp.hostname:
            continue
        if pattern.endswith("/*"):
            base = pp.path[:-1]
            if p.path.startswith(base) and _SEGMENT.fullmatch(p.path[len(base):]):
                return True
        elif p.path == pp.path:
            return True
    return False
