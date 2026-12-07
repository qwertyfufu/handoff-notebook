"""Time-based one-time codes (RFC 6238, SHA-1, 6 digits, 30 s) using only the standard library.

verify() never short-circuits and refuses to accept a code twice: it only matches counters newer than `last_counter`.
"""
import base64
import hashlib
import hmac
import secrets
import struct
import time
from urllib.parse import quote

STEP = 30


def new_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def _key(secret_b32: str) -> bytes:
    return base64.b32decode(secret_b32.upper() + "=" * (-len(secret_b32) % 8))


def code_at(secret_b32: str, counter: int, digits: int = 6) -> str:
    mac = hmac.new(_key(secret_b32), struct.pack(">Q", counter), hashlib.sha1).digest()
    o = mac[-1] & 0x0F
    n = (struct.unpack(">I", mac[o:o + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return str(n).zfill(digits)


def current_code(secret_b32: str, now: float | None = None) -> str:
    return code_at(secret_b32, int((now if now is not None else time.time()) // STEP))


def verify(secret_b32: str, presented: str, now: float | None = None, last_counter: int = -1, window: int = 1):
    """Return the matching time-step counter (newer than last_counter), or None."""
    code = "".join(str(presented or "").split())
    if len(code) != 6 or not code.isascii() or not code.isdigit():
        return None
    t = int((now if now is not None else time.time()) // STEP)
    match = None
    for c in range(t - window, t + window + 1):
        if hmac.compare_digest(code_at(secret_b32, c), code) and c > last_counter:
            match = c
    return match


def otpauth_uri(secret_b32: str, account: str, issuer: str) -> str:
    return f"otpauth://totp/{quote(issuer)}:{quote(account)}?secret={secret_b32}&issuer={quote(issuer)}&algorithm=SHA1&digits=6&period={STEP}"
