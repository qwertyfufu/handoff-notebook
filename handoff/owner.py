"""The owner's two consent credentials: a passphrase (stored only as a scrypt hash) and a TOTP secret. File mode 0600.

Optional PEPPER (HANDOFF_PEPPER_FILE): a random secret kept OUTSIDE the data directory and its backups. When set, the passphrase is
HMAC'd with it before scrypt, and the TOTP secret is stored AES-GCM encrypted under a key derived from it, so a stolen copy of owner.json
(for example from a backup) can neither be cracked offline nor yield the one-time-code secret.

Enrolment is done by the owner in their own terminal (see handoffctl.py enroll); nothing here ever prints or logs either value.
"""
import hashlib
import hmac
import json
import os
import secrets
import unicodedata
from datetime import datetime, timezone

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from . import totp

N, R, P = 2 ** 17, 8, 1          # OWASP's minimum scrypt setting: N=2^17 (128 MiB), r=8, p=1
MIN_LEN = 14
MAX_LEN = 256
_AAD = b"handoff-owner-v2"


class WeakPassphrase(ValueError):
    pass


class PepperError(RuntimeError):
    pass


# ---- pepper -------------------------------------------------------------------------------------------------
def make_pepper(path: str) -> None:
    """Create a new pepper file (mode 0600, never overwrites)."""
    os.makedirs(os.path.dirname(os.path.abspath(path)), mode=0o700, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(secrets.token_hex(32) + "\n")


def load_pepper(path: str):
    """None when no pepper is configured. A configured but unreadable/short pepper is an ERROR (the server must not start without it)."""
    if not path:
        return None
    try:
        with open(path, "rb") as fh:
            raw = fh.read().strip()
    except OSError as e:
        raise PepperError(f"cannot read the pepper file: {e.strerror}")
    if len(raw) < 32:
        raise PepperError("the pepper file is too short (expected 64 hex characters)")
    return raw


def _seed_key(pepper: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"handoff-totp-seed-v1").derive(pepper)


# ---- passphrase ------------------------------------------------------------------------------------------------
def _norm(pw: str) -> bytes:
    return unicodedata.normalize("NFKC", pw).encode("utf-8")


def _prep(pw: str, pepper) -> bytes:
    base = _norm(pw)
    return hmac.new(pepper, base, hashlib.sha256).digest() if pepper else base


def check_strength(pw: str) -> None:
    if not isinstance(pw, str) or len(pw) < MIN_LEN:
        raise WeakPassphrase(f"Use at least {MIN_LEN} characters (a few random words works well).")
    if len(pw) > MAX_LEN:
        raise WeakPassphrase(f"Use at most {MAX_LEN} characters.")
    if len(set(pw)) < 6:
        raise WeakPassphrase("That passphrase repeats too few different characters.")


def hash_passphrase(pw: str, n: int = N, pepper=None) -> dict:
    check_strength(pw)
    salt = secrets.token_bytes(16)
    h = hashlib.scrypt(_prep(pw, pepper), salt=salt, n=n, r=R, p=P, maxmem=256 * n * R, dklen=32)
    return {"alg": "scrypt", "n": n, "r": R, "p": P, "salt": salt.hex(), "hash": h.hex(), "pepper": bool(pepper)}


def check_passphrase(pw: str, rec: dict, pepper=None) -> bool:
    try:
        if rec.get("pepper") and not pepper:
            return False                               # the pepper this record needs is not available
        if not isinstance(pw, str) or len(pw) > MAX_LEN:
            pw = ""        # still do the work below so timing does not reveal the length check
        n, r, p = int(rec["n"]), int(rec["r"]), int(rec["p"])
        if not (2 ** 10 <= n <= 2 ** 20 and n & (n - 1) == 0 and 1 <= r <= 32 and 1 <= p <= 16):
            return False                               # a tampered file must not be able to ask for gigabytes of memory
        h = hashlib.scrypt(_prep(pw, pepper if rec.get("pepper") else None), salt=bytes.fromhex(rec["salt"]), n=n, r=r, p=p,
                           maxmem=256 * n * r, dklen=32)
        return hmac.compare_digest(h.hex(), str(rec["hash"])) and pw != ""
    except Exception:
        return False


# ---- the owner file --------------------------------------------------------------------------------------------------
def load(path: str, pepper=None):
    """The owner record, with rec['totp_secret'] filled in (None if it is encrypted and cannot be decrypted); None if not enrolled."""
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except (FileNotFoundError, ValueError, OSError):
        return None
    if not isinstance(data, dict) or "passphrase" not in data:
        return None
    if "totp_secret" in data:
        return data
    enc = data.get("totp_secret_enc")
    if not isinstance(enc, dict):
        return None
    data["totp_secret"] = None
    if pepper:
        try:
            data["totp_secret"] = AESGCM(_seed_key(pepper)).decrypt(bytes.fromhex(enc["nonce"]), bytes.fromhex(enc["ct"]), _AAD).decode()
        except (InvalidTag, ValueError, KeyError):
            data["totp_secret"] = None
    return data


def enrol(path: str, passphrase: str, totp_secret: str | None = None, replace: bool = False, n: int = N, pepper=None) -> str:
    """Write the owner file. Returns the TOTP secret (base32) so the owner can add it to their authenticator app."""
    if os.path.exists(path) and not replace:
        raise FileExistsError("Already enrolled. Use --replace to start again (this invalidates your authenticator entry).")
    secret = totp_secret or totp.new_secret()
    rec = {"v": 2, "passphrase": hash_passphrase(passphrase, n=n, pepper=pepper),
           "created": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
    if pepper:
        nonce = os.urandom(12)
        rec["totp_secret_enc"] = {"nonce": nonce.hex(), "ct": AESGCM(_seed_key(pepper)).encrypt(nonce, secret.encode(), _AAD).hex()}
    else:
        rec["totp_secret"] = secret
    folder = os.path.dirname(os.path.abspath(path))
    os.makedirs(folder, mode=0o700, exist_ok=True)
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
    os.fchmod(fd, 0o600)                                   # before anything is written, even if a leftover file was reused
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(rec, fh, indent=2)
    os.replace(tmp, path)
    os.chmod(path, 0o600)
    return secret
