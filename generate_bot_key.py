"""Generate the Polyester BOT keypair (subaccount scope, BYOK).

The private key is NEVER printed, logged, or sent anywhere.
- Private key hex is written to ~/.bot-private-key (mode 600, owner only).
- Only the PUBLIC key is printed: register that in the Polyester UI with
  scope = your bot Subaccount (NOT Main Account).
- Refuses to run if ~/.bot-private-key already exists, so an existing
  bot key is never overwritten by accident.

Run once:  python3 generate_bot_key.py
"""

#!/usr/bin/env python3
"""
polyester_sign.py — Polyester testnet API request signing (Ed25519).

Implements the official signing spec from Polyester's "Ed25519 API keys" guide
(https://testnet.polyester.com/docs/developer-docs/authentication-security/ed25519-api-keys):

  Canonical string (UTF-8, fields joined by a single '\\n', NO trailing newline):
    1. X-API-TIMESTAMP value (Unix milliseconds, decimal string)
    2. X-API-RECV-WINDOW value  (only when that header is sent)
    3. HTTP method, uppercase
    4. Request path, percent-encoding DECODED, without scheme/host/query/fragment
    5. Normalized query string (empty string when there is no query)
    6. Lowercase hex SHA-256 of the exact request body bytes (empty body is hashed too)

  Query normalization:
    parse all pairs (repeated keys and empty values kept) -> percent-decode keys
    and values ('+' decodes as a space) -> sort by decoded key, then decoded
    value -> percent-encode with RFC 3986 query encoding (space = %20,
    literal '+' = %2B, unreserved - _ . ~ stay unescaped) -> join 'key=value'
    pairs with '&'.

  Signature: Ed25519 over the canonical string bytes; sent as 128 hex chars in
  the header X-API-SIGNATURE, together with X-API-KEY-ID and X-API-TIMESTAMP.

The Ed25519 code below is a pure-Python implementation of RFC 8032 using only
the standard library - no pip installs needed anywhere (phone Termux included).
'selftest' checks it against the official RFC 8032 test vector.

Credentials come ONLY from environment variables (never hardcode them here):
  POLYESTER_API_KEY_ID        e.g. ak_...
  POLYESTER_API_PRIVATE_KEY   64-char hex Ed25519 secret shown once at creation

Usage:
  python3 polyester_sign.py keygen     # create a new keypair locally (register
                                       # the PUBLIC key in Polyester; keep the
                                       # private key secret, it is shown once)
  python3 polyester_sign.py selftest   # offline RFC-vector + sign/verify check
  python3 polyester_sign.py time       # public server-time check (no key needed)
  python3 polyester_sign.py sign --method GET --path /v1/... [--query a=1&b=2]
                                 [--body '{"x":1}'] [--recv-window 30000]
                                       # print the three auth headers for a request
"""

import argparse
import hashlib
import json
import os
import sys
import time
import urllib.parse
import urllib.request

API_HOST = "https://api.testnet.polyester.com"
EMPTY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

# ------------------------------------------------------- Ed25519 (RFC 8032)
# Pure Python, standard library only. Points are (x, y) pairs on the curve
# -x^2 + y^2 = 1 + d x^2 y^2 over GF(q).

try:  # vetted constant-time backend when installed (pip/pkg: cryptography)
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey as _CryptoEd25519PrivateKey)
    from cryptography.hazmat.primitives import serialization as _crypto_serialization
except Exception:  # stdlib-only fallback below; see _scalarmult note
    _CryptoEd25519PrivateKey = None
    _crypto_serialization = None

_Q = 2 ** 255 - 19
_L = 2 ** 252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _Q - 2, _Q)) % _Q
_I = pow(2, (_Q - 1) // 4, _Q)


def _xrecover(y: int) -> int:
    xx = (y * y - 1) * pow(_D * y * y + 1, _Q - 2, _Q) % _Q
    x = pow(xx, (_Q + 3) // 8, _Q)
    if (x * x - xx) % _Q != 0:
        x = (x * _I) % _Q
    if x % 2 != 0:
        x = _Q - x
    return x


_BY = (4 * pow(5, _Q - 2, _Q)) % _Q
_B = (_xrecover(_BY), _BY)  # base point
_IDENTITY = (0, 1)


def _edwards(P, Q):
    x1, y1 = P
    x2, y2 = Q
    t = _D * x1 * x2 * y1 * y2 % _Q
    x3 = (x1 * y2 + x2 * y1) * pow(1 + t, _Q - 2, _Q) % _Q
    y3 = (y1 * y2 + x1 * x2) * pow(1 - t, _Q - 2, _Q) % _Q
    return x3, y3


def _scalarmult(P, e: int):
    # Fixed-length ladder: every bit does the same point operations and the
    # selection is arithmetic, never a secret-dependent branch. Python
    # big-int arithmetic is still not guaranteed constant-time, so the
    # cryptography backend above is preferred whenever it is installed;
    # this fallback only keeps the scripts dependency-free.
    Q = _IDENTITY
    for i in range(254, -1, -1):
        Q = _edwards(Q, Q)
        candidate = _edwards(Q, P)
        mask = -((e >> i) & 1)
        Q = (Q[0] ^ ((Q[0] ^ candidate[0]) & mask),
             Q[1] ^ ((Q[1] ^ candidate[1]) & mask))
    return Q


def _encode_point(P) -> bytes:
    x, y = P
    bits = [(y >> i) & 1 for i in range(255)] + [x & 1]
    return bytes(
        sum(bits[i * 8 + j] << j for j in range(8)) for i in range(32))


def _decode_point(data: bytes):
    y = sum(2 ** i * ((data[i // 8] >> (i % 8)) & 1) for i in range(255))
    sign = (data[31] >> 7) & 1
    x = _xrecover(y)
    if (x & 1) != sign:
        x = _Q - x
    return x, y


def _clamp(h32: bytes) -> int:
    a = int.from_bytes(h32, "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return a


def ed25519_public_key(seed32: bytes) -> bytes:
    """Derive the 32-byte public key from a 32-byte seed."""
    if _CryptoEd25519PrivateKey is not None:
        return _CryptoEd25519PrivateKey.from_private_bytes(
            seed32).public_key().public_bytes(
                _crypto_serialization.Encoding.Raw,
                _crypto_serialization.PublicFormat.Raw)
    h = hashlib.sha512(seed32).digest()
    return _encode_point(_scalarmult(_B, _clamp(h[:32])))


def ed25519_sign(seed32: bytes, message: bytes) -> bytes:
    """Produce the 64-byte Ed25519 signature of message for the given seed."""
    if _CryptoEd25519PrivateKey is not None:
        return _CryptoEd25519PrivateKey.from_private_bytes(seed32).sign(message)
    h = hashlib.sha512(seed32).digest()
    a = _clamp(h[:32])
    prefix = h[32:]
    public = _encode_point(_scalarmult(_B, a))
    r = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % _L
    R = _encode_point(_scalarmult(_B, r))
    k = int.from_bytes(
        hashlib.sha512(R + public + message).digest(), "little") % _L
    S = (r + k * a) % _L
    return R + S.to_bytes(32, "little")


def ed25519_verify(public32: bytes, message: bytes, signature: bytes) -> bool:
    if len(signature) != 64:
        return False
    R_bytes, S = signature[:32], int.from_bytes(signature[32:], "little")
    if S >= _L:
        return False
    A = _decode_point(public32)
    k = int.from_bytes(
        hashlib.sha512(R_bytes + public32 + message).digest(), "little") % _L
    return _encode_point(_scalarmult(_B, S)) == _encode_point(
        _edwards(_decode_point(R_bytes), _scalarmult(A, k)))


# ---------------------------------------------------------------- key handling

def load_seed() -> bytes:
    secret = os.environ.get("POLYESTER_API_PRIVATE_KEY", "").strip()
    if not secret:
        raise SystemExit(
            "Missing credential: set POLYESTER_API_PRIVATE_KEY in the "
            "environment first.")
    raw = bytes.fromhex(secret)
    if len(raw) != 32:
        raise SystemExit("Private key must be 32 bytes (64 hex characters).")
    return raw


def load_credentials():
    key_id = os.environ.get("POLYESTER_API_KEY_ID", "").strip()
    if not key_id:
        raise SystemExit(
            "Missing credential: set POLYESTER_API_KEY_ID in the "
            "environment first.")
    return key_id, load_seed()


# ------------------------------------------------------------------- signing

def normalize_query(raw_query: str) -> str:
    """Canonical query string per the Polyester signing guide."""
    if not raw_query:
        return ""
    # parse_qsl percent-decodes and decodes '+' as a space, as the guide requires.
    pairs = urllib.parse.parse_qsl(raw_query, keep_blank_values=True)
    pairs.sort(key=lambda kv: (kv[0], kv[1]))

    def enc(s: str) -> str:
        # RFC 3986: unreserved characters stay; space -> %20, '+' -> %2B.
        return urllib.parse.quote(s, safe="-_.~")

    return "&".join(f"{enc(k)}={enc(v)}" for k, v in pairs)


def build_canonical(timestamp_ms: str, method: str, path: str,
                    raw_query: str, body: bytes, recv_window=None) -> str:
    lines = [timestamp_ms]
    if recv_window is not None:
        lines.append(str(recv_window))
    lines.append(method.upper())
    lines.append(urllib.parse.unquote(path))  # path signs percent-DECODED
    lines.append(normalize_query(raw_query))
    lines.append(hashlib.sha256(body).hexdigest())
    return "\n".join(lines)


def sign_request(seed32: bytes, key_id: str, method: str, path: str,
                 raw_query: str = "", body: bytes = b"", recv_window=None,
                 timestamp_ms: str = None) -> dict:
    """Return the auth headers for one request attempt.

    Generate a fresh timestamp for every attempt (docs: a refused or timed-out
    attempt is re-signed, never re-sent with the same signature).
    """
    if timestamp_ms is None:
        timestamp_ms = str(int(time.time() * 1000))
    canonical = build_canonical(timestamp_ms, method, path, raw_query, body,
                                recv_window)
    signature = ed25519_sign(seed32, canonical.encode("utf-8"))
    headers = {
        "X-API-KEY-ID": key_id,
        "X-API-TIMESTAMP": timestamp_ms,
        "X-API-SIGNATURE": signature.hex(),
    }
    if recv_window is not None:
        headers["X-API-RECV-WINDOW"] = str(recv_window)
    return headers




# ------------------------------------------------------------------ main

def main() -> int:
    import stat

    path = os.path.expanduser("~/.bot-private-key")
    if os.path.exists(path):
        print("REFUSED: ~/.bot-private-key already exists.")
        print("A bot keypair was already generated. Register its public key,")
        print("or delete that file yourself first if you truly want a new one")
        print("(revoke the old key in Polyester before reusing the slot).")
        return 1
    seed = os.urandom(32)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                 | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        os.write(fd, (seed.hex() + "\n").encode("utf-8"))
    finally:
        os.close(fd)
    os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)
    public_hex = ed25519_public_key(seed).hex()
    print("Bot keypair generated.")
    print("Private key saved to ~/.bot-private-key (mode 600, never printed).")
    print()
    print("PUBLIC KEY (register this in Polyester, scope = bot Subaccount):")
    print(public_hex)
    return 0


if __name__ == "__main__":
    sys.exit(main())
