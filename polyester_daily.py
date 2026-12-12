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



# =====================================================================
# polyester_daily.py — commands (signing core above is polyester_sign.py,
# verified against the RFC 8032 test vector; run `selftest` to re-check).
#
# Endpoint provenance (official Polyester docs, read 9 Dec 2026):
#   GET  /v1/balances                 Balances and holds guide (live-proven)
#   GET  /v1/trading/daily-claim      Testnet funds guide (claim status)
#   POST /v1/trading/daily-claim/claim  Testnet funds guide (claim; retries
#                                     return the same claim)
#   GET  /v1/orders/open              Recover-after-reconnect guide
#   POST /v1/orders/preview           Order types and lifecycle guide
#   POST /v1/orders                   Quickstart + API reference (marketIoc)
#
# Safety rules baked in:
#   * buy/sell/sellqty WITHOUT --confirm only print the order and stop.
#   * Every order carries a unique clientOrderId.
#   * A create that times out is NEVER retried automatically: its outcome
#     is unknown; check `orders` and `balances` first (quickstart rule).
#   * The private key is never printed.
# =====================================================================

import argparse
import json
import re
import sys
import time
import urllib.error
import urllib.request
from decimal import Decimal, InvalidOperation

RECV_WINDOW_MS = 30000
USER_AGENT = ("Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 "
              "(KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36")
_SYMBOL_RE = re.compile(r"^[A-Z0-9]{2,10}-[A-Z0-9]{2,10}$")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        raise RuntimeError("redirect refused on an authenticated request")


_opener = urllib.request.build_opener(_NoRedirect())
_offset_ms = 0


try:
    MAX_CLOCK_OFFSET_MS = int(os.environ.get(
        "POLYESTER_MAX_CLOCK_OFFSET_MS", "300000"))
except ValueError:
    MAX_CLOCK_OFFSET_MS = 300000


def _bounded_offset(server_ms, local_ms) -> int:
    offset = int(server_ms) - int(local_ms)
    if abs(offset) > MAX_CLOCK_OFFSET_MS:
        raise ValueError(f"server clock offset {offset}ms exceeds bound "
                         f"{MAX_CLOCK_OFFSET_MS}ms")
    return offset


def _fetch_server_offset() -> int:
    sent = int(time.time() * 1000)
    req = urllib.request.Request(API_HOST + "/v1/time",
                                 headers={"User-Agent": USER_AGENT})
    # No redirects: a time answer must come from the API host itself.
    with _opener.open(req, timeout=15) as resp:
        data = json.loads(resp.read(65536).decode("utf-8"))
    received = int(time.time() * 1000)
    if not isinstance(data, dict) or not isinstance(
            data.get("serverTimeMs"), (int, float)):
        raise ValueError("malformed /v1/time response")
    return _bounded_offset(data["serverTimeMs"], (sent + received) // 2)


def _ensure_offset() -> None:
    global _offset_ms
    try:
        _offset_ms = _fetch_server_offset()
    except Exception as exc:  # fall back to the local clock, never crash
        print(f"WARNING: /v1/time unreachable ({exc}); "
              "signing with the local clock.", file=sys.stderr)
        _offset_ms = 0


def signed_request(method: str, path: str, raw_query: str = "",
                   body: bytes = b""):
    """One signed request; on TIMESTAMP_SKEW, re-sign once with server time.

    Order creation is the exception: POST /v1/orders is NEVER resent, even
    on TIMESTAMP_SKEW, because idempotency by clientOrderId is not
    documented. Its outcome is reported as unknown instead."""
    global _offset_ms
    key_id, seed = load_credentials()
    for attempt in range(2):
        timestamp = str(int(time.time() * 1000) + _offset_ms)
        headers = sign_request(seed, key_id, method, path, raw_query, body,
                               recv_window=RECV_WINDOW_MS,
                               timestamp_ms=timestamp)
        headers["Content-Type"] = "application/json"
        headers["User-Agent"] = USER_AGENT
        url = API_HOST + path + (("?" + raw_query) if raw_query else "")
        req = urllib.request.Request(url, data=body if body else None,
                                     headers=headers, method=method)
        try:
            with _opener.open(req, timeout=20) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            raw = e.read().decode("utf-8", "replace")
            try:
                problem = json.loads(raw)
            except json.JSONDecodeError:
                problem = {"raw": raw}
            if problem.get("code") == "TIMESTAMP_SKEW" and attempt == 0:
                window = problem.get("timestampWindow") or {}
                if "serverTimeMs" in window:
                    try:
                        _offset_ms = _bounded_offset(
                            window["serverTimeMs"], int(time.time() * 1000))
                    except ValueError:
                        return e.code, problem
                    if method == "POST" and path == "/v1/orders":
                        return e.code, {
                            "code": "TIMESTAMP_SKEW_ORDER_NOT_RESENT",
                            "detail": "Order create was NOT resent after "
                                      "TIMESTAMP_SKEW; outcome unknown. "
                                      "Check `orders` and `balances` "
                                      "before placing it again.",
                            "server": problem}
                    continue  # re-sign once with the corrected clock
            return e.code, problem
    raise RuntimeError("unreachable")


# ------------------------------------------------------------------ commands

def cmd_selftest(_args) -> int:
    seed = bytes.fromhex(
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    expected_public = (
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    expected_sig = (
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
    public = ed25519_public_key(seed)
    assert public.hex() == expected_public, "RFC 8032 public key mismatch"
    assert ed25519_sign(seed, b"").hex() == expected_sig, \
        "RFC 8032 signature mismatch"
    print("RFC 8032 test vector 1: MATCH (public key + signature)")
    print("SELFTEST PASS")
    return 0


def _is_nonzero(value) -> bool:
    try:
        return float(value) != 0.0
    except (TypeError, ValueError):
        return bool(value)


def cmd_balances(_args) -> int:
    _ensure_offset()
    status, data = signed_request("GET", "/v1/balances")
    print("HTTP", status)
    if status != 200:
        print(json.dumps(data, indent=2))
        return 1
    rows = data
    for key in ("balances", "assets", "rows"):
        if isinstance(data, dict) and isinstance(data.get(key), list):
            rows = data[key]
            break
    if isinstance(rows, list):
        print(f"{'ASSET':<10} {'TRADING':>18} {'AVAILABLE':>18} "
              f"{'RESERVED':>18} {'FUNDING':>18}")
        shown = 0
        for row in rows:
            if not isinstance(row, dict):
                continue
            if any(_is_nonzero(row.get(f)) for f in
                   ("trading", "available", "reserved", "funding")):
                print(f"{str(row.get('symbol', '?')):<10} "
                      f"{str(row.get('trading', '')):>18} "
                      f"{str(row.get('available', '')):>18} "
                      f"{str(row.get('reserved', '')):>18} "
                      f"{str(row.get('funding', '')):>18}")
                shown += 1
        print(f"({shown} non-zero assets)")
    return 0


def _print_claim(data, label: str) -> None:
    print(f"{label}: state={data.get('state')} claimId={data.get('claimId')}")
    rewards = data.get("rewards") or []
    for r in rewards:
        print(f"  reward: {r.get('amount')} {r.get('assetCode', r.get('assetId'))}")
    if data.get("resetAt"):
        print(f"  resetAt: {data['resetAt']}")
    transfers = data.get("transfers")
    if transfers:
        print(f"  transfers: {transfers}")


def cmd_claim_status(_args) -> int:
    _ensure_offset()
    status, data = signed_request("GET", "/v1/trading/daily-claim")
    print("HTTP", status)
    if status != 200:
        print(json.dumps(data, indent=2))
        return 1
    _print_claim(data, "Daily claim")
    return 0


def cmd_claim(_args) -> int:
    _ensure_offset()
    body = json.dumps({}).encode("utf-8")
    status, data = signed_request("POST", "/v1/trading/daily-claim/claim",
                                  body=body)
    print("HTTP", status)
    if status != 200:
        print(json.dumps(data, indent=2))
        return 1
    _print_claim(data, "Claim result")
    time.sleep(2)
    status2, data2 = signed_request("GET", "/v1/trading/daily-claim")
    if status2 == 200:
        _print_claim(data2, "Status after claim")
    return 0


def cmd_orders(_args) -> int:
    _ensure_offset()
    status, data = signed_request("GET", "/v1/orders/open")
    print("HTTP", status)
    if status != 200:
        print(json.dumps(data, indent=2))
        return 1
    rows = data.get("orders") if isinstance(data, dict) else None
    if not rows:
        print("No open orders.")
        return 0
    for row in rows:
        print(json.dumps(row))
    return 0


def _check_amount(text: str, label: str) -> str:
    try:
        value = Decimal(text)
    except InvalidOperation:
        sys.exit(f"Invalid {label}: {text!r} (must be a decimal number).")
    if value <= 0:
        sys.exit(f"Invalid {label}: {text!r} (must be > 0).")
    return format(value, "f")


def _check_symbol(text: str) -> str:
    symbol = text.strip().upper()
    if not _SYMBOL_RE.match(symbol):
        sys.exit(f"Invalid symbol: {text!r} (expected like BTC-USDT).")
    return symbol


def _new_client_order_id() -> str:
    stamp = time.strftime("%Y%m%d%H%M%S", time.gmtime())
    return f"muse-{stamp}-{os.urandom(2).hex()}"


def _order_body(symbol: str, side: str, sizing: dict,
                client_order_id: str) -> bytes:
    order = {
        "symbol": symbol,
        "side": side,
        "marketIoc": {},
        "feeAsset": "QUOTE",
        "clientOrderId": client_order_id,
    }
    order.update(sizing)
    return json.dumps({"order": order},
                      separators=(",", ":")).encode("utf-8")


def _sizing_for(args, mode: str):
    if mode == "buy":
        return {"maxQuoteDebit": _check_amount(args.usd, "--usd")}, \
            f"BUY up to ${args.usd}"
    if mode == "sell":
        return {"quoteProceeds": _check_amount(args.usd, "--usd")}, \
            f"SELL for ~${args.usd}"
    return {"baseQty": _check_amount(args.qty, "--qty")}, \
        f"SELL {args.qty} base units"


def cmd_preview(args, mode: str) -> int:
    symbol = _check_symbol(args.symbol)
    sizing, label = _sizing_for(args, mode)
    body = _order_body(symbol, "BUY" if mode == "buy" else "SELL",
                       sizing, _new_client_order_id())
    _ensure_offset()
    status, data = signed_request("POST", "/v1/orders/preview", body=body)
    print(f"PREVIEW {label} {symbol} (nothing was placed)")
    print("HTTP", status)
    print(json.dumps(data, indent=2))
    return 0 if status == 200 else 1


def cmd_order(args, mode: str) -> int:
    symbol = _check_symbol(args.symbol)
    sizing, label = _sizing_for(args, mode)
    client_order_id = args.client_order_id or _new_client_order_id()
    body = _order_body(symbol, "BUY" if mode == "buy" else "SELL",
                       sizing, client_order_id)
    if not args.confirm:
        print("PREVIEW — nothing sent. This would place a MARKET order:")
        print(f"  {label} {symbol}")
        print(f"  clientOrderId: {client_order_id}")
        print(body.decode("utf-8"))
        print()
        print("To SEND it, run the same command with --confirm added.")
        return 0
    _ensure_offset()
    try:
        status, data = signed_request("POST", "/v1/orders", body=body)
    except (urllib.error.URLError, TimeoutError) as exc:
        print(f"NETWORK/TIMEOUT: {exc}")
        print("Outcome UNKNOWN — do NOT resend. Check first:")
        print("  python3 polyester_daily.py orders")
        print("  python3 polyester_daily.py balances")
        return 1
    print("HTTP", status)
    print(json.dumps(data, indent=2))
    if 200 <= status < 300:
        print("ORDER ACCEPTED (verify the fill via balances).")
        return 0
    print("ORDER NOT PLACED.")
    return 1


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Polyester testnet daily API tool (single file).")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("selftest", help="offline RFC 8032 signing check")
    sub.add_parser("balances", help="read trading/funding balances")
    sub.add_parser("claim-status", help="read today's daily-claim status")
    sub.add_parser("claim", help="claim today's daily reward")
    sub.add_parser("orders", help="list open orders")

    for name, help_text in (
            ("buy", "market buy by USD budget (maxQuoteDebit)"),
            ("sell", "market sell by USD target (quoteProceeds)"),
            ("sellqty", "market sell by base quantity (baseQty)")):
        p = sub.add_parser(name, help=help_text)
        p.add_argument("symbol", help="e.g. BTC-USDT")
        if name == "sellqty":
            p.add_argument("--qty", required=True)
        else:
            p.add_argument("--usd", required=True)
        p.add_argument("--confirm", action="store_true",
                       help="actually SEND (without it: preview only)")
        p.add_argument("--client-order-id", default=None)
        pp = sub.add_parser("preview-" + name,
                            help="server-side preview of " + name)
        pp.add_argument("symbol", help="e.g. BTC-USDT")
        if name == "sellqty":
            pp.add_argument("--qty", required=True)
        else:
            pp.add_argument("--usd", required=True)

    args = parser.parse_args()
    dispatch = {
        "selftest": cmd_selftest,
        "balances": cmd_balances,
        "claim-status": cmd_claim_status,
        "claim": cmd_claim,
        "orders": cmd_orders,
        "buy": lambda _a: cmd_order(args, "buy"),
        "sell": lambda _a: cmd_order(args, "sell"),
        "sellqty": lambda _a: cmd_order(args, "sellqty"),
        "preview-buy": lambda _a: cmd_preview(args, "buy"),
        "preview-sell": lambda _a: cmd_preview(args, "sell"),
        "preview-sellqty": lambda _a: cmd_preview(args, "sellqty"),
    }
    return dispatch[args.command](args)


if __name__ == "__main__":
    sys.exit(main())
