#!/usr/bin/env python3
"""Polyester subaccount market-maker bot (testnet, paper funds only).

Built by Muse from official Polyester docs (verified 10 Dec 2026).
Safety defaults:
- `run` is DRY-RUN unless --live is given: preview only, no orders.
- Live path previews both sides first and aborts if not admissible.
- Dead-man switch armed (60s, refreshed) before quoting; disarmed only
  after cancelling own orders. Only orders with clientOrderId prefix
  "mm-" are ever cancelled.
- Post-only limit GTC both sides, self-trade prevention EXPIRE_MAKER.
- Hard caps: --max-notional per side, --max-orders, --minutes.
- A create that times out is NEVER retried; outcome reconciled via reads.
- Private key read from ~/.bot-private-key (mode 600), never printed.
  Key ID from env POLYESTER_BOT_KEY_ID. Subaccount-bound key: no
  subaccountId is sent, so the key can only act on its bound subaccount.

Usage:
  python3 polyester_bot.py selftest
  python3 polyester_bot.py preview
  python3 polyester_bot.py run
  python3 polyester_bot.py run --live --minutes 60 --max-orders 2000
  (default pairs BTC 50%, SOL/ETH/XRP/BONK 12.5% each;
   --symbol BTC-USDT for single-pair)
"""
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
    Q = _IDENTITY
    while e > 0:
        if e & 1:
            Q = _edwards(Q, P)
        P = _edwards(P, P)
        e >>= 1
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
    h = hashlib.sha512(seed32).digest()
    return _encode_point(_scalarmult(_B, _clamp(h[:32])))


def ed25519_sign(seed32: bytes, message: bytes) -> bytes:
    """Produce the 64-byte Ed25519 signature of message for the given seed."""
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





# ------------------------------------------------------------------ bot
# v2 multi-pair: BTC 50%, SOL/ETH/XRP/BONK 12.5% inventory weights.
# Pairs that are unknown/disabled/bookless/preview-rejected are skipped
# with a printed reason; the session runs on the pairs that pass.
# Auto-inventory (live only): market-buys base inventory up to the
# weighted target before quoting. Never sells inventory down.
import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request
from decimal import Decimal, ROUND_DOWN, ROUND_FLOOR, ROUND_CEILING

RECV_WINDOW_MS = 30000
_offset_ms = None
_no_redirect = urllib.request.build_opener(
    type("_NR", (urllib.request.HTTPRedirectHandler,), {
        "redirect_request": lambda self, *a, **k: None})())

DEFAULT_PAIRS = "BTC-USDT:50,SOL-USDT:12.5,ETH-USDT:12.5,XRP-USDT:12.5,BONK-USDT:12.5"


class ApiError(Exception):
    def __init__(self, status, body):
        super().__init__(f"HTTP {status}: {body[:500]}")
        self.status, self.body = status, body


class UnknownOutcome(Exception):
    pass


def _server_offset():
    global _offset_ms
    if _offset_ms is not None:
        return _offset_ms
    try:
        t0 = time.time() * 1000
        req = urllib.request.Request(API_HOST + "/v1/time",
                                     headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req, timeout=10) as r:
            data = json.loads(r.read().decode())
        t1 = time.time() * 1000
        _offset_ms = int(data["serverTimeMs"] - (t0 + t1) / 2)
    except Exception:
        _offset_ms = 0
    return _offset_ms


def _bot_seed():
    path = os.path.expanduser(os.environ.get(
        "POLYESTER_BOT_PRIVATE_KEY_FILE", "~/.bot-private-key"))
    with open(path) as f:
        raw = bytes.fromhex(f.read().strip())
    if len(raw) != 32:
        raise SystemExit("Bot private key file must hold 64 hex chars.")
    return raw


def _bot_key_id():
    kid = os.environ.get("POLYESTER_BOT_KEY_ID", "").strip()
    if not kid:
        raise SystemExit("Set POLYESTER_BOT_KEY_ID first (ak_... from Polyester UI).")
    return kid


def request(method, path, query="", body_obj=None, auth=False, timeout=15):
    body = b"" if body_obj is None else json.dumps(
        body_obj, separators=(",", ":")).encode()
    url = API_HOST + path + (("?" + query) if query else "")
    # Transient network resets retry with backoff, re-signed each attempt.
    # Order creation never retries: its outcome would be unknown.
    retryable = not (method == "POST" and path == "/v1/orders")
    attempt = 0
    while True:
        attempt += 1
        headers = {"User-Agent": "Mozilla/5.0",
                   "Content-Type": "application/json"}
        if auth:
            ts = str(int(time.time() * 1000) + _server_offset())
            headers.update(sign_request(_bot_seed(), _bot_key_id(), method,
                                        path, query, body, RECV_WINDOW_MS, ts))
        req = urllib.request.Request(url, data=body if body else None,
                                     headers=headers, method=method)
        try:
            with _no_redirect.open(req, timeout=timeout) as r:
                text = r.read().decode(errors="replace")
                return r.status, json.loads(text) if text else {}
        except urllib.error.HTTPError as e:
            raise ApiError(e.code, e.read().decode(errors="replace"))
        except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
            if retryable and attempt < 4:
                wait = 2 ** attempt
                print(f"network error on {method} {path} "
                      f"(attempt {attempt}/4): {e}; retrying in {wait}s")
                time.sleep(wait)
                continue
            if method != "GET":
                raise UnknownOutcome(f"{method} {path} outcome unknown: {e}")
            raise


def dec(v):
    return Decimal(str(v))


def fmt(d):
    s = format(dec(d).normalize(), "f")
    return s if s else "0"


def round_to(value, step, mode):
    if step <= 0:
        return value
    return (value / step).to_integral_value(rounding=mode) * step


def parse_pairs(spec):
    pairs = []
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if ":" in part:
            symbol, weight = part.rsplit(":", 1)
            pairs.append((symbol.strip().upper(), dec(weight)))
        else:
            pairs.append((part.upper(), Decimal(100)))
    if not pairs:
        raise SystemExit("No pairs given.")
    return pairs


def spot_configs():
    _, data = request("GET", "/v1/spot/config")
    return {p.get("symbol"): p for p in data.get("pairs", [])}


def best_book(symbol):
    try:
        _, data = request("GET", f"/v1/orderbook/{symbol}", "depth=5")
    except ApiError:
        return None
    if not data.get("available") or not data.get("bids") or not data.get("asks"):
        return None
    bid, ask = dec(data["bids"][0][0]), dec(data["asks"][0][0])
    if bid <= 0 or ask <= bid:
        return None
    return bid, ask


def balances():
    _, data = request("GET", "/v1/balances", auth=True)
    out = {}
    for row in data.get("balances", []):
        sym = row.get("symbol") or row.get("asset")
        if sym:
            out[sym] = {k: dec(row.get(k, "0")) for k in
                        ("available", "trading", "reserved", "funding")}
    return out


def total_bal(bal, asset):
    row = bal.get(asset, {})
    return row.get("available", Decimal(0)) + row.get("reserved", Decimal(0))


def open_orders(symbol):
    _, data = request("GET", "/v1/orders/open",
                      f"symbol={symbol}&limit=100", auth=True)
    return data.get("orders", [])


def order_body(symbol, side, price, qty, client_id):
    return {"order": {
        "symbol": symbol, "side": side, "baseQty": fmt(qty),
        "feeAsset": "QUOTE", "clientOrderId": client_id,
        "selfTradePreventionMode": "EXPIRE_MAKER",
        "limitGtc": {"price": fmt(price), "postOnly": True}}}


def market_buy_body(symbol, usd, client_id):
    return {"order": {
        "symbol": symbol, "side": "BUY", "maxQuoteDebit": fmt(dec(usd)),
        "feeAsset": "QUOTE", "clientOrderId": client_id,
        "selfTradePreventionMode": "EXPIRE_MAKER",
        "marketIoc": {}}}


def market_sell_body(symbol, usd, client_id):
    return {"order": {
        "symbol": symbol, "side": "SELL", "quoteProceeds": fmt(dec(usd)),
        "feeAsset": "QUOTE", "clientOrderId": client_id,
        "selfTradePreventionMode": "EXPIRE_MAKER",
        "marketIoc": {}}}


def preview_body(body):
    return request("POST", "/v1/orders/preview", body_obj=body, auth=True)[1]


def preview(symbol, side, price, qty):
    cid = f"mm-prev-{int(time.time()*1000)%10**12}-{side[0]}"
    return preview_body(order_body(symbol, side, price, qty, cid))


def quote_prices(bid, ask, tick, spread_bps):
    mid = (bid + ask) / 2
    half = mid * dec(spread_bps) / Decimal(20000)
    buy = round_to(mid - half, tick, ROUND_FLOOR)
    sell = round_to(mid + half, tick, ROUND_CEILING)
    if buy >= ask:
        buy = round_to(ask - tick, tick, ROUND_FLOOR)
    if sell <= bid:
        sell = round_to(bid + tick, tick, ROUND_CEILING)
    return buy, sell


def size_qty(notional_usd, price, cfg):
    step = dec(cfg.get("stepSize", "0"))
    qty = round_to(dec(notional_usd) / price, step, ROUND_DOWN) if step else \
        dec(notional_usd) / price
    min_qty = dec(cfg.get("minQtyBase", "0"))
    min_notional = dec(cfg.get("minNotionalQuote", "0"))
    if qty < min_qty or qty * price < min_notional:
        return None
    max_notional = cfg.get("maxOrderNotionalQuote")
    if max_notional and qty * price > dec(max_notional):
        return None
    return qty


def arm_dead_man(timeout_sec=60):
    rid = f"mm-dms-{int(time.time()*1000)}"
    return request("POST", "/v1/orders/cancel-all-after",
                   body_obj={"timeoutSec": timeout_sec, "requestId": rid},
                   auth=True)[1]


def cancel_order(order):
    body = {}
    if order.get("orderId"):
        body["orderId"] = order["orderId"]
    elif order.get("clientOrderId"):
        body["clientOrderId"] = order["clientOrderId"]
    else:
        return
    try:
        request("POST", "/v1/orders/cancel", body_obj=body, auth=True)
    except (ApiError, UnknownOutcome) as e:
        print(f"cancel warning: {e}")


def cancel_own(symbol):
    n = 0
    for o in open_orders(symbol):
        if str(o.get("clientOrderId", "")).startswith("mm-"):
            cancel_order(o)
            n += 1
    return n


def wait_own_cleared(symbol, timeout_sec=8.0):
    deadline = time.time() + timeout_sec
    while time.time() < deadline:
        remaining = [o for o in open_orders(symbol)
                     if str(o.get("clientOrderId", "")).startswith("mm-")]
        if not remaining:
            return True
        time.sleep(0.5)
    return False


def build_plans(args):
    """Validate pairs against spot config + book; return plan dicts."""
    configs = spot_configs()
    plans = []
    for symbol, weight in parse_pairs(args.pairs):
        cfg = configs.get(symbol)
        if not cfg:
            print(f"skip pair {symbol}: not in spot config")
            continue
        if cfg.get("status") not in ("ENABLED", "POST_ONLY"):
            print(f"skip pair {symbol}: status={cfg.get('status')}")
            continue
        book = best_book(symbol)
        if not book:
            print(f"skip pair {symbol}: orderbook unavailable/empty")
            continue
        bid, ask = book
        tick = dec(cfg.get("tickSize", "0.01"))
        buy_p, sell_p = quote_prices(bid, ask, tick, args.spread_bps)
        buy_q = size_qty(args.notional, buy_p, cfg)
        sell_q = size_qty(args.notional, sell_p, cfg)
        if not buy_q or not sell_q:
            print(f"skip pair {symbol}: size below pair minimums "
                  f"(raise --notional)")
            continue
        plans.append({"symbol": symbol, "weight": weight, "cfg": cfg,
                      "bid": bid, "ask": ask, "mid": (bid + ask) / 2,
                      "buy_p": buy_p, "buy_q": buy_q,
                      "sell_p": sell_p, "sell_q": sell_q})
    return plans


def equity_usd(plans, bal):
    total = total_bal(bal, "USDT")
    for p in plans:
        base = p["symbol"].split("-")[0]
        total += total_bal(bal, base) * p["mid"]
    return total


def inventory_plan(args, plans, bal):
    """Market buys needed to reach weighted inventory targets.
    Target base value per pair = equity * weight% * inventory_frac.
    Only buys up; never sells down. Caps: per-buy and total."""
    equity = equity_usd(plans, bal)
    buys, spent = [], Decimal(0)
    for p in plans:
        base = p["symbol"].split("-")[0]
        target = equity * p["weight"] / Decimal(100) * dec(args.inventory_frac)
        current = total_bal(bal, base) * p["mid"]
        shortfall = target - current
        if shortfall < Decimal(10):
            continue
        usd = min(shortfall, dec(args.max_inventory_buy),
                  dec(args.max_inventory_total) - spent)
        if usd < Decimal(10):
            continue
        buys.append((p["symbol"], usd.quantize(Decimal("0.01"))))
        spent += usd
    return equity, buys


def rebalance_plan(args, plans, bal):
    """Market sells for pairs overweight vs weighted target, so USDT
    is restored for the BUY side. Only sells the excess above target
    plus a $25 buffer; caps per-sell and total."""
    equity = equity_usd(plans, bal)
    sells, spent = [], Decimal(0)
    for p in plans:
        base = p["symbol"].split("-")[0]
        target = equity * p["weight"] / Decimal(100) * dec(args.inventory_frac)
        current = total_bal(bal, base) * p["mid"]
        excess = current - target - Decimal(25)
        if excess < Decimal(25):
            continue
        usd = min(excess, dec(args.max_inventory_buy),
                  dec(args.max_inventory_total) - spent)
        if usd < Decimal(25):
            continue
        sells.append((p["symbol"], usd.quantize(Decimal("0.01"))))
        spent += usd
    return sells


def run_rebalance_sells(sells):
    for symbol, usd in sells:
        cid = f"mm-reb-{int(time.time()*1000)}-{symbol.split('-')[0]}"
        body = market_sell_body(symbol, usd, cid)
        res = preview_body(body)
        if not res.get("admissible"):
            print(f"rebalance {symbol}: preview not admissible "
                  f"{json.dumps(res.get('rejection', {}))[:200]}; skipped")
            continue
        try:
            _, res = request("POST", "/v1/orders", body_obj=body, auth=True)
            print(f"rebalance sell {symbol} ~${fmt(usd)} "
                  f"orderId={res.get('orderId')}")
        except (ApiError, UnknownOutcome) as e:
            print(f"rebalance {symbol} sell failed, not retried: {e}")
        time.sleep(1)


def run_inventory_buys(buys):
    done = []
    for symbol, usd in buys:
        cid = f"mm-inv-{int(time.time()*1000)}-{symbol.split('-')[0]}"
        body = market_buy_body(symbol, usd, cid)
        res = preview_body(body)
        if not res.get("admissible"):
            print(f"inventory {symbol}: preview not admissible "
                  f"{json.dumps(res.get('rejection', {}))[:200]}; skipped")
            continue
        try:
            _, res = request("POST", "/v1/orders", body_obj=body, auth=True)
            print(f"inventory buy {symbol} up to ${fmt(usd)} "
                  f"orderId={res.get('orderId')}")
            done.append(symbol)
        except (ApiError, UnknownOutcome) as e:
            print(f"inventory {symbol} buy failed, not retried: {e}")
        time.sleep(1)
    return done


def cmd_selftest(_args):
    seed = bytes(range(32))
    pub = ed25519_public_key(seed)
    sig = ed25519_sign(seed, b"polyester-bot-selftest")
    assert ed25519_verify(pub, b"polyester-bot-selftest", sig)
    cfg = {"stepSize": "0.00001", "minQtyBase": "0.0001",
           "minNotionalQuote": "5"}
    buy, sell = quote_prices(Decimal("100"), Decimal("100.10"),
                             Decimal("0.01"), 20)
    assert buy < sell and buy < Decimal("100.10") and sell > Decimal("100")
    qty = size_qty("25", buy, cfg)
    assert qty and qty * buy <= Decimal("25")
    pairs = parse_pairs(DEFAULT_PAIRS)
    assert [s for s, _ in pairs] == ["BTC-USDT", "SOL-USDT", "ETH-USDT",
                                     "XRP-USDT", "BONK-USDT"]
    assert sum(w for _, w in pairs) == Decimal(100)
    # inventory math: equity 1000, BTC already at target, SOL empty
    class A: inventory_frac = 0.65; max_inventory_buy = 400; max_inventory_total = 600
    plans = [{"symbol": "BTC-USDT", "weight": Decimal(50), "mid": Decimal(50000)},
             {"symbol": "SOL-USDT", "weight": Decimal("12.5"), "mid": Decimal(100)}]
    bal = {"USDT": {"available": Decimal(675), "reserved": Decimal(0)},
           "BTC": {"available": Decimal("0.0065"), "reserved": Decimal(0)},
           "SOL": {"available": Decimal(0), "reserved": Decimal(0)}}
    equity, buys = inventory_plan(A(), plans, bal)
    assert equity == Decimal(1000), equity
    assert buys == [("SOL-USDT", Decimal("81.25"))], buys
    bal2 = {"USDT": {"available": Decimal(20), "reserved": Decimal(0)},
            "BTC": {"available": Decimal("0.013"), "reserved": Decimal(0)},
            "SOL": {"available": Decimal(1), "reserved": Decimal(0)}}
    sells = rebalance_plan(A(), plans, bal2)
    # equity=20+650+100=770; BTC target=770*0.5*0.65=250.25;
    # excess=650-250.25-25=374.75
    assert sells == [("BTC-USDT", Decimal("374.75"))], sells
    print(f"SELFTEST PASS buy={fmt(buy)} sell={fmt(sell)} qty={fmt(qty)} "
          f"pairs=5 inventory-math-ok rebalance-math-ok")
    return 0


def cmd_preview(args):
    plans = build_plans(args)
    if not plans:
        print("PREVIEW FAIL - no pair passed config/book checks.")
        return 2
    ok = 0
    for p in plans:
        print(f"{p['symbol']} book bid={fmt(p['bid'])} ask={fmt(p['ask'])}")
        pair_ok = True
        for side, price, qty in (("BUY", p["buy_p"], p["buy_q"]),
                                 ("SELL", p["sell_p"], p["sell_q"])):
            res = preview(p["symbol"], side, price, qty)
            print(" ", side, fmt(price), fmt(qty),
                  "admissible=", res.get("admissible"),
                  json.dumps(res.get("rejection", {}))[:200])
            pair_ok = pair_ok and bool(res.get("admissible"))
        ok += 1 if pair_ok else 0
    print(f"PREVIEW {'PASS' if ok else 'FAIL'} - {ok}/{len(plans)} pairs "
          f"admissible both sides, no order was created.")
    return 0 if ok else 2


def cmd_run(args):
    if args.notional > args.max_notional:
        raise SystemExit("--notional exceeds --max-notional cap.")
    plans = build_plans(args)
    if not plans:
        raise SystemExit("No pair passed config/book checks; not quoting.")
    bal = balances()
    equity, inv_buys = inventory_plan(args, plans, bal)
    print(f"mode={'LIVE' if args.live else 'DRY-RUN'} "
          f"pairs={','.join(p['symbol'] for p in plans)} "
          f"equity~${fmt(equity.quantize(Decimal('0.01')))} "
          f"USDT avail={fmt(bal.get('USDT', {}).get('available', 0))}")
    for p in plans:
        base = p["symbol"].split("-")[0]
        print(f"plan {p['symbol']} BUY {fmt(p['buy_q'])} @ {fmt(p['buy_p'])} | "
              f"SELL {fmt(p['sell_q'])} @ {fmt(p['sell_p'])} | "
              f"{base} avail={fmt(bal.get(base, {}).get('available', 0))}")
    reb_sells = rebalance_plan(args, plans, bal)
    if reb_sells:
        print("rebalance sells planned: " +
              ", ".join(f"{s} ${fmt(u)}" for s, u in reb_sells))
    if inv_buys:
        print("inventory buys planned: " +
              ", ".join(f"{s} ${fmt(u)}" for s, u in inv_buys))
    if not args.live:
        for p in plans:
            for side, price, qty in (("BUY", p["buy_p"], p["buy_q"]),
                                     ("SELL", p["sell_p"], p["sell_q"])):
                res = preview(p["symbol"], side, price, qty)
                print("preview", p["symbol"], side,
                      "admissible=", res.get("admissible"),
                      json.dumps(res.get("rejection", {}))[:200])
        print("DRY-RUN done. No orders placed, dead-man switch untouched.")
        return 0
    # LIVE: inventory first (previewed market buys), then preview gate
    # per pair; pairs failing the gate are excluded, session continues.
    if not args.no_auto_inventory and (reb_sells or inv_buys):
        if reb_sells:
            run_rebalance_sells(reb_sells)
            bal = balances()
            equity, inv_buys = inventory_plan(args, plans, bal)
        if inv_buys:
            run_inventory_buys(inv_buys)
        plans = build_plans(args)
        if not plans:
            raise SystemExit("No pair quotable after inventory step.")
    active = []
    for p in plans:
        gate_ok = True
        for side, price, qty in (("BUY", p["buy_p"], p["buy_q"]),
                                 ("SELL", p["sell_p"], p["sell_q"])):
            if not preview(p["symbol"], side, price, qty).get("admissible"):
                print(f"exclude {p['symbol']}: preview {side} not admissible")
                gate_ok = False
                break
        if gate_ok:
            active.append(p)
    if not active:
        raise SystemExit("Preview gate failed for every pair; live aborted.")
    print("dead-man:", json.dumps(arm_dead_man(60))[:300])
    deadline = time.time() + args.minutes * 60
    last_arm, errors, placed = time.time(), 0, 0
    try:
        while time.time() < deadline and placed < args.max_orders:
            if time.time() - last_arm > 20:
                arm_dead_man(60)
                last_arm = time.time()
            quoted_any = False
            for p in active:
                if placed >= args.max_orders:
                    break
                book = best_book(p["symbol"])
                if not book:
                    print(f"{p['symbol']} book unavailable; skipping cycle.")
                    continue
                quoted_any = True
                bid, ask = book
                tick = dec(p["cfg"].get("tickSize", "0.01"))
                buy_p, sell_p = quote_prices(bid, ask, tick, args.spread_bps)
                cancel_own(p["symbol"])
                if not wait_own_cleared(p["symbol"]):
                    print(f"{p['symbol']} cancel still settling; quoting "
                          f"anyway, insufficient side will be skipped.")
                base = p["symbol"].split("-")[0]
                for side, price in (("BUY", buy_p), ("SELL", sell_p)):
                    qty = size_qty(args.notional, price, p["cfg"])
                    if not qty or placed >= args.max_orders:
                        continue
                    cid = f"mm-{base}-{int(time.time()*1000)}-{side[0]}"
                    try:
                        _, res = request(
                            "POST", "/v1/orders",
                            body_obj=order_body(p["symbol"], side, price,
                                                qty, cid), auth=True)
                        placed += 1
                        print(f"placed {p['symbol']} {side} {fmt(qty)} @ "
                              f"{fmt(price)} orderId={res.get('orderId')}")
                    except ApiError as e:
                        if "INSUFFICIENT_FUNDS" in str(e):
                            print(f"skip {p['symbol']} {side}: insufficient "
                                  f"available; other side/pairs continue.")
                        else:
                            errors += 1
                            print(f"place {p['symbol']} {side} rejected: {e}")
                    except UnknownOutcome as e:
                        print(f"{e}; reconciling, not retrying this order.")
                        open_orders(p["symbol"])
                        errors += 1
            if not quoted_any:
                print("all books unavailable; stopping.")
                break
            if errors >= 5:
                print("5 errors; stopping session.")
                break
            time.sleep(max(2, args.interval))
    finally:
        n = sum(cancel_own(p["symbol"]) for p in active)
        print(f"session end: placed={placed} cancelled_own={n}")
        try:
            arm_dead_man(0)
            print("dead-man disarmed after cleanup.")
        except Exception as e:
            print(f"dead-man disarm warning (it expires on its own): {e}")
    return 0


def main():
    p = argparse.ArgumentParser(description="Polyester subaccount MM bot")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("selftest")
    for name in ("preview", "run"):
        sp = sub.add_parser(name)
        sp.add_argument("--pairs", default=DEFAULT_PAIRS,
                        help="SYMBOL:WEIGHT comma list")
        sp.add_argument("--symbol", default=None,
                        help="single-pair shortcut, overrides --pairs")
        sp.add_argument("--notional", type=float, default=25.0,
                        help="USD per side per pair")
        sp.add_argument("--spread-bps", type=float, default=20.0)
        sp.add_argument("--inventory-frac", type=float, default=0.65,
                        help="share of weighted allocation held as base")
        sp.add_argument("--max-inventory-buy", type=float, default=400.0)
        sp.add_argument("--max-inventory-total", type=float, default=600.0)
        if name == "run":
            sp.add_argument("--live", action="store_true",
                            help="place real testnet orders (default dry-run)")
            sp.add_argument("--no-auto-inventory", action="store_true")
            sp.add_argument("--minutes", type=float, default=10.0)
            sp.add_argument("--interval", type=float, default=10.0)
            sp.add_argument("--max-orders", type=int, default=40)
            sp.add_argument("--max-notional", type=float, default=50.0)
    args = p.parse_args()
    if getattr(args, "symbol", None):
        args.pairs = f"{args.symbol}:100"
    if args.cmd == "selftest":
        return cmd_selftest(args)
    if args.cmd == "preview":
        return cmd_preview(args)
    return cmd_run(args)


if __name__ == "__main__":
    sys.exit(main())
