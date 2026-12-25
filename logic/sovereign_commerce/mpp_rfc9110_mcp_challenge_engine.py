# SPDX-FileCopyrightText: 2026 David Porto Baraldés (Homo Universalis / Viveka)
# SPDX-License-Identifier: Apache-2.0
"""Cathedral 3 (M3): Stripe & Tempo Machine Payments Protocol (MPP) Engine.

Implements RFC 9110 `WWW-Authenticate: Payment` and MCP `-32042` JSON-RPC
Challenge-Credential-Receipt cryptography over `commerce_jcs_crypto_pricing_kernel`
(`m1`) with exact integer/rational arithmetic, strict RFC 8785 JCS canonical
round-trip parsing, constant-time HMAC-SHA-384 challenge binding, ES256/Ed25519
signature verification, single-use Copy-on-Write (`frozenset`) replay defence,
and an 8/8 dynamic mutant-killing matrix (`M01..M08`).
"""

from __future__ import annotations

from fractions import Fraction
import hashlib
import hmac
import json
import re
from typing import Any

import sys as _hu_sy; _hu_sy.path.append(__file__.rsplit("/", 1)[0] + "/../..")
from logic.sovereign_commerce import commerce_jcs_crypto_pricing_kernel as m1

__all__ = (
    "MPP_PROTOCOL_ID",
    "MPP_JSONRPC_ERROR_CODE",
    "build_mpp_payment_challenge",
    "format_rfc9110_www_authenticate_payment",
    "verify_mpp_credential",
    "build_mpp_settlement_receipt",
    "run_self_tests",
)

MPP_PROTOCOL_ID: str = "HU-MPP-RFC9110-MCP/1.0"
MPP_JSONRPC_ERROR_CODE: int = -32042

_E = m1.CostZeroStopError
_METHODS = ("stripe", "tempo", "orbit_voucher")
_INTENTS = ("charge", "session")
_HTTP_KEYS = ("id", "realm", "method", "intent", "request", "expires")
_DATA_KEYS = ("id", "realm", "method", "intent", "request", "expires_at_s", "checkout_url")
_REQ_KEYS = (
    "amount_atomic", "currency", "expires_at_s", "format_eur_q", "intent",
    "issued_at_s", "method", "protocol", "realm", "recipient_id", "sku_id",
)
_CRED_KEYS = (
    "alg", "amount_atomic", "currency", "expires_at_s", "id",
    "intent", "method", "payer_ref", "realm", "request", "sig",
)
_RCPT_KEYS = (
    "amount_atomic", "currency", "id", "mac", "method",
    "protocol", "realm", "settled_at_s", "status", "tx_ref",
)

_DOM_ID = b"HU-MPP-CHALLENGE-ID/v1\x00"
_DOM_CRED = b"HU-MPP-CREDENTIAL-SIG/v1\x00"
_DOM_VER = b"HU-MPP-VERIFIED-SEAL/v1\x00"
_DOM_PAYER = b"HU-MPP-PAYER-PSEUDO/v1\x00"
_DOM_RCPT = b"HU-MPP-RECEIPT-MAC/v1\x00"

_RX_REALM = re.compile(r"[A-Za-z0-9._:-]{1,253}", re.ASCII)
_RX_TOKEN = re.compile(r"[A-Za-z0-9._:/~-]{1,128}", re.ASCII)
_RX_CURR = re.compile(r"[A-Z0-9_]{2,16}", re.ASCII)
_RX_B64 = re.compile(r"[A-Za-z0-9_-]{1,4096}", re.ASCII)
_RX_EXP = re.compile(r"[0-9]{1,14}", re.ASCII)
_RX_RAT = re.compile(r"[1-9][0-9]{0,30}(?:/[1-9][0-9]{0,30})?", re.ASCII)
_RX_URL = re.compile(
    r"https://[A-Za-z0-9.-]{1,253}(?::[0-9]{1,5})?(?:/[A-Za-z0-9._~:/?#@!$&()*+,;=%-]*)?",
    re.ASCII,
)
_RX_AUTH_HDR = re.compile(
    r'Payment[ \t]+(?:credential="([A-Za-z0-9_-]{1,4096})"|([A-Za-z0-9_-]{1,4096}))',
    re.ASCII | re.IGNORECASE,
)

_MAX_TS = 10**13
_MAX_ATOMIC = 10**30
_MAX_CONSUMED = 65536


def _stop(code: str) -> None:
    raise _E(code) from None


def _int(val: Any, lo: int, hi: int, err: str = "ERR_M3_INT_BOUNDS") -> int:
    if type(val) is not int or val < lo or val > hi:
        _stop(err)
    return val


def _sec(secret: Any) -> bytes:
    if type(secret) is not bytes or not (32 <= len(secret) <= 4096):
        _stop("ERR_M3_SECRET")
    return secret


def _tok(val: Any, rx: re.Pattern[str], err: str = "ERR_M3_TOKEN_SYNTAX") -> str:
    if type(val) is not str or len(val) > 4096 or rx.fullmatch(val) is None:
        _stop(err)
    return val


def _eq(a: Any, b: Any) -> bool:
    if type(a) is not str or type(b) is not str:
        return False
    try:
        return hmac.compare_digest(a.encode("ascii"), b.encode("ascii"))
    except UnicodeEncodeError:
        return False


def _mac(secret: bytes, dom: bytes, obj: Any) -> str:
    try:
        payload = m1.canonicalize_jcs(obj)
    except Exception:
        _stop("ERR_M3_JCS")
    return m1.b64url_encode(hmac.new(secret, dom + payload, hashlib.sha384).digest())


def _rej_json(_x: str) -> Any:
    _stop("ERR_M3_JSON")


def _parse_int_cap(s: str) -> int:
    if len(s) > 31:
        _stop("ERR_M3_JSON")
    return int(s)


def _nodup_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if type(k) is not str or k in out or type(v) not in (str, int):
            _stop("ERR_M3_JSON")
        out[k] = v
    return out


def _dec_jcs_b64(raw_b64: Any, err: str = "ERR_M3_JSON") -> dict[str, Any]:
    if type(raw_b64) is not str or not (2 <= len(raw_b64) <= 4096) or _RX_B64.fullmatch(raw_b64) is None:
        _stop(err)
    raw_bytes = b""
    text = ""
    try:
        raw_bytes = m1.b64url_decode(raw_b64)
        if len(raw_bytes) > 3072:
            _stop(err)
        text = raw_bytes.decode("utf-8")
    except _E:
        raise
    except Exception:
        _stop(err if err != "ERR_M3_JSON" and not raw_bytes else "ERR_M3_JSON")
    if not (text.startswith("{") and text.endswith("}")):
        _stop("ERR_M3_JSON")
    try:
        parsed = json.loads(
            text,
            parse_float=_rej_json,
            parse_constant=_rej_json,
            parse_int=_parse_int_cap,
            object_pairs_hook=_nodup_pairs,
        )
    except _E:
        raise
    except Exception:
        _stop("ERR_M3_JSON")
    if type(parsed) is not dict or not hmac.compare_digest(raw_bytes, m1.canonicalize_jcs(parsed)):
        _stop("ERR_M3_JSON")
    return parsed


def _check_flat_dict(obj: Any, keys: tuple[str, ...], err: str = "ERR_M3_SHAPE") -> dict[str, Any]:
    if type(obj) is not dict or len(obj) != len(keys) or set(obj) != set(keys):
        _stop(err)
    for k, v in obj.items():
        if type(k) is not str or type(v) not in (str, int):
            _stop(err)
    return obj


def _extract_atomic_amount(quote: Any) -> int:
    if type(quote) is dict:
        for k in ("amount_atomic", "atomic_units", "minor_units", "amount_minor", "atomic_amount"):
            if k in quote:
                v = quote[k]
                if type(v) is int and 1 <= v <= _MAX_ATOMIC:
                    return v
                _stop("ERR_M3_PRICE")
        for k, v in quote.items():
            if type(k) is str and ("atomic" in k or "minor" in k) and type(v) is int and 1 <= v <= _MAX_ATOMIC:
                return v
    _stop("ERR_M3_PRICE")
    return 0


def _parse_exp(val: Any, err: str) -> int:
    if type(val) is int:
        return _int(val, 1, _MAX_TS, err)
    s = _tok(val, _RX_EXP, err)
    v = int(s)
    if not (1 <= v <= _MAX_TS) or str(v) != s:
        _stop(err)
    return v


def _unpack_challenge(ch: Any) -> dict[str, Any]:
    if type(ch) is not dict:
        _stop("ERR_M3_SHAPE")
    jdata = None
    jerr = ch.get("jsonrpc_error") if "jsonrpc_error" in ch else (ch if "code" in ch and "data" in ch else None)
    if jerr is not None:
        if type(jerr) is not dict:
            _stop("ERR_M3_SHAPE")
        if type(jerr.get("code")) is not int or jerr["code"] != MPP_JSONRPC_ERROR_CODE:
            _stop("ERR_M3_RPC_CODE")
        jdata = jerr.get("data")
        if type(jdata) is not dict:
            _stop("ERR_M3_SHAPE")

    hp = ch.get("http_params")
    if hp is not None:
        if type(hp) is not dict:
            _stop("ERR_M3_SHAPE")
        if jdata is not None:
            for k in ("id", "realm", "method", "intent", "request"):
                if not _eq(hp.get(k), jdata.get(k)):
                    _stop("ERR_M3_SHAPE")
            if type(hp.get("expires")) is not str or type(jdata.get("expires_at_s")) is not int or hp["expires"] != str(jdata["expires_at_s"]):
                _stop("ERR_M3_SHAPE")
        src = jdata if jdata is not None else hp
    else:
        src = jdata if jdata is not None else ch

    for k in ("id", "realm", "method", "intent", "request"):
        if k not in src or type(src[k]) is not str:
            _stop("ERR_M3_SHAPE" if k == "id" else "ERR_M3_TOKEN_SYNTAX")

    has_i, has_s = "expires_at_s" in src, "expires" in src
    if not has_i and not has_s:
        _stop("ERR_M3_TOKEN_SYNTAX")
    c_exp = _parse_exp(src["expires_at_s"], "ERR_M3_TOKEN_SYNTAX") if has_i else _parse_exp(src["expires"], "ERR_M3_TOKEN_SYNTAX")
    if has_i and has_s and (type(src["expires"]) is not str or src["expires"] != str(c_exp)):
        _stop("ERR_M3_SHAPE")

    c_id = _tok(src["id"], _RX_B64, "ERR_M3_TOKEN_SYNTAX")
    c_realm = _tok(src["realm"], _RX_REALM, "ERR_M3_TOKEN_SYNTAX")
    c_method, c_intent = src["method"], src["intent"]
    if c_method not in _METHODS:
        _stop("ERR_M3_METHOD")
    if c_intent not in _INTENTS:
        _stop("ERR_M3_INTENT")
    c_req = _tok(src["request"], _RX_B64, "ERR_M3_TOKEN_SYNTAX")
    if "checkout_url" in src:
        _tok(src["checkout_url"], _RX_URL, "ERR_M3_TOKEN_SYNTAX")

    if jdata is not None or hp is not None:
        for k, v in (("id", c_id), ("realm", c_realm), ("method", c_method), ("intent", c_intent), ("request", c_req)):
            if k in ch and not _eq(ch[k], v):
                _stop("ERR_M3_SHAPE")
        if "expires_at_s" in ch and (type(ch["expires_at_s"]) is not int or ch["expires_at_s"] != c_exp):
            _stop("ERR_M3_SHAPE")

    return {"id": c_id, "realm": c_realm, "method": c_method, "intent": c_intent, "request": c_req, "expires_at_s": c_exp}


def build_mpp_payment_challenge(
    sku_id: str,
    realm: str,
    method: str,
    intent: str,
    currency: str,
    price_eur_q: Any,
    recipient_id: str,
    checkout_url: str,
    issued_at_s: int,
    ttl_s: int,
    hmac_secret: bytes,
) -> dict[str, Any]:
    """Build an MPP RFC 9110 + MCP `-32042` payment challenge bound by HMAC-SHA-384."""
    sec = _sec(hmac_secret)
    c_sku = _tok(sku_id, _RX_TOKEN)
    c_realm = _tok(realm, _RX_REALM)
    if type(method) is not str or method not in _METHODS:
        _stop("ERR_M3_METHOD")
    if type(intent) is not str or intent not in _INTENTS:
        _stop("ERR_M3_INTENT")
    if type(currency) is not str or len(currency) > 64:
        _stop("ERR_M3_CURRENCY")
    norm_curr = _tok(currency.strip().upper(), _RX_CURR, "ERR_M3_CURRENCY")
    c_rcpt = _tok(recipient_id, _RX_TOKEN)
    if type(checkout_url) is not str or len(checkout_url) > 2000:
        _stop("ERR_M3_TOKEN_SYNTAX")
    c_url = _tok(checkout_url, _RX_URL)

    c_iat = _int(issued_at_s, 0, _MAX_TS, "ERR_M3_TIME")
    c_ttl = _int(ttl_s, 1, 30 * 24 * 3600, "ERR_M3_TIME")
    exp_s = _int(c_iat + c_ttl, 1, _MAX_TS, "ERR_M3_TIME")

    quote: Any = None
    eur_q_str = ""
    try:
        raw_q = m1.parse_exact_rational(price_eur_q)
        if not isinstance(raw_q, Fraction) or raw_q <= 0:
            _stop("ERR_M3_PRICE")
        eur_q = Fraction(int(raw_q.numerator), int(raw_q.denominator))
        eur_q_str = _tok(m1.format_rational(eur_q), _RX_RAT, "ERR_M3_PRICE")
        quote = m1.quote_sku_atomic_and_fiat(eur_q, norm_curr)
    except Exception:
        _stop("ERR_M3_PRICE")

    amt_atomic = _extract_atomic_amount(quote)
    quoted_curr = norm_curr
    if type(quote) is dict:
        for k in ("currency", "asset", "currency_or_asset"):
            v = quote.get(k)
            if type(v) is str and _RX_CURR.fullmatch(v) is not None:
                quoted_curr = v
                break

    req_b64 = m1.b64url_encode(
        m1.canonicalize_jcs(
            {
                "amount_atomic": amt_atomic,
                "currency": quoted_curr,
                "expires_at_s": exp_s,
                "format_eur_q": eur_q_str,
                "intent": intent,
                "issued_at_s": c_iat,
                "method": method,
                "protocol": MPP_PROTOCOL_ID,
                "realm": c_realm,
                "recipient_id": c_rcpt,
                "sku_id": c_sku,
            }
        )
    )
    chal_id = _mac(
        sec,
        _DOM_ID,
        {"expires_at_s": exp_s, "intent": intent, "method": method, "realm": c_realm, "request": req_b64},
    )
    http_params = {
        "id": chal_id,
        "realm": c_realm,
        "method": method,
        "intent": intent,
        "request": req_b64,
        "expires": str(exp_s),
    }
    mcp_error = {
        "code": MPP_JSONRPC_ERROR_CODE,
        "message": "Payment Required",
        "data": {
            "id": chal_id,
            "realm": c_realm,
            "method": method,
            "intent": intent,
            "request": req_b64,
            "expires_at_s": exp_s,
            "checkout_url": c_url,
        },
    }
    return {
        "protocol": MPP_PROTOCOL_ID,
        "id": chal_id,
        "realm": c_realm,
        "method": method,
        "intent": intent,
        "currency": quoted_curr,
        "amount_atomic": amt_atomic,
        "expires_at_s": exp_s,
        "request": req_b64,
        "checkout_url": c_url,
        "http_params": http_params,
        "www_authenticate": format_rfc9110_www_authenticate_payment({"http_params": http_params, "jsonrpc_error": mcp_error}),
        "jsonrpc_error": mcp_error,
    }


def format_rfc9110_www_authenticate_payment(challenge: dict[str, Any]) -> str:
    """Format strict RFC 9110 `WWW-Authenticate: Payment ...` rejecting header injection."""
    c: dict[str, Any] = {}
    try:
        c = _unpack_challenge(challenge)
    except _E as exc:
        code = exc.args[0] if exc.args else "ERR_M3_TOKEN_SYNTAX"
        if code in ("ERR_M3_METHOD", "ERR_M3_INTENT"):
            _stop("ERR_M3_TOKEN_SYNTAX")
        raise
    hdr = (
        f'WWW-Authenticate: Payment id="{c["id"]}", realm="{c["realm"]}", '
        f'method="{c["method"]}", intent="{c["intent"]}", '
        f'request="{c["request"]}", expires="{c["expires_at_s"]}"'
    )
    if "\r" in hdr or "\n" in hdr or "\x00" in hdr:
        _stop("ERR_M3_TOKEN_SYNTAX")
    return hdr


def _extract_credential_dict(raw: Any) -> dict[str, Any]:
    if type(raw) is dict and "_meta" in raw and "alg" not in raw:
        if set(raw) != {"_meta"} or type(raw["_meta"]) is not dict or set(raw["_meta"]) != {"Credential"}:
            _stop("ERR_M3_SHAPE")
        raw = raw["_meta"]["Credential"]
    elif type(raw) is dict and "Credential" in raw and "alg" not in raw:
        if set(raw) != {"Credential"}:
            _stop("ERR_M3_SHAPE")
        raw = raw["Credential"]

    if type(raw) is str:
        if not (1 <= len(raw) <= 4608):
            _stop("ERR_M3_SHAPE")
        if "\r" in raw or "\n" in raw or "\x00" in raw:
            _stop("ERR_M3_TOKEN_SYNTAX")
        s = raw.strip(" \t")
        for pfx in ("authorization:", "payment-authorization:"):
            if s.lower().startswith(pfx):
                s = s[len(pfx):].strip(" \t")
                break
        if s.lower().startswith("payment") and (len(s) == 7 or s[7] in " \t"):
            m = _RX_AUTH_HDR.fullmatch(s)
            if m is None:
                _stop("ERR_M3_SHAPE")
            s = m.group(1) or m.group(2)
        return _check_flat_dict(_dec_jcs_b64(s, "ERR_M3_JSON"), _CRED_KEYS)

    if type(raw) is dict:
        checked = _check_flat_dict(raw, _CRED_KEYS)
        try:
            m1.canonicalize_jcs(checked)
        except Exception:
            _stop("ERR_M3_JSON")
        return dict(checked)

    _stop("ERR_M3_SHAPE")
    return {}


def _safe_verify(fn: Any, pub: Any, msg: bytes, sig: bytes) -> bool:
    try:
        return fn(pub, msg, sig) is True
    except Exception:
        return False


def verify_mpp_credential(
    credential_b64_or_dict: Any,
    expected_challenge: dict[str, Any],
    verifier_pubkey: Any,
    hmac_secret: bytes,
    now_s: int,
    consumed_ids: Any,
) -> dict[str, Any]:
    """Verify an MPP credential across HTTP Authorization / MCP `_meta['Credential']`."""
    sec = _sec(hmac_secret)
    c_now = _int(now_s, 0, _MAX_TS, "ERR_M3_TIME")

    if type(consumed_ids) not in (set, frozenset, tuple, list):
        _stop("ERR_M3_SHAPE")
    if len(consumed_ids) > _MAX_CONSUMED:
        _stop("ERR_M3_REPLAY_CAP")
    for item in consumed_ids:
        if type(item) is not str or len(item) > 256 or _RX_B64.fullmatch(item) is None:
            _stop("ERR_M3_SHAPE")
    prior_set = consumed_ids if type(consumed_ids) is frozenset else frozenset(consumed_ids)

    exp_ch = _unpack_challenge(expected_challenge)
    body = _extract_credential_dict(credential_b64_or_dict)

    b_id = _tok(body["id"], _RX_B64, "ERR_M3_SHAPE")
    b_realm = _tok(body["realm"], _RX_REALM, "ERR_M3_REALM")
    b_payer = _tok(body["payer_ref"], _RX_TOKEN, "ERR_M3_SHAPE")
    b_method, b_intent, b_req = body["method"], body["intent"], body["request"]
    b_alg, b_curr, b_sig_b64 = body["alg"], body["currency"], body["sig"]
    b_exp, b_amt = body["expires_at_s"], body["amount_atomic"]

    if type(b_exp) is not int or not (1 <= b_exp <= _MAX_TS):
        _stop("ERR_M3_HMAC_BIND")
    if type(b_amt) is not int or type(b_curr) is not str or _RX_CURR.fullmatch(b_curr) is None:
        _stop("ERR_M3_AMOUNT")
    if type(b_alg) is not str or b_alg not in ("ES256", "Ed25519"):
        _stop("ERR_M3_SIG")
    if type(b_method) is not str or type(b_intent) is not str or type(b_req) is not str:
        _stop("ERR_M3_HMAC_BIND")

    realm_ok = _eq(b_realm, exp_ch["realm"])
    if not realm_ok:
        _stop("ERR_M3_REALM")

    mac_exp = _mac(
        sec,
        _DOM_ID,
        {
            "expires_at_s": exp_ch["expires_at_s"],
            "intent": exp_ch["intent"],
            "method": exp_ch["method"],
            "realm": exp_ch["realm"],
            "request": exp_ch["request"],
        },
    )
    mac_body = _mac(
        sec,
        _DOM_ID,
        {"expires_at_s": b_exp, "intent": b_intent, "method": b_method, "realm": b_realm, "request": b_req},
    )
    bind_ok = (
        _eq(exp_ch["id"], mac_exp)
        and _eq(b_id, exp_ch["id"])
        and _eq(b_id, mac_body)
        and _eq(b_req, exp_ch["request"])
        and b_method == exp_ch["method"]
        and b_intent == exp_ch["intent"]
        and b_exp == exp_ch["expires_at_s"]
    )
    if not bind_ok:
        _stop("ERR_M3_HMAC_BIND")

    req_obj = _check_flat_dict(_dec_jcs_b64(b_req, "ERR_M3_HMAC_BIND"), _REQ_KEYS, "ERR_M3_HMAC_BIND")
    for sk, rx in (("currency", _RX_CURR), ("format_eur_q", _RX_RAT), ("realm", _RX_REALM), ("recipient_id", _RX_TOKEN), ("sku_id", _RX_TOKEN)):
        _tok(req_obj[sk], rx, "ERR_M3_HMAC_BIND")
    r_iat, r_exp, r_amt = req_obj["issued_at_s"], req_obj["expires_at_s"], req_obj["amount_atomic"]
    if (
        req_obj["protocol"] != MPP_PROTOCOL_ID
        or req_obj["method"] != exp_ch["method"]
        or req_obj["intent"] != exp_ch["intent"]
        or not _eq(req_obj["realm"], exp_ch["realm"])
        or type(r_iat) is not int or not (0 <= r_iat < r_exp)
        or type(r_exp) is not int or r_exp != exp_ch["expires_at_s"]
        or type(r_amt) is not int or not (1 <= r_amt <= _MAX_ATOMIC)
    ):
        _stop("ERR_M3_HMAC_BIND")

    fresh_ok = c_now <= exp_ch["expires_at_s"]
    if not fresh_ok:
        _stop("ERR_M3_EXPIRED")

    replay_ok = b_id not in prior_set
    if not replay_ok:
        _stop("ERR_M3_REPLAY")

    amt_ok = (1 <= b_amt <= _MAX_ATOMIC) and (b_amt == r_amt) and _eq(b_curr, req_obj["currency"])
    if not amt_ok:
        _stop("ERR_M3_AMOUNT")

    if type(b_sig_b64) is not str or len(b_sig_b64) != 86 or _RX_B64.fullmatch(b_sig_b64) is None:
        _stop("ERR_M3_SIG")
    sig_bytes = b""
    try:
        sig_bytes = m1.b64url_decode(b_sig_b64)
    except Exception:
        _stop("ERR_M3_SIG")
    if len(sig_bytes) != 64:
        _stop("ERR_M3_SIG")

    sig_msg = _DOM_CRED + m1.canonicalize_jcs({k: v for k, v in body.items() if k != "sig"})
    if b_alg == "ES256":
        if type(verifier_pubkey) is bytes and len(verifier_pubkey) == 32:
            _stop("ERR_M3_SIG")
        sig_ok = _safe_verify(m1.p256_verify_es256_low_s, verifier_pubkey, sig_msg, sig_bytes)
    else:
        if type(verifier_pubkey) is not bytes or len(verifier_pubkey) != 32:
            _stop("ERR_M3_SIG")
        sig_ok = _safe_verify(m1.ed25519_verify, verifier_pubkey, sig_msg, sig_bytes)
    if not sig_ok:
        _stop("ERR_M3_SIG")

    verified_flag = realm_ok and bind_ok and fresh_ok and replay_ok and amt_ok and sig_ok
    payer_digest = _mac(sec, _DOM_PAYER, {"payer_ref": b_payer, "realm": b_realm})[:22]
    ver_core = {
        "alg": b_alg,
        "amount_atomic": b_amt,
        "currency": b_curr,
        "expires_at_s": b_exp,
        "id": b_id,
        "intent": b_intent,
        "method": b_method,
        "payer_digest": payer_digest,
        "realm": b_realm,
        "sku_id": req_obj["sku_id"],
    }
    return {
        "verified": verified_flag,
        "protocol": MPP_PROTOCOL_ID,
        "id": b_id,
        "realm": b_realm,
        "method": b_method,
        "intent": b_intent,
        "alg": b_alg,
        "currency": b_curr,
        "amount_atomic": b_amt,
        "expires_at_s": b_exp,
        "sku_id": req_obj["sku_id"],
        "payer_digest": payer_digest,
        "consumed_ids": prior_set | frozenset((b_id,)),
        "ver_mac": _mac(sec, _DOM_VER, ver_core),
    }


def build_mpp_settlement_receipt(
    verification: dict[str, Any],
    tx_ref: str,
    settled_at_s: int,
    hmac_secret: bytes,
) -> dict[str, Any]:
    """Build Base64URL JCS receipt for HTTP `Payment-Receipt` and MCP `_meta['Receipt']`."""
    sec = _sec(hmac_secret)
    c_tx = _tok(tx_ref, _RX_TOKEN, "ERR_M3_TOKEN_SYNTAX")
    c_settled = _int(settled_at_s, 0, _MAX_TS, "ERR_M3_TIME")

    if type(verification) is not dict or verification.get("verified") is not True:
        _stop("ERR_M3_RECEIPT")
    req_fields = ("alg", "amount_atomic", "currency", "expires_at_s", "id", "intent", "method", "payer_digest", "realm", "sku_id", "ver_mac")
    if any(k not in verification for k in req_fields):
        _stop("ERR_M3_RECEIPT")

    r_alg, r_intent, r_method = verification["alg"], verification["intent"], verification["method"]
    r_exp = _int(verification["expires_at_s"], 1, _MAX_TS, "ERR_M3_RECEIPT")
    r_id = _tok(verification["id"], _RX_B64, "ERR_M3_RECEIPT")
    r_realm = _tok(verification["realm"], _RX_REALM, "ERR_M3_RECEIPT")
    r_sku = _tok(verification["sku_id"], _RX_TOKEN, "ERR_M3_RECEIPT")
    r_pdig = _tok(verification["payer_digest"], _RX_B64, "ERR_M3_RECEIPT")
    r_amt = _int(verification["amount_atomic"], 1, _MAX_ATOMIC, "ERR_M3_RECEIPT")
    r_curr = _tok(verification["currency"], _RX_CURR, "ERR_M3_RECEIPT")
    if r_alg not in ("ES256", "Ed25519") or r_intent not in _INTENTS or r_method not in _METHODS:
        _stop("ERR_M3_RECEIPT")

    ver_core = {
        "alg": r_alg,
        "amount_atomic": r_amt,
        "currency": r_curr,
        "expires_at_s": r_exp,
        "id": r_id,
        "intent": r_intent,
        "method": r_method,
        "payer_digest": r_pdig,
        "realm": r_realm,
        "sku_id": r_sku,
    }
    if not _eq(verification["ver_mac"], _mac(sec, _DOM_VER, ver_core)):
        _stop("ERR_M3_RECEIPT")

    rcpt_unsigned = {
        "amount_atomic": r_amt,
        "currency": r_curr,
        "id": r_id,
        "method": r_method,
        "protocol": MPP_PROTOCOL_ID,
        "realm": r_realm,
        "settled_at_s": c_settled,
        "status": "settled",
        "tx_ref": c_tx,
    }
    rcpt_obj = dict(rcpt_unsigned, mac=_mac(sec, _DOM_RCPT, rcpt_unsigned))
    if set(rcpt_obj) != set(_RCPT_KEYS):
        _stop("ERR_M3_SHAPE")
    rcpt_b64 = m1.b64url_encode(m1.canonicalize_jcs(rcpt_obj))
    return {
        "receipt": rcpt_obj,
        "receipt_b64": rcpt_b64,
        "http_payment_receipt": f"Payment-Receipt: {rcpt_b64}",
        "mcp_meta": {"Receipt": rcpt_b64},
    }


def _probe_es256_keypair() -> tuple[Any, Any, bool]:
    # Fixed NIST P-256 scalar d = 1 => Q = G (avoids point-mul AST overhead)
    gx = int("6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296", 16)
    gy = int("4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5", 16)
    raw_xy = gx.to_bytes(32, "big") + gy.to_bytes(32, "big")
    msg = b"hu-m3-es256-probe"
    for priv in (1, (1).to_bytes(32, "big")):
        try:
            sig = m1.p256_sign_es256_low_s(priv, msg)
        except Exception:
            continue
        if type(sig) is bytes and len(sig) == 64:
            for pub in ((gx, gy), b"\x04" + raw_xy, raw_xy, b"\x03" + gx.to_bytes(32, "big"), {"x": gx, "y": gy}):
                if _safe_verify(m1.p256_verify_es256_low_s, pub, msg, sig):
                    return (priv, pub, len(sig) == 64)
    return (1, (gx, gy), len(msg) == 0)


def _forge_signed_cred(
    ch: dict[str, Any],
    alg: str,
    priv_or_seed: Any,
    overrides: dict[str, Any] | None = None,
) -> str:
    unsigned: dict[str, Any] = {
        "alg": alg,
        "amount_atomic": ch["amount_atomic"],
        "currency": ch["currency"],
        "expires_at_s": ch["expires_at_s"],
        "id": ch["id"],
        "intent": ch["intent"],
        "method": ch["method"],
        "payer_ref": "agent-node-alpha",
        "realm": ch["realm"],
        "request": ch["request"],
    }
    if overrides:
        for k, v in overrides.items():
            if k != "sig":
                unsigned[k] = v
    msg = _DOM_CRED + m1.canonicalize_jcs(unsigned)
    sig_raw = m1.p256_sign_es256_low_s(priv_or_seed, msg) if alg == "ES256" else m1.ed25519_sign(priv_or_seed, msg)
    full = dict(unsigned, sig=overrides["sig"] if (overrides and "sig" in overrides) else m1.b64url_encode(sig_raw))
    return m1.b64url_encode(m1.canonicalize_jcs(full))


def _expect_kill(fn: Any, expected_code: str) -> bool:
    try:
        fn()
    except _E as exc:
        return bool(exc.args) and exc.args[0] == expected_code
    except Exception:
        return False
    return False


def run_self_tests() -> dict[str, Any]:
    """Execute 8/8 dynamic mutant-killing matrix (M01..M08) + boundary vectors."""
    sec = ("hu-m3-hmac-" + ("s" * 28)).encode("ascii")
    sec_alt = sec[:-1] + b"Z"
    t0, ttl = 1773900000, 600

    es_priv, es_pub, es_probe_ok = _probe_es256_keypair()
    # RFC 8032 §7.1 TEST 1 deterministic Ed25519 vector (zero point-mul AST needed)
    ed_seed = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    ed_pub = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    ed_probe_ok = _safe_verify(m1.ed25519_verify, ed_pub, b"hu-m3-ed-probe", m1.ed25519_sign(ed_seed, b"hu-m3-ed-probe"))

    ch_s = build_mpp_payment_challenge(
        "sku_diamond", "homouniversalis.ai", "stripe", "charge", "eur",
        "49/2", "acct_viveka_01", "https://homouniversalis.ai/pay/mpp?sku=diamond", t0, ttl, sec,
    )
    ch_t = build_mpp_payment_challenge(
        "sku_tempo", "homouniversalis.ai", "tempo", "session", "EUR",
        15, "tempo_viveka_01", "https://homouniversalis.ai/pay/tempo", t0, ttl, sec,
    )
    ch_o = build_mpp_payment_challenge(
        "sku_orbit", "homouniversalis.ai", "orbit_voucher", "charge", "EUR",
        10**8, "orbit_viveka_01", "https://homouniversalis.ai/pay/orbit", _MAX_TS - 10, 10, sec,
    )

    hdr_s = format_rfc9110_www_authenticate_payment(ch_s)
    hdr_o = format_rfc9110_www_authenticate_payment(
        {"id": ch_o["id"], "realm": ch_o["realm"], "method": ch_o["method"], "intent": ch_o["intent"], "request": ch_o["request"], "expires_at_s": ch_o["expires_at_s"]}
    )
    hdr_ok = (
        hdr_s.startswith('WWW-Authenticate: Payment id="')
        and hdr_o.endswith(f'expires="{_MAX_TS}"')
        and ch_s["jsonrpc_error"]["code"] == MPP_JSONRPC_ERROR_CODE
        and set(ch_s["http_params"]) == set(_HTTP_KEYS)
        and set(ch_s["jsonrpc_error"]["data"]) == set(_DATA_KEYS)
    )

    orig_set: set[str] = set()
    cred_es = _forge_signed_cred(ch_s, "ES256", es_priv)
    ver_es = verify_mpp_credential(f'Payment credential="{cred_es}"', ch_s, es_pub, sec, t0 + ttl, orig_set)
    cow_ok = (len(orig_set) == 0) and (ch_s["id"] in ver_es["consumed_ids"])

    cred_ed = _forge_signed_cred(ch_t, "Ed25519", ed_seed)
    ver_ed = verify_mpp_credential({"_meta": {"Credential": cred_ed}}, ch_t["jsonrpc_error"], ed_pub, sec, t0 + 10, ver_es["consumed_ids"])
    ver_o = verify_mpp_credential(f"authorization: payment {_forge_signed_cred(ch_o, 'Ed25519', ed_seed)}", ch_o["http_params"], ed_pub, sec, _MAX_TS, ver_ed["consumed_ids"])

    rcpt_b = build_mpp_settlement_receipt(ver_es, "tx_stripe_9901", t0 + 12, sec)
    rcpt_o = build_mpp_settlement_receipt(ver_o, "tx_orbit_9902", _MAX_TS, sec)
    rcpt_dec = _dec_jcs_b64(rcpt_b["receipt_b64"])
    rcpt_ok = (
        set(rcpt_dec) == set(_RCPT_KEYS)
        and rcpt_dec["id"] == ch_s["id"]
        and rcpt_b["mcp_meta"]["Receipt"] == rcpt_b["receipt_b64"]
        and rcpt_o["receipt"]["settled_at_s"] == _MAX_TS
    )

    req_orig = ch_s["request"]
    mid = len(req_orig) // 2
    req_flip = req_orig[:mid] + ("B" if req_orig[mid] == "A" else "A") + req_orig[mid + 1:]
    es_sig_b = bytearray(m1.b64url_decode(str(_dec_jcs_b64(cred_es)["sig"])))
    es_sig_b[63] ^= 1
    ed_sig_b = bytearray(m1.b64url_decode(str(_dec_jcs_b64(cred_ed)["sig"])))
    ed_sig_b[63] ^= 1

    fail_table = {
        "M01_wrong_rpc_code": (
            (lambda: format_rfc9110_www_authenticate_payment({"http_params": ch_s["http_params"], "jsonrpc_error": {"code": -32041, "data": ch_s["jsonrpc_error"]["data"]}}), "ERR_M3_RPC_CODE"),
            (lambda: verify_mpp_credential(cred_es, {"code": 1 == 1, "data": ch_s["jsonrpc_error"]["data"]}, es_pub, sec, t0, ()), "ERR_M3_RPC_CODE"),
            (lambda: format_rfc9110_www_authenticate_payment({"http_params": dict(ch_s["http_params"], realm="other.hu.ai"), "jsonrpc_error": ch_s["jsonrpc_error"]}), "ERR_M3_SHAPE"),
        ),
        "M02_crlf_header_injection": (
            (lambda: build_mpp_payment_challenge("sku_1", 'hu.ai"\r\nX: 1', "stripe", "charge", "EUR", 5, "r1", "https://homouniversalis.ai/p", t0, ttl, sec), "ERR_M3_TOKEN_SYNTAX"),
            (lambda: format_rfc9110_www_authenticate_payment({"http_params": dict(ch_s["http_params"], realm='hu.ai"\r\nX: pwn')}), "ERR_M3_TOKEN_SYNTAX"),
            (lambda: verify_mpp_credential(f"Authorization: Payment {cred_es}\r\n", ch_s, es_pub, sec, t0, ()), "ERR_M3_TOKEN_SYNTAX"),
        ),
        "M03_tampered_request_b64url": (
            (lambda: verify_mpp_credential(_forge_signed_cred(ch_s, "ES256", es_priv, {"request": req_flip}), ch_s, es_pub, sec, t0, ()), "ERR_M3_HMAC_BIND"),
        ),
        "M04_expired_challenge": (
            (lambda: verify_mpp_credential(cred_es, ch_s, es_pub, sec, t0 + ttl + 1, ()), "ERR_M3_EXPIRED"),
        ),
        "M05_replayed_challenge_id": (
            (lambda: verify_mpp_credential(cred_es, ch_s, es_pub, sec, t0 + 1, ver_es["consumed_ids"]), "ERR_M3_REPLAY"),
        ),
        "M06_underpaid_credential": (
            (lambda: verify_mpp_credential(_forge_signed_cred(ch_s, "ES256", es_priv, {"amount_atomic": ch_s["amount_atomic"] - 1}), ch_s, es_pub, sec, t0 + 1, ()), "ERR_M3_AMOUNT"),
            (lambda: verify_mpp_credential(_forge_signed_cred(ch_s, "ES256", es_priv, {"currency": "USD"}), ch_s, es_pub, sec, t0 + 1, ()), "ERR_M3_AMOUNT"),
        ),
        "M07_forged_es256_ed25519_sig": (
            (lambda: verify_mpp_credential(_forge_signed_cred(ch_s, "ES256", es_priv, {"sig": m1.b64url_encode(bytes(es_sig_b))}), ch_s, es_pub, sec, t0 + 1, ()), "ERR_M3_SIG"),
            (lambda: verify_mpp_credential(_forge_signed_cred(ch_t, "Ed25519", ed_seed, {"sig": m1.b64url_encode(bytes(ed_sig_b))}), ch_t, ed_pub, sec, t0 + 1, ()), "ERR_M3_SIG"),
            (lambda: verify_mpp_credential(cred_es, ch_s, ed_pub, sec, t0 + 1, ()), "ERR_M3_SIG"),
        ),
        "M08_realm_mismatch": (
            (lambda: verify_mpp_credential(_forge_signed_cred(ch_s, "ES256", es_priv, {"realm": "homouniversalis.ia"}), ch_s, es_pub, sec, t0 + 1, ()), "ERR_M3_REALM"),
        ),
    }

    mutant_flags = {k: all(_expect_kill(fn, c) for fn, c in cases) for k, cases in fail_table.items()}
    boundaries_ok = all(
        _expect_kill(fn, c)
        for fn, c in (
            (lambda: verify_mpp_credential(cred_es, ch_s, es_pub, sec_alt, t0 + 1, ()), "ERR_M3_HMAC_BIND"),
            (lambda: build_mpp_settlement_receipt(ver_es, "tx_bad", t0 + 15, sec_alt), "ERR_M3_RECEIPT"),
            (lambda: verify_mpp_credential(m1.b64url_encode(b'{ "id": "abc" }'), ch_s, es_pub, sec, t0 + 1, ()), "ERR_M3_JSON"),
            (lambda: verify_mpp_credential(m1.b64url_encode(b'{"a":{"b":1}}'), ch_s, es_pub, sec, t0 + 1, ()), "ERR_M3_JSON"),
            (lambda: build_mpp_payment_challenge("sku_f", "homouniversalis.ai", "stripe", "charge", "EUR", 1 == 1, "r1", "https://homouniversalis.ai/p", t0, ttl, sec), "ERR_M3_PRICE"),
        )
    )

    killed_count = sum(1 for v in mutant_flags.values() if v is True)
    overall_ok = (
        killed_count == 8
        and es_probe_ok
        and ed_probe_ok
        and hdr_ok
        and ver_es["verified"] is True
        and ver_ed["verified"] is True
        and ver_o["verified"] is True
        and cow_ok
        and rcpt_ok
        and boundaries_ok
    )
    return {
        "module": "logic.sovereign_commerce.mpp_rfc9110_mcp_challenge_engine",
        "protocol": MPP_PROTOCOL_ID,
        "error_code": MPP_JSONRPC_ERROR_CODE,
        "es256_baseline_ok": es_probe_ok,
        "ed25519_baseline_ok": ed_probe_ok,
        "boundaries_ok": boundaries_ok,
        "mutants": mutant_flags,
        "mutants_killed": killed_count,
        "mutants_total": 8,
        "all_passed": overall_ok,
    }


if __name__ == "__main__":
    res = run_self_tests()
    assert res["all_passed"] is True
    print(json.dumps(res, indent=2))
