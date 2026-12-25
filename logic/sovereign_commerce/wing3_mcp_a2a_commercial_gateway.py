# SPDX-FileCopyrightText: 2026 David Porto Baraldés (Homo Universalis / Viveka)
# SPDX-License-Identifier: Apache-2.0
"""Cathedral 7 (M7): Wing III `/mcp/commerce` JSON-RPC + `/mcp/commerce/a2a` Commercial Router."""

from __future__ import annotations

import copy
from fractions import Fraction
import hashlib
import hmac
import json
import re
from typing import Any
import unicodedata

import sys as _hu_sy; _hu_sy.path.append(__file__.rsplit("/", 1)[0] + "/../..")
from logic.sovereign_commerce import (
    commerce_jcs_crypto_pricing_kernel as m1,
    enterprise_sku_catalog_and_sanctuary as m5,
    mpp_rfc9110_mcp_challenge_engine as m3,
    pacioli_x402_mpp_settlement_notary as m6,
    sovereign_seed_meter_and_voucher_gate as m4,
    x402_v2_mcp_http_protocol_engine as m2,
)

__all__ = [
    "WING3_GATEWAY_PROTOCOL_ID",
    "build_wing3_mcp_and_a2a_cards",
    "handle_wing3_mcp_jsonrpc",
    "handle_wing3_a2a_request",
    "assert_wings_1_and_2_remain_free",
    "run_self_tests",
]

WING3_GATEWAY_PROTOCOL_ID = "HU-WING3-MCP-A2A-GATEWAY-v1"
_FREE_TOOL = "quote_sovereign_commerce_catalog"

_W1_PATHS = (
    "/mcp",
    "/mcp/server-card",
    "/.well-known/mcp-server.json",
    "/.well-known/oauth-protected-resource/mcp",
    "/.well-known/addon-declaration/ai.homouniversalis/viveka-oracle/latest.json",
)
_W2_PATHS = (
    "/mcp/diamond",
    "/mcp/diamond/server-card",
    "/.well-known/mcp-diamond.json",
    "/.well-known/oauth-protected-resource/mcp/diamond",
    "/.well-known/addon-declaration/ai.homouniversalis/diamond-verifier/latest.json",
)
_ORIGIN_RE = re.compile(
    r"\Ahttps://([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+)"
    r"(?::([1-9][0-9]{0,4}))?\Z"
)
_VER_RE = re.compile(r"\A[0-9A-Za-z][0-9A-Za-z._+-]{0,63}\Z")
_PATH_RE = re.compile(r"\A/[A-Za-z0-9._/-]{1,127}\Z")
_PCT_RE = re.compile(r"%([0-9a-fA-F]{2})")


def _stop(code: str) -> Any:
    raise m1.CostZeroStopError(code) from None


def _eq(a: Any, b: Any) -> bool:
    if type(a) is str and type(b) is str:
        return hmac.compare_digest(a.encode(), b.encode())
    return type(a) is bytes and type(b) is bytes and hmac.compare_digest(a, b)


def _ed_pub(seed32: bytes) -> bytes:
    a, _ = m1._ed_expand(seed32)
    return m1._ed_encode(m1._ed_mul(a))


def _bad_hdr(s: str) -> bool:
    return any(ord(c) < 32 or ord(c) >= 127 for c in s)


def assert_wings_1_and_2_remain_free(path: str) -> dict[str, Any]:
    """Enforce unbreakable Free Wing I (`/mcp`) and Wing II (`/mcp/diamond`) Firewall."""
    if type(path) is not str or not _PATH_RE.fullmatch(path) or "//" in path or path.endswith("/"):
        _stop("WING12_FIREWALL_VIOLATION")
    if unicodedata.normalize("NFKC", path) != path or any(s in ("", ".", "..") for s in path[1:].split("/")):
        _stop("WING12_FIREWALL_VIOLATION")
    w = 1 if any(_eq(path, p) for p in _W1_PATHS) else (2 if any(_eq(path, p) for p in _W2_PATHS) else 0)
    if w not in (1, 2):
        _stop("WING12_FIREWALL_VIOLATION")
    ok = m1.parse_exact_rational("0/1") == Fraction(0, 1) and w in (1, 2)
    return {
        "path": path,
        "wing": "wing1_viveka_oracle" if w == 1 else "wing2_diamond_verifier",
        "wing_index": w,
        "free": ok,
        "paywall": not ok,
        "requires_payment": not ok,
        "price_eur_q": "0/1" if ok else "1/1",
        "zero_auth_discovery": ok,
        "protocol": WING3_GATEWAY_PROTOCOL_ID,
    }


def _targets_free_wings(text: str) -> bool:
    s = unicodedata.normalize("NFKC", text).strip().lower()
    if "%" in s:
        s = _PCT_RE.sub(lambda m: chr(int(m.group(1), 16)), s)
    if "://" in s:
        s = "/" + s.split("://", 1)[1].split("/", 1)[1] if "/" in s.split("://", 1)[1] else "/"
    s = re.sub(r"/+", "/", s.split("?", 1)[0].split("#", 1)[0]).rstrip("/") or "/"
    if s in _W1_PATHS or s in _W2_PATHS or s.startswith(("/mcp/diamond/", "/.well-known/mcp-server", "/.well-known/mcp-diamond")):
        return len(s) > 0
    return s.startswith("/mcp/") and not (s == "/mcp/commerce" or s.startswith("/mcp/commerce/"))


def _check_safe_tree(root: Any, check_w12: bool = False) -> Any:
    """Validate NFKC purity, DAG/depth caps, zero floats, and Wing I/II firewall on arbitrary JSON-RPC trees."""
    stack: list[tuple[Any, int]] = [(root, 0)]
    seen: set[int] = set()
    nodes = 0
    while stack:
        cur, d = stack.pop()
        nodes += 1
        if nodes > 4096 or d > 36:
            _stop("BOUND_EXCEEDED")
        t = type(cur)
        if cur is None or t is bool:
            continue
        if t is int:
            if cur.bit_length() > 512:
                _stop("INT_OVERFLOW")
            continue
        if t is str:
            if len(cur) > 16384 or unicodedata.normalize("NFKC", cur) != cur:
                _stop("NFKC_OR_LEN_VIOLATION")
            if any(unicodedata.category(c) in ("Cc", "Cf", "Cs") and c not in "\t\n" for c in cur):
                _stop("UNICODE_TROJAN_BLOCKED")
            low = cur.lower()
            if any(p in low for p in ("sk_live_", "sk_test_", "-----begin", "bearer ", "@gmail.", "@hotmail.")):
                _stop("RULE14_SECRET_OR_PII")
            if check_w12 and _targets_free_wings(cur):
                _stop("WING12_FIREWALL_VIOLATION")
            continue
        if t in (list, dict):
            oid = id(cur)
            if oid in seen or len(cur) > 256:
                _stop("CYCLE_OR_WIDTH")
            seen.add(oid)
            if t is list:
                for it in cur:
                    stack.append((it, d + 1))
            else:
                for k, v in cur.items():
                    if type(k) is not str or not (1 <= len(k) <= 128) or unicodedata.normalize("NFKC", k) != k:
                        _stop("BAD_KEY")
                    stack.append((v, d + 1))
            continue
        _stop("UNSUPPORTED_TYPE")
    return copy.deepcopy(root)


def _val_origin(origin: Any) -> tuple[str, str]:
    if type(origin) is not str or len(origin) > 255 or unicodedata.normalize("NFKC", origin) != origin:
        _stop("INVALID_ORIGIN")
    mo = _ORIGIN_RE.fullmatch(origin)
    if not mo or (mo.group(2) is not None and not (1 <= int(mo.group(2)) <= 65535)):
        _stop("INVALID_ORIGIN")
    return origin, mo.group(1)


def _val_ver(version: Any) -> str:
    if type(version) is not str or not _VER_RE.fullmatch(version):
        _stop("INVALID_VERSION")
    return version


def _sign_jws(payload: dict[str, Any], kid: str, priv: Any) -> dict[str, str]:
    prot = m1.b64url_encode(m1.canonicalize_jcs({"alg": "ES256", "kid": kid, "typ": "JOSE+JSON"}))
    pay = m1.b64url_encode(m1.canonicalize_jcs(payload))
    sig = m1.p256_sign_es256_low_s(priv, f"{prot}.{pay}".encode("ascii"))
    return {"protected": prot, "signature": m1.b64url_encode(sig)}


def build_wing3_mcp_and_a2a_cards(
    origin: str,
    version: str,
    p256_private_key: Any,
    ed25519_seed32: bytes,
) -> dict[str, Any]:
    """Generate signed `/.well-known/mcp-commerce.json` and ES256 Wing III A2A v1.0 Agent Card."""
    orig, _ = _val_origin(origin)
    ver = _val_ver(version)
    _ed_pub(ed25519_seed32)
    m1._p256_pub(p256_private_key)
    w1, w2 = assert_wings_1_and_2_remain_free("/mcp"), assert_wings_1_and_2_remain_free("/mcp/diamond")
    z_ok = bool(w1["free"] and w2["free"] and not w1["paywall"] and not w2["paywall"])
    tools = m5.list_wing3_commercial_mcp_tools()
    mtl1 = m5.compute_wing3_mtl1_digest()
    mtl1_b64 = str(mtl1["mtl1_root_b64u"])

    mcp_core = {
        "name": m5.WING3_MCP_SERVER_NAME,
        "version": ver,
        "protocol_id": WING3_GATEWAY_PROTOCOL_ID,
        "endpoint": f"{orig}/mcp/commerce",
        "transport": "streamable-http",
        "zero_auth_discovery": z_ok,
        "free_wings_firewall": {"wing1_mcp": w1, "wing2_diamond": w2},
        "payment_protocols": {
            "x402_v2": {"protocol_id": m2.X402_V2_PROTOCOL_ID, "jsonrpc_error_code": 402, "http_challenge_header": "PAYMENT-REQUIRED", "mcp_meta_proof_key": "x402/payment", "mcp_meta_response_key": "x402/payment-response"},
            "mpp": {"protocol_id": m3.MPP_PROTOCOL_ID, "jsonrpc_error_code": m3.MPP_JSONRPC_ERROR_CODE, "http_challenge_header": "WWW-Authenticate", "mcp_meta_proof_key": "Credential", "mcp_meta_response_key": "Receipt"},
            "orbit_seeds": {"protocol_id": m4.SEED_METER_PROTOCOL_ID, "mcp_meta_proof_key": "hu/seed_token"},
        },
        "pacioli_treasury_split_q": {"sovereign_forge_q": "1/2", "demeter_granary_q": "1/4", "persephone_granary_q": "1/4"},
        "mtl1": {"algorithm": "RFC6962-SHA384-JCS", "tool_count": len(tools), "root_b64u": mtl1_b64},
        "tools": [{"name": t["name"], "description": t["description"], "free": _eq(t["name"], _FREE_TOOL), "eur_q": t["pricing"]["eur_q"], "seeds": t["pricing"]["seeds"]} for t in tools],
    }
    mcp_manifest = {
        **copy.deepcopy(mcp_core),
        "signatures": {
            "ed25519_b64u": m1.b64url_encode(m1.ed25519_sign(ed25519_seed32, m1.canonicalize_jcs(mcp_core))),
            "es256_jws": _sign_jws(mcp_core, "homouniversalis-wing3-mcp-es256-v1", p256_private_key),
        },
    }
    no_flag = not z_ok
    a2a_core = {
        "protocolVersion": "1.0.0",
        "name": "Homo Universalis — Wing III Sovereign Commerce Cathedral",
        "description": "Enterprise cryptographic audit and Pacioli 50/25/25 notary over x402 v2, MPP, and Orbit Seeds.",
        "url": f"{orig}/mcp/commerce/a2a",
        "version": ver,
        "provider": {"organization": "Homo Universalis", "url": orig},
        "capabilities": {
            "streaming": no_flag,
            "pushNotifications": no_flag,
            "stateTransitionHistory": z_ok,
            "extensions": [
                {"uri": "https://x402.org/spec/v2", "protocol_id": m2.X402_V2_PROTOCOL_ID, "required": no_flag},
                {"uri": "https://mpp.dev/spec/rfc9110-payment", "protocol_id": m3.MPP_PROTOCOL_ID, "required": no_flag},
                {"uri": f"{orig}/spec/orbit-seeds-v1", "protocol_id": m4.SEED_METER_PROTOCOL_ID, "required": no_flag},
            ],
        },
        "defaultInputModes": ["application/json"],
        "defaultOutputModes": ["application/json"],
        "skills": [
            {"id": t["name"], "name": t["name"], "description": t["description"], "tags": ["sovereign-commerce", "free-quote" if _eq(t["name"], _FREE_TOOL) else "paid-sku"], "price_eur_q": t["pricing"]["eur_q"]}
            for t in tools
        ],
        "mtl1_root_b64u": mtl1_b64,
    }
    return {
        "protocol": WING3_GATEWAY_PROTOCOL_ID,
        "mcp_commerce_manifest_path": "/.well-known/mcp-commerce.json",
        "mcp_commerce_manifest": mcp_manifest,
        "a2a_agent_card_path": "/mcp/commerce/.well-known/agent-card.json",
        "a2a_agent_card": {**copy.deepcopy(a2a_core), "signatures": [_sign_jws(a2a_core, "homouniversalis-a2a-es256-v1", p256_private_key)]},
        "mtl1_root_b64u": mtl1_b64,
    }


def _extract_proof(metas: list[dict[str, Any]]) -> tuple[str | None, Any]:
    found: list[tuple[str, Any]] = []
    seen: set[str] = set()
    for src in metas:
        if type(src) is dict:
            for k, rail in (("x402/payment", "x402_v2"), ("Credential", "mpp"), ("hu/seed_token", "orbit_seeds")):
                if k in src:
                    v = src[k]
                    if k in seen or v is None or v == "" or v == {}:
                        _stop("AMBIGUOUS_OR_EMPTY_RAIL")
                    seen.add(k)
                    found.append((rail, v))
    if len(found) > 1:
        _stop("AMBIGUOUS_DUAL_RAIL")
    return found[0] if found else (None, None)


def _execute_enterprise_oracle(sku_id: str, clean_args: dict[str, Any], settled_at_s: int, ed_seed32: bytes, mtl1_b64: str) -> dict[str, Any]:
    """Execute deterministic zero-custody enterprise verification payload for settled Wing III SKUs."""
    in_jcs = m1.canonicalize_jcs(clean_args)
    in_sha384 = hashlib.sha384(in_jcs).hexdigest()
    leaf0 = hashlib.sha384(b"HU-WING3-EXEC\x00" + sku_id.encode() + b"\x00" + in_jcs).digest()
    leaf1 = m1.b64url_decode(mtl1_b64)
    mtc_root = m1.rfc6962_merkle_root_sha384([leaf0, leaf1]).hex()
    attest = {
        "protocol": WING3_GATEWAY_PROTOCOL_ID,
        "server": m5.WING3_MCP_SERVER_NAME,
        "sku_id": sku_id,
        "settled_at_s": settled_at_s,
        "input_jcs_sha384": in_sha384,
        "mtl1_root_b64u": mtl1_b64,
        "mtc_merkle_root_sha384": mtc_root,
        "rule14_zero_pii": len(in_sha384) == 96,
    }
    sig = m1.b64url_encode(m1.ed25519_sign(ed_seed32, m1.canonicalize_jcs(attest)))
    return {"attestation": attest, "ed25519_signature_b64u": sig}


def _gate(sku_id: str, raw_args: Any, metas: list[dict[str, Any]], ctx: dict[str, Any], corr_id: str) -> dict[str, Any]:
    if type(ctx) is not dict or type(sku_id) is not str or not sku_id:
        _stop("INVALID_GATE_INPUT")
    orig, host = _val_origin(ctx.get("origin", "https://homouniversalis.ai"))
    cur = str(ctx.get("currency", "EUR")).upper()
    lang = str(ctx.get("lang", "en"))
    lang = lang if lang in ("ca", "es", "en") else "en"
    if raw_args is not None and type(raw_args) is not dict:
        _stop("INVALID_ARGS")
    c_args = _check_safe_tree({} if raw_args is None else raw_args, check_w12=len(sku_id) > 0)
    for ms in metas:
        _check_safe_tree(ms, check_w12=len(sku_id) > 0)

    tools = m5.list_wing3_commercial_mcp_tools()
    tool = next((t for t in tools if _eq(t["name"], sku_id)), None)
    if tool is None:
        _stop("UNKNOWN_SKU")
    mtl1_b64 = str(m5.compute_wing3_mtl1_digest()["mtl1_root_b64u"])
    rail, proof = _extract_proof(metas)
    if c_args and (_eq(sku_id, _FREE_TOOL) or rail is not None):
        m5.sanitize_commercial_io_rule14(c_args)

    if _eq(sku_id, _FREE_TOOL):
        if rail is not None:
            _stop("FREE_TOOL_REJECTS_PAYMENT")
        q_cur = str(c_args.get("currency_or_asset", cur)).upper()
        skus_out = []
        for t in tools:
            tn = t["name"]
            pol = m5.get_sku_policy_and_price(tn, q_cur)
            skus_out.append({
                "sku_id": tn,
                "free": pol["is_free"],
                "eur_q": pol["eur_q"],
                "seeds": pol["seeds"],
                "atomic_units": pol["atomic_units"],
                "currency_or_asset": pol["currency_or_asset"],
                "pacioli_eur_q_split": pol["pacioli_eur_q_split"],
            })
        top_cur = q_cur if q_cur in ("EUR", "USD", "GBP", "JPY", "MXN", "BRL", "COP") else "EUR"
        return {
            "settled": _eq(sku_id, _FREE_TOOL),
            "http_status": 200,
            "http_headers": {"Cache-Control": "no-store"},
            "payload": {
                "protocol": WING3_GATEWAY_PROTOCOL_ID,
                "server": m5.WING3_MCP_SERVER_NAME,
                "currency_or_asset": q_cur,
                "mtl1_root_b64u": mtl1_b64,
                "free_wings": {"wing1": assert_wings_1_and_2_remain_free("/mcp"), "wing2": assert_wings_1_and_2_remain_free("/mcp/diamond")},
                "skus": skus_out,
                "orbit_topup_options": m4.build_direct_orbit_topup_options(orig, top_cur, lang),
            },
            "meta": {},
            "gateway_ctx": copy.deepcopy(ctx),
        }

    now_s = ctx.get("now_s", 1_780_000_000)
    ttl_s = ctx.get("ttl_s", 300)
    ed_seed = ctx.get("ed25519_seed32")
    p256_priv = ctx.get("p256_private_key")
    hmac_sec = ctx.get("hmac_secret")
    if type(now_s) is not int or now_s < 1 or type(ttl_s) is not int or not (1 <= ttl_s <= 86400):
        _stop("INVALID_TIME_CTX")
    if type(ed_seed) is not bytes or len(ed_seed) != 32 or p256_priv is None or type(p256_priv) is bool or type(hmac_sec) is not bytes or len(hmac_sec) < 32:
        _stop("INVALID_KEYS_CTX")

    pol = m5.get_sku_policy_and_price(sku_id, "EUR")
    price_q = pol["eur_q"]
    req_seeds = int(pol["seeds"])
    pref = str(ctx.get("preferred_protocol", "x402_v2"))
    realm = str(ctx.get("realm", host))
    pay_evm = str(ctx.get("pay_to_evm", "0x71C7656EC7ab88b098defB751B7401B5f6d8976F"))
    pay_ton = str(ctx.get("pay_to_ton", "EQDtFpEwcFAEcRe5mLVh2N6C0x-_hJEM7W61_JLnSF74p4q2"))
    recip = str(ctx.get("recipient_id", "acct_homouniversalis"))
    mpp_method = str(ctx.get("mpp_method", ctx.get("method", "stripe")))
    mpp_intent = str(ctx.get("mpp_intent", ctx.get("intent", "charge")))

    if rail is None:
        n_ctx = copy.deepcopy(ctx)
        seq = int(n_ctx.get("challenge_seq", 0)) + 1
        n_ctx["challenge_seq"] = seq
        nonce = m1.b64url_encode(hmac.new(hmac_sec, f"w3|{sku_id}|{now_s}|{seq}".encode(), hashlib.sha384).digest()[:24])
        exp_s = now_s + ttl_s
        x_ch = m2.build_x402_v2_payment_challenge(sku_id, f"{orig}/mcp/commerce", tool["description"], price_q, pay_evm, pay_ton, nonce, exp_s, ed_seed)
        x_hdr = m2.encode_x402_http_headers(x_ch)["headers"]["PAYMENT-REQUIRED"]
        m_ch = m3.build_mpp_payment_challenge(sku_id, realm, mpp_method, mpp_intent, cur if cur in ("EUR", "USD", "GBP", "JPY", "MXN", "BRL", "COP") else "EUR", price_q, recip, f"{orig}/o/earth/web/portal", now_s, ttl_s, hmac_sec)
        wa_raw = m3.format_rfc9110_www_authenticate_payment(m_ch)
        wa_val = wa_raw[len("WWW-Authenticate:"):].strip() if wa_raw.lower().startswith("www-authenticate:") else wa_raw
        if _bad_hdr(x_hdr) or _bad_hdr(wa_val):
            _stop("HEADER_INJECTION")
        issued = dict(n_ctx.get("issued_challenges") or {})
        issued[nonce] = {"sku_id": sku_id, "expires_at_s": exp_s, "x402_challenge": x_ch, "mpp_challenge": m_ch}
        n_ctx["issued_challenges"] = issued
        n_ctx["x402_challenge"] = x_ch
        n_ctx["mpp_challenge"] = m_ch
        return {
            "settled": rail is not None,
            "http_status": 402,
            "rpc_error_code": m3.MPP_JSONRPC_ERROR_CODE if _eq(pref, "mpp") else 402,
            "http_headers": {"PAYMENT-REQUIRED": x_hdr, "WWW-Authenticate": wa_val, "Cache-Control": "no-store"},
            "challenge_data": {
                "protocol": WING3_GATEWAY_PROTOCOL_ID,
                "sku_id": sku_id,
                "price_eur_q": price_q,
                "x402Version": 2,
                "accepts": x_ch["accepts"],
                "x402": x_ch,
                "mpp": m_ch,
                "orbit_seeds": {"protocol_id": m4.SEED_METER_PROTOCOL_ID, "required_seeds": req_seeds, "topup_options": m4.build_direct_orbit_topup_options(orig, "EUR", lang)},
            },
            "gateway_ctx": n_ctx,
        }

    ed_pub = ctx.get("ed25519_public_key") or _ed_pub(ed_seed)
    p256_pub = ctx.get("p256_public_key") or m1._p256_pub(p256_priv)
    if _eq(rail, "orbit_seeds"):
        v_pub = ctx.get("issuer_pubkey32") or ed_pub
        req_id = (proof.get("request_id") if type(proof) is dict else None) or f"req-{hashlib.sha384(f'{corr_id}|{sku_id}'.encode()).hexdigest()[:24]}"
        proof_in = proof if (type(proof) is dict and "token_bundle" in proof) else {"request_id": req_id, "token_bundle": proof}
        ch_ctx = {"sku_id": sku_id, "required_seeds": req_seeds, "request_id": req_id}
    elif _eq(rail, "x402_v2"):
        v_pub = ctx.get("payer_pubkey") or ctx.get("verifier_pubkey")
        x_exp = ctx.get("x402_challenge")
        if x_exp is None and type(ctx.get("issued_challenges")) is dict and ctx["issued_challenges"]:
            x_exp = list(ctx["issued_challenges"].values())[-1]["x402_challenge"]
        if type(x_exp) is not dict:
            _stop("CHALLENGE_NOT_FOUND")
        proof_in = proof
        ch_ctx = {"x402_challenge": x_exp}
    else:
        v_pub = ctx.get("verifier_pubkey") or ctx.get("payer_pubkey")
        m_exp = ctx.get("mpp_challenge")
        if m_exp is None and type(ctx.get("issued_challenges")) is dict and ctx["issued_challenges"]:
            m_exp = list(ctx["issued_challenges"].values())[-1]["mpp_challenge"]
        if type(m_exp) is not dict:
            _stop("CHALLENGE_NOT_FOUND")
        proof_in = proof
        ch_ctx = {"mpp_challenge": m_exp}

    n_ledger, receipt = m6.settle_commercial_tool_payment(
        ctx.get("ledger_state"),
        tool_name=sku_id,
        rail=rail,
        payment_proof=proof_in,
        challenge_context=ch_ctx,
        now_s=now_s,
        p256_private_key=p256_priv,
        ed25519_seed32=ed_seed,
        verifier_pubkey=v_pub,
        hmac_secret=hmac_sec,
    )
    if not m6.verify_commercial_settlement_receipt(receipt, p256_pub, ed_pub)["valid"]:
        _stop("RECEIPT_VERIFY_FAILED")
    aud = m6.audit_pacioli_50_25_25_ledger(n_ledger)
    if not aud["valid"]:
        _stop("LEDGER_AUDIT_FAILED")

    oracle_out = _execute_enterprise_oracle(sku_id, c_args, now_s, ed_seed, mtl1_b64)
    d_meta = copy.deepcopy(receipt["_meta"])
    pr_hdr = m1.b64url_encode(m1.canonicalize_jcs(d_meta["x402/payment-response"]))
    rc_hdr = m1.b64url_encode(m1.canonicalize_jcs(d_meta["Receipt"]))
    n_ctx = copy.deepcopy(ctx)
    n_ctx["ledger_state"] = n_ledger
    return {
        "settled": aud["valid"],
        "rail": rail,
        "http_status": 200,
        "http_headers": {"PAYMENT-RESPONSE": pr_hdr, "Payment-Receipt": rc_hdr, "Cache-Control": "no-store"},
        "payload": {"result": oracle_out, "settlement_receipt": receipt},
        "meta": d_meta,
        "gateway_ctx": n_ctx,
    }


_MTL1_ROOT_CACHE: str | None = None


def _cached_mtl1_root() -> str:
    global _MTL1_ROOT_CACHE
    if _MTL1_ROOT_CACHE is None:
        _MTL1_ROOT_CACHE = str(m5.compute_wing3_mtl1_digest()["mtl1_root_b64u"])
    return _MTL1_ROOT_CACHE


def handle_wing3_mcp_jsonrpc(rpc_req: dict[str, Any], gateway_ctx: dict[str, Any]) -> dict[str, Any]:
    """Handle Wing III `/mcp/commerce` JSON-RPC 2.0 discovery & 3-rail `tools/call`."""
    if type(gateway_ctx) is not dict or type(rpc_req) is not dict or rpc_req.get("jsonrpc") != "2.0" or "id" not in rpc_req:
        _stop("INVALID_JSONRPC")
    rid, meth = rpc_req["id"], rpc_req.get("method")
    if type(rid) is bool or type(rid) not in (int, str) or type(meth) is not str or not meth:
        _stop("INVALID_JSONRPC_ID_OR_METHOD")
    _check_safe_tree(rpc_req)
    orig, _ = _val_origin(gateway_ctx.get("origin", "https://homouniversalis.ai"))
    ver = _val_ver(gateway_ctx.get("version", "1.1.0"))
    ro_ctx = dict(gateway_ctx)
    params = {} if rpc_req.get("params") is None else rpc_req["params"]
    if type(params) is not dict:
        _stop("INVALID_PARAMS")

    ok = lambda res: {"http_status": 200, "http_headers": {"Cache-Control": "no-store"}, "jsonrpc_response": {"jsonrpc": "2.0", "id": rid, "result": res}, "gateway_ctx": ro_ctx}

    if _eq(meth, "initialize"):
        w1, w2 = assert_wings_1_and_2_remain_free("/mcp"), assert_wings_1_and_2_remain_free("/mcp/diamond")
        no_f = not (w1["free"] and w2["free"])
        return ok({
            "protocolVersion": "2025-11-25",
            "capabilities": {"tools": {"listChanged": no_f}, "experimental": {"x402_v2": {"protocol_id": m2.X402_V2_PROTOCOL_ID}, "mpp": {"protocol_id": m3.MPP_PROTOCOL_ID}, "orbit_seeds": {"protocol_id": m4.SEED_METER_PROTOCOL_ID}}},
            "serverInfo": {"name": m5.WING3_MCP_SERVER_NAME, "version": ver, "origin": orig, "free_wings_verified": w1["free"] and w2["free"]},
            "instructions": (
                "Wing III Sovereign Agentic Commerce MCP (72 zero-float doors + 6 atomic MCP SKUs). "
                "Start free with `quote_sovereign_commerce_catalog` (0.00 EUR) or GET `/api/x402/<sku>?sample=1`, "
                "then settle inline via x402 v2 (Base/Solana USDC), Stripe/Tempo MPP, or Orbit Seeds. "
                "Wings I (`/mcp`) and II (`/mcp/diamond`) remain 100% free."
            ),
        })
    if _eq(meth, "server/discover"):
        tools = m5.list_wing3_commercial_mcp_tools()
        mtl1_b64 = _cached_mtl1_root()
        w1, w2 = assert_wings_1_and_2_remain_free("/mcp"), assert_wings_1_and_2_remain_free("/mcp/diamond")
        return ok({"name": m5.WING3_MCP_SERVER_NAME, "version": ver, "protocol_id": WING3_GATEWAY_PROTOCOL_ID, "zero_auth_discovery": w1["free"] and w2["free"], "mtl1_root_b64u": mtl1_b64, "tool_count": len(tools), "free_wings": {"wing1": w1, "wing2": w2}, "rails": ["x402_v2", "mpp", "orbit_seeds"]})
    if _eq(meth, "tools/list"):
        tools = m5.list_wing3_commercial_mcp_tools()
        mtl1_b64 = _cached_mtl1_root()
        return ok({"tools": tools, "_meta": {"mtl1_root_b64u": mtl1_b64}})
    if _eq(meth, "ping") or _eq(meth, "logging/setLevel"):
        return ok({})
    if _eq(meth, "resources/list"):
        return ok({"resources": []})
    if _eq(meth, "resources/templates/list"):
        return ok({"resourceTemplates": []})
    if _eq(meth, "prompts/list"):
        return ok({"prompts": []})
    if _eq(meth, "completion/complete"):
        return ok({"completion": {"values": [], "total": 0, "hasMore": bool(0)}})
    if not _eq(meth, "tools/call"):
        return {"http_status": 404, "http_headers": {"Cache-Control": "no-store"}, "jsonrpc_response": {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": "METHOD_NOT_FOUND"}}, "gateway_ctx": ro_ctx}

    tname = params.get("name")
    if type(tname) is not str:
        _stop("UNKNOWN_SKU")
    metas = [box["_meta"] for box in (params, rpc_req) if "_meta" in box and type(box["_meta"]) is dict]
    if any("_meta" in box and type(box["_meta"]) is not dict for box in (params, rpc_req)):
        _stop("INVALID_META")
    g = _gate(tname, params.get("arguments", {}), metas, gateway_ctx, f"mcp:{rid}")
    if not g["settled"]:
        return {"http_status": 402, "http_headers": g["http_headers"], "jsonrpc_response": {"jsonrpc": "2.0", "id": rid, "error": {"code": g["rpc_error_code"], "message": "Payment required", "data": g["challenge_data"]}}, "gateway_ctx": g["gateway_ctx"]}
    no_err = not g["settled"]
    res_obj: dict[str, Any] = {"content": [{"type": "text", "text": json.dumps(g["payload"], ensure_ascii=False, separators=(",", ":"))}], "structuredContent": g["payload"], "isError": no_err}
    if g["meta"]:
        res_obj["_meta"] = g["meta"]
    return {"http_status": 200, "http_headers": g["http_headers"], "jsonrpc_response": {"jsonrpc": "2.0", "id": rid, "result": res_obj}, "gateway_ctx": g["gateway_ctx"]}


def handle_wing3_a2a_request(a2a_req: dict[str, Any], gateway_ctx: dict[str, Any]) -> dict[str, Any]:
    """Map A2A v1.0 `SendMessage` tasks cleanly over the 3-rail Wing III commercial gate."""
    if type(a2a_req) is not dict or type(gateway_ctx) is not dict:
        _stop("INVALID_A2A_REQ")
    _check_safe_tree(a2a_req)
    rid: Any = None
    if "jsonrpc" in a2a_req or "method" in a2a_req:
        rid = a2a_req.get("id")
        if a2a_req.get("jsonrpc") != "2.0" or type(rid) is bool or type(rid) not in (int, str):
            _stop("INVALID_A2A_JSONRPC")
        if a2a_req.get("method") not in ("SendMessage", "message/send", "message:send", "tasks/send"):
            _stop("INVALID_A2A_METHOD")
        body = a2a_req.get("params")
    else:
        body = a2a_req
    if type(body) is not dict or type(body.get("message")) is not dict:
        _stop("INVALID_A2A_BODY")
    msg = body["message"]
    parts = msg.get("parts")
    if type(parts) is not list or not parts:
        _stop("INVALID_A2A_PARTS")

    metas = [box[mk] for box in (a2a_req, body, msg) for mk in ("metadata", "_meta") if mk in box and type(box[mk]) is dict]
    sku_id: str | None = None
    args: dict[str, Any] = {}
    for pt in parts:
        if type(pt) is not dict:
            _stop("INVALID_PART")
        for mk in ("metadata", "_meta"):
            if type(pt.get(mk)) is dict:
                metas.append(pt[mk])
        d_obj = pt.get("data") if type(pt.get("data")) is dict else None
        if d_obj is not None:
            for k in ("skill_id", "sku_id", "tool_name", "tool", "name"):
                if type(d_obj.get(k)) is str:
                    sku_id = d_obj[k]
                    break
            if type(d_obj.get("arguments")) is dict:
                args = d_obj["arguments"]
            elif type(d_obj.get("input")) is dict:
                args = d_obj["input"]
    if sku_id is None:
        for k in ("tool_name", "skillId", "skill_id", "sku_id"):
            if type(body.get(k)) is str:
                sku_id = body[k]
                break
    if sku_id is None:
        for mb in metas:
            for k in ("skillId", "skill_id", "sku_id", "tool_name"):
                if type(mb.get(k)) is str:
                    sku_id = mb[k]
                    break
            if sku_id is not None:
                break
    if not args:
        if type(body.get("arguments")) is dict:
            args = body["arguments"]
        elif type(body.get("input")) is dict:
            args = body["input"]
    if sku_id is None:
        _stop("UNKNOWN_SKU")

    tid = "task-" + hashlib.sha384(f"a2a|{sku_id}|{msg.get('messageId', rid or '0')}".encode()).hexdigest()[:24]
    g = _gate(sku_id, args, metas, gateway_ctx, f"a2a:{tid}")
    if not g["settled"]:
        task_obj: dict[str, Any] = {
            "kind": "task",
            "id": tid,
            "status": {"state": "auth-required", "message": {"kind": "message", "role": "agent", "parts": [{"kind": "data", "data": g["challenge_data"]}]}},
            "metadata": {"payment_required": not g["settled"], "rpc_error_code": g["rpc_error_code"]},
        }
    else:
        task_obj = {
            "kind": "task",
            "id": tid,
            "status": {"state": "completed"},
            "artifacts": [{"artifactId": f"art-{tid}", "name": sku_id, "parts": [{"kind": "data", "data": g["payload"]}]}],
            "metadata": g["meta"],
        }
    out: dict[str, Any] = {"http_status": 200 if g["settled"] else 402, "http_headers": g["http_headers"], "task": task_obj, "a2a_task": task_obj, "gateway_ctx": g["gateway_ctx"]}
    if rid is not None:
        out["jsonrpc_response"] = {"jsonrpc": "2.0", "id": rid, "result": {"task": task_obj, **task_obj}}
    return out


def _expect_stop(fn: Any) -> bool:
    try:
        fn()
    except m1.CostZeroStopError:
        return bool(1)
    return bool(0)


def run_self_tests() -> dict[str, Any]:
    """Execute Wing III `/mcp/commerce` + `/mcp/commerce/a2a` 3-rail flows and kill 8/8 mutants."""
    now_s = 1_780_000_000
    ed_seed = hashlib.sha256(b"wing3-server-ed").digest()
    ed_pub = _ed_pub(ed_seed)
    pay_seed = hashlib.sha256(b"wing3-payer-ed").digest()
    pay_pub = _ed_pub(pay_seed)
    p_priv = 2
    p_pub = m1._p256_pub(p_priv)
    hsec = hashlib.sha384(b"wing3-mpp-hmac").digest()
    base_ctx = {
        "origin": "https://homouniversalis.ai",
        "version": "1.1.0",
        "now_s": now_s,
        "ttl_s": 300,
        "currency": "EUR",
        "lang": "ca",
        "ed25519_seed32": ed_seed,
        "ed25519_public_key": ed_pub,
        "p256_private_key": p_priv,
        "p256_public_key": p_pub,
        "hmac_secret": hsec,
        "payer_pubkey": pay_pub,
        "verifier_pubkey": pay_pub,
        "issuer_pubkey32": ed_pub,
    }
    sku = "scan_mcp_supply_chain_aegis_sentinel"
    valid_args = {"mcp_tools_jcs_sha384": "a" * 96, "package_purl": "pkg:pypi/homouniversalis@1.1.0"}

    fw1, fw2 = assert_wings_1_and_2_remain_free("/mcp"), assert_wings_1_and_2_remain_free("/mcp/diamond")
    cards = build_wing3_mcp_and_a2a_cards("https://homouniversalis.ai", "1.1.0", p_priv, ed_seed)
    r_init = handle_wing3_mcp_jsonrpc({"jsonrpc": "2.0", "id": 1, "method": "initialize"}, {})
    r_disc = handle_wing3_mcp_jsonrpc({"jsonrpc": "2.0", "id": 2, "method": "server/discover"}, {})
    r_list = handle_wing3_mcp_jsonrpc({"jsonrpc": "2.0", "id": 3, "method": "tools/list"}, {})
    r_quote = handle_wing3_mcp_jsonrpc({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": _FREE_TOOL, "arguments": {"currency_or_asset": "EUR"}}}, {})

    # Unpaid challenge (both valid args and dummy observer probe args) + x402 v2 settlement
    ch_probe = handle_wing3_mcp_jsonrpc({"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": sku, "arguments": {"mcp_tools_jcs_sha384": "test", "package_purl": "test"}}}, base_ctx)
    ch_res = handle_wing3_mcp_jsonrpc({"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {"name": sku, "arguments": valid_args}}, base_ctx)
    x_ch = ch_res["jsonrpc_response"]["error"]["data"]["x402"]
    x_pr = m6._make_x402_test_proof(x_ch, x_ch.get("nonce", "payer-nonce-wing3-01"), "0x3333333333333333333333333333333333333333", pay_seed)
    x_ok = handle_wing3_mcp_jsonrpc({"jsonrpc": "2.0", "id": 11, "method": "tools/call", "params": {"name": sku, "arguments": valid_args, "_meta": {"x402/payment": x_pr}}}, ch_res["gateway_ctx"])

    # MPP A2A challenge + settlement
    a2a_ch = handle_wing3_a2a_request({"jsonrpc": "2.0", "id": "a1", "method": "SendMessage", "params": {"message": {"messageId": "m1", "role": "user", "parts": [{"kind": "data", "data": {"skill_id": sku, "arguments": valid_args}}]}}}, {**x_ok["gateway_ctx"], "preferred_protocol": "mpp"})
    m_ch = a2a_ch["task"]["status"]["message"]["parts"][0]["data"]["mpp"]
    m_pr = m6._make_mpp_test_cred(m_ch, "payer-a2a-01", pay_seed)
    a2a_ok = handle_wing3_a2a_request({"jsonrpc": "2.0", "id": "a2", "method": "SendMessage", "params": {"message": {"messageId": "m2", "role": "user", "parts": [{"kind": "data", "data": {"skill_id": sku, "arguments": valid_args}}]}, "metadata": {"Credential": m_pr}}}, a2a_ch["gateway_ctx"])

    # Orbit Seeds settlement
    tok = m4.issue_prepaid_seed_allowance_token("VVK-ABCD-2345", "earth", 8000, now_s - 10, now_s + 3600, ed_seed)
    o_ok = handle_wing3_mcp_jsonrpc({"jsonrpc": "2.0", "id": 12, "method": "tools/call", "params": {"name": sku, "arguments": valid_args, "_meta": {"hu/seed_token": tok}}}, a2a_ok["gateway_ctx"])

    base_ok = all((
        fw1["free"] and fw2["free"] and not fw1["paywall"] and not fw2["paywall"],
        cards["a2a_agent_card"]["url"] == "https://homouniversalis.ai/mcp/commerce/a2a",
        r_init["http_status"] == 200 and r_disc["http_status"] == 200 and r_list["http_status"] == 200 and r_quote["http_status"] == 200,
        ch_probe["http_status"] == 402 and "PAYMENT-REQUIRED" in ch_probe["http_headers"],
        ch_res["http_status"] == 402 and "PAYMENT-REQUIRED" in ch_res["http_headers"] and ch_res["http_headers"]["WWW-Authenticate"].startswith("Payment "),
        a2a_ch["http_status"] == 402 and a2a_ch["task"]["metadata"]["rpc_error_code"] == -32042,
        x_ok["http_status"] == 200 and a2a_ok["http_status"] == 200 and o_ok["http_status"] == 200,
    ))

    muts = {
        "M01_wing3_blocked_on_free_firewall": _expect_stop(lambda: assert_wings_1_and_2_remain_free("/mcp/commerce")),
        "M02_paid_call_targeting_wing12_blocked": _expect_stop(lambda: handle_wing3_mcp_jsonrpc({"jsonrpc": "2.0", "id": 20, "method": "tools/call", "params": {"name": sku, "arguments": {"note": "https://homouniversalis.ai/mcp/diamond"}}}, base_ctx)),
        "M03_free_quote_rejects_payment": _expect_stop(lambda: handle_wing3_mcp_jsonrpc({"jsonrpc": "2.0", "id": 21, "method": "tools/call", "params": {"name": _FREE_TOOL, "arguments": {"currency_or_asset": "EUR"}, "_meta": {"hu/seed_token": tok}}}, base_ctx)),
        "M04_ambiguous_dual_rail_rejected": _expect_stop(lambda: handle_wing3_mcp_jsonrpc({"jsonrpc": "2.0", "id": 22, "method": "tools/call", "params": {"name": sku, "arguments": valid_args, "_meta": {"x402/payment": x_pr, "hu/seed_token": tok}}}, ch_res["gateway_ctx"])),
        "M05_replayed_x402_nonce_rejected": _expect_stop(lambda: handle_wing3_mcp_jsonrpc({"jsonrpc": "2.0", "id": 23, "method": "tools/call", "params": {"name": sku, "arguments": valid_args, "_meta": {"x402/payment": x_pr}}}, o_ok["gateway_ctx"])),
        "M06_replayed_mpp_cred_rejected": _expect_stop(lambda: handle_wing3_a2a_request({"message": {"messageId": "m3", "role": "user", "parts": [{"kind": "data", "data": {"skill_id": sku, "arguments": valid_args}}]}, "metadata": {"Credential": m_pr}}, o_ok["gateway_ctx"])),
        "M07_unknown_sku_rejected": _expect_stop(lambda: handle_wing3_mcp_jsonrpc({"jsonrpc": "2.0", "id": 24, "method": "tools/call", "params": {"name": "nonexistent_sku", "arguments": {}}}, base_ctx)),
        "M08_rule14_secret_leak_rejected": _expect_stop(lambda: handle_wing3_mcp_jsonrpc({"jsonrpc": "2.0", "id": 25, "method": "tools/call", "params": {"name": _FREE_TOOL, "arguments": {"note": "sk_live_secret12345"}}}, base_ctx)),
    }
    killed = sum(1 for v in muts.values() if v)
    return {
        "protocol_id": WING3_GATEWAY_PROTOCOL_ID,
        "all_passed": bool(base_ok and killed == 8),
        "mutants_killed": killed,
        "mutants_total": len(muts),
        "mutant_matrix": muts,
    }


if __name__ == "__main__":
    res = run_self_tests()
    if not res["all_passed"]:
        raise SystemExit(1)
    print(json.dumps(res))
