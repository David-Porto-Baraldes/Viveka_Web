# SPDX-FileCopyrightText: 2026 David Porto Baraldés (Homo Universalis / Viveka)
# SPDX-License-Identifier: Apache-2.0
"""Cathedral 6 (M6): Unified Pacioli 50/25/25 Double-Entry Settlement Notary."""

from __future__ import annotations

import copy
from fractions import Fraction
import hashlib
import hmac
import json
import re
from typing import Any

import sys as _hu_sy; _hu_sy.path.append(__file__.rsplit("/", 1)[0] + "/../..")
from logic.sovereign_commerce import (
    commerce_jcs_crypto_pricing_kernel as m1,
    enterprise_sku_catalog_and_sanctuary as m5,
    mpp_rfc9110_mcp_challenge_engine as m3,
    sovereign_seed_meter_and_voucher_gate as m4,
    x402_v2_mcp_http_protocol_engine as m2,
)

__all__ = [
    "COMMERCE_SETTLEMENT_PROTOCOL_ID",
    "settle_commercial_tool_payment",
    "verify_commercial_settlement_receipt",
    "audit_pacioli_50_25_25_ledger",
    "run_self_tests",
]

COMMERCE_SETTLEMENT_PROTOCOL_ID = "HU-PACIOLI-X402-MPP-SETTLEMENT-v1"
_RAILS = ("x402_v2", "mpp", "orbit_seeds")
_ACCS = (
    "ASSET:RAIL_SETTLEMENT",
    "EQUITY:SOVEREIGN_FORGE_50",
    "LIABILITY:DEMETER_GRANARY_25",
    "LIABILITY:PERSEPHONE_GRANARY_25",
)
_MAX_ENTRIES = 4096
_MAX_TIME_S = (1 << 62) - 1
_GENESIS_HEX = hashlib.sha384(b"").hexdigest()
_ZERO_Q = Fraction(0, 1)
_ZERO_S = "0/1"
_HEX96_RE = re.compile(r"\A[0-9a-f]{96}\Z")
_SAFE_TX_RE = re.compile(r"\A[A-Za-z0-9._:/~-]{4,160}\Z")

_LIST_KEYS = ("settled_ids", "proof_anchors", "tx_refs", "tx_refs_canon", "x402_spent_nonces", "mpp_consumed_ids")
_TOT_KEYS = ("total_debits_q", "total_credits_q", "forge_50_q", "demeter_25_q", "persephone_25_q", "net_revenue_q")
_LEDGER_K = frozenset(("protocol_id", "entries", "orbit_seed_ledger", "merkle_root_hex", "tree_size", "totals_q") + _LIST_KEYS)
_ENTRY_K = frozenset((
    "protocol_id", "settlement_id", "leaf_index", "settled_at_s", "tool_name", "sku_id", "rail",
    "currency", "tx_ref", "tx_ref_canon", "proof_anchor", "net_eur_q", "forge_q", "demeter_q",
    "persephone_q", "total_debits_q", "total_credits_q", "journal",
))
_JLINE_K = frozenset(("account", "side", "debit_q", "credit_q"))
_CORE_K = frozenset(("protocol_id", "entry", "tree_size", "merkle_root_hex", "merkle_proof_b64", "meta_digest_hex"))
_RCPT_K = frozenset(("protocol_id", "settlement_id", "core", "es256_sig_b64", "ed25519_sig_b64", "_meta"))
_META_K = frozenset(("x402/payment-response", "Receipt"))


def _stop(code: str) -> Any:
    raise m1.CostZeroStopError(f"COST_ZERO_STOP:{code}") from None


def _eq(a: Any, b: Any) -> bool:
    if type(a) is str and type(b) is str:
        return hmac.compare_digest(a.encode(), b.encode())
    return type(a) is bytes and type(b) is bytes and hmac.compare_digest(a, b)


def _in_seq(val: str, seq: list[str]) -> bool:
    vb, hit = val.encode(), 0
    for item in seq:
        if type(item) is str:
            hit |= int(hmac.compare_digest(vb, item.encode()))
    return bool(hit)


def _ed_pub(seed32: bytes) -> bytes:
    a, _ = m1._ed_expand(seed32)
    return m1._ed_encode(m1._ed_mul(a))


def _canon_q(raw: Any) -> Fraction | None:
    if type(raw) is not str or not raw:
        return None
    try:
        q = m1.parse_exact_rational(raw)
        return q if _eq(raw, m1.format_rational(q)) else None
    except Exception:
        return None


def _req_q(raw: Any, code: str) -> Fraction:
    q = _canon_q(raw)
    return _stop(code) if q is None else q


def _no_pii_jcs(obj: Any) -> bytes | None:
    try:
        raw = m1.canonicalize_jcs(obj)
    except Exception:
        return None
    low = raw.lower()
    if any(t in low for t in (b"sk_live_", b"sk_test_", b"bearer ", b"-----begin", b"@gmail.", b"@hotmail.")):
        return None
    return raw


def _norm_tx(raw_tx: Any, rail: str) -> tuple[str, str]:
    if type(raw_tx) is not str or not _SAFE_TX_RE.fullmatch(raw_tx):
        _stop("BAD_TX_REF")
    if rail == "x402_v2":
        hx = raw_tx[2:].lower() if raw_tx.lower().startswith("0x") else raw_tx.lower()
        st = hx.lstrip("0")
        if len(hx) < 16 or len(hx) % 2 != 0 or any(c not in "0123456789abcdef" for c in hx) or not st:
            _stop("BAD_HEX_TX")
        return f"0x{hx}", f"tx0:{st}"
    return raw_tx, f"tx0:{raw_tx.lower()}"


def _sid(anchor: str, sku_id: str, tx_canon: str) -> str:
    return hashlib.sha384(m1.canonicalize_jcs({"a": anchor, "s": sku_id, "t": tx_canon})).hexdigest()


def _sku_info(tool_name: str, asset: str) -> tuple[Fraction, Fraction, Fraction, int, int]:
    pol = m5.get_sku_policy_and_price(tool_name, "EUR")
    if pol.get("is_free") is not False:
        _stop("FREE_SKU_NOT_SETTLEABLE")
    eur_q = _req_q(pol["eur_q"], "BAD_SKU_EUR_Q")
    q25 = eur_q * Fraction(1, 4)
    q50 = eur_q - 2 * q25
    req_seeds = int(pol["seeds"])
    at_units = req_seeds if asset == "SEEDS" else int(m1.quote_sku_atomic_and_fiat(eur_q, asset)["atomic_units"])
    if eur_q <= 0 or at_units <= 0 or req_seeds <= 0:
        _stop("BAD_SKU_UNITS")
    return eur_q, q50, q25, at_units, req_seeds


def _check_entry(e: Any, exp_idx: int | None = None) -> tuple[bool, str, tuple[Fraction, Fraction, Fraction, Fraction]]:
    zq = (_ZERO_Q, _ZERO_Q, _ZERO_Q, _ZERO_Q)
    if type(e) is not dict or frozenset(e) != _ENTRY_K or _no_pii_jcs(e) is None:
        return bool(0), "BAD_ENTRY_SCHEMA", zq
    if not _eq(e["protocol_id"], COMMERCE_SETTLEMENT_PROTOCOL_ID) or e["rail"] not in _RAILS:
        return bool(0), "BAD_PROTOCOL_OR_RAIL", zq
    idx, ts = e["leaf_index"], e["settled_at_s"]
    if type(idx) is not int or not (0 <= idx < _MAX_ENTRIES) or (exp_idx is not None and idx != exp_idx):
        return bool(0), "BAD_INDEX", zq
    if type(ts) is not int or not (0 <= ts <= _MAX_TIME_S):
        return bool(0), "BAD_TIME", zq
    sid, anc = e["settlement_id"], e["proof_anchor"]
    if not (type(sid) is str and _HEX96_RE.fullmatch(sid) and type(anc) is str and _HEX96_RE.fullmatch(anc)):
        return bool(0), "BAD_HASH", zq
    if any(type(e[k]) is not str or not (1 <= len(e[k]) <= 180) for k in ("tool_name", "sku_id", "currency", "tx_ref", "tx_ref_canon")):
        return bool(0), "BAD_STR", zq
    if not _eq(e["tool_name"], e["sku_id"]) or not _eq(sid, _sid(anc, e["sku_id"], e["tx_ref_canon"])):
        return bool(0), "SID_MISMATCH", zq
    qs = [_canon_q(e[k]) for k in ("net_eur_q", "forge_q", "demeter_q", "persephone_q", "total_debits_q", "total_credits_q")]
    if any(q is None for q in qs):
        return bool(0), "BAD_Q", zq
    nq, fq, dq, pq, dr, cr = qs  # type: ignore[misc]
    q25 = nq * Fraction(1, 4)
    if nq <= 0 or (fq, dq, pq, dr, cr) != (nq - 2 * q25, q25, q25, nq, nq):
        return bool(0), "PACIOLI_SPLIT_MISMATCH", zq
    jnl = e["journal"]
    exp = ((_ACCS[0], "DR", nq, _ZERO_Q), (_ACCS[1], "CR", _ZERO_Q, fq), (_ACCS[2], "CR", _ZERO_Q, dq), (_ACCS[3], "CR", _ZERO_Q, pq))
    if type(jnl) is not list or len(jnl) != 4:
        return bool(0), "BAD_JOURNAL", zq
    sdr, scr = _ZERO_Q, _ZERO_Q
    for ln, (ea, es, edr, ecr) in zip(jnl, exp):
        if type(ln) is not dict or frozenset(ln) != _JLINE_K:
            return bool(0), "BAD_JLINE", zq
        ldr, lcr = _canon_q(ln["debit_q"]), _canon_q(ln["credit_q"])
        if ldr != edr or lcr != ecr or not _eq(ln["account"], ea) or not _eq(ln["side"], es):
            return bool(0), "BAD_JLINE_VAL", zq
        sdr, scr = sdr + ldr, scr + lcr
    if sdr != scr or sdr != nq:
        return bool(0), "UNBALANCED_JOURNAL", zq
    return bool(1), "OK", (nq, fq, dq, pq)


def audit_pacioli_50_25_25_ledger(ledger_state: dict[str, Any]) -> dict[str, Any]:
    """Audit Pacioli 50/25/25 double-entry conservation and RFC 6962 SHA-384 Merkle root."""
    fail = {"protocol_id": COMMERCE_SETTLEMENT_PROTOCOL_ID, "tree_size": 0, "merkle_root_hex": _GENESIS_HEX, **{k: _ZERO_S for k in _TOT_KEYS}}
    if type(ledger_state) is not dict or frozenset(ledger_state) != _LEDGER_K or _no_pii_jcs(ledger_state) is None:
        return {**fail, "valid": bool(0), "reason": "BAD_LEDGER_SCHEMA"}
    if not _eq(ledger_state["protocol_id"], COMMERCE_SETTLEMENT_PROTOCOL_ID):
        return {**fail, "valid": bool(0), "reason": "BAD_PROTOCOL"}
    entries, tsz, tots = ledger_state["entries"], ledger_state["tree_size"], ledger_state["totals_q"]
    if type(entries) is not list or type(tsz) is not int or not (0 <= tsz <= _MAX_ENTRIES) or len(entries) != tsz:
        return {**fail, "valid": bool(0), "reason": "BAD_TREE_SIZE"}
    if (ledger_state["orbit_seed_ledger"] is not None and type(ledger_state["orbit_seed_ledger"]) is not dict) or type(tots) is not dict or frozenset(tots) != frozenset(_TOT_KEYS):
        return {**fail, "valid": bool(0), "reason": "BAD_TOTALS"}
    for lk in _LIST_KEYS:
        sq = ledger_state[lk]
        if type(sq) is not list or len(set(sq)) != len(sq) or any(type(x) is not str or not x for x in sq):
            return {**fail, "valid": bool(0), "reason": "BAD_INDEX_LIST"}
    if any(len(ledger_state[k]) != tsz for k in _LIST_KEYS[:4]):
        return {**fail, "valid": bool(0), "reason": "INDEX_DESYNC"}

    an, af, ad, ap = _ZERO_Q, _ZERO_Q, _ZERO_Q, _ZERO_Q
    leaves: list[bytes] = []
    pairs = tuple(zip(_LIST_KEYS[:4], ("settlement_id", "proof_anchor", "tx_ref", "tx_ref_canon")))
    for i, e in enumerate(entries):
        ok, rsn, (nq, fq, dq, pq) = _check_entry(e, i)
        if not ok or any(not _eq(ledger_state[lk][i], e[ek]) for lk, ek in pairs):
            return {**fail, "valid": bool(0), "reason": rsn if not ok else "INDEX_MISMATCH"}
        an, af, ad, ap = an + nq, af + fq, ad + dq, ap + pq
        leaves.append(m1.canonicalize_jcs(e))

    root_hex = _GENESIS_HEX if tsz == 0 else m1.rfc6962_merkle_root_sha384(leaves).hex()
    if not _eq(ledger_state["merkle_root_hex"], root_hex):
        return {**fail, "valid": bool(0), "reason": "MERKLE_ROOT_MISMATCH"}
    exp_t = (an, an, af, ad, ap, an)
    ok_t = bool(all(_canon_q(tots[k]) == v for k, v in zip(_TOT_KEYS, exp_t)) and af + ad + ap == an and ad == ap and af == 2 * ad)
    if not ok_t:
        return {**fail, "valid": bool(0), "reason": "TOTALS_MISMATCH"}
    return {
        "protocol_id": COMMERCE_SETTLEMENT_PROTOCOL_ID,
        "valid": ok_t,
        "reason": "OK",
        "tree_size": tsz,
        "merkle_root_hex": root_hex,
        **{k: m1.format_rational(v) for k, v in zip(_TOT_KEYS, exp_t)},
    }


def _depth(idx: int, n: int) -> int:
    d = 0
    while n > 1:
        k = 1 << ((n - 1).bit_length() - 1)
        idx, n, d = (idx, k, d + 1) if idx < k else (idx - k, n - k, d + 1)
    return d


def settle_commercial_tool_payment(
    ledger_state: dict[str, Any] | None,
    *,
    tool_name: str,
    rail: str,
    payment_proof: Any,
    challenge_context: dict[str, Any],
    now_s: int,
    p256_private_key: Any,
    ed25519_seed32: bytes,
    verifier_pubkey: Any,
    hmac_secret: bytes | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Settle x402_v2, mpp, or orbit_seeds payment into CoW Pacioli 50/25/25 double-entry treasury."""
    if type(now_s) is not int or not (0 <= now_s <= _MAX_TIME_S) or type(tool_name) is not str or rail not in _RAILS:
        _stop("BAD_ARGS")
    if type(challenge_context) is not dict or type(ed25519_seed32) is not bytes or len(ed25519_seed32) != 32 or payment_proof is None or type(payment_proof) is bool:
        _stop("BAD_PROOF_OR_KEY")
    if _no_pii_jcs(challenge_context) is None or (type(payment_proof) in (dict, str) and _no_pii_jcs(payment_proof) is None):
        _stop("RULE14_REJECTED")

    if ledger_state is None:
        work: dict[str, Any] = {
            "protocol_id": COMMERCE_SETTLEMENT_PROTOCOL_ID,
            "entries": [],
            **{k: [] for k in _LIST_KEYS},
            "orbit_seed_ledger": None,
            "merkle_root_hex": _GENESIS_HEX,
            "tree_size": 0,
            "totals_q": {k: _ZERO_S for k in _TOT_KEYS},
        }
    else:
        aud = audit_pacioli_50_25_25_ledger(ledger_state)
        if aud.get("valid") is not True or aud["tree_size"] >= _MAX_ENTRIES:
            _stop("INVALID_LEDGER")
        work = copy.deepcopy(ledger_state)

    if rail == "x402_v2":
        ch = challenge_context.get("x402_challenge") or challenge_context.get("expected_challenge") or challenge_context
        ver = m2.verify_x402_v2_payment_proof(payment_proof, ch, verifier_pubkey, now_s, set(work["x402_spent_nonces"]))
        net = str(ver.get("network", "eip155:8453"))
        cur = "USDC_BASE" if "8453" in net else "USDT_TON"
        net_q, q50, q25, req_at, _ = _sku_info(tool_name, cur)
        if int(ver.get("amount_paid", ver.get("amount_int", ver.get("amount", 0)))) < req_at:
            _stop("X402_UNDERPAID")
        nonce = str(ver["nonce"])
        if _in_seq(nonce, work["x402_spent_nonces"]):
            _stop("X402_REPLAY")
        work["x402_spent_nonces"].append(nonce)
        raw_tx = challenge_context.get("tx_hash") or ("0x" + hashlib.sha256(m1.canonicalize_jcs({"n": nonce, "s": tool_name})).hexdigest())
        tx_n, tx_c = _norm_tx(raw_tx, rail)
        nat = m2.build_x402_v2_settlement_response(ver, tx_n, now_s, ed25519_seed32)["mcp_meta"]["x402/payment-response"]
        anc = hashlib.sha384(m1.canonicalize_jcs({"n": nonce, "r": rail, "s": tool_name})).hexdigest()
    elif rail == "mpp":
        if type(hmac_secret) is not bytes or len(hmac_secret) < 32:
            _stop("MPP_SECRET_REQUIRED")
        ch = challenge_context.get("mpp_challenge") or challenge_context.get("expected_challenge") or challenge_context
        ver = m3.verify_mpp_credential(payment_proof, ch, verifier_pubkey, hmac_secret, now_s, frozenset(work["mpp_consumed_ids"]))
        if not _eq(str(ver.get("sku_id", tool_name)), tool_name):
            _stop("MPP_SKU_MISMATCH")
        cur = str(ver["currency"])
        net_q, q50, q25, req_at, _ = _sku_info(tool_name, cur)
        if int(ver["amount_atomic"]) < req_at:
            _stop("MPP_UNDERPAID")
        cid = str(ver["id"])
        if _in_seq(cid, work["mpp_consumed_ids"]):
            _stop("MPP_REPLAY")
        work["mpp_consumed_ids"].append(cid)
        raw_tx = challenge_context.get("tx_ref") or f"mpp-{cid[:28]}"
        tx_n, tx_c = _norm_tx(raw_tx, rail)
        nat = m3.build_mpp_settlement_receipt(ver, tx_n, now_s, hmac_secret)
        anc = hashlib.sha384(m1.canonicalize_jcs({"id": cid, "r": rail, "s": tool_name})).hexdigest()
    else:
        if type(payment_proof) is not dict:
            _stop("ORBIT_BAD_PROOF")
        net_q, q50, q25, _, req_seeds = _sku_info(tool_name, "SEEDS")
        if "required_seeds" in challenge_context and challenge_context["required_seeds"] != req_seeds:
            _stop("ORBIT_SEEDS_MISMATCH")
        tb = payment_proof["token_bundle"] if type(payment_proof.get("token_bundle")) is dict else payment_proof
        rid = str(payment_proof.get("request_id") or challenge_context.get("request_id") or "")
        if not rid:
            _stop("ORBIT_NO_REQ_ID")
        new_sub, m_rec = m4.meter_and_deduct_sku_seeds_cow(work["orbit_seed_ledger"], tb, tool_name, req_seeds, rid, now_s, verifier_pubkey)
        if m_rec.get("idempotent_replay") is True:
            _stop("ORBIT_REPLAY")
        work["orbit_seed_ledger"] = new_sub
        cur = "SEEDS"
        tx_n, tx_c = _norm_tx(rid, rail)
        nat = {"protocol": m4.SEED_METER_PROTOCOL_ID, "meter_receipt": m_rec}
        anc = hashlib.sha384(m1.canonicalize_jcs({"rid": rid, "r": rail, "s": tool_name, "tid": m_rec["token_id"]})).hexdigest()

    sid = _sid(anc, tool_name, tx_c)
    if any(_in_seq(v, work[k]) for k, v in zip(_LIST_KEYS[:4], (sid, anc, tx_n, tx_c))):
        _stop("CROSS_RAIL_REPLAY")

    ns, fs, ds = m1.format_rational(net_q), m1.format_rational(q50), m1.format_rational(q25)
    idx = len(work["entries"])
    entry = {
        "protocol_id": COMMERCE_SETTLEMENT_PROTOCOL_ID,
        "settlement_id": sid,
        "leaf_index": idx,
        "settled_at_s": now_s,
        "tool_name": tool_name,
        "sku_id": tool_name,
        "rail": rail,
        "currency": cur,
        "tx_ref": tx_n,
        "tx_ref_canon": tx_c,
        "proof_anchor": anc,
        "net_eur_q": ns,
        "forge_q": fs,
        "demeter_q": ds,
        "persephone_q": ds,
        "total_debits_q": ns,
        "total_credits_q": ns,
        "journal": [
            {"account": _ACCS[0], "side": "DR", "debit_q": ns, "credit_q": _ZERO_S},
            {"account": _ACCS[1], "side": "CR", "debit_q": _ZERO_S, "credit_q": fs},
            {"account": _ACCS[2], "side": "CR", "debit_q": _ZERO_S, "credit_q": ds},
            {"account": _ACCS[3], "side": "CR", "debit_q": _ZERO_S, "credit_q": ds},
        ],
    }
    work["entries"].append(entry)
    for lk, lv in zip(_LIST_KEYS[:4], (sid, anc, tx_n, tx_c)):
        work[lk].append(lv)

    leaves = [m1.canonicalize_jcs(e) for e in work["entries"]]
    tsz = len(leaves)
    root_hex = m1.rfc6962_merkle_root_sha384(leaves).hex()
    pf_b64 = [m1.b64url_encode(p) for p in m1.rfc6962_inclusion_proof_sha384(leaves, idx)]
    work["tree_size"], work["merkle_root_hex"] = tsz, root_hex
    pt = work["totals_q"]
    work["totals_q"] = {k: m1.format_rational(_req_q(pt[k], "TOT") + d) for k, d in zip(_TOT_KEYS, (net_q, net_q, q50, q25, q25, net_q))}

    meta = {
        "x402/payment-response": {"success": len(tx_n) > 0, "transaction": tx_n, "rail": rail, "settled_at_s": now_s, "settlement_id": sid, "native": nat},
        "Receipt": {"status": "settled", "tx_ref": tx_n, "rail": rail, "settled_at_s": now_s, "settlement_id": sid, "native": nat},
    }
    core = {
        "protocol_id": COMMERCE_SETTLEMENT_PROTOCOL_ID,
        "entry": copy.deepcopy(entry),
        "tree_size": tsz,
        "merkle_root_hex": root_hex,
        "merkle_proof_b64": pf_b64,
        "meta_digest_hex": hashlib.sha384(m1.canonicalize_jcs(meta)).hexdigest(),
    }
    core_jcs = m1.canonicalize_jcs(core)
    es_sig = m1.p256_sign_es256_low_s(p256_private_key, core_jcs)
    ed_sig = m1.ed25519_sign(ed25519_seed32, core_jcs)
    return work, {
        "protocol_id": COMMERCE_SETTLEMENT_PROTOCOL_ID,
        "settlement_id": sid,
        "core": core,
        "es256_sig_b64": m1.b64url_encode(es_sig),
        "ed25519_sig_b64": m1.b64url_encode(ed_sig),
        "_meta": meta,
    }


def verify_commercial_settlement_receipt(
    receipt: dict[str, Any],
    p256_public_key: Any,
    ed25519_public_key: bytes,
) -> dict[str, Any]:
    """Verify dual ES256 low-S + Ed25519 receipt signatures, RFC 6962 proof & 50/25/25 entry."""
    no = lambda r, s="": {"valid": bool(0), "reason": r, "settlement_id": s}
    if type(receipt) is not dict or frozenset(receipt) != _RCPT_K or _no_pii_jcs(receipt) is None:
        return no("BAD_SCHEMA")
    sid = receipt["settlement_id"]
    if type(sid) is not str or not _HEX96_RE.fullmatch(sid) or not _eq(receipt["protocol_id"], COMMERCE_SETTLEMENT_PROTOCOL_ID):
        return no("BAD_SID_OR_PROTOCOL")
    core, meta = receipt["core"], receipt["_meta"]
    if type(core) is not dict or frozenset(core) != _CORE_K or type(meta) is not dict or frozenset(meta) != _META_K:
        return no("BAD_CORE_OR_META", sid)
    entry = core["entry"]
    ok_e, rsn, _ = _check_entry(entry)
    if not ok_e or not _eq(entry["settlement_id"], sid):
        return no(rsn if not ok_e else "SID_MISMATCH", sid)
    idx, tsz, r_hex, m_dig = entry["leaf_index"], core["tree_size"], core["merkle_root_hex"], core["meta_digest_hex"]
    if type(tsz) is not int or not (1 <= tsz <= _MAX_ENTRIES) or idx >= tsz:
        return no("BAD_TREE_BOUNDS", sid)
    if not (type(r_hex) is str and _HEX96_RE.fullmatch(r_hex) and _eq(hashlib.sha384(m1.canonicalize_jcs(meta)).hexdigest(), m_dig)):
        return no("META_DIGEST_MISMATCH", sid)
    xm, mm = meta["x402/payment-response"], meta["Receipt"]
    if type(xm) is not dict or type(mm) is not dict or not _eq(xm.get("settlement_id"), sid) or not _eq(mm.get("settlement_id"), sid):
        return no("META_PARITY_MISMATCH", sid)
    pb64 = core["merkle_proof_b64"]
    if type(pb64) is not list or len(pb64) != _depth(idx, tsz):
        return no("BAD_PROOF_DEPTH", sid)
    try:
        pf = [m1.b64url_decode(x) for x in pb64]
        es_b, ed_b = m1.b64url_decode(receipt["es256_sig_b64"]), m1.b64url_decode(receipt["ed25519_sig_b64"])
    except Exception:
        return no("BAD_B64", sid)
    if len(es_b) != 64 or len(ed_b) != 64:
        return no("BAD_SIG_LEN", sid)
    s_int = int.from_bytes(es_b[32:], "big")
    if not (1 <= s_int <= m1._P256_HALF_N):
        return no("ES256_HIGH_S", sid)
    cj = m1.canonicalize_jcs(core)
    ok_es = m1.p256_verify_es256_low_s(p256_public_key, cj, es_b) is True
    ok_ed = m1.ed25519_verify(ed25519_public_key, cj, ed_b) is True
    ok_mk = m1.verify_rfc6962_inclusion_proof_sha384(m1.canonicalize_jcs(entry), idx, tsz, pf, bytes.fromhex(r_hex)) is True
    if not (ok_es and ok_ed and ok_mk):
        return no("CRYPTO_OR_MERKLE_INVALID", sid)
    return {
        "valid": ok_es and ok_ed and ok_mk,
        "reason": "OK",
        "settlement_id": sid,
        "rail": entry["rail"],
        "sku_id": entry["sku_id"],
        "net_eur_q": entry["net_eur_q"],
        "forge_q": entry["forge_q"],
        "demeter_q": entry["demeter_q"],
        "persephone_q": entry["persephone_q"],
        "merkle_root_hex": r_hex,
    }


def _make_x402_test_proof(ch: dict[str, Any], nonce: str, payer: str, ed_seed: bytes) -> dict[str, Any]:
    rail = ch["accepts"][0]
    pre = m2._payment_auth_preimage(
        challenge_id=ch["challenge_id"], expires_at_s=ch["expires_at_s"], resource_url=ch["resource"]["url"],
        scheme="exact", network=rail["network"], asset=rail["asset"], pay_to=rail["payTo"],
        amount_str=rail["amount"], nonce=nonce, payer=payer, alg="ED25519",
    )
    return {
        "x402Version": 2,
        "resource": dict(ch["resource"]),
        "accepted": {k: rail[k] for k in ("scheme", "network", "amount", "asset", "payTo", "maxTimeoutSeconds")},
        "payload": {
            "alg": "ED25519",
            "signature": m1.b64url_encode(m1.ed25519_sign(ed_seed, pre)),
            "authorization": {"challenge_id": ch["challenge_id"], "payer": payer, "payTo": rail["payTo"], "amount": rail["amount"], "nonce": nonce},
        },
    }


def _make_mpp_test_cred(ch: dict[str, Any], payer_ref: str, ed_seed: bytes) -> dict[str, Any]:
    d = ch["jsonrpc_error"]["data"]
    req_obj = json.loads(m1.b64url_decode(d["request"]).decode())
    body = {
        "alg": "Ed25519",
        "amount_atomic": req_obj["amount_atomic"],
        "currency": req_obj["currency"],
        "expires_at_s": d["expires_at_s"],
        "id": d["id"],
        "intent": d["intent"],
        "method": d["method"],
        "payer_ref": payer_ref,
        "realm": d["realm"],
        "request": d["request"],
    }
    sig = m1.b64url_encode(m1.ed25519_sign(ed_seed, m3._DOM_CRED + m1.canonicalize_jcs(body)))
    return {**body, "sig": sig}


def _expect_stop(fn: Any) -> bool:
    try:
        fn()
    except m1.CostZeroStopError:
        return bool(1)
    return bool(0)


def run_self_tests() -> dict[str, Any]:
    """Execute 3-rail Pacioli 50/25/25 settlements and kill 8/8 mutants (M01..M08)."""
    now_s = 1_770_000_100
    p_priv = 2
    p_pub = m1._p256_pub(p_priv)
    ne_sd, pe_sd, oi_sd = hashlib.sha256(b"m6-notary").digest(), hashlib.sha256(b"m6-payer").digest(), hashlib.sha256(b"m6-orbit").digest()
    ne_pu, pe_pu, oi_pu = _ed_pub(ne_sd), _ed_pub(pe_sd), _ed_pub(oi_sd)
    hsec = hashlib.sha384(b"m6-mpp-hmac-secret").digest()
    tname = "scan_mcp_supply_chain_aegis_sentinel"
    pol = m5.get_sku_policy_and_price(tname, "EUR")
    pq = pol["eur_q"]
    unit_q = _req_q(pq, "Q")

    x_ch = m2.build_x402_v2_payment_challenge(
        tname, "https://homouniversalis.ai/mcp/commerce", "Aegis", pq,
        "0x71C7656EC7ab88b098defB751B7401B5f6d8976F", "EQDtFpEwcFAEcRe5mLVh2N6C0x-_hJEM7W61_JLnSF74p4q2",
        "nonce-m6-0001", now_s + 600, ne_sd,
    )
    x_pr = _make_x402_test_proof(x_ch, "nonce-m6-0001", "0x2222222222222222222222222222222222222222", pe_sd)
    s1, r1 = settle_commercial_tool_payment(
        None, tool_name=tname, rail="x402_v2", payment_proof=x_pr, challenge_context=x_ch,
        now_s=now_s, p256_private_key=p_priv, ed25519_seed32=ne_sd, verifier_pubkey=pe_pu, hmac_secret=hsec,
    )

    m_ch = m3.build_mpp_payment_challenge(tname, "homouniversalis.ai", "stripe", "charge", "EUR", pq, "acct_hu", "https://homouniversalis.ai/o/earth/web/portal", now_s, 600, hsec)
    m_pr = _make_mpp_test_cred(m_ch, "payer-mpp-01", pe_sd)
    s2, r2 = settle_commercial_tool_payment(
        s1, tool_name=tname, rail="mpp", payment_proof=m_pr, challenge_context={"mpp_challenge": m_ch, "tx_ref": "tx-shared-m6-01"},
        now_s=now_s + 5, p256_private_key=p_priv, ed25519_seed32=ne_sd, verifier_pubkey=pe_pu, hmac_secret=hsec,
    )

    tb = m4.issue_prepaid_seed_allowance_token("VVK-7788-99AA", "earth", 8000, now_s - 30, now_s + 3600, oi_sd)
    o_ch = {"sku_id": tname, "required_seeds": pol["seeds"], "request_id": "req-m6-orbit-03"}
    s3, r3 = settle_commercial_tool_payment(
        s2, tool_name=tname, rail="orbit_seeds", payment_proof={"request_id": "req-m6-orbit-03", "token_bundle": tb},
        challenge_context=o_ch, now_s=now_s + 10, p256_private_key=p_priv, ed25519_seed32=ne_sd, verifier_pubkey=oi_pu,
    )

    aud = audit_pacioli_50_25_25_ledger(s3)
    pos_ok = bool(
        all(verify_commercial_settlement_receipt(r, p_pub, ne_pu)["valid"] for r in (r1, r2, r3))
        and aud["valid"] and aud["tree_size"] == 3 and _canon_q(aud["net_revenue_q"]) == unit_q * 3
    )

    muts: dict[str, bool] = {}
    muts["M01_cross_rail_replay"] = bool(
        _expect_stop(lambda: settle_commercial_tool_payment(s3, tool_name=tname, rail="x402_v2", payment_proof=x_pr, challenge_context=x_ch, now_s=now_s + 15, p256_private_key=p_priv, ed25519_seed32=ne_sd, verifier_pubkey=pe_pu))
        and _expect_stop(lambda: settle_commercial_tool_payment(s3, tool_name=tname, rail="orbit_seeds", payment_proof={"request_id": "TX-SHARED-M6-01", "token_bundle": tb}, challenge_context={"request_id": "TX-SHARED-M6-01"}, now_s=now_s + 15, p256_private_key=p_priv, ed25519_seed32=ne_sd, verifier_pubkey=oi_pu))
    )
    sm2 = copy.deepcopy(s3)
    sm2["entries"][0]["forge_q"] = m1.format_rational(unit_q)
    muts["M02_one_unit_split_leak"] = not audit_pacioli_50_25_25_ledger(sm2)["valid"]
    sm3 = copy.deepcopy(s3)
    sm3["entries"][1]["journal"][0]["debit_q"] = "99/1"
    muts["M03_unbalanced_journal"] = not audit_pacioli_50_25_25_ledger(sm3)["valid"]
    rm4 = copy.deepcopy(r3)
    eb = bytearray(m1.b64url_decode(rm4["ed25519_sig_b64"]))
    eb[4] ^= 0x55
    rm4["ed25519_sig_b64"] = m1.b64url_encode(bytes(eb))
    muts["M04_forged_receipt_sig"] = not verify_commercial_settlement_receipt(rm4, p_pub, ne_pu)["valid"]
    rm5 = copy.deepcopy(r2)
    esb = m1.b64url_decode(rm5["es256_sig_b64"])
    rm5["es256_sig_b64"] = m1.b64url_encode(esb[:32] + (m1._P256_N - int.from_bytes(esb[32:], "big")).to_bytes(32, "big"))
    muts["M05_high_s_es256_rejected"] = not verify_commercial_settlement_receipt(rm5, p_pub, ne_pu)["valid"]
    rm6 = copy.deepcopy(r3)
    pf0 = bytearray(m1.b64url_decode(rm6["core"]["merkle_proof_b64"][0]))
    pf0[0] ^= 0xFF
    rm6["core"]["merkle_proof_b64"][0] = m1.b64url_encode(bytes(pf0))
    cj6 = m1.canonicalize_jcs(rm6["core"])
    rm6["es256_sig_b64"] = m1.b64url_encode(m1.p256_sign_es256_low_s(p_priv, cj6))
    rm6["ed25519_sig_b64"] = m1.b64url_encode(m1.ed25519_sign(ne_sd, cj6))
    muts["M06_tampered_merkle_proof"] = not verify_commercial_settlement_receipt(rm6, p_pub, ne_pu)["valid"]
    muts["M07_unpaid_tool_bypass"] = _expect_stop(
        lambda: settle_commercial_tool_payment(s3, tool_name=tname, rail="x402_v2", payment_proof=None, challenge_context=x_ch, now_s=now_s + 20, p256_private_key=p_priv, ed25519_seed32=ne_sd, verifier_pubkey=pe_pu)
    )
    snap = m1.canonicalize_jcs(s3)
    st_err = _expect_stop(
        lambda: settle_commercial_tool_payment(s3, tool_name=tname, rail="orbit_seeds", payment_proof={"request_id": "req-m6-bad", "token_bundle": tb}, challenge_context=o_ch, now_s=now_s + 25, p256_private_key=p_priv, ed25519_seed32=ne_sd, verifier_pubkey=ne_pu)
    )
    muts["M08_cow_zero_mutation_on_error"] = bool(st_err and _eq(snap, m1.canonicalize_jcs(s3)))

    killed = sum(1 for v in muts.values() if v)
    return {
        "protocol_id": COMMERCE_SETTLEMENT_PROTOCOL_ID,
        "all_passed": bool(pos_ok and killed == 8),
        "mutants_killed": killed,
        "mutants_total": len(muts),
        "mutant_matrix": muts,
        "tree_size": aud["tree_size"],
        "merkle_root_hex": aud["merkle_root_hex"],
    }


if __name__ == "__main__":
    out = run_self_tests()
    if not out["all_passed"]:
        raise SystemExit(1)
    print(json.dumps(out))
