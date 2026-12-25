# SPDX-FileCopyrightText: 2026 David Porto Baraldés (Homo Universalis / Viveka)
# SPDX-License-Identifier: Apache-2.0
"""Cathedral 6 (M6): EU CRA & EU AI Act Art. 12/19/50 Insurable Liability Notary."""

from __future__ import annotations

import copy
from fractions import Fraction
import hashlib
import hmac
import re
from typing import Mapping, Sequence
import unicodedata

import sys as _hu_sy; _hu_sy.path.append(__file__.rsplit("/", 1)[0] + "/../..")
from logic.kya_mandate_charter import bounded_spend_and_action_mandate_engine as m3
from logic.kya_mandate_charter import kya_jcs_crypto_rational_kernel as m1
from logic.kya_mandate_charter import rail_preauth_and_ros2_gatekeeper as m5
from logic.kya_mandate_charter import shadow_mcp_causal_intent_firewall as m4
from logic.kya_mandate_charter import zk_kya_principal_sanctuary as m2

__all__ = [
    "LIABILITY_NOTARY_PROTOCOL_ID",
    "notarize_insurable_execution_receipt",
    "verify_insurable_execution_receipt",
    "audit_flight_recorder_and_pacioli_ledger",
    "run_self_tests",
]

LIABILITY_NOTARY_PROTOCOL_ID = "HU-LIABILITY-NOTARY-CRA-AIACT-v1"
_ASSESSMENT_MODE_SELF = "SELF_ASSESSED_INTERNAL_NOTARY"
_GENESIS_PREV_SHA384 = "0" * 96
_DAY_SECONDS = 86_400
_MIN_RETENTION_DAYS = 180
_MAX_RETENTION_DAYS = 365_000
_MAX_FLIGHT_ENTRIES = 4096
_P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
_P256_HALF_N = _P256_N >> 1
_INPUT_DEC_BASE = 10**12
_SPLIT_DEC_BASE = 4 * _INPUT_DEC_BASE
_MAX_NET_EUR_Q = Fraction(10**9, 1)
_MAX_TOTAL_EUR_Q = Fraction(10**13, 1)

_JOURNAL_SPEC = (
    ("DEBIT", "ASSET:SETTLEMENT_CLEARING"),
    ("CREDIT", "EQUITY:SOVEREIGN_FORGE_50"),
    ("CREDIT", "LIABILITY:DEMETER_GRANARY_25"),
    ("CREDIT", "LIABILITY:PERSEPHONE_GRANARY_25"),
)

_CHAIN_DOMAIN = b"HU_M6_CHAIN_v1:"
_LEAF_DOMAIN = b"HU_M6_FLIGHT_LEAF_v1:"
_RECEIPT_SIG_DOMAIN = b"HU_M6_LIABILITY_RECEIPT_v1:"

_HEX96_RE = re.compile(r"^[0-9a-f]{96}$")
_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{3,128}$")
_FORBIDDEN_PII_KEY_RE = re.compile(
    r"(?:^|[_-])(?:email|e_mail|mail|phone|tel|iban|swift|bic|ssn|dni|nie|nif|"
    r"passport_no|tax_id|full_name|first_name|last_name|surname|street|address|"
    r"ip_addr|ipv4|ipv6|vvk_id|raw_vvk|secret|private_key|seed|password|bearer|cookie)(?:$|[_-])",
    re.IGNORECASE,
)
_PII_VALUE_RE = re.compile(
    r"\bVVK-[A-Z0-9]{4}-[A-Z0-9]{4}\b|"
    r"\bsk_(?:live|test)_[A-Za-z0-9]{4,}\b|"
    r"\beyJ[A-Za-z0-9_-]{8,}\b|"
    r"\bAIza[0-9A-Za-z_-]{8,}\b|"
    r"\bgh[pousr]_[A-Za-z0-9]{8,}\b|"
    r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}|"
    r"\b[A-Z]{2}[0-9]{2}[A-Z0-9]{11,30}\b|"
    r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b",
    re.IGNORECASE,
)

_TOTALS_KEYS = frozenset(
    "net_eur_q forge_50_q demeter_25_q persephone_25_q debits_total_q credits_total_q".split()
)
_PACIOLI_KEYS = _TOTALS_KEYS | {"journal"}
_FLIGHT_EVENT_KEYS = frozenset(
    "entry_index prev_entry_sha384 entry_sha384 recorded_at_s settlement_id request_id "
    "rail tool_output_sha384 kya_passport_id mandate_id principal_commitment "
    "causal_separation_verified mtl1_root_b64u pacioli_split retention_metadata".split()
)
_RECEIPT_BODY_KEYS = frozenset(
    "protocol receipt_id assessment_mode self_assessment wo13_scope_note "
    "principal_commitment kya_passport_id mandate_id causal_separation_verified "
    "mtl1_root_b64u pacioli_split merkle_inclusion_proof flight_event".split()
)
_STATE_KEYS = frozenset(
    "protocol entries settled_ids request_ids head_entry_sha384 "
    "merkle_root_b64u last_recorded_at_s totals".split()
)
_LINE_KEYS = frozenset("settlement_id side account amount_eur_q".split())
_RETENTION_KEYS = frozenset(
    "retention_days retain_until_s cra_vulnerability_handling "
    "sbom_spdx_sha384 ai_act_art50_disclosure".split()
)


def _stop(code):
    return m1.CostZeroStopError(code)


def _ct_eq(a, b):
    if type(a) is str and type(b) is str:
        return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))
    return type(a) is bytes and type(b) is bytes and hmac.compare_digest(a, b)


def _req_int(v, lo=None, hi=None):
    if type(v) is not int:
        raise _stop("M6_EXACT_INT_REQUIRED")
    iv = m1.require_exact_int(v)
    if (lo is not None and iv < lo) or (hi is not None and iv > hi):
        raise _stop("M6_INT_OUT_OF_RANGE")
    return iv


def _req_bool(v):
    if type(v) is not bool:
        raise _stop("M6_EXACT_BOOL_REQUIRED")
    return v


def _req_str(v, max_len=1024, non_empty=True):
    if type(v) is not str or (non_empty and not v) or len(v) > max_len:
        raise _stop("M6_STR_INVALID")
    if any(unicodedata.category(ch) in ("Cc", "Cf", "Cs") for ch in v):
        raise _stop("M6_CONTROL_OR_BIDI_CHAR_REJECTED")
    return v


def _req_id(v, max_len=128):
    s = _req_str(v, max_len)
    if _SAFE_ID_RE.fullmatch(s) is None:
        raise _stop("M6_ID_FORMAT_INVALID")
    return s


def _req_hex96(v):
    s = _req_str(v, 96)
    if _HEX96_RE.fullmatch(s) is None:
        raise _stop("M6_SHA384_HEX_INVALID")
    return s


def _decode_b64u(s, expected_len=None):
    st = _req_str(s, 4096)
    try:
        raw = m1.b64url_decode(st)
    except Exception as exc:
        raise _stop("M6_B64URL_DECODE_FAILED") from exc
    if not _ct_eq(m1.b64url_encode(raw), st):
        raise _stop("M6_B64URL_NON_CANONICAL")
    if expected_len is not None and len(raw) != expected_len:
        raise _stop("M6_B64URL_BYTE_LEN_MISMATCH")
    return raw


def _parse_q(v, allow_zero, max_val=_MAX_NET_EUR_Q, dec_base=_SPLIT_DEC_BASE):
    if type(v) not in (int, str, Fraction):
        raise _stop("M6_RATIONAL_TYPE_INVALID")
    try:
        rq = m1.parse_exact_rational(v, max_bits=256)
    except Exception as exc:
        raise _stop("M6_RATIONAL_PARSE_FAILED") from exc
    q = Fraction(m1.require_exact_int(rq.numerator), m1.require_exact_int(rq.denominator))
    if q < 0 or (not allow_zero and q <= 0) or q > max_val or dec_base % q.denominator != 0:
        raise _stop("M6_RATIONAL_BOUND_OR_DENOM_INVALID")
    return q


def _enforce_rule14(payload):
    seen = 0

    def _walk(node, depth):
        nonlocal seen
        seen += 1
        if depth > 24 or seen > 512:
            raise _stop("RULE14_BUDGET_EXCEEDED")
        if node is None or type(node) in (bool, int):
            return
        if type(node) is str:
            s = _req_str(node, 4096, False)
            if _PII_VALUE_RE.search(s) or _PII_VALUE_RE.search(unicodedata.normalize("NFKC", s)):
                raise _stop("RULE14_SANCTUARY_PII_DETECTED")
            return
        if isinstance(node, Mapping):
            for k, val in node.items():
                ks = _req_str(k, 128)
                if _FORBIDDEN_PII_KEY_RE.search(ks) or _FORBIDDEN_PII_KEY_RE.search(
                    unicodedata.normalize("NFKC", ks)
                ):
                    raise _stop("RULE14_FORBIDDEN_KEY_DETECTED")
                _walk(val, depth + 1)
            return
        if isinstance(node, (list, tuple)):
            for item in node:
                _walk(item, depth + 1)
            return
        raise _stop("RULE14_UNSUPPORTED_OR_FLOAT_TYPE")

    _walk(payload, 0)
    try:
        return m2.sanitize_kya_payload_rule14(payload)
    except m1.CostZeroStopError:
        raise
    except Exception as exc:
        raise _stop("RULE14_SANCTUARY_VIOLATION") from exc


def _validate_principal_commitment(pc):
    if not isinstance(pc, Mapping) or not (1 <= len(pc) <= 12):
        raise _stop("M6_PRINCIPAL_COMMITMENT_INVALID")
    clean = _enforce_rule14(dict(pc))
    if not isinstance(clean, dict):
        raise _stop("M6_PRINCIPAL_COMMITMENT_TYPE_INVALID")
    has_digest = False
    for k, v in clean.items():
        _req_str(k, 64)
        if type(v) is str:
            _req_str(v, 512)
            if len(v) >= 32 and any(tag in k for tag in ("commitment", "hmac", "digest")):
                has_digest = True
        elif type(v) not in (int, bool):
            raise _stop("M6_PRINCIPAL_COMMITMENT_FIELD_INVALID")
    if not has_digest:
        raise _stop("M6_PRINCIPAL_COMMITMENT_DIGEST_MISSING")
    return clean


def _norm_p256_pub(pub):
    if isinstance(pub, tuple) and len(pub) == 2 and all(type(c) is int and c > 0 for c in pub):
        return pub
    raw = pub if type(pub) is bytes else (_decode_b64u(pub) if type(pub) is str else b"")
    if len(raw) not in (33, 64, 65):
        raise _stop("M6_P256_PUB_INVALID")
    return raw


def _norm_bytes32(val, err):
    if type(val) is bytes and len(val) == 32:
        return val
    if type(val) is str:
        return _decode_b64u(val, 32)
    raise _stop(err)


def _norm_p256_priv(priv):
    if type(priv) is int and 1 <= priv < _P256_N:
        return priv
    if type(priv) is int:
        raise _stop("M6_P256_PRIV_RANGE_INVALID")
    raw = _norm_bytes32(priv, "M6_P256_PRIV_TYPE_INVALID")
    if not (1 <= int.from_bytes(raw, "big") < _P256_N):
        raise _stop("M6_P256_PRIV_RANGE_INVALID")
    return raw


def _strict_low_s_es256(sig_raw):
    if type(sig_raw) is not bytes or len(sig_raw) != 64:
        raise _stop("M6_ES256_RAW64_REQUIRED")
    r, s = int.from_bytes(sig_raw[:32], "big"), int.from_bytes(sig_raw[32:], "big")
    if not (1 <= r < _P256_N) or not (1 <= s <= _P256_HALF_N):
        raise _stop("M6_ES256_HIGH_S_OR_ZERO_REJECTED")
    return sig_raw


def _rfc6962_proof_depth(tree_size, leaf_index):
    n, idx, depth = tree_size, leaf_index, 0
    while n > 1:
        k = 1 << ((n - 1).bit_length() - 1)
        if idx < k:
            n = k
        else:
            idx -= k
            n -= k
        depth += 1
    return depth


def _fmt_totals(net_q, f_q, d_q, p_q):
    ns = m1.format_rational(net_q)
    return {
        "net_eur_q": ns,
        "forge_50_q": m1.format_rational(f_q),
        "demeter_25_q": m1.format_rational(d_q),
        "persephone_25_q": m1.format_rational(p_q),
        "debits_total_q": ns,
        "credits_total_q": ns,
    }


def _build_pacioli_50_25_25(net_q, settlement_id):
    forge_q, dem_q, per_q = net_q * Fraction(1, 2), net_q * Fraction(1, 4), net_q * Fraction(1, 4)
    if forge_q + dem_q + per_q != net_q:
        raise _stop("M6_PACIOLI_CONSERVATION_BROKEN")
    tots = _fmt_totals(net_q, forge_q, dem_q, per_q)
    amts = (tots["net_eur_q"], tots["forge_50_q"], tots["demeter_25_q"], tots["persephone_25_q"])
    return {
        **tots,
        "journal": [
            {"settlement_id": settlement_id, "side": side, "account": acct, "amount_eur_q": amt}
            for (side, acct), amt in zip(_JOURNAL_SPEC, amts)
        ],
    }


def _verify_pacioli_split(ps_obj, settlement_id, rail):
    if not isinstance(ps_obj, Mapping) or set(ps_obj) != _PACIOLI_KEYS:
        raise _stop("M6_PACIOLI_KEYS_INVALID")
    az = _ct_eq(rail, "ROS2")
    vals = {}
    for k in _TOTALS_KEYS:
        s = _req_str(ps_obj[k], 128)
        base = _INPUT_DEC_BASE if k in ("net_eur_q", "debits_total_q", "credits_total_q") else _SPLIT_DEC_BASE
        q = _parse_q(s, az, dec_base=base)
        if not _ct_eq(m1.format_rational(q), s):
            raise _stop("M6_PACIOLI_NON_CANONICAL_RATIONAL_STR")
        vals[k] = (s, q)

    (ns, net_q), (fs, forge_q), (ds, dem_q), (ps, per_q) = (
        vals["net_eur_q"], vals["forge_50_q"], vals["demeter_25_q"], vals["persephone_25_q"]
    )
    deb_q, cred_q = vals["debits_total_q"][1], vals["credits_total_q"][1]
    if forge_q + dem_q + per_q != net_q:
        raise _stop("M6_PACIOLI_SPLIT_SUM_MISMATCH")
    if deb_q != cred_q or deb_q != net_q:
        raise _stop("M6_PACIOLI_DOUBLE_ENTRY_UNBALANCED")
    if 2 * forge_q != net_q or 4 * dem_q != net_q or 4 * per_q != net_q:
        raise _stop("M6_PACIOLI_50_25_25_PROPORTION_VIOLATION")

    journal = ps_obj["journal"]
    if not isinstance(journal, Sequence) or isinstance(journal, (str, bytes)) or len(journal) != 4:
        raise _stop("M6_PACIOLI_JOURNAL_LEN_INVALID")
    for line, (eside, eacct), eamt in zip(journal, _JOURNAL_SPEC, (ns, fs, ds, ps)):
        if not isinstance(line, Mapping) or set(line) != _LINE_KEYS:
            raise _stop("M6_PACIOLI_JOURNAL_LINE_SCHEMA_INVALID")
        if not (
            _ct_eq(_req_id(line["settlement_id"], 120), settlement_id)
            and _ct_eq(_req_str(line["side"], 16), eside)
            and _ct_eq(_req_str(line["account"], 64), eacct)
            and _ct_eq(_req_str(line["amount_eur_q"], 128), eamt)
        ):
            raise _stop("M6_PACIOLI_JOURNAL_LINE_MISMATCH")
    return net_q, forge_q, dem_q, per_q


def _validate_retention_profile(rp, recorded_at_s):
    if not isinstance(rp, Mapping) or not set(rp).issubset(_RETENTION_KEYS) or "retention_days" not in rp:
        raise _stop("M6_RETENTION_PROFILE_INVALID")
    _enforce_rule14(rp)
    days_raw = _req_int(rp["retention_days"], 0, _MAX_RETENTION_DAYS)
    if days_raw < _MIN_RETENTION_DAYS:
        raise _stop("M6_AI_ACT_ART19_RETENTION_BELOW_180D")
    exp_until = recorded_at_s + days_raw * _DAY_SECONDS
    until_s = _req_int(rp["retain_until_s"], 1) if "retain_until_s" in rp else exp_until
    if until_s != exp_until:
        raise _stop("M6_AI_ACT_ART19_RETAIN_UNTIL_MISMATCH")
    cra_v = _req_bool(rp.get("cra_vulnerability_handling"))
    if cra_v is not True:
        raise _stop("M6_CRA_ANNEX_I_VULN_HANDLING_REQUIRED")
    sbom = _req_hex96(rp.get("sbom_spdx_sha384"))
    disc = _req_str(rp.get("ai_act_art50_disclosure"), 512)
    if not _ct_eq(unicodedata.normalize("NFC", disc), disc) or len(disc.strip()) < 8:
        raise _stop("M6_AI_ACT_ART50_DISCLOSURE_INVALID")
    return {
        "retention_days": days_raw,
        "retain_until_s": until_s,
        "cra_vulnerability_handling": cra_v,
        "sbom_spdx_sha384": sbom,
        "ai_act_art50_disclosure": disc,
    }


def _compute_entry_sha384(core):
    return hashlib.sha384(_CHAIN_DOMAIN + m1.canonicalize_jcs(core)).hexdigest()


def _flight_leaf(ev):
    return _LEAF_DOMAIN + m1.canonicalize_jcs(ev)


def _boxes(obj, ver):
    res = [obj]
    for src in (obj, ver):
        if isinstance(src, Mapping):
            if src is not obj:
                res.append(src)
            for k in ("payload", "claims", "body", "authorization", "settlement"):
                if isinstance(sub := src.get(k), Mapping):
                    res.append(sub)
    return res


def _claim(boxes, *keys):
    for box in boxes:
        for k in keys:
            if k in box and box[k] is not None:
                return box[k]
    return None


def _extract_and_bind_m5(auth_token, settlement_evidence, tok_ver, ev_ver):
    tb, eb = _boxes(auth_token, tok_ver), _boxes(settlement_evidence, ev_ver)

    def _match_str(fn, err, *keys):
        tv = fn(_claim(tb, *keys))
        ev_raw = _claim(eb, *keys)
        if ev_raw is not None and not _ct_eq(fn(ev_raw), tv):
            raise _stop(err)
        return tv

    req_id = _match_str(_req_id, "M6_REQUEST_ID_MISMATCH", "request_id")
    rail = _match_str(lambda x: _req_str(x, 32), "M6_RAIL_MISMATCH", "rail")
    kya_id = _match_str(_req_id, "M6_KYA_PASSPORT_ID_MISMATCH", "kya_passport_id", "passport_id")
    mandate_id = _match_str(_req_id, "M6_MANDATE_ID_MISMATCH", "mandate_id")
    mtl1 = _match_str(
        lambda x: _req_str(x, 128),
        "M6_MTL1_ROOT_MISMATCH",
        "mtl1_root_b64u",
        "observed_mtl1_root_b64u",
        "pinned_mtl1_root_b64u",
    )
    _decode_b64u(mtl1, 48)

    sid = _req_id(_claim(eb, "settlement_id", "tx_id", "actuation_id", "evidence_id"), 120)
    pc = _validate_principal_commitment(_claim(tb, "principal_commitment"))
    ev_pc = _claim(eb, "principal_commitment")
    if ev_pc is not None and not _ct_eq(
        m1.canonicalize_jcs(_validate_principal_commitment(ev_pc)),
        m1.canonicalize_jcs(pc),
    ):
        raise _stop("M6_PRINCIPAL_COMMITMENT_MISMATCH")

    causal_ok = _claim(tb, "causal_separation_verified", "causal_intent_verified") is True
    if not causal_ok:
        raise _stop("M6_CAUSAL_SEPARATION_UNVERIFIED")

    az = _ct_eq(rail, "ROS2")
    ta = _claim(tb, "authorized_eur_q", "call_cost_eur_q", "amount_eur_q", "net_eur_q")
    ea = _claim(eb, "net_settled_eur_q", "settled_eur_q", "net_eur_q", "amount_eur_q", "call_cost_eur_q")
    if not az and (ta is None or ea is None):
        raise _stop("M6_SETTLEMENT_AMOUNT_MISSING")
    auth_q = Fraction(0, 1) if (az and ta is None) else _parse_q(ta, az, dec_base=_INPUT_DEC_BASE)
    net_q = auth_q if (az and ea is None) else _parse_q(ea, az, dec_base=_INPUT_DEC_BASE)
    if net_q != auth_q:
        raise _stop("M6_SETTLED_VS_AUTHORIZED_EUR_MISMATCH")

    return {
        "settlement_id": sid,
        "request_id": req_id,
        "rail": rail,
        "net_eur_q": net_q,
        "kya_passport_id": kya_id,
        "mandate_id": mandate_id,
        "mtl1_root_b64u": mtl1,
        "principal_commitment": pc,
        "causal_separation_verified": causal_ok,
    }


def _verify_flight_event(fe):
    if not isinstance(fe, Mapping) or set(fe) != _FLIGHT_EVENT_KEYS:
        raise _stop("M6_FLIGHT_EVENT_KEYS_INVALID")
    _enforce_rule14(fe)
    idx = _req_int(fe["entry_index"], 0, _MAX_FLIGHT_ENTRIES - 1)
    prev_sha = _req_hex96(fe["prev_entry_sha384"])
    is_zero_prev = _ct_eq(prev_sha, _GENESIS_PREV_SHA384)
    if (idx == 0 and not is_zero_prev) or (idx > 0 and is_zero_prev):
        raise _stop("M6_PREV_HASH_GENESIS_VIOLATION")
    entry_sha = _req_hex96(fe["entry_sha384"])
    rec_s = _req_int(fe["recorded_at_s"], 1)
    sid, rid = _req_id(fe["settlement_id"], 120), _req_id(fe["request_id"])
    rail = _req_str(fe["rail"], 32)
    _req_hex96(fe["tool_output_sha384"])
    kya_id, mandate_id = _req_id(fe["kya_passport_id"]), _req_id(fe["mandate_id"])
    pc = _validate_principal_commitment(fe["principal_commitment"])
    causal_ok = _req_bool(fe["causal_separation_verified"])
    if causal_ok is not True:
        raise _stop("M6_FLIGHT_EVENT_CAUSAL_FALSE")
    mtl1 = _req_str(fe["mtl1_root_b64u"], 128)
    _decode_b64u(mtl1, 48)
    _validate_retention_profile(fe["retention_metadata"], rec_s)
    net_q, forge_q, dem_q, per_q = _verify_pacioli_split(fe["pacioli_split"], sid, rail)

    if not _ct_eq(_compute_entry_sha384({k: v for k, v in fe.items() if k != "entry_sha384"}), entry_sha):
        raise _stop("M6_FLIGHT_EVENT_HASH_TAMPERED")
    return {
        "entry_index": idx,
        "prev_entry_sha384": prev_sha,
        "entry_sha384": entry_sha,
        "recorded_at_s": rec_s,
        "settlement_id": sid,
        "request_id": rid,
        "kya_passport_id": kya_id,
        "mandate_id": mandate_id,
        "principal_commitment": pc,
        "causal_separation_verified": causal_ok,
        "mtl1_root_b64u": mtl1,
        "net_q": net_q,
        "forge_q": forge_q,
        "dem_q": dem_q,
        "per_q": per_q,
    }


def _init_or_clone_state(notary_state):
    if notary_state is None:
        return {
            "protocol": LIABILITY_NOTARY_PROTOCOL_ID,
            "entries": [],
            "settled_ids": [],
            "request_ids": [],
            "head_entry_sha384": _GENESIS_PREV_SHA384,
            "merkle_root_b64u": m1.b64url_encode(m1.rfc6962_merkle_root_sha384([])),
            "last_recorded_at_s": 0,
            "totals": {k: "0" for k in _TOTALS_KEYS},
        }
    if audit_flight_recorder_and_pacioli_ledger(notary_state).get("valid") is not True:
        raise _stop("M6_CORRUPT_NOTARY_STATE")
    return copy.deepcopy(dict(notary_state))


def notarize_insurable_execution_receipt(
    notary_state: Mapping[str, object] | None,
    *,
    auth_token: Mapping[str, object],
    settlement_evidence: Mapping[str, object],
    tool_output_sha384: str,
    retention_profile: Mapping[str, object],
    notary_keys_ctx: Mapping[str, object],
    now_s: int,
) -> dict[str, object]:
    """Verify M5 token & settlement, record Pacioli 50/25/25 CoW entry, and dual-sign receipt."""
    ts_now, tool_sha = _req_int(now_s, 1), _req_hex96(tool_output_sha384)
    if not isinstance(auth_token, Mapping) or not isinstance(settlement_evidence, Mapping):
        raise _stop("M6_UPSTREAM_ARTIFACTS_MAPPING_REQUIRED")
    req_ctx = frozenset(
        "gatekeeper_p256_pub gatekeeper_ed25519_pub verifier_pubkeys "
        "notary_p256_priv notary_ed25519_seed32".split()
    )
    if not isinstance(notary_keys_ctx, Mapping) or not (
        req_ctx <= set(notary_keys_ctx) <= (req_ctx | {"notary_p256_pub", "notary_ed25519_pub"})
    ):
        raise _stop("M6_KEYS_CTX_SCHEMA_MISMATCH")

    gk_p256 = _norm_p256_pub(notary_keys_ctx["gatekeeper_p256_pub"])
    gk_ed = _norm_bytes32(notary_keys_ctx["gatekeeper_ed25519_pub"], "M6_GK_ED_PUB_INVALID")
    vpubs = notary_keys_ctx["verifier_pubkeys"]
    if not isinstance(vpubs, Mapping):
        raise _stop("M6_VERIFIER_PUBKEYS_MAPPING_REQUIRED")
    not_p256_priv = _norm_p256_priv(notary_keys_ctx["notary_p256_priv"])
    not_ed_seed = _norm_bytes32(notary_keys_ctx["notary_ed25519_seed32"], "M6_NOTARY_ED_SEED_INVALID")
    not_p256_pub = _norm_p256_pub(notary_keys_ctx["notary_p256_pub"]) if "notary_p256_pub" in notary_keys_ctx else None
    not_ed_pub = (
        _norm_bytes32(notary_keys_ctx["notary_ed25519_pub"], "M6_NOTARY_ED_PUB_INVALID")
        if "notary_ed25519_pub" in notary_keys_ctx
        else None
    )

    base = _init_or_clone_state(notary_state)
    entries = list(base["entries"])
    if len(entries) >= _MAX_FLIGHT_ENTRIES:
        raise _stop("M6_FLIGHT_RECORDER_CAPACITY_EXCEEDED")
    if ts_now < _req_int(base["last_recorded_at_s"], 0):
        raise _stop("M6_FLIGHT_RECORDER_NON_MONOTONIC_TIME")

    ret_clean = _validate_retention_profile(retention_profile, ts_now)
    tok_ver = m5.verify_gatekeeper_authorization_token(auth_token, gk_p256, gk_ed, ts_now)
    if not isinstance(tok_ver, Mapping) or tok_ver.get("valid") is not True:
        raise _stop("M6_M5_AUTH_TOKEN_REJECTED")
    ev_ver = m5.verify_live_settlement_evidence(settlement_evidence, auth_token, vpubs)
    if not isinstance(ev_ver, Mapping) or ev_ver.get("valid") is not True:
        raise _stop("M6_M5_SETTLEMENT_EVIDENCE_REJECTED")

    bound = _extract_and_bind_m5(auth_token, settlement_evidence, tok_ver, ev_ver)
    sid, rid = str(bound["settlement_id"]), str(bound["request_id"])
    settled_ids, request_ids = list(base["settled_ids"]), list(base["request_ids"])
    if any(_ct_eq(x, sid) for x in settled_ids):
        raise _stop("M6_DUPLICATE_SETTLEMENT_REPLAY")
    if any(_ct_eq(x, rid) for x in request_ids):
        raise _stop("M6_DUPLICATE_REQUEST_ID_REPLAY")

    net_q = bound["net_eur_q"]
    pacioli = _build_pacioli_50_25_25(net_q, sid)
    entry_idx = len(entries)
    shared = {
        "kya_passport_id": bound["kya_passport_id"],
        "mandate_id": bound["mandate_id"],
        "principal_commitment": copy.deepcopy(bound["principal_commitment"]),
        "causal_separation_verified": bound["causal_separation_verified"],
        "mtl1_root_b64u": bound["mtl1_root_b64u"],
        "pacioli_split": pacioli,
    }
    core = {
        "entry_index": entry_idx,
        "prev_entry_sha384": str(base["head_entry_sha384"]),
        "recorded_at_s": ts_now,
        "settlement_id": sid,
        "request_id": rid,
        "rail": bound["rail"],
        "tool_output_sha384": tool_sha,
        **shared,
        "retention_metadata": ret_clean,
    }
    entry_sha = _compute_entry_sha384(core)
    flight_ev = {**core, "entry_sha384": entry_sha}

    new_entries = entries + [flight_ev]
    leaves = [_flight_leaf(e) for e in new_entries]
    root_b64u = m1.b64url_encode(m1.rfc6962_merkle_root_sha384(leaves))
    proof_raw = m1.rfc6962_inclusion_proof_sha384(leaves, entry_idx)

    mode = _ASSESSMENT_MODE_SELF
    receipt_body = {
        "protocol": LIABILITY_NOTARY_PROTOCOL_ID,
        "receipt_id": f"rcpt-{sid}",
        "assessment_mode": mode,
        "self_assessment": _ct_eq(mode, _ASSESSMENT_MODE_SELF),
        "wo13_scope_note": m1.WO13_HONEST_SCOPE_NOTE,
        **copy.deepcopy(shared),
        "merkle_inclusion_proof": {
            "tree_size": len(new_entries),
            "leaf_index": entry_idx,
            "root_b64u": root_b64u,
            "proof_b64u": [m1.b64url_encode(p) for p in proof_raw],
        },
        "flight_event": copy.deepcopy(flight_ev),
    }
    _enforce_rule14(receipt_body)
    sig_in = _RECEIPT_SIG_DOMAIN + m1.canonicalize_jcs(receipt_body)
    es_sig = _strict_low_s_es256(m1.p256_sign_es256_low_s(not_p256_priv, sig_in))
    ed_sig = m1.ed25519_sign(not_ed_seed, sig_in)
    receipt = {
        "body": receipt_body,
        "signatures": {
            "es256_b64u": m1.b64url_encode(es_sig),
            "ed25519_b64u": m1.b64url_encode(ed_sig),
        },
    }
    if not_p256_pub is not None and not_ed_pub is not None:
        if verify_insurable_execution_receipt(receipt, not_p256_pub, not_ed_pub).get("valid") is not True:
            raise _stop("M6_NOTARY_KEYPAIR_SELF_VERIFY_FAILED")

    pt = base["totals"]
    tot_net = _parse_q(pt["net_eur_q"], True, _MAX_TOTAL_EUR_Q) + net_q
    if tot_net > _MAX_TOTAL_EUR_Q:
        raise _stop("M6_LEDGER_TOTAL_CAP_EXCEEDED")
    tot_f = _parse_q(pt["forge_50_q"], True, _MAX_TOTAL_EUR_Q) + net_q * Fraction(1, 2)
    tot_d = _parse_q(pt["demeter_25_q"], True, _MAX_TOTAL_EUR_Q) + net_q * Fraction(1, 4)
    tot_p = _parse_q(pt["persephone_25_q"], True, _MAX_TOTAL_EUR_Q) + net_q * Fraction(1, 4)

    next_state = {
        "protocol": LIABILITY_NOTARY_PROTOCOL_ID,
        "entries": new_entries,
        "settled_ids": settled_ids + [sid],
        "request_ids": request_ids + [rid],
        "head_entry_sha384": entry_sha,
        "merkle_root_b64u": root_b64u,
        "last_recorded_at_s": ts_now,
        "totals": _fmt_totals(tot_net, tot_f, tot_d, tot_p),
    }
    return {
        "notary_state": next_state,
        "receipt": receipt,
        "merkle_root_b64u": root_b64u,
        "entry_index": entry_idx,
    }


def verify_insurable_execution_receipt(
    receipt: Mapping[str, object],
    notary_p256_pub: bytes | str | tuple[int, int],
    notary_ed25519_pub: bytes | str,
) -> dict[str, object]:
    """Offline-verify dual signatures, RFC 6962 inclusion proof, Pacioli 50/25/25 & Rule 14."""
    if not isinstance(receipt, Mapping) or set(receipt) != {"body", "signatures"}:
        raise _stop("M6_RECEIPT_ENVELOPE_INVALID")
    _enforce_rule14(receipt)
    p256_pub = _norm_p256_pub(notary_p256_pub)
    ed_pub = _norm_bytes32(notary_ed25519_pub, "M6_NOTARY_ED_PUB_INVALID")

    body, sigs = receipt["body"], receipt["signatures"]
    if (
        not isinstance(body, Mapping)
        or set(body) != _RECEIPT_BODY_KEYS
        or not isinstance(sigs, Mapping)
        or set(sigs) != {"es256_b64u", "ed25519_b64u"}
    ):
        raise _stop("M6_RECEIPT_SCHEMA_INVALID")

    proto_ok = _ct_eq(_req_str(body["protocol"], 64), LIABILITY_NOTARY_PROTOCOL_ID)
    if not proto_ok:
        raise _stop("M6_RECEIPT_PROTOCOL_MISMATCH")
    sa_bool = _req_bool(body["self_assessment"])
    wo13_ok = _ct_eq(_req_str(body["assessment_mode"], 64), _ASSESSMENT_MODE_SELF) and (sa_bool is True)
    if not wo13_ok:
        raise _stop("M6_WO13_SELF_ASSESSMENT_REQUIRED")
    _req_str(body["wo13_scope_note"], 512)

    es_rs = _strict_low_s_es256(_decode_b64u(sigs["es256_b64u"], 64))
    ed_sig = _decode_b64u(sigs["ed25519_b64u"], 64)
    sig_in = _RECEIPT_SIG_DOMAIN + m1.canonicalize_jcs(body)
    es_ok = m1.p256_verify_es256_low_s(p256_pub, sig_in, es_rs) is True
    ed_ok = m1.ed25519_verify(ed_pub, sig_in, ed_sig) is True
    if not (es_ok and ed_ok):
        raise _stop("M6_DUAL_SIGNATURE_VERIFICATION_FAILED")

    fe = body["flight_event"]
    fe_chk = _verify_flight_event(fe)
    if not _ct_eq(_req_id(body["receipt_id"]), f"rcpt-{fe_chk['settlement_id']}"):
        raise _stop("M6_RECEIPT_ID_BINDING_MISMATCH")
    top_pc = _validate_principal_commitment(body["principal_commitment"])
    causal_ok = (_req_bool(body["causal_separation_verified"]) is True) and (
        fe_chk["causal_separation_verified"] is True
    )
    parity_ok = (
        _ct_eq(m1.canonicalize_jcs(top_pc), m1.canonicalize_jcs(fe_chk["principal_commitment"]))
        and _ct_eq(_req_id(body["kya_passport_id"]), str(fe_chk["kya_passport_id"]))
        and _ct_eq(_req_id(body["mandate_id"]), str(fe_chk["mandate_id"]))
        and causal_ok
        and _ct_eq(_req_str(body["mtl1_root_b64u"], 128), str(fe_chk["mtl1_root_b64u"]))
        and _ct_eq(m1.canonicalize_jcs(body["pacioli_split"]), m1.canonicalize_jcs(fe["pacioli_split"]))
    )
    if not parity_ok:
        raise _stop("M6_RECEIPT_FLIGHT_EVENT_PARITY_MISMATCH")

    mp = body["merkle_inclusion_proof"]
    if not isinstance(mp, Mapping) or set(mp) != {"tree_size", "leaf_index", "root_b64u", "proof_b64u"}:
        raise _stop("M6_MERKLE_PROOF_SCHEMA_INVALID")
    tree_size = _req_int(mp["tree_size"], 1, _MAX_FLIGHT_ENTRIES)
    leaf_idx = _req_int(mp["leaf_index"], 0, tree_size - 1)
    if leaf_idx != fe_chk["entry_index"]:
        raise _stop("M6_MERKLE_LEAF_INDEX_MISMATCH")
    exp_root = _decode_b64u(mp["root_b64u"], 48)
    plist = mp["proof_b64u"]
    if (
        not isinstance(plist, Sequence)
        or isinstance(plist, (str, bytes))
        or len(plist) != _rfc6962_proof_depth(tree_size, leaf_idx)
    ):
        raise _stop("M6_MERKLE_PROOF_DEPTH_MISMATCH")
    proof_nodes = [_decode_b64u(node, 48) for node in plist]
    merkle_ok = (
        m1.verify_rfc6962_inclusion_proof_sha384(_flight_leaf(fe), leaf_idx, tree_size, proof_nodes, exp_root)
        is True
    )
    if not merkle_ok:
        raise _stop("M6_MERKLE_INCLUSION_PROOF_INVALID")

    return {
        "valid": all((proto_ok, wo13_ok, es_ok, ed_ok, parity_ok, merkle_ok)),
        "protocol": LIABILITY_NOTARY_PROTOCOL_ID,
        "self_assessment": sa_bool,
        "settlement_id": fe_chk["settlement_id"],
        "entry_index": leaf_idx,
        "tree_size": tree_size,
        "merkle_root_b64u": mp["root_b64u"],
        "net_eur_q": m1.format_rational(fe_chk["net_q"]),
    }


def audit_flight_recorder_and_pacioli_ledger(
    notary_state: Mapping[str, object] | None,
) -> dict[str, object]:
    """Audit full SHA-384 hash chain, RFC 6962 Merkle root, and Exact-Q 50/25/25 totals."""
    if notary_state is None:
        eroot = m1.b64url_encode(m1.rfc6962_merkle_root_sha384([]))
        return {
            "valid": len(eroot) > 0,
            "entry_count": 0,
            "merkle_root_b64u": eroot,
            "total_net_eur_q": "0",
            "total_forge_50_q": "0",
            "total_demeter_25_q": "0",
            "total_persephone_25_q": "0",
        }
    if not isinstance(notary_state, Mapping) or set(notary_state) != _STATE_KEYS:
        raise _stop("M6_STATE_KEYS_INVALID")
    proto_ok = _ct_eq(_req_str(notary_state["protocol"], 64), LIABILITY_NOTARY_PROTOCOL_ID)
    if not proto_ok:
        raise _stop("M6_STATE_PROTOCOL_MISMATCH")

    entries, sids, rids = notary_state["entries"], notary_state["settled_ids"], notary_state["request_ids"]
    if not (isinstance(entries, list) and isinstance(sids, list) and isinstance(rids, list)):
        raise _stop("M6_STATE_LISTS_REQUIRED")
    if len(entries) > _MAX_FLIGHT_ENTRIES or not (len(entries) == len(sids) == len(rids)):
        raise _stop("M6_STATE_CARDINALITY_INVALID")

    _enforce_rule14({k: notary_state[k] for k in ("protocol", "head_entry_sha384", "merkle_root_b64u", "totals")})

    prev_sha, prev_ts = _GENESIS_PREV_SHA384, 0
    seen_s, seen_r, leaves = set(), set(), []
    s_net = s_forge = s_dem = s_per = Fraction(0, 1)

    for idx, ev in enumerate(entries):
        chk = _verify_flight_event(ev)
        if chk["entry_index"] != idx or not _ct_eq(str(chk["prev_entry_sha384"]), prev_sha):
            raise _stop("M6_CHAIN_LINK_BROKEN")
        ts = _req_int(chk["recorded_at_s"], 1)
        if ts < prev_ts:
            raise _stop("M6_CHAIN_TIMESTAMP_REGRESSION")
        sid, rid = str(chk["settlement_id"]), str(chk["request_id"])
        if sid in seen_s or rid in seen_r:
            raise _stop("M6_CHAIN_DUPLICATE_ID")
        st_sid, st_rid = _req_id(sids[idx], 120), _req_id(rids[idx])
        _enforce_rule14([st_sid, st_rid])
        if not (_ct_eq(st_sid, sid) and _ct_eq(st_rid, rid)):
            raise _stop("M6_STATE_ID_LOG_DESYNC")
        seen_s.add(sid)
        seen_r.add(rid)
        prev_sha, prev_ts = str(chk["entry_sha384"]), ts
        s_net, s_forge, s_dem, s_per = (
            s_net + chk["net_q"], s_forge + chk["forge_q"], s_dem + chk["dem_q"], s_per + chk["per_q"]
        )
        if s_net > _MAX_TOTAL_EUR_Q:
            raise _stop("M6_LEDGER_TOTAL_CAP_EXCEEDED")
        leaves.append(_flight_leaf(ev))

    head_ok = _ct_eq(_req_hex96(notary_state["head_entry_sha384"]), prev_sha)
    if not head_ok or _req_int(notary_state["last_recorded_at_s"], 0) != prev_ts:
        raise _stop("M6_STATE_HEAD_OR_TS_MISMATCH")

    exp_root = m1.b64url_encode(m1.rfc6962_merkle_root_sha384(leaves))
    st_root = _req_str(notary_state["merkle_root_b64u"], 128)
    _decode_b64u(st_root, 48)
    root_ok = _ct_eq(st_root, exp_root)
    if not root_ok:
        raise _stop("M6_STATE_MERKLE_ROOT_MISMATCH")

    if s_forge + s_dem + s_per != s_net or 2 * s_forge != s_net or 4 * s_dem != s_net:
        raise _stop("M6_LEDGER_CUMULATIVE_CONSERVATION_BROKEN")

    totals = notary_state["totals"]
    exp_tot = _fmt_totals(s_net, s_forge, s_dem, s_per)
    if not isinstance(totals, Mapping) or set(totals) != _TOTALS_KEYS:
        raise _stop("M6_STATE_TOTALS_SCHEMA_INVALID")
    totals_ok = all(_ct_eq(_req_str(totals[k], 128), v) for k, v in exp_tot.items())
    if not totals_ok:
        raise _stop("M6_STATE_TOTALS_DRIFT")

    return {
        "valid": proto_ok and head_ok and root_ok and totals_ok,
        "entry_count": len(entries),
        "merkle_root_b64u": exp_root,
        "total_net_eur_q": exp_tot["net_eur_q"],
        "total_forge_50_q": exp_tot["forge_50_q"],
        "total_demeter_25_q": exp_tot["demeter_25_q"],
        "total_persephone_25_q": exp_tot["persephone_25_q"],
    }


def _derive_p256_pub(priv):
    qx, qy = m1._p256_pub(priv)
    return b"\x04" + qx.to_bytes(32, "big") + qy.to_bytes(32, "big")


def _derive_ed25519_pub(seed32):
    a, _ = m1._ed_expand(seed32)
    return m1._ed_encode(m1._ed_mul(a))


def _resign_body(body, p256_priv, ed_seed):
    msg = _RECEIPT_SIG_DOMAIN + m1.canonicalize_jcs(body)
    return {
        "body": copy.deepcopy(dict(body)),
        "signatures": {
            "es256_b64u": m1.b64url_encode(m1.p256_sign_es256_low_s(p256_priv, msg)),
            "ed25519_b64u": m1.b64url_encode(m1.ed25519_sign(ed_seed, msg)),
        },
    }


def _expect_stop(fn, substr=""):
    try:
        fn()
    except m1.CostZeroStopError as exc:
        return (not substr) or (substr in str(exc))
    return False


def run_self_tests() -> dict[str, object]:
    """Execute end-to-end M1..M6 Flight-Recorder & Pacioli self-tests, killing 8/8 mutants (M01..M08)."""
    t0 = 1_800_000_000
    (gk_p_sk, gk_p_pk), (_, _), (nt_p_sk, nt_p_pk) = [
        (d := int.from_bytes(hashlib.sha256(f"hu-m6-p256-{b}".encode()).digest(), "big"), _derive_p256_pub(d))
        for b in (1, 2, 3)
    ]
    (gk_e_sk, gk_e_pk), (rl_e_sk, rl_e_pk), (nt_e_sk, nt_e_pk) = [
        (s := hashlib.sha256(f"hu-m6-ed-{b}".encode()).digest(), _derive_ed25519_pub(s))
        for b in (1, 2, 3)
    ]
    pc = m2.mint_zk_principal_commitment(
        "VVK-" + "AB12-" + "CD34", "ES", "SCA_L2", m1.b64url_encode(hashlib.sha256(b"hu-m6-salt-entropy").digest())
    )
    mtl1_res = m4.compute_pinned_tools_mtl1_root(
        [{"name": "settle_order", "description": "Settle M6 order", "inputSchema": {"type": "object"}}]
    )
    mtl1_b64u = str(mtl1_res["mtl1_root_b64u"])
    vpubs = {
        "gatekeeper_p256_pub": gk_p_pk,
        "gatekeeper_ed25519_pub": gk_e_pk,
        "rail_ed25519_pub": rl_e_pk,
    }

    def _synth_pair(idx, amt_str, ts):
        req_id, sid, tid = f"req-m6-0{idx}", f"settle-m6-0{idx}", m1.b64url_encode(hashlib.sha256(f"tok-{idx}".encode()).digest()[:24])
        atomic_u = int(m1.quote_eur_to_atomic_units(amt_str, "EUR")["atomic_units"])
        tbody = {
            "protocol_id": m5.PREAUTH_GATEKEEPER_PROTOCOL_ID,
            "token_id": tid,
            "rail": "mpp",
            "request_id": req_id,
            "kya_passport_id": "kya-" + ("a1b2" * 8),
            "mandate_id": "mandate-m6-01",
            "agent_did": "did:web:homouniversalis.ai:agents:m6",
            "principal_commitment": copy.deepcopy(pc),
            "causal_separation_verified": bool(ts > 0),
            "merchant_id": "merch-eu-01",
            "sku_id": "sku-cra-01",
            "atomic_units": atomic_u,
            "authorized_eur_q": amt_str,
            "cost_eur_q": amt_str,
            "currency_or_asset": "EUR",
            "pay_to_wallet": "acct_eu_01",
            "mtl1_root_b64u": mtl1_b64u,
            "safe_twist_cmd": ["0", "0", "0", "0", "0", "0"],
            "issued_at_s": ts - 5,
            "expires_at_s": ts + 300,
        }
        msg_t = m5._TOK_DOM + m1.canonicalize_jcs(tbody)
        auth_token = {
            "protocol_id": m5.PREAUTH_GATEKEEPER_PROTOCOL_ID,
            "body": tbody,
            "signatures": {
                "es256_b64u": m1.b64url_encode(m1.p256_sign_es256_low_s(gk_p_sk, msg_t)),
                "ed25519_b64u": m1.b64url_encode(m1.ed25519_sign(gk_e_sk, msg_t)),
            },
        }
        evidence = m5._sign_settlement_evidence(auth_token, sid, rl_e_sk, ts)
        return auth_token, evidence, vpubs

    tok1, ev1, vp1 = _synth_pair(1, "100", t0 + 10)
    tok2, ev2, vp2 = _synth_pair(2, "51/2", t0 + 20)

    notary_ctx = {
        "gatekeeper_p256_pub": gk_p_pk,
        "gatekeeper_ed25519_pub": gk_e_pk,
        "verifier_pubkeys": {**vp1, **vp2},
        "notary_p256_priv": nt_p_sk,
        "notary_p256_pub": nt_p_pk,
        "notary_ed25519_seed32": nt_e_sk,
        "notary_ed25519_pub": nt_e_pk,
    }
    ret_ok = {
        "retention_days": 180,
        "cra_vulnerability_handling": t0 > 0,
        "sbom_spdx_sha384": "a" * 96,
        "ai_act_art50_disclosure": "Autonomous agent execution governed by HU-KYA Mandate Charter.",
    }

    out1 = notarize_insurable_execution_receipt(
        None, auth_token=tok1, settlement_evidence=ev1, tool_output_sha384="c" * 96,
        retention_profile=ret_ok, notary_keys_ctx=notary_ctx, now_s=t0 + 10,
    )
    st1, rcpt1 = out1["notary_state"], out1["receipt"]
    out2 = notarize_insurable_execution_receipt(
        st1, auth_token=tok2, settlement_evidence=ev2, tool_output_sha384="d" * 96,
        retention_profile=ret_ok, notary_keys_ctx=notary_ctx, now_s=t0 + 20,
    )
    st2, rcpt2 = out2["notary_state"], out2["receipt"]

    v1 = verify_insurable_execution_receipt(rcpt1, nt_p_pk, nt_e_pk)
    v2 = verify_insurable_execution_receipt(rcpt2, nt_p_pk, nt_e_pk)
    aud = audit_flight_recorder_and_pacioli_ledger(st2)
    base_ok = (
        v1.get("valid") is True
        and v2.get("valid") is True
        and v2.get("self_assessment") is True
        and aud.get("valid") is True
        and aud.get("entry_count") == 2
        and _ct_eq(str(aud.get("total_net_eur_q")), "251/2")
        and _ct_eq(str(aud.get("total_forge_50_q")), "251/4")
        and _ct_eq(str(aud.get("total_demeter_25_q")), "251/8")
        and _ct_eq(str(aud.get("total_persephone_25_q")), "251/8")
    )

    # M01: Double-settlement replay rejected.
    m01 = _expect_stop(
        lambda: notarize_insurable_execution_receipt(
            st1, auth_token=tok1, settlement_evidence=ev1, tool_output_sha384="c" * 96,
            retention_profile=ret_ok, notary_keys_ctx=notary_ctx, now_s=t0 + 15,
        ),
        "M6_DUPLICATE_SETTLEMENT_REPLAY",
    )

    # M02: 1-unit Pacioli split leak rejected even when re-signed.
    b2 = copy.deepcopy(rcpt2["body"])
    ps2 = b2["pacioli_split"]
    ps2["forge_50_q"] = m1.format_rational(m1.parse_exact_rational(str(ps2["forge_50_q"])) + Fraction(1, 100))
    fe2 = b2["flight_event"]
    fe2["pacioli_split"] = copy.deepcopy(ps2)
    fe2["entry_sha384"] = _compute_entry_sha384({k: v for k, v in fe2.items() if k != "entry_sha384"})
    m02 = _expect_stop(
        lambda: verify_insurable_execution_receipt(_resign_body(b2, nt_p_sk, nt_e_sk), nt_p_pk, nt_e_pk),
        "M6_PACIOLI_SPLIT_SUM_MISMATCH",
    )

    # M03: Tampered Flight-Recorder Merkle leaf / root rejected.
    b3 = copy.deepcopy(rcpt2["body"])
    b3["merkle_inclusion_proof"]["root_b64u"] = m1.b64url_encode(b"\xef" * 48)
    bad_st = copy.deepcopy(st2)
    bad_st["entries"][0]["tool_output_sha384"] = "f" * 96
    m03 = _expect_stop(
        lambda: verify_insurable_execution_receipt(_resign_body(b3, nt_p_sk, nt_e_sk), nt_p_pk, nt_e_pk),
        "M6_MERKLE_INCLUSION_PROOF_INVALID",
    ) and _expect_stop(
        lambda: audit_flight_recorder_and_pacioli_ledger(bad_st),
        "M6_FLIGHT_EVENT_HASH_TAMPERED",
    )

    # M04: Forged ES256 or forged Ed25519 signature rejected.
    def _flip_sig(key):
        bad = copy.deepcopy(rcpt2)
        raw = bytearray(m1.b64url_decode(str(bad["signatures"][key])))
        raw[0] ^= 1
        bad["signatures"][key] = m1.b64url_encode(bytes(raw))
        return _expect_stop(
            lambda: verify_insurable_execution_receipt(bad, nt_p_pk, nt_e_pk),
            "M6_DUAL_SIGNATURE_VERIFICATION_FAILED",
        )

    m04 = _flip_sig("es256_b64u") and _flip_sig("ed25519_b64u")

    # M05: High-S ECDSA P-256 signature malleability rejected.
    hs_rcpt = copy.deepcopy(rcpt2)
    rs_orig = m1.b64url_decode(str(hs_rcpt["signatures"]["es256_b64u"]))
    high_s = rs_orig[:32] + (_P256_N - int.from_bytes(rs_orig[32:], "big")).to_bytes(32, "big")
    hs_rcpt["signatures"]["es256_b64u"] = m1.b64url_encode(high_s)
    m05 = _expect_stop(
        lambda: verify_insurable_execution_receipt(hs_rcpt, nt_p_pk, nt_e_pk),
        "M6_ES256_HIGH_S_OR_ZERO_REJECTED",
    )

    # M06: < 180-day EU AI Act Art. 19 retention violation rejected.
    m06 = _expect_stop(
        lambda: notarize_insurable_execution_receipt(
            None, auth_token=tok1, settlement_evidence=ev1, tool_output_sha384="c" * 96,
            retention_profile={**ret_ok, "retention_days": 179}, notary_keys_ctx=notary_ctx, now_s=t0 + 10,
        ),
        "M6_AI_ACT_ART19_RETENTION_BELOW_180D",
    )

    # M07: PII in receipt rejected under Rule 14 Zero-Knowledge Sanctuary.
    b7 = copy.deepcopy(rcpt2["body"])
    b7["wo13_scope_note"] = "Leak user@" + "example.org in receipt"
    m07 = _expect_stop(
        lambda: verify_insurable_execution_receipt(_resign_body(b7, nt_p_sk, nt_e_sk), nt_p_pk, nt_e_pk),
        "RULE14_SANCTUARY_PII_DETECTED",
    )

    # M08: CoW state immutability preserved when verification fails mid-flight.
    snap_jcs = m1.canonicalize_jcs(st1)
    bad_ev = copy.deepcopy(ev2)
    z64 = m1.b64url_encode(b"\x00" * 64)
    for k in ("signature_b64u", "ed25519_b64u", "ed25519_sig_b64u", "rail_sig_ed25519_b64u"):
        if k in bad_ev:
            bad_ev[k] = z64
    if isinstance(bad_ev.get("signatures"), dict):
        bad_ev["signatures"]["ed25519_b64u"] = z64
    m08 = (
        _expect_stop(
            lambda: notarize_insurable_execution_receipt(
                st1, auth_token=tok2, settlement_evidence=bad_ev, tool_output_sha384="d" * 96,
                retention_profile=ret_ok, notary_keys_ctx=notary_ctx, now_s=t0 + 25,
            )
        )
        and _ct_eq(m1.canonicalize_jcs(st1), snap_jcs)
        and (audit_flight_recorder_and_pacioli_ledger(st1).get("entry_count") == 1)
    )

    mutants = (m01, m02, m03, m04, m05, m06, m07, m08)
    killed = sum(1 for m in mutants if m is True)
    return {
        "protocol": LIABILITY_NOTARY_PROTOCOL_ID,
        "all_passed": base_ok and (killed == len(mutants)),
        "mutants_killed": killed,
        "mutants_total": len(mutants),
    }
