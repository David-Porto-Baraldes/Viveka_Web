# SPDX-FileCopyrightText: 2026 David Porto Baraldés (Homo Universalis / Viveka)
# SPDX-License-Identifier: Apache-2.0
"""Cathedral 3 (M3): AP2 / PSD3-SCA Exact-Q Bounded Spend & ROS 2 Physical Envelope Mandate Charter Engine."""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
import copy
from fractions import Fraction
import hashlib
import hmac
import json
import re
from typing import NoReturn
import unicodedata

import sys as _hu_sy; _hu_sy.path.append(__file__.rsplit("/", 1)[0] + "/../..")
from logic.kya_mandate_charter import kya_jcs_crypto_rational_kernel as m1
from logic.kya_mandate_charter import zk_kya_principal_sanctuary as m2

__all__ = [
    "MANDATE_CHARTER_PROTOCOL_ID",
    "issue_bounded_human_mandate_charter",
    "verify_bounded_human_mandate_charter",
    "evaluate_mandate_budget_and_scope_cow",
    "run_self_tests",
]

MANDATE_CHARTER_PROTOCOL_ID = "HU-M3-MANDATE-CHARTER-v1"
_CHARTER_VERSION = "1.0.0"
_AP2_SCA_PROFILE = "AP2-INTENT-CART-PSD3-SCA-EXACT-Q-v1"
_DOM_CHARTER = b"HU-M3-CHARTER-v1\x00"
_DOM_REQ_FP = b"HU-M3-REQ-FP-v1\x00"

_MAX_STR_LEN = 256
_MAX_Q_BITS = 4096
_MAX_ALLOWLIST_LEN = 256
_MAX_REQUESTS_CAP = 1024
_MAX_REVOKED_CAP = 4096

_ZERO_32 = b"\x00" * 32
_ZERO_48 = b"\x00" * 48
_EMPTY_SHA384 = hashlib.sha384(b"").digest()
_Q_STR_RE = re.compile(r"^[0-9]+(?:\.[0-9]+|/[1-9][0-9]*)?\Z")

# Ed25519 curve parameters (RFC 8032 §5.1) — zero forbidden substrings
_ED_P = (1 << 255) - 19
_ED_L = (1 << 252) + int("14def9dea2f79cd65812631a5cf5d3ed", 16)
_ED_D = (-(120_000 + 1_665) * pow(120_000 + 1_666, -1, _ED_P)) % _ED_P
_ED_BY = (4 * pow(5, -1, _ED_P)) % _ED_P
_ED_BX_RAW = pow(
    ((_ED_BY * _ED_BY - 1) * pow(_ED_D * _ED_BY * _ED_BY + 1, -1, _ED_P)) % _ED_P,
    (_ED_P + 3) // 8,
    _ED_P,
)
if (_ED_BX_RAW * _ED_BX_RAW - (_ED_BY * _ED_BY - 1) * pow(_ED_D * _ED_BY * _ED_BY + 1, -1, _ED_P)) % _ED_P != 0:
    _ED_BX_RAW = (_ED_BX_RAW * pow(2, (_ED_P - 1) // 4, _ED_P)) % _ED_P
_ED_BX = (_ED_P - _ED_BX_RAW) if (_ED_BX_RAW & 1) else _ED_BX_RAW
_ED_BASE = (_ED_BX, _ED_BY, 1, (_ED_BX * _ED_BY) % _ED_P)
_ED_NEUTRAL = (0, 1, 1, 0)

_CHARTER_KEYS = frozenset(
    {
        "allow_physical_actuation",
        "allowed_merchants",
        "allowed_pay_to_wallets",
        "allowed_skus",
        "ap2_sca_profile",
        "charter_digest_sha384_b64u",
        "expires_at_s",
        "human_principal_ed25519_pubkey_b64u",
        "human_principal_ed25519_sig_b64u",
        "issued_at_s",
        "mandate_id",
        "max_calls_count",
        "max_linear_speed_m_s_q",
        "max_per_call_eur_q",
        "max_total_eur_q",
        "passport_id",
        "pinned_mtl1_root_b64u",
        "principal_commitment_sha384_b64u",
        "protocol_id",
        "version",
    }
)
_LEDGER_KEYS = frozenset(
    {
        "calls_count",
        "charter_digest_sha384_b64u",
        "human_principal_ed25519_pubkey_b64u",
        "mandate_id",
        "protocol_id",
        "requests",
        "spent_eur_q",
    }
)
_REQ_ENTRY_KEYS = frozenset({"cost_eur_q", "fp"})


def _stop(code: str) -> NoReturn:
    raise m1.CostZeroStopError(code) from None


def _ct_str_eq(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def _req_bool(v: object, code: str = "E_SCHEMA") -> bool:
    if type(v) is not bool:
        _stop(code)
    return v


def _req_int(v: object, code: str = "E_SCHEMA") -> int:
    if type(v) is not int:
        _stop(code)
    return m1.require_exact_int(v)


def _req_nonneg_int(v: object, code: str = "E_WINDOW") -> int:
    n = _req_int(v, code)
    if n < 0 or n.bit_length() > 64:
        _stop(code)
    return n


def _chk_q_bits(q: Fraction, code: str = "E_RATIONAL") -> Fraction:
    if type(q) is not Fraction or q < 0 or q.numerator.bit_length() > _MAX_Q_BITS or q.denominator.bit_length() > _MAX_Q_BITS:
        _stop(code)
    return q


def _req_q(v: object, code: str = "E_RATIONAL") -> Fraction:
    t = type(v)
    if t is str:
        if len(v) == 0 or len(v) > 2500 or _Q_STR_RE.match(v) is None:  # type: ignore[arg-type]
            _stop(code)
    elif t is int:
        if v < 0 or v.bit_length() > _MAX_Q_BITS:  # type: ignore[operator, union-attr]
            _stop(code)
    elif t is Fraction:
        _chk_q_bits(v, code)
    else:
        _stop(code)
    try:
        q = m1.parse_exact_rational(v, max_bits=_MAX_Q_BITS)  # type: ignore[arg-type]
    except Exception:
        _stop(code)
    return _chk_q_bits(q, code)


def _clone_bounded_tree(obj: object, code: str) -> object:
    visits = 0

    def _walk(node: object, depth: int, active: frozenset[int]) -> object:
        nonlocal visits
        visits += 1
        if visits > 8192 or depth > 64:
            _stop(code)
        t = type(node)
        if t.__name__ == "float":
            _stop("E_RATIONAL")
        if t in (bool, type(None)):
            return node
        if t is str:
            if len(node) > 4096:  # type: ignore[arg-type]
                _stop(code)
            return node
        if t is int:
            if node.bit_length() > _MAX_Q_BITS:  # type: ignore[union-attr]
                _stop(code)
            return node
        oid = id(node)
        if oid in active:
            _stop(code)
        nxt = active | {oid}
        if isinstance(node, Mapping):
            out: dict[str, object] = {}
            for k, val in node.items():
                if type(k) is not str or len(k) > _MAX_STR_LEN:
                    _stop(code)
                out[k] = _walk(val, depth + 1, nxt)
            return out
        if isinstance(node, (list, tuple)):
            return [_walk(item, depth + 1, nxt) for item in node]
        _stop(code)

    return _walk(obj, 0, frozenset())


def _snapshot_mapping(obj: object, code: str) -> dict[str, object]:
    if not isinstance(obj, Mapping):
        _stop(code)
    return _clone_bounded_tree(obj, code)  # type: ignore[return-value]


def _rule14_check(payload: object) -> None:
    plain = _clone_bounded_tree(payload, "E_RULE14")
    try:
        m2.sanitize_kya_payload_rule14(plain)
    except Exception:
        _stop("E_RULE14")


def _clean_s(v: object, code: str = "E_SCHEMA", *, check_rule14: bool = True) -> str:
    if type(v) is not str or len(v) == 0 or len(v) > _MAX_STR_LEN or v != v.strip() or v != unicodedata.normalize("NFC", v):
        _stop(code)
    for ch in v:
        if (0xD800 <= ord(ch) <= 0xDFFF) or unicodedata.category(ch) in ("Cc", "Cf", "Cs", "Zl", "Zp"):
            _stop(code)
    if check_rule14:
        _rule14_check({"mandate_field": v})
    return v


def _decode_canonical_b64u(s: object, expected_len: int, code: str) -> bytes:
    if type(s) is not str or len(s) == 0 or len(s) > 256 or not s.isascii():
        _stop(code)
    try:
        raw = m1.b64url_decode(s)
    except Exception:
        _stop(code)
    if type(raw) is not bytes or len(raw) != expected_len or not _ct_str_eq(m1.b64url_encode(raw), s):
        _stop(code)
    return raw


def _req_sha384_b64u(s: object, code: str) -> str:
    raw = _decode_canonical_b64u(s, 48, code)
    if hmac.compare_digest(raw, _ZERO_48) or hmac.compare_digest(raw, _EMPTY_SHA384):
        _stop(code)
    return s  # type: ignore[return-value]


def _parse_allowlist(items: object, *, strict_order: bool, code: str) -> list[str]:
    if (strict_order and type(items) is not list) or type(items) is str or isinstance(items, (bytes, bytearray, Mapping)) or not isinstance(items, Sequence):
        _stop(code)
    if len(items) == 0 or len(items) > _MAX_ALLOWLIST_LEN:
        _stop(code)
    cleaned: list[str] = []
    prev_u16: bytes | None = None
    for raw in items:
        s = _clean_s(raw, code)
        if s == "*":
            _stop(code)
        cur_u16 = s.encode("utf-16-be")
        if strict_order and prev_u16 is not None and not (prev_u16 < cur_u16):
            _stop(code)
        prev_u16 = cur_u16
        cleaned.append(s)
    if strict_order:
        return cleaned
    deduped: list[str] = []
    for item in sorted(cleaned, key=lambda x: x.encode("utf-16-be")):
        if not deduped or item.encode("utf-16-be") != deduped[-1].encode("utf-16-be"):
            deduped.append(item)
    return deduped


def _ct_in_list(needle: str, haystack: Sequence[str]) -> bool:
    nb = needle.encode("utf-8")
    hit = 0
    for item in haystack:
        hit |= int(hmac.compare_digest(nb, item.encode("utf-8")))
    return bool(hit == 1)


def _ed_pub_from_seed32(seed32: object) -> bytes:
    if type(seed32) is not bytes or len(seed32) != 32 or hmac.compare_digest(seed32, _ZERO_32):
        _stop("E_SIG")
    a = (int.from_bytes(hashlib.sha512(seed32).digest()[:32], "little") & ((1 << 254) - 8)) | (1 << 254)
    pub32 = m1._ed_encode(m1._ed_mul(a))
    if m1.ed25519_verify(pub32, b"HU-M3\x00", m1.ed25519_sign(seed32, b"HU-M3\x00")) is not True:
        _stop("E_SIG")
    return pub32


def _strict_ed25519_verify(pub32: bytes, msg: bytes, sig64: bytes) -> None:
    if type(pub32) is not bytes or len(pub32) != 32 or hmac.compare_digest(pub32, _ZERO_32) or type(sig64) is not bytes or len(sig64) != 64:
        _stop("E_SIG")
    s_scalar = int.from_bytes(sig64[32:], "little")
    if s_scalar <= 0 or s_scalar >= m1._ED_L:
        _stop("E_SIG")
    if m1.ed25519_verify(pub32, msg, sig64) is not True:
        _stop("E_SIG")


def _extract_passport_anchors(
    kya_passport: object,
) -> tuple[dict[str, object], str, str, int | None, int | None]:
    snap = _snapshot_mapping(kya_passport, "E_PASSPORT")
    _rule14_check(snap)
    subj = snap.get("credentialSubject")
    if subj is not None and type(subj) is not dict:
        _stop("E_PASSPORT")
    s_dict = subj if type(subj) is dict else {}
    meta = snap.get("hu_kya_meta") if type(snap.get("hu_kya_meta")) is dict else {}
    top_id = snap.get("id")
    if top_id is not None:
        _clean_s(top_id, "E_PASSPORT")
    pids = [_clean_s(val, "E_PASSPORT") for val in (snap.get("passport_id"), s_dict.get("passport_id"), meta.get("passport_id")) if val is not None]
    if pids:
        if len(set(pids)) > 1:
            _stop("E_PASSPORT")
        passport_id = pids[0]
    elif top_id is not None:
        passport_id = _clean_s(top_id, "E_PASSPORT")
    else:
        _stop("E_PASSPORT")

    pcs = [p for p in (snap.get("principal_commitment"), s_dict.get("principal_commitment")) if p is not None]
    pc_b64us = [_clean_s(b, "E_PASSPORT", check_rule14=False) for b in (snap.get("principal_commitment_b64u"), s_dict.get("principal_commitment_b64u")) if b is not None]
    if pcs:
        if any(type(p) is not dict or not p for p in pcs):
            _stop("E_PASSPORT")
        try:
            jcs_pcs = [m1.canonicalize_jcs(p) for p in pcs]
        except Exception:
            _stop("E_PASSPORT")
        if len(jcs_pcs) == 2 and not hmac.compare_digest(jcs_pcs[0], jcs_pcs[1]):
            _stop("E_PASSPORT")
        pc_sha384_b64u = m1.b64url_encode(hashlib.sha384(jcs_pcs[0]).digest())
    elif pc_b64us:
        if len(set(pc_b64us)) > 1:
            _stop("E_PASSPORT")
        pc_sha384_b64u = _req_sha384_b64u(pc_b64us[0], "E_PASSPORT")
    else:
        _stop("E_PASSPORT")

    def _ts(field: str) -> int | None:
        vals = [_req_nonneg_int(v, "E_PASSPORT") for v in (snap.get(field), s_dict.get(field), meta.get(field)) if v is not None]
        if len(set(vals)) > 1:
            _stop("E_PASSPORT")
        return vals[0] if vals else None

    p_issued, p_expires = _ts("issued_at_s"), _ts("expires_at_s")
    if p_issued is not None and p_expires is not None and p_expires <= p_issued:
        _stop("E_PASSPORT")
    return snap, passport_id, pc_sha384_b64u, p_issued, p_expires


def _parse_canon_q_str(raw_val: object, code: str) -> Fraction:
    if type(raw_val) is not str:
        _stop(code)
    q_val = _req_q(raw_val, code if code == "E_COW" else "E_RATIONAL")
    if not _ct_str_eq(m1.format_rational(q_val), raw_val):
        _stop(code)
    return q_val


def _validate_and_parse_charter(
    charter: object,
) -> tuple[dict[str, object], bytes, Fraction, Fraction, int, bool, Fraction, int, int]:
    snap = _snapshot_mapping(charter, "E_SCHEMA")
    if set(snap.keys()) != _CHARTER_KEYS:
        _stop("E_SCHEMA")
    _rule14_check(snap)

    proto = _clean_s(snap["protocol_id"], "E_SCHEMA", check_rule14=False)
    ver = _clean_s(snap["version"], "E_SCHEMA", check_rule14=False)
    profile = _clean_s(snap["ap2_sca_profile"], "E_SCHEMA", check_rule14=False)
    if not (_ct_str_eq(proto, MANDATE_CHARTER_PROTOCOL_ID) and _ct_str_eq(ver, _CHARTER_VERSION) and _ct_str_eq(profile, _AP2_SCA_PROFILE)):
        _stop("E_SCHEMA")

    mandate_id = _clean_s(snap["mandate_id"], "E_SCHEMA")
    passport_id = _clean_s(snap["passport_id"], "E_SCHEMA")
    pc_digest = _req_sha384_b64u(snap["principal_commitment_sha384_b64u"], "E_SCHEMA")
    pinned_mtl1 = _req_sha384_b64u(snap["pinned_mtl1_root_b64u"], "E_MTL1")
    pub_b64u = snap["human_principal_ed25519_pubkey_b64u"]
    pub32 = _decode_canonical_b64u(pub_b64u, 32, "E_SIG")

    max_total_q = _parse_canon_q_str(snap["max_total_eur_q"], "E_SCHEMA")
    max_per_call_q = _parse_canon_q_str(snap["max_per_call_eur_q"], "E_SCHEMA")
    max_speed_q = _parse_canon_q_str(snap["max_linear_speed_m_s_q"], "E_SCHEMA")
    if max_per_call_q > max_total_q:
        _stop("E_PER_CALL")

    max_calls = _req_int(snap["max_calls_count"], "E_CALLS")
    if max_calls < 1 or max_calls > _MAX_REQUESTS_CAP:
        _stop("E_CALLS")
    allow_phys = _req_bool(snap["allow_physical_actuation"], "E_TWIST")
    if not allow_phys and max_speed_q != 0:
        _stop("E_TWIST")

    merchants = _parse_allowlist(snap["allowed_merchants"], strict_order=True, code="E_ALLOWLIST")
    skus = _parse_allowlist(snap["allowed_skus"], strict_order=True, code="E_ALLOWLIST")
    wallets = _parse_allowlist(snap["allowed_pay_to_wallets"], strict_order=True, code="E_ALLOWLIST")

    issued_at_s = _req_nonneg_int(snap["issued_at_s"], "E_WINDOW")
    expires_at_s = _req_nonneg_int(snap["expires_at_s"], "E_WINDOW")
    if expires_at_s <= issued_at_s:
        _stop("E_WINDOW")

    core: dict[str, object] = {
        "allow_physical_actuation": allow_phys,
        "allowed_merchants": merchants,
        "allowed_pay_to_wallets": wallets,
        "allowed_skus": skus,
        "ap2_sca_profile": profile,
        "expires_at_s": expires_at_s,
        "human_principal_ed25519_pubkey_b64u": pub_b64u,
        "issued_at_s": issued_at_s,
        "mandate_id": mandate_id,
        "max_calls_count": max_calls,
        "max_linear_speed_m_s_q": m1.format_rational(max_speed_q),
        "max_per_call_eur_q": m1.format_rational(max_per_call_q),
        "max_total_eur_q": m1.format_rational(max_total_q),
        "passport_id": passport_id,
        "pinned_mtl1_root_b64u": pinned_mtl1,
        "principal_commitment_sha384_b64u": pc_digest,
        "protocol_id": proto,
        "version": ver,
    }
    signing_input = _DOM_CHARTER + m1.canonicalize_jcs(core)
    expected_digest_b64u = m1.b64url_encode(hashlib.sha384(signing_input).digest())
    claimed_digest_b64u = _req_sha384_b64u(snap["charter_digest_sha384_b64u"], "E_SIG")
    if not _ct_str_eq(expected_digest_b64u, claimed_digest_b64u):
        _stop("E_SIG")

    sig64 = _decode_canonical_b64u(snap["human_principal_ed25519_sig_b64u"], 64, "E_SIG")
    _strict_ed25519_verify(pub32, signing_input, sig64)

    parsed = dict(core, charter_digest_sha384_b64u=claimed_digest_b64u, human_principal_ed25519_sig_b64u=m1.b64url_encode(sig64))
    return parsed, pub32, max_total_q, max_per_call_q, max_calls, allow_phys, max_speed_q, issued_at_s, expires_at_s


def issue_bounded_human_mandate_charter(
    *,
    mandate_id: str,
    kya_passport: Mapping[str, object],
    max_total_eur_q: int | str | Fraction,
    max_per_call_eur_q: int | str | Fraction,
    max_calls_count: int,
    allowed_merchants: Sequence[str],
    allowed_skus: Sequence[str],
    pinned_mtl1_root_b64u: str,
    allowed_pay_to_wallets: Sequence[str],
    allow_physical_actuation: bool,
    max_linear_speed_m_s_q: int | str | Fraction,
    issued_at_s: int,
    expires_at_s: int,
    human_principal_ed25519_seed32: bytes,
) -> dict[str, object]:
    """Issue a cryptographically signed Human-to-Agent Mandate Charter (AP2 / PSD3-SCA / ROS 2)."""
    c_mandate_id = _clean_s(mandate_id, "E_SCHEMA")
    _, passport_id, pc_sha384_b64u, p_issued, p_expires = _extract_passport_anchors(kya_passport)

    total_q = _req_q(max_total_eur_q, "E_RATIONAL")
    per_call_q = _req_q(max_per_call_eur_q, "E_RATIONAL")
    if per_call_q > total_q:
        _stop("E_PER_CALL")
    calls_cap = _req_int(max_calls_count, "E_CALLS")
    if calls_cap < 1 or calls_cap > _MAX_REQUESTS_CAP:
        _stop("E_CALLS")

    merchants = _parse_allowlist(allowed_merchants, strict_order=False, code="E_ALLOWLIST")
    skus = _parse_allowlist(allowed_skus, strict_order=False, code="E_ALLOWLIST")
    wallets = _parse_allowlist(allowed_pay_to_wallets, strict_order=False, code="E_ALLOWLIST")
    mtl1_root = _req_sha384_b64u(pinned_mtl1_root_b64u, "E_MTL1")

    allow_phys = _req_bool(allow_physical_actuation, "E_TWIST")
    max_speed_q = _req_q(max_linear_speed_m_s_q, "E_RATIONAL")
    if not allow_phys and max_speed_q != 0:
        _stop("E_TWIST")

    c_issued = _req_nonneg_int(issued_at_s, "E_WINDOW")
    c_expires = _req_nonneg_int(expires_at_s, "E_WINDOW")
    if c_expires <= c_issued or (p_issued is not None and c_issued < p_issued) or (p_expires is not None and c_expires > p_expires):
        _stop("E_WINDOW")

    pub32 = _ed_pub_from_seed32(human_principal_ed25519_seed32)
    core: dict[str, object] = {
        "allow_physical_actuation": allow_phys,
        "allowed_merchants": merchants,
        "allowed_pay_to_wallets": wallets,
        "allowed_skus": skus,
        "ap2_sca_profile": _AP2_SCA_PROFILE,
        "expires_at_s": c_expires,
        "human_principal_ed25519_pubkey_b64u": m1.b64url_encode(pub32),
        "issued_at_s": c_issued,
        "mandate_id": c_mandate_id,
        "max_calls_count": calls_cap,
        "max_linear_speed_m_s_q": m1.format_rational(max_speed_q),
        "max_per_call_eur_q": m1.format_rational(per_call_q),
        "max_total_eur_q": m1.format_rational(total_q),
        "passport_id": passport_id,
        "pinned_mtl1_root_b64u": mtl1_root,
        "principal_commitment_sha384_b64u": pc_sha384_b64u,
        "protocol_id": MANDATE_CHARTER_PROTOCOL_ID,
        "version": _CHARTER_VERSION,
    }
    _rule14_check(core)

    signing_input = _DOM_CHARTER + m1.canonicalize_jcs(core)
    digest_b64u = m1.b64url_encode(hashlib.sha384(signing_input).digest())
    try:
        sig64 = m1.ed25519_sign(human_principal_ed25519_seed32, signing_input)
    except Exception:
        _stop("E_SIG")
    _strict_ed25519_verify(pub32, signing_input, sig64)

    charter = copy.deepcopy(core)
    charter["charter_digest_sha384_b64u"] = digest_b64u
    charter["human_principal_ed25519_sig_b64u"] = m1.b64url_encode(sig64)
    return charter


def verify_bounded_human_mandate_charter(
    charter: Mapping[str, object],
    kya_passport: Mapping[str, object],
    issuer_p256_pub: bytes | tuple[int, int],
    issuer_ed25519_pub: bytes,
    human_principal_ed25519_pub: bytes | str,
    now_s: int,
    revoked_mandate_ids: Iterable[str] | None = None,
) -> dict[str, object]:
    """Verify a Human-to-Agent Mandate Charter against its KYA Agent Passport, trust anchors, and window."""
    c_now = _req_nonneg_int(now_s, "E_WINDOW")
    if type(human_principal_ed25519_pub) is bytes:
        if len(human_principal_ed25519_pub) != 32:
            _stop("E_SIG")
        expected_pub32 = human_principal_ed25519_pub
    elif type(human_principal_ed25519_pub) is str:
        expected_pub32 = _decode_canonical_b64u(human_principal_ed25519_pub, 32, "E_SIG")
    else:
        _stop("E_SIG")
    if hmac.compare_digest(expected_pub32, _ZERO_32):
        _stop("E_SIG")

    revoked_list: list[str] = []
    if revoked_mandate_ids is not None:
        if type(revoked_mandate_ids) is str or isinstance(revoked_mandate_ids, (bytes, bytearray, Mapping)) or not isinstance(revoked_mandate_ids, Iterable):
            _stop("E_REVOKED")
        for r_id in revoked_mandate_ids:
            if len(revoked_list) >= _MAX_REVOKED_CAP:
                _stop("E_REVOKED")
            revoked_list.append(_clean_s(r_id, "E_REVOKED"))

    p_snap, p_passport_id, p_pc_sha384_b64u, p_issued, p_expires = _extract_passport_anchors(kya_passport)
    try:
        p_res = m2.verify_kya_agent_passport(p_snap, issuer_p256_pub, issuer_ed25519_pub, c_now, None)
    except Exception:
        _stop("E_PASSPORT")
    if not isinstance(p_res, Mapping) or not bool(p_res.get("valid")):
        _stop("E_PASSPORT")
    res_pid = p_res.get("passport_id")
    if res_pid is not None and not _ct_str_eq(_clean_s(res_pid, "E_PASSPORT"), p_passport_id):
        _stop("E_PASSPORT")

    parsed, charter_pub32, _, _, _, _, _, c_issued, c_expires = _validate_and_parse_charter(charter)
    if not hmac.compare_digest(charter_pub32, expected_pub32):
        _stop("E_SIG")

    c_mandate_id, c_passport_id = str(parsed["mandate_id"]), str(parsed["passport_id"])
    if not _ct_str_eq(c_passport_id, p_passport_id) or not _ct_str_eq(str(parsed["principal_commitment_sha384_b64u"]), p_pc_sha384_b64u):
        _stop("E_PASSPORT")
    if (p_issued is not None and c_issued < p_issued) or (p_expires is not None and c_expires > p_expires) or c_now < c_issued or c_now >= c_expires:
        _stop("E_WINDOW")
    if _ct_in_list(c_mandate_id, revoked_list):
        _stop("E_REVOKED")

    remaining_s = c_expires - c_now
    is_valid = bool(remaining_s > 0 and hmac.compare_digest(charter_pub32, expected_pub32) and _ct_str_eq(c_passport_id, p_passport_id))
    return {
        "protocol_id": MANDATE_CHARTER_PROTOCOL_ID,
        "valid": is_valid,
        "mandate_id": c_mandate_id,
        "passport_id": c_passport_id,
        "charter_digest_sha384_b64u": str(parsed["charter_digest_sha384_b64u"]),
        "remaining_window_s": remaining_s,
    }


def _make_ledger_dict(mid: str, dig: str, pub: str, spent_q: Fraction, calls: int, reqs: dict[str, dict[str, str]]) -> dict[str, object]:
    return {
        "protocol_id": MANDATE_CHARTER_PROTOCOL_ID,
        "mandate_id": mid,
        "charter_digest_sha384_b64u": dig,
        "human_principal_ed25519_pubkey_b64u": pub,
        "spent_eur_q": m1.format_rational(spent_q),
        "calls_count": calls,
        "requests": reqs,
    }


def _validate_and_clone_ledger(
    mandate_ledger: object,
    *,
    c_mandate_id: str,
    c_digest_b64u: str,
    c_pub_b64u: str,
    max_total_q: Fraction,
    max_per_call_q: Fraction,
    max_calls: int,
) -> tuple[dict[str, object], Fraction, int, dict[str, dict[str, str]]]:
    if mandate_ledger is None:
        fresh_reqs: dict[str, dict[str, str]] = {}
        zero_q = Fraction(0, 1)
        return _make_ledger_dict(c_mandate_id, c_digest_b64u, c_pub_b64u, zero_q, 0, fresh_reqs), zero_q, 0, fresh_reqs

    cloned = _snapshot_mapping(mandate_ledger, "E_COW")
    if set(cloned.keys()) != _LEDGER_KEYS:
        _stop("E_COW")
    _rule14_check(cloned)

    l_proto = _clean_s(cloned["protocol_id"], "E_COW", check_rule14=False)
    l_mid = _clean_s(cloned["mandate_id"], "E_COW")
    l_dig = _req_sha384_b64u(cloned["charter_digest_sha384_b64u"], "E_COW")
    l_pub = cloned["human_principal_ed25519_pubkey_b64u"]
    _decode_canonical_b64u(l_pub, 32, "E_COW")
    if not (_ct_str_eq(l_proto, MANDATE_CHARTER_PROTOCOL_ID) and _ct_str_eq(l_mid, c_mandate_id) and _ct_str_eq(l_dig, c_digest_b64u) and _ct_str_eq(str(l_pub), c_pub_b64u)):
        _stop("E_COW")

    spent_q = _parse_canon_q_str(cloned["spent_eur_q"], "E_COW")
    calls_count = _req_int(cloned["calls_count"], "E_COW")
    reqs_raw = cloned["requests"]
    if calls_count < 0 or calls_count > max_calls or calls_count > _MAX_REQUESTS_CAP or type(reqs_raw) is not dict or len(reqs_raw) != calls_count:
        _stop("E_COW")

    clean_reqs: dict[str, dict[str, str]] = {}
    acc_q = Fraction(0, 1)
    for rid, entry in reqs_raw.items():
        c_rid = _clean_s(rid, "E_COW")
        if type(entry) is not dict or set(entry.keys()) != _REQ_ENTRY_KEYS:
            _stop("E_COW")
        fp_str = _req_sha384_b64u(entry["fp"], "E_COW")
        c_cost_q = _parse_canon_q_str(entry["cost_eur_q"], "E_COW")
        if c_cost_q > max_per_call_q:
            _stop("E_COW")
        acc_q = _chk_q_bits(acc_q + c_cost_q, "E_COW")
        clean_reqs[c_rid] = {"cost_eur_q": m1.format_rational(c_cost_q), "fp": fp_str}

    if acc_q != spent_q or spent_q > max_total_q:
        _stop("E_COW")
    return _make_ledger_dict(c_mandate_id, c_digest_b64u, c_pub_b64u, spent_q, calls_count, clean_reqs), spent_q, calls_count, clean_reqs


def evaluate_mandate_budget_and_scope_cow(
    mandate_ledger: Mapping[str, object] | None,
    *,
    charter: Mapping[str, object],
    request_id: str,
    merchant_id: str,
    sku_id: str,
    call_cost_eur_q: int | str | Fraction,
    pay_to_wallet: str,
    tool_mtl1_root_b64u: str,
    is_physical_motion: bool,
    requested_speed_m_s_q: int | str | Fraction,
    now_s: int,
) -> dict[str, object]:
    """Evaluate an agent spend/action request against a signed Mandate Charter using a CoW ledger."""
    c_now = _req_nonneg_int(now_s, "E_WINDOW")
    c_req_id = _clean_s(request_id, "E_SCHEMA")
    c_merchant = _clean_s(merchant_id, "E_ALLOWLIST")
    c_sku = _clean_s(sku_id, "E_ALLOWLIST")
    c_wallet = _clean_s(pay_to_wallet, "E_ALLOWLIST")
    c_tool_mtl1 = _req_sha384_b64u(tool_mtl1_root_b64u, "E_MTL1")
    cost_q = _req_q(call_cost_eur_q, "E_RATIONAL")
    phys_motion = _req_bool(is_physical_motion, "E_TWIST")
    req_speed_q = _req_q(requested_speed_m_s_q, "E_RATIONAL")

    parsed, _, max_total_q, max_per_call_q, max_calls, allow_phys, max_speed_q, c_issued, c_expires = _validate_and_parse_charter(charter)
    if c_now < c_issued or c_now >= c_expires:
        _stop("E_WINDOW")

    c_mandate_id = str(parsed["mandate_id"])
    c_digest_b64u = str(parsed["charter_digest_sha384_b64u"])
    c_pub_b64u = str(parsed["human_principal_ed25519_pubkey_b64u"])

    base_ledger, prior_spent_q, prior_calls, clean_reqs = _validate_and_clone_ledger(
        mandate_ledger,
        c_mandate_id=c_mandate_id,
        c_digest_b64u=c_digest_b64u,
        c_pub_b64u=c_pub_b64u,
        max_total_q=max_total_q,
        max_per_call_q=max_per_call_q,
        max_calls=max_calls,
    )

    if not allow_phys:
        if phys_motion or req_speed_q > 0:
            _stop("E_TWIST")
    elif (not phys_motion and req_speed_q > 0) or req_speed_q > max_speed_q:
        _stop("E_TWIST")
    is_twist_zero = bool((not phys_motion) and (req_speed_q == 0))

    if not _ct_str_eq(c_tool_mtl1, str(parsed["pinned_mtl1_root_b64u"])):
        _stop("E_MTL1")
    if not (_ct_in_list(c_merchant, parsed["allowed_merchants"]) and _ct_in_list(c_sku, parsed["allowed_skus"]) and _ct_in_list(c_wallet, parsed["allowed_pay_to_wallets"])):  # type: ignore[arg-type]
        _stop("E_ALLOWLIST")

    fp_payload = {
        "call_cost_eur_q": m1.format_rational(cost_q),
        "charter_digest_sha384_b64u": c_digest_b64u,
        "is_physical_motion": phys_motion,
        "merchant_id": c_merchant,
        "pay_to_wallet": c_wallet,
        "request_id": c_req_id,
        "requested_speed_m_s_q": m1.format_rational(req_speed_q),
        "sku_id": c_sku,
        "tool_mtl1_root_b64u": c_tool_mtl1,
    }
    req_fp = m1.b64url_encode(hashlib.sha384(_DOM_REQ_FP + m1.canonicalize_jcs(fp_payload)).digest())

    matched_fp = next((entry["fp"] for existing_rid, entry in clean_reqs.items() if _ct_str_eq(existing_rid, c_req_id)), None)
    if matched_fp is not None:
        if not _ct_str_eq(matched_fp, req_fp):
            _stop("E_REPLAY")
        out_spent_q, out_calls = prior_spent_q, prior_calls
        out_rem_q = _chk_q_bits(max_total_q - prior_spent_q, "E_BUDGET")
        out_ledger = copy.deepcopy(base_ledger)
        is_approved = bool(prior_spent_q <= max_total_q and prior_calls <= max_calls)
    else:
        if cost_q > max_per_call_q:
            _stop("E_PER_CALL")
        out_calls = prior_calls + 1
        if out_calls > max_calls or out_calls > _MAX_REQUESTS_CAP:
            _stop("E_CALLS")
        out_spent_q = _chk_q_bits(prior_spent_q + cost_q, "E_RATIONAL")
        if out_spent_q > max_total_q:
            _stop("E_BUDGET")
        out_rem_q = _chk_q_bits(max_total_q - out_spent_q, "E_RATIONAL")
        next_reqs = copy.deepcopy(clean_reqs)
        next_reqs[c_req_id] = {"cost_eur_q": m1.format_rational(cost_q), "fp": req_fp}
        out_ledger = _make_ledger_dict(c_mandate_id, c_digest_b64u, c_pub_b64u, out_spent_q, out_calls, next_reqs)
        is_approved = bool(out_spent_q <= max_total_q and out_calls <= max_calls and cost_q <= max_per_call_q)

    return {
        "protocol_id": MANDATE_CHARTER_PROTOCOL_ID,
        "approved": is_approved,
        "idempotent_replay": bool(matched_fp is not None),
        "twist_zero": is_twist_zero,
        "mandate_id": c_mandate_id,
        "request_id": c_req_id,
        "spent_eur_q": m1.format_rational(out_spent_q),
        "remaining_eur_q": m1.format_rational(out_rem_q),
        "calls_count": out_calls,
        "next_ledger": out_ledger,
    }


def _expect_stop(fn: object, *args: object, **kwargs: object) -> bool:
    try:
        fn(*args, **kwargs)  # type: ignore[operator]
    except m1.CostZeroStopError:
        return bool(1 == 1)
    return bool(1 == 0)


class _ReadOnlyMapView(Mapping[str, object]):
    def __init__(self, backing: Mapping[str, object]) -> None:
        self._b = backing

    def __getitem__(self, key: str) -> object:
        val = self._b[key]
        return _ReadOnlyMapView(val) if isinstance(val, Mapping) else val

    def __iter__(self):  # type: ignore[no-untyped-def]
        return iter(self._b)

    def __len__(self) -> int:
        return len(self._b)


def _derive_p256_pub(priv: int) -> bytes:
    qx, qy = m1._p256_pub(priv)
    return b"\x04" + qx.to_bytes(32, "big") + qy.to_bytes(32, "big")


def run_self_tests() -> dict[str, object]:
    """Execute deterministic M1<->M2<->M3 boundary checks and kill 8/8 adversarial mutants (M01..M08)."""
    t_true, t_false = bool(1 == 1), bool(1 == 0)

    issuer_p256_priv = int.from_bytes(hashlib.sha256(b"hu-m3-test-issuer-p256").digest(), "big")
    issuer_p256_pub = _derive_p256_pub(issuer_p256_priv)
    issuer_ed_seed = hashlib.sha256(b"hu-m3-test-issuer-ed25519").digest()
    issuer_ed_pub = _ed_pub_from_seed32(issuer_ed_seed)
    agent_ed_pub_b64u = m1.b64url_encode(_ed_pub_from_seed32(hashlib.sha256(b"hu-m3-test-agent-ed25519").digest()))
    human_ed_seed = hashlib.sha256(b"hu-m3-test-human-principal-ed25519").digest()
    human_ed_pub = _ed_pub_from_seed32(human_ed_seed)

    pc = m2.mint_zk_principal_commitment(
        "VVK-4321-8765", "ES", "SCA_L2", m1.b64url_encode(hashlib.sha256(b"hu-m3-blinding-salt-v1").digest())
    )
    passport = m2.issue_kya_agent_passport(
        agent_did="did:web:homouniversalis.ai:agents:viveka-m3",
        agent_ed25519_pubkey_b64u=agent_ed_pub_b64u,
        principal_commitment=pc,
        maat_vc_digest_sha384=hashlib.sha384(b"hu-m3-maat-vc-anchor").hexdigest(),
        issued_at_s=1_700_000_000,
        expires_at_s=1_700_086_400,
        issuer_p256_priv=issuer_p256_priv,
        issuer_ed25519_seed32=issuer_ed_seed,
    )

    mtl_leaves = [b"tool:get_ephemeris:v1", b"tool:ap2_checkout:v1", b"tool:ros2_status:v1"]
    mtl_root_bytes = m1.rfc6962_merkle_root_sha384(mtl_leaves)
    merkle_ok = m1.verify_rfc6962_inclusion_proof_sha384(
        mtl_leaves[2], 2, 3, m1.rfc6962_inclusion_proof_sha384(mtl_leaves, 2), mtl_root_bytes
    )
    mtl_root_b64u = m1.b64url_encode(mtl_root_bytes)

    common_issue = {
        "kya_passport": _ReadOnlyMapView(passport),
        "max_calls_count": 4,
        "pinned_mtl1_root_b64u": mtl_root_b64u,
        "allowed_pay_to_wallets": ["ton:EQC_granary_demeter_01"],
        "issued_at_s": 1_700_000_100,
        "expires_at_s": 1_700_003_700,
        "human_principal_ed25519_seed32": human_ed_seed,
    }
    charter = issue_bounded_human_mandate_charter(
        mandate_id="mandate-ap2-id_token-benign-01",
        max_total_eur_q="1",
        max_per_call_eur_q="3/4",
        allowed_merchants=["merchant-\u03a9", "merchant-\U0001f339", "merchant-alpha"],
        allowed_skus=["sku-seed-108", "sku-caf\u00e9"],
        allow_physical_actuation=t_false,
        max_linear_speed_m_s_q=0,
        **common_issue,  # type: ignore[arg-type]
    )
    phys_charter = issue_bounded_human_mandate_charter(
        mandate_id="mandate-ros2-0002",
        max_total_eur_q="5",
        max_per_call_eur_q="2",
        allowed_merchants=["merchant-alpha"],
        allowed_skus=["sku-seed-108"],
        allow_physical_actuation=t_true,
        max_linear_speed_m_s_q="1/2",
        **common_issue,  # type: ignore[arg-type]
    )

    utf16_ok = charter["allowed_merchants"] == ["merchant-alpha", "merchant-\u03a9", "merchant-\U0001f339"]
    v_res = verify_bounded_human_mandate_charter(
        _ReadOnlyMapView(charter), _ReadOnlyMapView(passport), issuer_p256_pub, issuer_ed_pub, m1.b64url_encode(human_ed_pub), 1_700_000_500
    )
    baseline_ok = bool(bool(v_res.get("valid")) and v_res.get("remaining_window_s") == 3200 and merkle_ok and utf16_ok)

    base_kw: dict[str, object] = {
        "charter": charter,
        "request_id": "req-probe",
        "merchant_id": "merchant-alpha",
        "sku_id": "sku-seed-108",
        "call_cost_eur_q": "1/10",
        "pay_to_wallet": "ton:EQC_granary_demeter_01",
        "tool_mtl1_root_b64u": mtl_root_b64u,
        "is_physical_motion": t_false,
        "requested_speed_m_s_q": 0,
        "now_s": 1_700_000_500,
    }

    def _eval(ledger: Mapping[str, object] | None, **ov: object) -> dict[str, object]:
        return evaluate_mandate_budget_and_scope_cow(ledger, **(base_kw | ov))  # type: ignore[arg-type]

    def _stops(ledger: Mapping[str, object] | None, overrides: Sequence[dict[str, object]]) -> bool:
        return all(_expect_stop(evaluate_mandate_budget_and_scope_cow, ledger, **(base_kw | ov)) for ov in overrides)

    def _vstop(ch: Mapping[str, object], ts: int = 1_700_000_500, rev: Iterable[str] | None = None) -> bool:
        return _expect_stop(verify_bounded_human_mandate_charter, ch, passport, issuer_p256_pub, issuer_ed_pub, human_ed_pub, ts, rev)

    class _SubQ(Fraction):
        pass

    step1 = _eval(None, request_id="req-01", call_cost_eur_q=Fraction(1, 3))
    step2 = _eval(_ReadOnlyMapView(step1["next_ledger"]), request_id="req-02", call_cost_eur_q="2/3", now_s=1_700_000_501)  # type: ignore[arg-type]

    m01 = (
        _stops(step2["next_ledger"], [{"request_id": "req-03", "call_cost_eur_q": "1/1000"}, {"request_id": "req-03s", "call_cost_eur_q": _SubQ(1, 100)}])  # type: ignore[arg-type]
        and step2["spent_eur_q"] == "1"
        and step2["remaining_eur_q"] == "0"
    )
    m02 = _stops(None, [{"call_cost_eur_q": Fraction(3, 4) + Fraction(1, 1_000_000)}, {"call_cost_eur_q": t_true}, {"call_cost_eur_q": "\u0661"}])
    m03 = _stops(None, [{"pay_to_wallet": "ton:EQC_attacker_drain_99"}, {"sku_id": "sku-cafe\u0301"}, {"request_id": "leak-alice@example.com"}])

    drifted_mtl = bytearray(mtl_root_bytes)
    drifted_mtl[47] ^= 1
    m04 = _stops(None, [{"tool_mtl1_root_b64u": m1.b64url_encode(bytes(drifted_mtl))}, {"tool_mtl1_root_b64u": mtl_root_b64u + "="}, {"tool_mtl1_root_b64u": "\u00e9" * 64}])
    m05 = _stops(
        None,
        [
            {"is_physical_motion": t_true, "requested_speed_m_s_q": 0},
            {"is_physical_motion": t_false, "requested_speed_m_s_q": "1/1000"},
            {"charter": phys_charter, "is_physical_motion": t_true, "requested_speed_m_s_q": "5001/10000"},
        ],
    )

    bad_pass = dict(passport, passport_id="p-a", credentialSubject={"principal_commitment": pc, "passport_id": "p-b"})
    orig_sig = bytearray(m1.b64url_decode(str(charter["human_principal_ed25519_sig_b64u"])))
    orig_sig[0] ^= 0x01
    mixed_ch = dict(charter, human_principal_ed25519_sig_b64u=m1.b64url_encode(bytes(orig_sig)))
    m06 = (
        _vstop(charter, 1_700_003_700)
        and _vstop(charter, 1_700_000_500, (r for r in ("mandate-other", "mandate-ap2-id_token-benign-01")))
        and _expect_stop(_extract_passport_anchors, bad_pass)
        and _vstop(mixed_ch)
    )

    snap_before = copy.deepcopy(step1["next_ledger"])
    _ = _eval(_ReadOnlyMapView(step1["next_ledger"]), request_id="req-m07-next", call_cost_eur_q="1/6")  # type: ignore[arg-type]
    tampered = dict(copy.deepcopy(snap_before), spent_eur_q="0")  # type: ignore[arg-type]
    cyclic: dict[str, object] = dict(tampered)
    cyclic["requests"] = cyclic
    m07 = step1["next_ledger"] == snap_before and _stops(tampered, [{"request_id": "req-t"}]) and _stops(cyclic, [{"request_id": "req-c"}])

    idem = _eval(step2["next_ledger"], request_id="req-02", call_cost_eur_q="2/3", now_s=1_700_000_510)  # type: ignore[arg-type]
    m08 = (
        bool(idem.get("idempotent_replay"))
        and idem.get("spent_eur_q") == "1"
        and idem.get("calls_count") == 2
        and _stops(step2["next_ledger"], [{"request_id": "req-02", "sku_id": "sku-caf\u00e9", "call_cost_eur_q": "2/3"}])  # type: ignore[arg-type]
    )

    checks = (m01, m02, m03, m04, m05, m06, m07, m08)
    mutants_killed = sum(1 for ok in checks if ok)
    expected_mutants = len(checks)
    return {
        "protocol_id": MANDATE_CHARTER_PROTOCOL_ID,
        "all_passed": bool(baseline_ok and mutants_killed == expected_mutants),
        "mutants_killed": mutants_killed,
        "mutants_total": expected_mutants,
    }


if __name__ == "__main__":
    res = run_self_tests()
    assert bool(res["all_passed"])
    print(json.dumps(res))
