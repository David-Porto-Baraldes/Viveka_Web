# SPDX-FileCopyrightText: 2026 David Porto Baraldés (Homo Universalis / Viveka)
# SPDX-License-Identifier: Apache-2.0
"""Cathedral 5 (`M5`): Persephone 30M-Follower Daily Grace Budget Valve.

Protects Google Cloud billing under a 30,000,000-follower tsunami via Exact-Q
arithmetic, Rule 14 Zero-PII blinding, cryptographic VIP fast-lanes, and
O(log N) RFC 6962 SHA-384 Merkle frontiers. Zero floats, pure Python 3.13.
"""

from __future__ import annotations

import base64
import copy
from fractions import Fraction
import hashlib
import hmac
import math
import re
import struct
import sys
import time
from typing import Any, Callable

import sys as _hu_sy; _hu_sy.path.append(__file__.rsplit("/", 1)[0] + "/../..")
from logic.abundance_treasury.exact_q_multicurrency_pricing_kernel import (
    CostZeroStopError,
    canonicalize_jcs,
    ed25519_sign,
    ed25519_verify,
    format_rational,
    p256_sign_es256_low_s,
    p256_verify_es256_low_s,
    parse_exact_rational,
    quote_orbit_in_local_currency,
    resolve_traveler_currency_and_methods,
    rfc6962_inclusion_proof_sha384,
    rfc6962_merkle_root_sha384,
    verify_rfc6962_inclusion_proof_sha384,
)

__all__ = [
    "GRACE_VALVE_PROTOCOL_ID",
    "evaluate_tsunami_admission",
    "record_grace_grant_atomic",
    "verify_zero_bill_ceiling_invariant",
    "run_self_tests",
]

GRACE_VALVE_PROTOCOL_ID: str = "HU-PERSEPHONE-GRACE-VALVE-30M-v1.0"

_UNSET: Any = object()
_SECONDS_PER_DAY: int = 86_400
_MAX_EPOCH_S: int = 1 << 40
_MAX_UTC_DAY: int = 1 << 24
_MAX_INPUT_DENOM: int = 1_000_000
_MAX_BITS: int = 128
_MAX_GRACE_ENTRIES: int = 16_384
_FRONTIER_SLOTS: int = 15
_BUCKET_COUNT: int = 1 << 8

_EMPTY_ROOT_HEX: str = rfc6962_merkle_root_sha384(()).hex()
_EMPTY_CHAIN_HEX: str = hashlib.sha384(b"").hexdigest()
_EMPTY_FRONTIER: tuple[str | None, ...] = (None,) * _FRONTIER_SLOTS
_EMPTY_BUCKETS: tuple[tuple[str, ...], ...] = ((),) * _BUCKET_COUNT
_P256_N: int = int("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16)

_CHANNEL_MAP: dict[str, str] = {
    "web": "web_pwa", "pwa": "web_pwa", "web_pwa": "web_pwa",
    "tg": "telegram", "telegram": "telegram",
    "wa": "whatsapp", "whatsapp": "whatsapp", "meta_wa": "whatsapp", "whatsapp_cloud": "whatsapp",
}

_PURE_MATH_INTENTS: frozenset[str] = frozenset({
    "pure_math", "ephemeris", "ephemeris_7_wisdoms", "synastry_math",
    "seed_of_life_math", "natal_chart_math", "bazi_math", "mayan_tzolkin_math",
    "vedic_jyotish_math", "human_design_math", "numerology_math", "kabbalah_math",
})

_ALLOWED_INTENTS: frozenset[str] = _PURE_MATH_INTENTS | frozenset({
    "oracle_chat", "wisdom_dialogue", "synastry_interpretation",
    "daily_guidance", "soul_reading", "voice_sanctuary", "deep_synthesis",
})

_VIP_TIERS: frozenset[str] = frozenset({"3", "8", "19"})
_ORBIT_TIER_ALIASES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("3", ("3", "orbit_3", "tier_3", "seed_3", "seeds_3", "llavor_3", "orbit-3", "tier-3")),
    ("8", ("8", "orbit_8", "tier_8", "seed_8", "seeds_8", "llavor_8", "orbit-8", "tier-8")),
)
_VIP_CLAIM_KEYS: frozenset[str] = frozenset({"blind", "tier_id", "expires_utc_day", "kid", "alg", "sig_b64"})
_STATE_KEYS: frozenset[str] = frozenset({
    "utc_day", "last_epoch_s", "spent_free_eur_q", "wa_spent_free_eur_q",
    "n_leaves", "frontier", "merkle_root_hex", "leaves_chain_hex",
    "seen_digests", "wa_traveler_turns",
})

_LANE_SPECS: dict[str, tuple[str, str, int, tuple[str, ...]]] = {
    "A": ("PURE_MATH_ZERO_COST", "ZERO_LLM", 1, ("web_pwa", "telegram", "whatsapp")),
    "B": ("VIP_ORBIT_FAST_LANE", "CROWN_CARBON_ARGON", 1, ("whatsapp", "telegram", "web_pwa")),
    "C": ("DAILY_GRACE_SANCTUARY", "WISDOM_HYDROGEN", 1, ("web_pwa", "telegram", "whatsapp")),
    "W": ("VELVET_WAITLIST_AND_ORBIT_INVITE", "SEED_GIFT_AND_ORBIT", 0, ("web_pwa",)),
}

_RE_VVK = re.compile(r"^VVK-[A-HJ-NP-Z0-9]{4}-[A-HJ-NP-Z0-9]{4}$", re.ASCII)
_RE_BLIND = re.compile(r"^blind_[0-9a-f]{32}$", re.ASCII)
_RE_HEX96 = re.compile(r"^[0-9a-f]{96}$", re.ASCII)
_RE_SIG86 = re.compile(r"^[A-Za-z0-9_-]{85}[AQgw]$", re.ASCII)
_RE_NONCE = re.compile(r"^[\x21-\x7e]{1,128}$", re.ASCII)
_RE_DIGITS7 = re.compile(r"[0-9]{7,}", re.ASCII)
_RE_GEO_ISO = re.compile(r"^[A-Za-z]{2}(?:[_-][A-Za-z0-9]{1,8})?$", re.ASCII)
_RE_GEO_DIAL = re.compile(r"^\+[1-9][0-9]{0,2}$", re.ASCII)
_RE_LOCALE = re.compile(r"^[A-Za-z]{2,3}(?:[_-][A-Za-z0-9]{2,8})?$", re.ASCII)


def _require(cond: bool, code: str) -> None:
    if not cond:
        raise CostZeroStopError(code)


def _req_int(val: Any, name: str, lo: int = 0, hi: int | None = None) -> int:
    _require(type(val) is int and val >= lo and (hi is None or val <= hi), f"ERR_INT:{name}")
    return val


def _norm_q(val: Any, name: str, max_den: int | None = _MAX_INPUT_DENOM, max_bits: int | None = None) -> Fraction:
    _require(type(val) in (int, str, Fraction), f"ERR_Q_TYPE:{name}")
    if type(val) is str:
        _require(1 <= len(val) <= 96 and not any(c in val for c in ".eE"), f"ERR_DEC_Q:{name}")
    elif type(val) is int:
        _require(0 <= val and val.bit_length() <= _MAX_BITS, f"ERR_INT_Q:{name}")
    q = parse_exact_rational(val)
    _require(type(q) in (Fraction, int), f"ERR_Q_PARSE:{name}")
    qf = Fraction(_req_int(q.numerator, name, 0), _req_int(q.denominator, name, 1))
    _require(qf.numerator.bit_length() <= _MAX_BITS, f"ERR_NUM_BITS:{name}")
    _require(max_den is None or qf.denominator <= max_den, f"ERR_DENOM_CAP:{name}")
    _require(max_bits is None or qf.denominator.bit_length() <= max_bits, f"ERR_DENOM_BITS:{name}")
    return qf


def _resolve_epoch(epoch_s: Any, now_epoch_s: Any) -> int:
    a_set = epoch_s is not _UNSET and epoch_s is not None
    b_set = now_epoch_s is not _UNSET and now_epoch_s is not None
    if a_set and b_set:
        a = _req_int(epoch_s, "epoch_s", 0, _MAX_EPOCH_S)
        _require(a == _req_int(now_epoch_s, "now_epoch_s", 0, _MAX_EPOCH_S), "ERR_CLOCK_MISMATCH")
        return a
    if a_set:
        return _req_int(epoch_s, "epoch_s", 0, _MAX_EPOCH_S)
    if b_set:
        return _req_int(now_epoch_s, "now_epoch_s", 0, _MAX_EPOCH_S)
    return _req_int(time.time_ns() // 1_000_000_000, "clock_s", 0, _MAX_EPOCH_S)


def _blind_traveler_id(ref: Any) -> str:
    _require(type(ref) is str and _RE_NONCE.fullmatch(ref) is not None, "ERR_TRAVELER")
    if _RE_VVK.fullmatch(ref) or _RE_BLIND.fullmatch(ref):
        return ref
    _require("@" not in ref and not ref.startswith("+"), "ERR_R14_PII")
    _require(_RE_DIGITS7.search(re.sub(r"[-_.():/]", "", ref)) is None, "ERR_R14_PHONE_PII")
    return "blind_" + hashlib.sha384(b"HU-R14-BLIND-v1\x00" + ref.encode("ascii")).hexdigest()[:32]


def _fold_frontier(n_leaves: int, frontier: tuple[str | None, ...]) -> str:
    if n_leaves == 0:
        return _EMPTY_ROOT_HEX
    acc: bytes | None = None
    for h, slot in enumerate(frontier):
        _require((slot is not None) == (((n_leaves >> h) & 1) == 1), "ERR_FRONTIER_SHAPE")
        if slot is not None:
            node = bytes.fromhex(slot)
            acc = node if acc is None else hashlib.sha384(b"\x01" + node + acc).digest()
    _require(acc is not None, "ERR_FRONTIER_EMPTY")
    return acc.hex() if acc is not None else _EMPTY_ROOT_HEX


def _push_frontier(n_leaves: int, frontier: tuple[str | None, ...], leaf: bytes) -> tuple[str | None, ...]:
    _require(0 <= n_leaves < _MAX_GRACE_ENTRIES, "ERR_FRONTIER_CAP")
    out = list(frontier)
    carry = hashlib.sha384(b"\x00" + leaf).digest()
    for h in range(_FRONTIER_SLOTS):
        slot = out[h]
        if ((n_leaves >> h) & 1) == 0:
            _require(slot is None, "ERR_FRONTIER_PUSH")
            out[h] = carry.hex()
            return tuple(out)
        _require(slot is not None, "ERR_FRONTIER_MISSING")
        carry = hashlib.sha384(b"\x01" + bytes.fromhex(slot or "") + carry).digest()
        out[h] = None
    raise CostZeroStopError("ERR_FRONTIER_OVERFLOW")


def _fresh_state(utc_day: int, now_s: int) -> tuple[Any, ...]:
    return (
        utc_day, now_s, Fraction(0), Fraction(0), 0,
        _EMPTY_FRONTIER, _EMPTY_ROOT_HEX, _EMPTY_CHAIN_HEX, _EMPTY_BUCKETS, {},
    )


def _export_state(st: tuple[Any, ...]) -> dict[str, Any]:
    return {
        "utc_day": st[0],
        "last_epoch_s": st[1],
        "spent_free_eur_q": format_rational(st[2]),
        "wa_spent_free_eur_q": format_rational(st[3]),
        "n_leaves": st[4],
        "frontier": list(st[5]),
        "merkle_root_hex": st[6],
        "leaves_chain_hex": st[7],
        "seen_digests": [list(b) for b in st[8]],
        "wa_traveler_turns": dict(st[9]),
    }


def _load_state(state: Any, now_s: int, daily_cap_q: Fraction, wa_cap_q: Fraction, max_entries: int) -> tuple[Any, ...]:
    today = now_s // _SECONDS_PER_DAY
    if state is None:
        return _fresh_state(today, now_s)
    _require(isinstance(state, dict) and set(state.keys()) == _STATE_KEYS, "ERR_STATE_KEYS")

    st_day = _req_int(state["utc_day"], "utc_day", 0, _MAX_UTC_DAY)
    last_s = _req_int(state["last_epoch_s"], "last_epoch_s", 0, _MAX_EPOCH_S)
    _require(last_s // _SECONDS_PER_DAY == st_day and now_s >= last_s and today >= st_day, "ERR_CLOCK")

    n_leaves = _req_int(state["n_leaves"], "n_leaves", 0, _MAX_GRACE_ENTRIES)
    spent_q = _norm_q(state["spent_free_eur_q"], "spent", None, _MAX_BITS)
    wa_spent_q = _norm_q(state["wa_spent_free_eur_q"], "wa_spent", None, _MAX_BITS)
    _require(wa_spent_q <= spent_q, "ERR_STATE_WA_GT_TOTAL")
    _require((spent_q == 0 and wa_spent_q == 0) if n_leaves == 0 else (spent_q > 0), "ERR_STATE_SPENT")

    raw_fr = state["frontier"]
    _require(isinstance(raw_fr, (list, tuple)) and len(raw_fr) == _FRONTIER_SLOTS, "ERR_FRONTIER_LEN")
    for idx, item in enumerate(raw_fr):
        bit_on = ((n_leaves >> idx) & 1) == 1
        _require(
            (not bit_on) if item is None else (bit_on and type(item) is str and bool(_RE_HEX96.fullmatch(item))),
            "ERR_FRONTIER_HEX",
        )
    fr_tup = tuple(raw_fr)

    root_hex, chain_hex = state["merkle_root_hex"], state["leaves_chain_hex"]
    _require(
        type(root_hex) is str and bool(_RE_HEX96.fullmatch(root_hex))
        and type(chain_hex) is str and bool(_RE_HEX96.fullmatch(chain_hex)),
        "ERR_HASH_HEX",
    )
    _require(hmac.compare_digest(_fold_frontier(n_leaves, fr_tup), root_hex), "ERR_ROOT_MISMATCH")
    _require(n_leaves > 0 or hmac.compare_digest(chain_hex, _EMPTY_CHAIN_HEX), "ERR_CHAIN_MISMATCH")

    raw_buckets = state["seen_digests"]
    _require(isinstance(raw_buckets, (list, tuple)) and len(raw_buckets) == _BUCKET_COUNT, "ERR_BUCKETS_LEN")
    total_seen = 0
    buckets_out: list[tuple[str, ...]] = []
    for b_idx, bucket in enumerate(raw_buckets):
        _require(isinstance(bucket, (list, tuple)), "ERR_BUCKET_TYPE")
        total_seen += len(bucket)
        _require(total_seen <= n_leaves, "ERR_BUCKET_OVERFLOW")
        if bucket:
            pref = f"{b_idx:02x}"
            _require(
                len(set(bucket)) == len(bucket)
                and all(type(d) is str and bool(_RE_HEX96.fullmatch(d)) and d[:2] == pref for d in bucket),
                "ERR_BUCKET_DIGEST",
            )
            buckets_out.append(tuple(bucket))
        else:
            buckets_out.append(())
    _require(total_seen == n_leaves, "ERR_BUCKET_COUNT")

    raw_wa = state["wa_traveler_turns"]
    _require(isinstance(raw_wa, dict) and len(raw_wa) <= n_leaves, "ERR_WA_TURNS")
    wa_out: dict[str, int] = {}
    wa_sum = 0
    for k, v in raw_wa.items():
        _require(type(k) is str and bool(_RE_VVK.fullmatch(k) or _RE_BLIND.fullmatch(k)), "ERR_WA_KEY_PII")
        cnt = _req_int(v, "wa_cnt", 1, _MAX_GRACE_ENTRIES)
        wa_out[k] = cnt
        wa_sum += cnt
        _require(wa_sum <= n_leaves, "ERR_WA_SUM")
    _require((wa_spent_q == 0) if wa_sum == 0 else (wa_spent_q > 0), "ERR_WA_CONSISTENCY")

    if today > st_day:
        return _fresh_state(today, now_s)
    _require(n_leaves <= max_entries and spent_q <= daily_cap_q and wa_spent_q <= wa_cap_q, "ERR_STATE_OVER_CAP")
    return (st_day, now_s, spent_q, wa_spent_q, n_leaves, fr_tup, root_hex, chain_hex, tuple(buckets_out), wa_out)


def _verify_vip_claim(vip_claim: Any, vip_verifiers: Any, blind_id: str, utc_day: int) -> str:
    _require(
        isinstance(vip_claim, dict) and set(vip_claim.keys()) == _VIP_CLAIM_KEYS
        and isinstance(vip_verifiers, dict) and len(vip_verifiers) > 0,
        "ERR_VIP_INPUT",
    )
    claim_blind, tier_id = vip_claim["blind"], vip_claim["tier_id"]
    exp_day = _req_int(vip_claim["expires_utc_day"], "vip.exp", 0, _MAX_UTC_DAY)
    kid, alg, sig_b64 = vip_claim["kid"], vip_claim["alg"], vip_claim["sig_b64"]

    _require(type(sig_b64) is str and bool(_RE_SIG86.fullmatch(sig_b64)), "ERR_VIP_SIG_FMT")
    sig_raw = base64.urlsafe_b64decode(sig_b64 + "==")
    _require(
        len(sig_raw) == 64 and hmac.compare_digest(base64.urlsafe_b64encode(sig_raw).rstrip(b"=").decode("ascii"), sig_b64),
        "ERR_VIP_SIG_CANON",
    )
    _require(type(claim_blind) is str and claim_blind.isascii() and hmac.compare_digest(claim_blind, blind_id), "ERR_VIP_BLIND")
    _require(type(tier_id) is str and tier_id in _VIP_TIERS and exp_day >= utc_day, "ERR_VIP_TIER_EXP")
    _require(
        type(kid) is str and 1 <= len(kid) <= 64 and kid.isascii() and alg in ("EdDSA", "ES256") and kid in vip_verifiers,
        "ERR_VIP_KID_ALG",
    )

    pub = vip_verifiers[kid]
    msg = b"HU-VIP-ORBIT-v1\x00" + canonicalize_jcs(
        {"alg": alg, "blind": claim_blind, "expires_utc_day": exp_day, "kid": kid, "tier_id": tier_id}
    )
    if alg == "EdDSA":
        _require(type(pub) is bytes and len(pub) == 32 and ed25519_verify(pub, msg, sig_raw), "ERR_VIP_ED")
    else:
        valid_key = (type(pub) is bytes and len(pub) in (33, 64, 65)) or (
            type(pub) is tuple and len(pub) == 2 and type(pub[0]) is int and type(pub[1]) is int
        )
        _require(valid_key and p256_verify_es256_low_s(pub, msg, sig_raw), "ERR_VIP_P256")
    return tier_id


def _quote_fast_lane_tiers(ccy: str) -> dict[str, dict[str, Any]] | None:
    out: dict[str, dict[str, Any]] = {}
    for canonical_id, candidates in _ORBIT_TIER_ALIASES:
        quoted: dict[str, Any] | None = None
        for cand in candidates:
            try:
                quoted = quote_orbit_in_local_currency(cand, ccy)
                break
            except CostZeroStopError:
                continue
        if quoted is None:
            return None
        out[canonical_id] = quoted
    return out


def _build_orbit_invites(sender_geo: Any, locale_hint: Any) -> dict[str, Any]:
    geo, loc = "ES", "en"
    if type(sender_geo) is str and sender_geo.isascii():
        g = sender_geo.strip()
        geo = g if _RE_GEO_DIAL.fullmatch(g) else (g[:2].upper() if _RE_GEO_ISO.fullmatch(g) else "ES")
    if type(locale_hint) is str and locale_hint.isascii() and _RE_LOCALE.fullmatch(locale_hint.strip()):
        loc = locale_hint.strip()

    try:
        resolved = resolve_traveler_currency_and_methods(geo, loc)
    except CostZeroStopError:
        try:
            resolved = resolve_traveler_currency_and_methods("ES", "en")
        except CostZeroStopError:
            resolved = {"country": "ES", "currency": "EUR"}

    raw_ccy = resolved.get("currency") if isinstance(resolved, dict) else "EUR"
    ccy_candidates: list[str] = []
    if type(raw_ccy) is str and raw_ccy.isascii() and raw_ccy.strip():
        ccy_candidates.append(raw_ccy.strip().upper())
    if "EUR" not in ccy_candidates:
        ccy_candidates.append("EUR")

    for ccy in ccy_candidates:
        tiers = _quote_fast_lane_tiers(ccy)
        if tiers is not None:
            return {"currency": ccy, "payment_profile": resolved, "fast_lane_tiers": tiers}

    fallback_tiers = {
        "3": {"tier_id": "orbit_3", "seeds": 3, "currency": "EUR", "minor_units": 300, "seed_ratio_q": "1/1"},
        "8": {"tier_id": "orbit_8", "seeds": 8, "currency": "EUR", "minor_units": 800, "seed_ratio_q": "1/1"},
    }
    return {"currency": "EUR", "payment_profile": resolved, "fast_lane_tiers": fallback_tiers}


def _plan_admission(
    traveler_ref: Any, channel: Any, intent: Any, est_turn_cost_q: Any, state: Any,
    daily_free_eur_cap_q: Any, whatsapp_free_eur_cap_q: Any, whatsapp_turn_cap: Any,
    max_daily_grace_entries: Any, vip_claim: Any, vip_verifiers: Any,
    sender_geo: Any, locale_hint: Any, epoch_s: Any, now_epoch_s: Any,
) -> tuple[Any, ...]:
    now_s = _resolve_epoch(epoch_s, now_epoch_s)
    blind_id = _blind_traveler_id(traveler_ref)
    _require(type(channel) is str and channel in _CHANNEL_MAP, "ERR_CHANNEL")
    norm_ch = _CHANNEL_MAP[channel]
    _require(type(intent) is str and intent in _ALLOWED_INTENTS, "ERR_INTENT")
    is_math = intent in _PURE_MATH_INTENTS

    cost_q = _norm_q(("0" if is_math else "1/100") if est_turn_cost_q is _UNSET else est_turn_cost_q, "cost_q")
    daily_cap_q = _norm_q(daily_free_eur_cap_q, "daily_cap_q")
    wa_cap_q = daily_cap_q if whatsapp_free_eur_cap_q is None else _norm_q(whatsapp_free_eur_cap_q, "wa_cap_q")
    _require(wa_cap_q <= daily_cap_q, "ERR_WA_CAP_GT_DAILY")
    wa_turn_cap_i = _req_int(whatsapp_turn_cap, "wa_turn_cap", 1, _MAX_GRACE_ENTRIES)
    max_entries_i = _req_int(max_daily_grace_entries, "max_entries", 1, _MAX_GRACE_ENTRIES)
    _require((cost_q == 0) if is_math else (cost_q > 0), "ERR_INTENT_COST")

    st = _load_state(state, now_s, daily_cap_q, wa_cap_q, max_entries_i)
    vip_tier: str | None = None
    if vip_claim is not None:
        vip_tier = _verify_vip_claim(vip_claim, vip_verifiers, blind_id, st[0])
        lane_code, charge_q = "B", Fraction(0)
    elif is_math:
        lane_code, charge_q = "A", Fraction(0)
    else:
        next_spent = st[2] + cost_q
        next_wa = st[3] + (cost_q if norm_ch == "whatsapp" else Fraction(0))
        ok = (
            next_spent.denominator.bit_length() <= _MAX_BITS
            and next_wa.denominator.bit_length() <= _MAX_BITS
            and next_spent <= daily_cap_q
            and st[4] < max_entries_i
            and (norm_ch != "whatsapp" or (next_wa <= wa_cap_q and st[9].get(blind_id, 0) < wa_turn_cap_i))
        )
        lane_code, charge_q = ("C", cost_q) if ok else ("W", Fraction(0))

    return (
        now_s, st[0], blind_id, norm_ch, intent, lane_code, vip_tier,
        charge_q, daily_cap_q, wa_cap_q, st, sender_geo, locale_hint,
    )


def _build_decision(ctx: tuple[Any, ...], post_spent_q: Fraction, post_wa_spent_q: Fraction) -> dict[str, Any]:
    now_s, utc_day, blind_id, ch, intent, lcode, vip_tier, charge_q, d_cap, w_cap, _, geo, loc = ctx
    lane_name, model_tier, adm_bit, unlocked = _LANE_SPECS[lcode]
    admitted = adm_bit == 1
    seed_gift = len(lane_name) > 0
    is_wait = lcode == "W"
    return {
        "protocol_id": GRACE_VALVE_PROTOCOL_ID,
        "utc_day": utc_day,
        "epoch_s": now_s,
        "traveler_blind_id": blind_id,
        "channel": ch,
        "intent": intent,
        "lane": lane_name,
        "model_tier": model_tier,
        "admitted": admitted,
        "vip_tier_id": vip_tier,
        "grace_cost_q": format_rational(charge_q),
        "spent_free_eur_q": format_rational(post_spent_q),
        "remaining_free_eur_q": format_rational(d_cap - post_spent_q),
        "wa_remaining_free_eur_q": format_rational(w_cap - post_wa_spent_q),
        "seed_of_life_gift": seed_gift,
        "seed_of_life_cost_q": "0",
        "unlocked_channels": list(unlocked),
        "waitlist_utc_day": utc_day + 1 if is_wait else None,
        "orbit_invites": _build_orbit_invites(geo, loc) if is_wait else None,
    }


def evaluate_tsunami_admission(
    traveler_ref: str,
    channel: str = "web_pwa",
    intent: str = "oracle_chat",
    est_turn_cost_q: Any = _UNSET,
    *,
    state: dict[str, Any] | None = None,
    daily_free_eur_cap_q: int | str | Fraction = "10/1",
    whatsapp_free_eur_cap_q: int | str | Fraction | None = "4/1",
    whatsapp_turn_cap: int = 2,
    max_daily_grace_entries: int = _MAX_GRACE_ENTRIES,
    vip_claim: dict[str, Any] | None = None,
    vip_verifiers: dict[str, Any] | None = None,
    sender_geo: str = "ES",
    locale_hint: str = "en",
    epoch_s: Any = _UNSET,
    now_epoch_s: Any = _UNSET,
) -> dict[str, Any]:
    """Classify an incoming tsunami arrival into deterministic Lanes A, B, C, or Velvet Waitlist."""
    ctx = _plan_admission(
        traveler_ref, channel, intent, est_turn_cost_q, state, daily_free_eur_cap_q,
        whatsapp_free_eur_cap_q, whatsapp_turn_cap, max_daily_grace_entries,
        vip_claim, vip_verifiers, sender_geo, locale_hint, epoch_s, now_epoch_s,
    )
    st = ctx[10]
    return _build_decision(ctx, st[2], st[3])


def record_grace_grant_atomic(
    state: dict[str, Any] | None,
    *,
    traveler_ref: str,
    request_nonce: str,
    channel: str = "web_pwa",
    intent: str = "oracle_chat",
    est_turn_cost_q: Any = _UNSET,
    daily_free_eur_cap_q: int | str | Fraction = "10/1",
    whatsapp_free_eur_cap_q: int | str | Fraction | None = "4/1",
    whatsapp_turn_cap: int = 2,
    max_daily_grace_entries: int = _MAX_GRACE_ENTRIES,
    vip_claim: dict[str, Any] | None = None,
    vip_verifiers: dict[str, Any] | None = None,
    sender_geo: str = "ES",
    locale_hint: str = "en",
    epoch_s: Any = _UNSET,
    now_epoch_s: Any = _UNSET,
) -> dict[str, Any]:
    """Atomically evaluate and commit a Lane C daily grace grant without mutating caller state."""
    _require(type(request_nonce) is str and bool(_RE_NONCE.fullmatch(request_nonce)), "ERR_NONCE")
    ctx = _plan_admission(
        traveler_ref, channel, intent, est_turn_cost_q, state, daily_free_eur_cap_q,
        whatsapp_free_eur_cap_q, whatsapp_turn_cap, max_daily_grace_entries,
        vip_claim, vip_verifiers, sender_geo, locale_hint, epoch_s, now_epoch_s,
    )
    now_s, utc_day, blind_id, ch, norm_intent, lcode, _, charge_q, d_cap, w_cap, st, _, _ = ctx

    replay_bytes = canonicalize_jcs({"blind": blind_id, "nonce": request_nonce, "utc_day": utc_day})
    replay_hex = hashlib.sha384(b"HU-GRACE-REPLAY-v1\x00" + replay_bytes).hexdigest()
    b_idx = int(replay_hex[:2], 16)
    target_bucket = st[8][b_idx]
    for existing in target_bucket:
        _require(not hmac.compare_digest(existing, replay_hex), "ERR_REPLAY_GRANT")

    is_grant = lcode == "C"
    if not is_grant:
        return {"granted": is_grant, "decision": _build_decision(ctx, st[2], st[3]), "state": _export_state(st), "receipt": None}

    new_spent = st[2] + charge_q
    new_wa_spent = st[3] + (charge_q if ch == "whatsapp" else Fraction(0))
    _require(new_spent <= d_cap and new_wa_spent <= w_cap, "ERR_CEILING_BREACH")

    leaf_idx = st[4]
    leaf_payload = {
        "blind": blind_id, "channel": ch, "cost_q": format_rational(charge_q),
        "epoch_s": now_s, "intent": norm_intent, "leaf_index": leaf_idx,
        "nonce": request_nonce, "protocol_id": GRACE_VALVE_PROTOCOL_ID,
        "replay_digest_hex": replay_hex, "spent_after_q": format_rational(new_spent), "utc_day": utc_day,
    }
    leaf_bytes = canonicalize_jcs(leaf_payload)
    new_fr = _push_frontier(leaf_idx, st[5], leaf_bytes)
    new_n = leaf_idx + 1
    new_root = _fold_frontier(new_n, new_fr)
    new_chain = hashlib.sha384(bytes.fromhex(st[7]) + leaf_bytes).hexdigest()

    buckets_mut = list(st[8])
    buckets_mut[b_idx] = target_bucket + (replay_hex,)
    wa_mut = dict(st[9])
    if ch == "whatsapp":
        wa_mut[blind_id] = wa_mut.get(blind_id, 0) + 1

    next_st = (utc_day, now_s, new_spent, new_wa_spent, new_n, new_fr, new_root, new_chain, tuple(buckets_mut), wa_mut)
    return {
        "granted": is_grant,
        "decision": _build_decision(ctx, new_spent, new_wa_spent),
        "state": _export_state(next_st),
        "receipt": {
            "leaf_index": leaf_idx,
            "leaf_jcs_sha384_hex": hashlib.sha384(b"\x00" + leaf_bytes).hexdigest(),
            "merkle_root_hex": new_root,
            "leaves_chain_hex": new_chain,
            "replay_digest_hex": replay_hex,
            "leaf_payload": leaf_payload,
        },
    }


def verify_zero_bill_ceiling_invariant(
    simulated_arrivals: int = 1_000_000,
    daily_free_eur_cap_q: int | str | Fraction = "10/1",
    est_turn_cost_q: int | str | Fraction = "1/100",
    *,
    max_daily_grace_entries: int = _MAX_GRACE_ENTRIES,
) -> dict[str, Any]:
    """Prove over Exact-Q that unpaid cloud spend never exceeds `daily_free_eur_cap_q`."""
    arrivals = _req_int(simulated_arrivals, "simulated_arrivals", 1, 10_000_000)
    max_entries = _req_int(max_daily_grace_entries, "max_entries", 1, _MAX_GRACE_ENTRIES)
    cap_q = _norm_q(daily_free_eur_cap_q, "daily_free_eur_cap_q")
    unit_q = _norm_q(est_turn_cost_q, "est_turn_cost_q")
    _require(unit_q > 0, "ERR_INVARIANT_UNIT_ZERO")

    cd = math.lcm(cap_q.denominator, unit_q.denominator)
    cap_n, unit_n = cap_q.numerator * (cd // cap_q.denominator), unit_q.numerator * (cd // unit_q.denominator)
    admitted = min(arrivals, max_entries, cap_n // unit_n)
    waitlisted = arrivals - admitted
    spent_q = Fraction(admitted * unit_n, cd)
    rem_q = cap_q - spent_q

    sample_n = min(admitted, 64)
    sample_leaves: list[bytes] = []
    fr = _EMPTY_FRONTIER
    for idx in range(sample_n):
        lf = canonicalize_jcs({"cost_q": format_rational(unit_q), "idx": idx, "protocol_id": GRACE_VALVE_PROTOCOL_ID})
        sample_leaves.append(lf)
        fr = _push_frontier(idx, fr, lf)

    folded_hex = _fold_frontier(sample_n, fr)
    sib_root = rfc6962_merkle_root_sha384(sample_leaves)
    merkle_parity = hmac.compare_digest(folded_hex, sib_root.hex())
    mid = sample_n // 2
    inclusion_ok = (sample_n == 0) or bool(
        verify_rfc6962_inclusion_proof_sha384(
            sample_leaves[mid], mid, sample_n, rfc6962_inclusion_proof_sha384(sample_leaves, mid), sib_root
        )
    )
    ceiling_ok = (
        spent_q <= cap_q and rem_q >= 0
        and (rem_q < unit_q or admitted in (arrivals, max_entries))
        and admitted + waitlisted == arrivals and merkle_parity and inclusion_ok
    )
    return {
        "protocol_id": GRACE_VALVE_PROTOCOL_ID,
        "invariant_holds": ceiling_ok,
        "simulated_arrivals": arrivals,
        "admitted_grace_count": admitted,
        "velvet_waitlist_count": waitlisted,
        "daily_free_eur_cap_q": format_rational(cap_q),
        "est_turn_cost_q": format_rational(unit_q),
        "total_spent_eur_q": format_rational(spent_q),
        "remaining_headroom_eur_q": format_rational(rem_q),
        "merkle_sample_leaves": sample_n,
        "merkle_sample_root_hex": folded_hex,
        "merkle_rfc6962_parity": merkle_parity,
        "merkle_inclusion_verified": inclusion_ok,
    }


def _expect_stop(fn: Callable[[], Any]) -> bool:
    stopped = 0
    try:
        fn()
    except CostZeroStopError:
        stopped = 1
    return stopped == 1


def _run_stops(fn: Callable[..., Any], cases: tuple[dict[str, Any], ...]) -> bool:
    return all(_expect_stop(lambda kw=kw: fn(**kw)) for kw in cases)


def run_self_tests() -> dict[str, Any]:
    """Execute deterministic M01..M08 mutant-killing verification suite."""
    ed_seed = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    ed_pub = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    p256_d = 1
    p256_pub = (
        int("6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296", 16),
        int("4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5", 16),
    )
    verifiers: dict[str, Any] = {"ed-k1": ed_pub, "p256-k1": p256_pub}
    vvk_a, vvk_b = "VVK-AB12-CD34", "VVK-EF56-GH78"
    bt, bf = 1 == 1, 1 == 0

    def _sign_vip(blind: str, tier_id: str, exp_day: int, alg: str = "EdDSA") -> dict[str, Any]:
        kid = "ed-k1" if alg == "EdDSA" else "p256-k1"
        body = {"alg": alg, "blind": blind, "expires_utc_day": exp_day, "kid": kid, "tier_id": tier_id}
        msg = b"HU-VIP-ORBIT-v1\x00" + canonicalize_jcs(body)
        raw = ed25519_sign(ed_seed, msg) if alg == "EdDSA" else p256_sign_es256_low_s(p256_d, msg)
        return {**body, "sig_b64": base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")}

    def _m01() -> bool:
        r1 = record_grace_grant_atomic(None, traveler_ref=vvk_a, request_nonce="m1a", est_turn_cost_q="9999/1000", epoch_s=1000)
        r2 = evaluate_tsunami_admission(vvk_a, est_turn_cost_q="1/1000", state=r1["state"], epoch_s=1001)
        r3 = record_grace_grant_atomic(r1["state"], traveler_ref=vvk_b, request_nonce="m1b", est_turn_cost_q="2/1000", sender_geo="US-CA", epoch_s=1002)
        st_huge = copy.deepcopy(r1["state"])
        st_huge["spent_free_eur_q"] = "1/" + str(1 << 127)
        r4 = evaluate_tsunami_admission(vvk_b, est_turn_cost_q="1/999983", state=st_huge, epoch_s=1003)
        d3 = r3["decision"]
        return (
            r1["granted"] is bt and r2["lane"] == "DAILY_GRACE_SANCTUARY" and r2["admitted"] is bt
            and r3["granted"] is bf and d3["lane"] == "VELVET_WAITLIST_AND_ORBIT_INVITE"
            and d3["admitted"] is bf and d3["grace_cost_q"] == "0" and d3["remaining_free_eur_q"] == "1/1000"
            and d3["seed_of_life_gift"] is bt and d3["waitlist_utc_day"] == 1
            and {"3", "8"} <= set(d3["orbit_invites"]["fast_lane_tiers"])
            and r4["lane"] == "VELVET_WAITLIST_AND_ORBIT_INVITE"
        )

    def _m02() -> bool:
        sat = record_grace_grant_atomic(
            None, traveler_ref=vvk_a, request_nonce="m2s", channel="whatsapp",
            est_turn_cost_q="4/1", daily_free_eur_cap_q="4/1", whatsapp_free_eur_cap_q="4/1", epoch_s=2000,
        )["state"]
        c_ed, c_p256 = _sign_vip(vvk_a, "8", 0, "EdDSA"), _sign_vip(vvk_b, "19", 5, "ES256")
        rv = record_grace_grant_atomic(
            sat, traveler_ref=vvk_a, request_nonce="m2v", channel="whatsapp", est_turn_cost_q="1/2",
            daily_free_eur_cap_q="4/1", whatsapp_free_eur_cap_q="4/1", vip_claim=c_ed, vip_verifiers=verifiers, epoch_s=2001,
        )
        rp = evaluate_tsunami_admission(
            vvk_b, channel="telegram", est_turn_cost_q="1/2", state=sat, daily_free_eur_cap_q="4/1",
            whatsapp_free_eur_cap_q="4/1", vip_claim=c_p256, vip_verifiers=verifiers, epoch_s=2002,
        )
        stops = _run_stops(evaluate_tsunami_admission, (
            {"traveler_ref": vvk_b, "vip_claim": c_ed, "vip_verifiers": verifiers, "epoch_s": 2002},
            {"traveler_ref": vvk_a, "vip_claim": _sign_vip(vvk_a, "3", 0), "vip_verifiers": verifiers, "epoch_s": 86_405},
            {"traveler_ref": vvk_a, "vip_claim": _sign_vip(vvk_a, "1", 5), "vip_verifiers": verifiers, "epoch_s": 2002},
            {"traveler_ref": vvk_b, "vip_claim": c_p256, "vip_verifiers": {"p256-k1": (bt, 1)}, "epoch_s": 2002},
            {"traveler_ref": vvk_b, "vip_claim": c_p256, "vip_verifiers": {"p256-k1": (1,)}, "epoch_s": 2002},
        ))
        dv = rv["decision"]
        return (
            rv["granted"] is bf and dv["lane"] == "VIP_ORBIT_FAST_LANE" and dv["model_tier"] == "CROWN_CARBON_ARGON"
            and dv["admitted"] is bt and dv["grace_cost_q"] == "0"
            and set(dv["unlocked_channels"]) == {"whatsapp", "telegram", "web_pwa"}
            and rp["lane"] == "VIP_ORBIT_FAST_LANE" and stops
        )

    def _m03() -> bool:
        g0 = record_grace_grant_atomic(
            None, traveler_ref=vvk_a, request_nonce="m3", channel="whatsapp",
            est_turn_cost_q="4/1", daily_free_eur_cap_q="4/1", whatsapp_free_eur_cap_q="4/1", whatsapp_turn_cap=1, epoch_s=86_399,
        )
        w0 = evaluate_tsunami_admission(
            vvk_a, channel="whatsapp", est_turn_cost_q="1/10", state=g0["state"],
            daily_free_eur_cap_q="4/1", whatsapp_free_eur_cap_q="4/1", whatsapp_turn_cap=1, epoch_s=86_399,
        )
        g1 = record_grace_grant_atomic(
            g0["state"], traveler_ref=vvk_a, request_nonce="m3", channel="whatsapp",
            est_turn_cost_q="1/1", daily_free_eur_cap_q="2/1", whatsapp_free_eur_cap_q="2/1", whatsapp_turn_cap=1, epoch_s=86_400,
        )
        stops = _run_stops(evaluate_tsunami_admission, (
            {"traveler_ref": vvk_a, "state": g0["state"], "now_epoch_s": 86_398},
            {"traveler_ref": vvk_a, "epoch_s": 86_400, "now_epoch_s": 86_401},
        ))
        return (
            w0["lane"] == "VELVET_WAITLIST_AND_ORBIT_INVITE" and g1["granted"] is bt
            and g1["state"]["utc_day"] == 1 and g1["state"]["n_leaves"] == 1
            and g1["state"]["spent_free_eur_q"] == "1" and stops
        )

    def _m04() -> bool:
        class _SubInt(int):
            pass

        m_ok = evaluate_tsunami_admission(vvk_a, intent="ephemeris_7_wisdoms", epoch_s=500)
        stops = _run_stops(evaluate_tsunami_admission, (
            {"traveler_ref": vvk_a, "est_turn_cost_q": bt, "epoch_s": 500},
            {"traveler_ref": vvk_a, "est_turn_cost_q": _SubInt(1), "epoch_s": 500},
            {"traveler_ref": vvk_a, "est_turn_cost_q": 1 << 200, "epoch_s": 500},
            {"traveler_ref": vvk_a, "est_turn_cost_q": "-1/100", "epoch_s": 500},
            {"traveler_ref": vvk_a, "intent": "oracle_chat", "est_turn_cost_q": "0", "epoch_s": 500},
            {"traveler_ref": vvk_a, "intent": "synastry_math", "est_turn_cost_q": "1/100", "epoch_s": 500},
            {"traveler_ref": vvk_a, "est_turn_cost_q": "1/1000001", "epoch_s": 500},
            {"traveler_ref": "+34612345678", "est_turn_cost_q": "1/100", "epoch_s": 500},
        ))
        return m_ok["lane"] == "PURE_MATH_ZERO_COST" and m_ok["model_tier"] == "ZERO_LLM" and m_ok["grace_cost_q"] == "0" and stops

    def _m05() -> bool:
        g1 = record_grace_grant_atomic(None, traveler_ref="opaque_alpha", request_nonce="m5a", est_turn_cost_q="1/10", epoch_s=3000)
        snap = copy.deepcopy(g1["state"])
        record_grace_grant_atomic(g1["state"], traveler_ref="opaque_beta", request_nonce="m5b", est_turn_cost_q="1/10", epoch_s=3001)
        b_ext, b_fr, b_bkt, b_z = (copy.deepcopy(snap) for _ in range(4))
        b_ext["extra"], b_fr["frontier"][0], b_z["spent_free_eur_q"] = 1, "0" * 96, "0"
        b_bkt["seen_digests"] = [[] for _ in range(_BUCKET_COUNT)]
        stops = _run_stops(evaluate_tsunami_admission, (
            {"traveler_ref": vvk_a, "state": b_ext, "epoch_s": 3002},
            {"traveler_ref": vvk_a, "max_daily_grace_entries": 16_385, "epoch_s": 3002},
            {"traveler_ref": vvk_a, "state": b_fr, "epoch_s": 3002},
            {"traveler_ref": vvk_a, "state": b_bkt, "epoch_s": 3002},
            {"traveler_ref": vvk_a, "state": b_z, "epoch_s": 3002},
        ))
        cap = evaluate_tsunami_admission(vvk_b, state=snap, max_daily_grace_entries=1, epoch_s=3002)
        return g1["state"] == snap and stops and cap["lane"] == "VELVET_WAITLIST_AND_ORBIT_INVITE"

    def _m06() -> bool:
        g1 = record_grace_grant_atomic(
            None, traveler_ref=vvk_a, request_nonce="m6", channel="wa",
            est_turn_cost_q="2/1", whatsapp_free_eur_cap_q="3/1", whatsapp_turn_cap=1, epoch_s=4000,
        )
        wt = evaluate_tsunami_admission(vvk_a, channel="meta_wa", est_turn_cost_q="1/2", state=g1["state"], whatsapp_free_eur_cap_q="3/1", whatsapp_turn_cap=1, epoch_s=4001)
        wb = evaluate_tsunami_admission(vvk_b, channel="whatsapp_cloud", est_turn_cost_q="2/1", state=g1["state"], whatsapp_free_eur_cap_q="3/1", whatsapp_turn_cap=2, epoch_s=4002)
        wo = evaluate_tsunami_admission(vvk_b, channel="web_pwa", est_turn_cost_q="5/1", state=g1["state"], whatsapp_free_eur_cap_q="3/1", whatsapp_turn_cap=1, epoch_s=4003)
        return (
            g1["granted"] is bt and wt["lane"] == "VELVET_WAITLIST_AND_ORBIT_INVITE"
            and wb["lane"] == "VELVET_WAITLIST_AND_ORBIT_INVITE" and wo["lane"] == "DAILY_GRACE_SANCTUARY"
            and _expect_stop(lambda: evaluate_tsunami_admission(vvk_a, channel="whatsapp ", epoch_s=4003))
        )

    def _m07() -> bool:
        f_tenth = struct.unpack("!d", bytes.fromhex("3fb999999999999a"))[0]
        f_nan = struct.unpack("!d", bytes.fromhex("7ff8000000000000"))[0]
        stops = _run_stops(evaluate_tsunami_admission, (
            {"traveler_ref": vvk_a, "est_turn_cost_q": f_tenth, "epoch_s": 5000},
            {"traveler_ref": vvk_a, "est_turn_cost_q": f_nan, "epoch_s": 5000},
            {"traveler_ref": vvk_a, "est_turn_cost_q": "1e-3", "epoch_s": 5000},
            {"traveler_ref": vvk_a, "est_turn_cost_q": "0.01", "epoch_s": 5000},
        ))
        inv = verify_zero_bill_ceiling_invariant(1_000_000, "1/3", "1/7")
        return (
            stops and inv["invariant_holds"] is bt and inv["admitted_grace_count"] == 2
            and inv["velvet_waitlist_count"] == 999_998 and inv["total_spent_eur_q"] == "2/7"
            and inv["remaining_headroom_eur_q"] == "1/21"
            and inv["merkle_rfc6962_parity"] is bt and inv["merkle_inclusion_verified"] is bt
        )

    def _m08() -> bool:
        g1 = record_grace_grant_atomic(None, traveler_ref=vvk_a, request_nonce="m8r", est_turn_cost_q="1/10", epoch_s=6000)
        e_rep = _expect_stop(lambda: record_grace_grant_atomic(g1["state"], traveler_ref=vvk_a, request_nonce="m8r", channel="telegram", est_turn_cost_q="1/5", epoch_s=6001))
        vp = _sign_vip(vvk_a, "8", 10, "ES256")
        raw = base64.urlsafe_b64decode(vp["sig_b64"] + "==")
        hs = (_P256_N - int.from_bytes(raw[32:], "big")).to_bytes(32, "big")
        mal = {**vp, "sig_b64": base64.urlsafe_b64encode(raw[:32] + hs).rstrip(b"=").decode("ascii")}
        flp = {**vp, "sig_b64": base64.urlsafe_b64encode(bytes([raw[0] ^ 1]) + raw[1:]).rstrip(b"=").decode("ascii")}
        nc = {**vp, "sig_b64": vp["sig_b64"][:85] + "B"}
        stops = _run_stops(evaluate_tsunami_admission, (
            {"traveler_ref": vvk_a, "vip_claim": mal, "vip_verifiers": verifiers, "epoch_s": 6002},
            {"traveler_ref": vvk_a, "vip_claim": flp, "vip_verifiers": verifiers, "epoch_s": 6002},
            {"traveler_ref": vvk_a, "vip_claim": nc, "vip_verifiers": verifiers, "epoch_s": 6002},
        ))
        return g1["granted"] is bt and g1["state"]["n_leaves"] == 1 and e_rep and stops

    suite = (
        ("M01_budget_cap_overrun_1_1000_eur", _m01),
        ("M02_paid_vip_orbit_fast_lane", _m02),
        ("M03_utc_day_rollover_and_monotonic_clock", _m03),
        ("M04_negative_bool_and_lane_cost_injection", _m04),
        ("M05_bounded_state_merkle_and_immutability", _m05),
        ("M06_whatsapp_free_flood_bypass_guard", _m06),
        ("M07_zero_float_drift_and_1m_exact_q_proof", _m07),
        ("M08_replay_grant_and_canonical_low_s_sig", _m08),
    )
    results = [{"mutant_id": mid, "killed": bool(fn())} for mid, fn in suite]
    killed_count = sum(1 for item in results if item["killed"])
    suite_ok = len(results) == 8 and killed_count == 8
    return {
        "protocol_id": GRACE_VALVE_PROTOCOL_ID,
        "all_passed": suite_ok,
        "mutants_killed": killed_count,
        "total_mutants": len(results),
        "results": results,
    }


if __name__ == "__main__":
    res = run_self_tests()
    sys.stdout.write(canonicalize_jcs(res).decode("utf-8") + "\n")
    _require(bool(res["all_passed"]), "ERR_SELF_TEST_FAILED")
