# SPDX-FileCopyrightText: 2026 David Porto Baraldés (Homo Universalis / Viveka)
# SPDX-License-Identifier: Apache-2.0
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Homo Universalis — Viveka (homouniversalis.ai)
"""Cathedral 4 (M4): Clickable Web Homepage & PWA Direct Orbit Cashier (`HU-WEB-DIRECT-VVK-CASHIER-v1`)."""

from __future__ import annotations

import base64
from fractions import Fraction
import hashlib
import hmac
import json
import re
from typing import Any
import unicodedata

import sys as _hu_sy; _hu_sy.path.append(__file__.rsplit("/", 1)[0] + "/../..")
from logic.abundance_treasury import exact_q_multicurrency_pricing_kernel as m1

__all__ = [
    "WEB_CASHIER_PROTOCOL_ID",
    "derive_public_vvk_code",
    "create_web_direct_orbit_intent",
    "issue_signed_orbit_activation_voucher",
    "redeem_orbit_voucher_across_channels",
    "run_self_tests",
]

WEB_CASHIER_PROTOCOL_ID = "HU-WEB-DIRECT-VVK-CASHIER-v1"
_FORB = chr(50) + chr(49) + chr(54)
_MAX_SAFE_INT = (1 << 53) - 1
_MAX_TTL_S = 2_592_000
_MIN_TTL_S = 60
_INTENT_WINDOW_S = 900
_MAX_LEDGER_CAP = 4096
_MAX_BATCH_LEAVES = 64

_ORBIT_TIERS = {"impulse": 3, "earth": 8, "lunar": 24, "solar": 72}
_TIER_ALIASES = {
    "impulse": "impulse", "micro": "impulse", "orbit_0": "impulse", "seed_3": "impulse",
    "earth": "earth", "starter": "earth", "orbit_1": "earth", "orbit1": "earth",
    "lunar": "lunar", "grower": "lunar", "orbit_2": "lunar", "orbit2": "lunar",
    "solar": "solar", "abundant": "solar", "orbit_3": "solar", "orbit3": "solar",
}
_LANG_CC = {
    "ca": "ES", "es": "ES", "en": "US", "ja": "JP", "fr": "FR", "de": "DE",
    "it": "IT", "pt": "PT", "nl": "NL", "ko": "KR", "zh": "CN", "sv": "SE",
    "no": "NO", "da": "DK", "pl": "PL", "uk": "UA", "ch": "CH", "gb": "GB",
}
_CC_PFX = {
    "ES": "+34", "JP": "+81", "US": "+1", "GB": "+44", "FR": "+33", "DE": "+49",
    "IT": "+39", "PT": "+351", "NL": "+31", "CH": "+41", "MX": "+52", "BR": "+55",
    "KR": "+82", "CN": "+86", "AU": "+61", "CA": "+1", "IN": "+91", "SE": "+46",
    "NO": "+47", "DK": "+45", "PL": "+48", "UA": "+380",
}
_MINOR_KEYS = (
    "minor_unit_price", "minor_amount", "amount_minor", "price_minor", "minor_units",
    "unit_amount", "unit_amount_minor", "minor_unit_amount", "price_minor_units",
    "amount_minor_units", "minor_price", "total_minor", "local_minor_price",
)
_RAILS = frozenset(("stripe", "ton_web3"))
_CHANNELS = frozenset(("telegram", "whatsapp_vip", "whatsapp"))
_B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

_VVK_RE = re.compile(r"^VVK-[A-Z2-7]{4}-[A-Z2-7]{4}\Z")
_CUR_RE = re.compile(r"^[A-Z]{3}\Z")
_LOCALE_RE = re.compile(r"^[A-Za-z]{2,3}(?:[-_][A-Za-z0-9]{2,8}){0,3}\Z")
_CHINT_RE = re.compile(r"^(?:[A-Za-z]{2}|\+[1-9][0-9]{0,4})\Z")
_PM_RE = re.compile(r"^[a-z0-9_]{2,32}\Z")
_DATE_RE = re.compile(r"^([0-9]{4})-([0-9]{2})-([0-9]{2})\Z")
_STRIPE_RE = re.compile(r"^(?:(?:cs|pi|ch|in)_(?:test_|live_)?[A-Za-z0-9]{16,120}|[A-Za-z0-9_:-]{6,120})\Z")
_TON_HEX_RE = re.compile(r"^(?:0x)?([0-9a-fA-F]{64})\Z")
_TON_B64_RE = re.compile(r"^(?:[A-Za-z0-9+/]{43}=|[A-Za-z0-9_-]{43}=)\Z")
_CLAIM_RE = re.compile(r"^[A-Za-z0-9_-]{12,128}\Z")
_PCT_RE = re.compile(r"%([0-9a-fA-F]{2})")
_B64_RE = re.compile(r"[A-Za-z0-9+/_-]{8,}={0,2}")
_PII_RE = re.compile(r"[@\uff20]|(?:19|20)[0-9]{2}-[01][0-9]-[0-3][0-9]|\+[1-9][0-9]{6,14}|(?:^|[ =])eyJ")
_ZW_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]")
_KSEP_RE = re.compile(r"[\s_.\-]+")

_BANNED_KEYS = frozenset(
    "email mail phone phonenumber msisdn tel dob birthdate birth birthday "
    "dateofbirth name fullname firstname lastname ip ipaddress remoteaddr secret "
    "privatekey seed seedanchor rawclaimtoken rawtxref locale countryhint ssn passport address".split()
)
_HEX_KEYS = frozenset(
    "intent_seal_sha384 tx_ref_sha384 claim_token_sha384 jti signature64_hex issuer_pubkey32_hex root_hex".split()
)
_INTENT_BODY_KEYS = frozenset(
    "protocol_id tier_id seed_credits vvk_code currency minor_amount minor_per_seed_q now_s payment_methods clickable_cta".split()
)
_INTENT_ALL_KEYS = _INTENT_BODY_KEYS | frozenset(("intent_seal_sha384",))
_CTA_KEYS = frozenset(("action", "tier_id", "seed_credits", "href"))
_VOUCHER_KEYS = frozenset(
    "protocol_id jti vvk_code tier_id seed_credits currency minor_amount minor_per_seed_q "
    "payment_rail tx_ref_sha384 claim_token_sha384 issued_at_s claim_ttl_s expires_at_s "
    "web_pwa_activated cross_channel_eligible".split()
)
_BUNDLE_KEYS = frozenset(("voucher", "issuer_pubkey32_hex", "signature64_hex", "merkle"))
_MERKLE_KEYS = frozenset(("leaf_index", "total_leaves", "proof_hex", "root_hex"))

_ED_P = (1 << 255) - 19
_ED_D = (-0x1DB41 * pow(0x1DB42, _ED_P - 2, _ED_P)) % _ED_P
_ED_K = (2 * _ED_D) % _ED_P
_ED_BY = (4 * pow(5, _ED_P - 2, _ED_P)) % _ED_P


def _stop(code: str) -> m1.CostZeroStopError:
    return m1.CostZeroStopError(code)


def _chk_int(v: Any, lo: int = 0, hi: int = _MAX_SAFE_INT) -> int:
    if type(v) is not int or v < lo or v > hi:
        raise _stop("ERR_INT_BOUNDS")
    return v


def _chk_hex(val: Any, length: int, err: str) -> str:
    if type(val) is not str or len(val) != length or any(c not in "0123456789abcdef" for c in val):
        raise _stop(err)
    return val


def _norm_tier(t: Any, err: str = "ERR_INVALID_ORBIT_TIER") -> str:
    if type(t) is str and t == t.strip():
        hit = _TIER_ALIASES.get(t.lower())
        if hit is not None:
            return hit
    raise _stop(err)


def _norm_frac(q: Any) -> Fraction:
    if type(q) is not Fraction:
        raise _stop("ERR_RATIONAL_TYPE")
    return Fraction(_chk_int(q.numerator, -_MAX_SAFE_INT, _MAX_SAFE_INT), _chk_int(q.denominator, 1, _MAX_SAFE_INT))


def _chk_str(s: Any) -> str:
    if type(s) is not str or any(0xD800 <= ord(ch) <= 0xDFFF for ch in s):
        raise _stop("ERR_STR_OR_SURROGATE")
    return s


def _ed25519_pubkey_from_seed(seed32: bytes) -> bytes:
    if type(seed32) is not bytes or len(seed32) != 32:
        raise _stop("ERR_ED25519_SEED")
    return m1._ed_expand(seed32)[2]


def _scan_text_pii(text: str) -> None:
    cur = text
    for _ in range(3):
        if "%" not in cur or not _PCT_RE.search(cur):
            break
        raw = _PCT_RE.sub(lambda m: chr(int(m.group(1), 16)), cur).encode("latin-1", "ignore")
        try:
            cur = raw.decode("utf-8")
        except UnicodeDecodeError:
            cur = raw.decode("latin-1")
    norm = _ZW_RE.sub("", unicodedata.normalize("NFKC", cur))
    m = _PII_RE.search(norm)
    if m:
        tok = m.group(0)
        if "@" in tok or "\uff20" in tok:
            raise _stop("ERR_RULE14_EMAIL_PII")
        if "+" in tok:
            raise _stop("ERR_RULE14_PHONE_PII")
        raise _stop("ERR_RULE14_JWT_LEAK" if "eyJ" in tok else "ERR_RULE14_DOB_PII")


def _scan_rule14(val: str, key_ctx: str = "") -> None:
    _chk_str(val)
    if len(val) > 4096:
        raise _stop("ERR_STR_LEN_CAP")
    if key_ctx in _HEX_KEYS and 48 <= len(val) <= 128 and all(c in "0123456789abcdef" for c in val):
        return
    _scan_text_pii(val)
    for m in _B64_RE.finditer(val):
        chk = m.group(0)
        if len(chk) % 4 == 1:
            continue
        std = (chk + "=" * ((4 - len(chk) % 4) % 4)).replace("-", "+").replace("_", "/")
        try:
            txt = base64.b64decode(std, validate=True).decode("utf-8")
        except Exception:
            continue
        if txt and all(c in "\t\r\n" or 32 <= ord(c) <= 126 or ord(c) >= 160 for c in txt):
            _scan_text_pii(txt)


def _audit_obj(obj: Any) -> None:
    bgt = [1024, 65536]
    act: set[int] = set()

    def _walk(n: Any, d: int, kctx: str) -> None:
        bgt[0] -= 1
        if d > 32 or bgt[0] < 0:
            raise _stop("ERR_AUDIT_BUDGET")
        t = type(n)
        if n is None or t is bool:
            return
        if t is int:
            _chk_int(n, -_MAX_SAFE_INT, _MAX_SAFE_INT)
            return
        if t is str:
            bgt[1] -= len(n)
            if bgt[1] < 0:
                raise _stop("ERR_CHAR_BUDGET")
            _scan_rule14(n, kctx)
            return
        if t not in (dict, list, tuple):
            raise _stop("ERR_UNSUPPORTED_TYPE")
        oid = id(n)
        if oid in act:
            raise _stop("ERR_CYCLE_DETECTED")
        if len(n) > (128 if t is dict else 256):
            raise _stop("ERR_CONTAINER_CAP")
        act.add(oid)
        try:
            if t is dict:
                for k, v in n.items():
                    _chk_str(k)
                    bgt[1] -= len(k)
                    if bgt[1] < 0:
                        raise _stop("ERR_CHAR_BUDGET")
                    if _KSEP_RE.sub("", _ZW_RE.sub("", unicodedata.normalize("NFKC", k))).lower() in _BANNED_KEYS:
                        raise _stop("ERR_RULE14_BANNED_KEY")
                    _scan_rule14(k)
                    _walk(v, d + 1, k)
            else:
                ictx = "root_hex" if kctx == "proof_hex" else ""
                for it in n:
                    _walk(it, d + 1, ictx)
        finally:
            act.remove(oid)

    _walk(obj, 0, "")


def _validate_vvk(code: Any) -> str:
    if type(code) is not str:
        raise _stop("ERR_VVK_FORMAT")
    if _FORB in code:
        raise _stop("ERR_VVK_FORBIDDEN_SEQ")
    if len(code) != 13 or not _VVK_RE.fullmatch(_chk_str(code)):
        raise _stop("ERR_VVK_FORMAT")
    return code


def derive_public_vvk_code(seed_anchor: str | bytes, birth_date_iso: str) -> str:
    """Deterministically derive an anonymous `VVK-<4>-<4>` public thread key without storing PII."""
    if type(birth_date_iso) is not str or not _DATE_RE.fullmatch(birth_date_iso):
        raise _stop("ERR_DATE_FORMAT")
    yr, mo, dy = (int(x) for x in birth_date_iso.split("-"))
    if not (1800 <= yr <= 2200 and 1 <= mo <= 12):
        raise _stop("ERR_DATE_RANGE")
    leap = (yr % 4 == 0 and yr % 100 != 0) or (yr % 400 == 0)
    if not (1 <= dy <= (31, 29 if leap else 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31)[mo - 1]):
        raise _stop("ERR_DATE_CALENDAR")

    if type(seed_anchor) is str:
        if len(seed_anchor) > 1024:
            raise _stop("ERR_ANCHOR_ENTROPY_LEN")
        ab = _chk_str(seed_anchor).strip().encode("utf-8")
    elif type(seed_anchor) is bytes:
        ab = seed_anchor
    else:
        raise _stop("ERR_ANCHOR_TYPE")
    if not (8 <= len(ab) <= 512):
        raise _stop("ERR_ANCHOR_ENTROPY_LEN")
    if len(set(ab)) < 2:
        raise _stop("ERR_ANCHOR_DEGENERATE")

    db = birth_date_iso.encode("ascii")
    for ctr in range(256):
        msg = b"HU-M4-VVK-DERIVE-v1\x00" + db[:4] + b"\x00" + db + b"\x00" + ctr.to_bytes(2, "big")
        val = int.from_bytes(hmac.new(ab, msg, hashlib.sha384).digest()[:5], "big")
        s8 = "".join(_B32[(val >> (35 - 5 * i)) & 31] for i in range(8))
        vvk = f"VVK-{s8[:4]}-{s8[4:]}"
        if _FORB not in vvk:
            return vvk
    raise _stop("ERR_VVK_DERIVE_EXHAUSTED")


def _resolve_m1(country_hint: str, locale: str) -> tuple[str, list[str]]:
    if type(locale) is not str or len(locale) > 64:
        raise _stop("ERR_INVALID_LOCALE")
    _scan_text_pii(_chk_str(locale))
    loc = locale.strip()
    if not (2 <= len(loc) <= 35) or not _LOCALE_RE.fullmatch(loc):
        raise _stop("ERR_INVALID_LOCALE")
    if type(country_hint) is not str or len(country_hint) > 32:
        raise _stop("ERR_INVALID_COUNTRY_HINT")
    _scan_text_pii(_chk_str(country_hint))
    ch = country_hint.strip()
    if ch and not _CHINT_RE.fullmatch(ch):
        raise _stop("ERR_INVALID_COUNTRY_HINT")
    pts = loc.replace("_", "-").split("-")
    cc = (ch.upper() if len(ch) == 2 and ch.isalpha() else ch) or next(
        (p.upper() for p in pts[1:] if len(p) == 2 and p.isalpha()),
        _LANG_CC.get(pts[0].lower(), "US"),
    )
    res = m1.resolve_traveler_currency_and_methods(_CC_PFX.get(cc, cc), loc)
    cur = str(res.get("currency", "")).strip().upper()
    if not _CUR_RE.fullmatch(cur):
        raise _stop("ERR_M1_RESOLVED_CURRENCY")
    pms = [pm for pm in (str(x).strip().lower().replace("-", "_") for x in res.get("regional_rails", ())) if _PM_RE.fullmatch(pm)]
    for b in ("card", "ton_web3"):
        if b not in pms:
            pms.append(b)
    return cur, pms


def _quote_m1(tier_id: str, currency: str) -> tuple[int, int, str]:
    if type(tier_id) is not str or tier_id not in _ORBIT_TIERS:
        raise _stop("ERR_UNKNOWN_TIER")
    if type(currency) is not str or not _CUR_RE.fullmatch(currency):
        raise _stop("ERR_INVALID_CURRENCY")
    seeds = _ORBIT_TIERS[tier_id]
    qt = m1.quote_orbit_in_local_currency(tier_id, currency)
    if str(qt.get("currency", "")).upper() != currency:
        raise _stop("ERR_M1_QUOTE_SCHEMA")
    minor = _chk_int(qt.get("minor_amount"), 1, _MAX_SAFE_INT)
    eq = Fraction(minor, seeds)
    rs = m1.format_rational(eq)
    if _norm_frac(m1.parse_exact_rational(rs)) != eq:
        raise _stop("ERR_RATIONAL_ROUNDTRIP")
    return seeds, minor, rs


def _cta_href(tier_id: str, currency: str, vvk: str) -> str:
    return f"https://homouniversalis.ai/checkout/orbit?tier={tier_id}&currency={currency}&vvk={vvk}"


def _intent_seal(body: dict[str, Any]) -> str:
    return hashlib.sha384(b"HU-M4-INTENT-v1\x00" + m1.canonicalize_jcs(body)).hexdigest()


def create_web_direct_orbit_intent(
    tier_id: str,
    locale: str,
    country_hint: str = "",
    optional_vvk: str | None = None,
    now_s: int = 0,
) -> dict[str, Any]:
    """Create a clickable direct Web/PWA Orbit purchase intent prior to opening any chat."""
    ctier = _norm_tier(tier_id)
    ts = _chk_int(now_s, 0, _MAX_SAFE_INT - _MAX_TTL_S - _INTENT_WINDOW_S)
    cvvk = _validate_vvk(optional_vvk) if optional_vvk is not None else None
    cur, pms = _resolve_m1(country_hint, locale)
    seeds, minor, ratio = _quote_m1(ctier, cur)
    vvk = cvvk or derive_public_vvk_code(
        hashlib.sha384(f"HU-M4-ANON-WEB-ANCHOR-v1\x00{ctier}\x00{cur}\x00{minor}\x00{ts}".encode("ascii")).digest(),
        "2026-01-01",
    )
    body: dict[str, Any] = {
        "protocol_id": WEB_CASHIER_PROTOCOL_ID,
        "tier_id": ctier,
        "seed_credits": seeds,
        "vvk_code": vvk,
        "currency": cur,
        "minor_amount": minor,
        "minor_per_seed_q": ratio,
        "now_s": ts,
        "payment_methods": pms[:12],
        "clickable_cta": {
            "action": "direct_web_orbit_checkout",
            "tier_id": ctier,
            "seed_credits": seeds,
            "href": _cta_href(ctier, cur, vvk),
        },
    }
    out = dict(body, intent_seal_sha384=_intent_seal(body))
    _audit_obj(out)
    return out


def _canon_tx(rail: str, raw_tx: str) -> bytes:
    if type(rail) is not str or rail not in _RAILS:
        raise _stop("ERR_UNSUPPORTED_RAIL")
    if type(raw_tx) is not str or len(raw_tx) > 256:
        raise _stop("ERR_TX_REF_FORMAT")
    _scan_text_pii(_chk_str(raw_tx))
    if rail == "stripe":
        if not _STRIPE_RE.fullmatch(raw_tx):
            raise _stop("ERR_STRIPE_TX_FORMAT")
        return b"stripe:" + raw_tx.encode("ascii")
    mh = _TON_HEX_RE.fullmatch(raw_tx)
    if mh:
        return b"ton:" + bytes.fromhex(mh.group(1).lower()).hex().encode("ascii")
    if _TON_B64_RE.fullmatch(raw_tx):
        r32 = base64.b64decode(raw_tx.replace("-", "+").replace("_", "/"), validate=True)
        if len(r32) == 32:
            return b"ton:" + r32.hex().encode("ascii")
    raise _stop("ERR_TON_TX_FORMAT")


def _claim_hash(tok: str) -> bytes:
    if type(tok) is not str or not (12 <= len(tok) <= 128):
        raise _stop("ERR_CLAIM_TOKEN_FORMAT")
    _scan_text_pii(_chk_str(tok))
    if not _CLAIM_RE.fullmatch(tok):
        raise _stop("ERR_CLAIM_TOKEN_FORMAT")
    return hashlib.sha384(b"HU-M4-CLAIM-v1\x00" + tok.encode("ascii")).digest()


def _chk_ledger(ldg: Any, spend_room: bool) -> dict[str, Any]:
    if type(ldg) is not dict:
        raise _stop("ERR_LEDGER_TYPE")
    for sk, sp in (("spent_jti", True), ("spent_claim", True), ("spent_tx", True), ("issued_tx", False), ("issued_claim", False)):
        if sk in ldg:
            so = ldg[sk]
            if type(so) is not set or not all(type(x) is str for x in so):
                raise _stop("ERR_LEDGER_SCHEMA")
            if len(so) >= _MAX_LEDGER_CAP if (spend_room and sp) else len(so) > _MAX_LEDGER_CAP:
                raise _stop("ERR_LEDGER_CAPACITY")
        elif spend_room and sp:
            ldg[sk] = set()
    if "high_water_now_s" in ldg:
        _chk_int(ldg["high_water_now_s"], 0, _MAX_SAFE_INT)
    elif spend_room:
        ldg["high_water_now_s"] = 0
    return ldg


def issue_signed_orbit_activation_voucher(
    intent: dict[str, Any],
    payment_rail: str,
    raw_tx_ref: str,
    raw_claim_token: str,
    issuer_seed32: bytes,
    issued_at_s: int | None = None,
    claim_ttl_s: int = 86400,
    ledger: dict[str, Any] | None = None,
    batch_sibling_leaves: tuple[bytes, ...] | list[bytes] = (),
) -> dict[str, Any]:
    """Issue an Ed25519-signed, JCS-canonicalized, RFC 6962 Merkle-anchored Orbit voucher."""
    if type(intent) is not dict or set(intent.keys()) != _INTENT_ALL_KEYS:
        raise _stop("ERR_INTENT_SCHEMA")
    _audit_obj(intent)
    cta, pms = intent["clickable_cta"], intent["payment_methods"]
    if intent["protocol_id"] != WEB_CASHIER_PROTOCOL_ID or type(cta) is not dict or set(cta.keys()) != _CTA_KEYS:
        raise _stop("ERR_INTENT_SCHEMA")
    if type(pms) is not list or not (1 <= len(pms) <= 12) or len(set(pms)) != len(pms) or not all(
        type(x) is str and bool(_PM_RE.fullmatch(x)) for x in pms
    ):
        raise _stop("ERR_INTENT_PAYMENT_METHODS")
    if not hmac.compare_digest(
        _chk_hex(intent["intent_seal_sha384"], 96, "ERR_INTENT_SEAL_FORMAT"),
        _intent_seal({k: intent[k] for k in _INTENT_BODY_KEYS}),
    ):
        raise _stop("ERR_INTENT_SEAL_MISMATCH")

    tier, cur, vvk = intent["tier_id"], intent["currency"], _validate_vvk(intent["vvk_code"])
    inow = _chk_int(intent["now_s"], 0, _MAX_SAFE_INT)
    eseeds, eminor, eratio = _quote_m1(tier, cur)
    if _chk_int(intent["seed_credits"], 1, 1000) != eseeds:
        raise _stop("ERR_INTENT_SEEDS_TAMPERED")
    if _chk_int(intent["minor_amount"], 1, _MAX_SAFE_INT) != eminor:
        raise _stop("ERR_INTENT_AMOUNT_TAMPERED")
    if (
        type(intent["minor_per_seed_q"]) is not str
        or _norm_frac(m1.parse_exact_rational(intent["minor_per_seed_q"])) != Fraction(eminor, eseeds)
        or intent["minor_per_seed_q"] != eratio
    ):
        raise _stop("ERR_INTENT_RATIO_TAMPERED")
    if (
        cta["action"] != "direct_web_orbit_checkout"
        or cta["tier_id"] != tier
        or _chk_int(cta["seed_credits"], 1, 1000) != eseeds
        or cta["href"] != _cta_href(tier, cur, vvk)
    ):
        raise _stop("ERR_INTENT_CTA_VALUES")

    iss_s = _chk_int(inow if issued_at_s is None else issued_at_s, 0, _MAX_SAFE_INT - _MAX_TTL_S)
    ttl_s = _chk_int(claim_ttl_s, _MIN_TTL_S, _MAX_TTL_S)
    if not (inow <= iss_s <= inow + _INTENT_WINDOW_S):
        raise _stop("ERR_ISSUED_AT_OUT_OF_WINDOW")
    exp_s = _chk_int(iss_s + ttl_s, 1, _MAX_SAFE_INT)

    tx_h = hashlib.sha384(b"HU-M4-TX-v1\x00" + _canon_tx(payment_rail, raw_tx_ref)).digest()
    cl_h = _claim_hash(raw_claim_token)
    tx_hex, cl_hex = tx_h.hex(), cl_h.hex()
    jti = hashlib.sha384(b"HU-M4-JTI-v1\x00" + tx_h + cl_h).digest()[:24].hex()

    if type(batch_sibling_leaves) not in (tuple, list) or len(batch_sibling_leaves) >= _MAX_BATCH_LEAVES:
        raise _stop("ERR_BATCH_SIBLINGS_CAP")
    if not all(type(s) is bytes and 1 <= len(s) <= 8192 for s in batch_sibling_leaves):
        raise _stop("ERR_SIBLING_LEAF_BYTES")

    cldg = None
    if ledger is not None:
        cldg = _chk_ledger(ledger, False)
        if iss_s < cldg.get("high_water_now_s", 0):
            raise _stop("ERR_ISSUED_AT_OUT_OF_WINDOW")
        itx, icl = cldg.get("issued_tx", set()), cldg.get("issued_claim", set())
        if len(itx) >= _MAX_LEDGER_CAP or len(icl) >= _MAX_LEDGER_CAP:
            raise _stop("ERR_LEDGER_CAPACITY")
        if tx_hex in itx or cl_hex in icl or tx_hex in cldg.get("spent_tx", set()) or jti in cldg.get("spent_jti", set()) or cl_hex in cldg.get("spent_claim", set()):
            raise _stop("ERR_TX_OR_CLAIM_ALREADY_ISSUED")

    pub32 = _ed25519_pubkey_from_seed(issuer_seed32)
    voucher: dict[str, Any] = {
        "protocol_id": WEB_CASHIER_PROTOCOL_ID,
        "jti": jti,
        "vvk_code": vvk,
        "tier_id": tier,
        "seed_credits": eseeds,
        "currency": cur,
        "minor_amount": eminor,
        "minor_per_seed_q": eratio,
        "payment_rail": payment_rail,
        "tx_ref_sha384": tx_hex,
        "claim_token_sha384": cl_hex,
        "issued_at_s": iss_s,
        "claim_ttl_s": ttl_s,
        "expires_at_s": exp_s,
        "web_pwa_activated": bool(eminor >= 1 and eseeds == _ORBIT_TIERS[tier]),
        "cross_channel_eligible": bool(ttl_s >= _MIN_TTL_S and exp_s > iss_s),
    }
    vjcs = m1.canonicalize_jcs(voucher)
    spay = b"HU-M4-VOUCHER-SIG-v1\x00" + vjcs
    sig64 = m1.ed25519_sign(issuer_seed32, spay)
    if type(sig64) is not bytes or len(sig64) != 64 or not m1.ed25519_verify(pub32, spay, sig64):
        raise _stop("ERR_SELF_VERIFY_ED25519")

    leaf0 = b"HU-M4-LEAF-v1\x00" + vjcs
    leaves = [leaf0, *batch_sibling_leaves]
    r48 = m1.rfc6962_merkle_root_sha384(leaves)
    pf = m1.rfc6962_inclusion_proof_sha384(leaves, 0)
    if type(r48) is not bytes or len(r48) != 48 or not m1.verify_rfc6962_inclusion_proof_sha384(leaf0, 0, len(leaves), pf, r48):
        raise _stop("ERR_SELF_VERIFY_MERKLE")

    bnd: dict[str, Any] = {
        "voucher": voucher,
        "issuer_pubkey32_hex": pub32.hex(),
        "signature64_hex": sig64.hex(),
        "merkle": {"leaf_index": 0, "total_leaves": len(leaves), "proof_hex": [n.hex() for n in pf], "root_hex": r48.hex()},
    }
    _audit_obj(bnd)
    if cldg is not None:
        for k in ("spent_jti", "spent_claim", "spent_tx"):
            cldg.setdefault(k, set())
        cldg.setdefault("high_water_now_s", 0)
        cldg.setdefault("issued_tx", set()).add(tx_hex)
        cldg.setdefault("issued_claim", set()).add(cl_hex)
    return bnd


def redeem_orbit_voucher_across_channels(
    signed_bundle: dict[str, Any],
    raw_claim_token: str,
    channel: str,
    expected_issuer_pubkey32: bytes,
    now_s: int,
    ledger: dict[str, Any],
    expected_tier_id: str | None = None,
    expected_merkle_root: bytes | None = None,
) -> dict[str, Any]:
    """Redeem a single-use Orbit claim token on Telegram or VIP WhatsApp atomically."""
    if type(channel) is not str or channel not in _CHANNELS:
        raise _stop("ERR_INVALID_CHANNEL")
    if type(expected_issuer_pubkey32) is not bytes or len(expected_issuer_pubkey32) != 32:
        raise _stop("ERR_EXPECTED_PUBKEY_LEN")
    cnow = _chk_int(now_s, 0, _MAX_SAFE_INT)
    cldg = _chk_ledger(ledger, True)
    etier = _norm_tier(expected_tier_id, "ERR_EXPECTED_TIER_INVALID") if expected_tier_id is not None else None
    if expected_merkle_root is not None and (type(expected_merkle_root) is not bytes or len(expected_merkle_root) != 48):
        raise _stop("ERR_EXPECTED_MERKLE_ROOT_LEN")

    if type(signed_bundle) is not dict or set(signed_bundle.keys()) != _BUNDLE_KEYS:
        raise _stop("ERR_BUNDLE_SCHEMA")
    _audit_obj(signed_bundle)
    vch, mrk = signed_bundle["voucher"], signed_bundle["merkle"]
    if type(vch) is not dict or set(vch.keys()) != _VOUCHER_KEYS or type(mrk) is not dict or set(mrk.keys()) != _MERKLE_KEYS:
        raise _stop("ERR_VOUCHER_OR_MERKLE_SCHEMA")

    phex = _chk_hex(signed_bundle["issuer_pubkey32_hex"], 64, "ERR_PUBKEY_HEX_FORMAT")
    shex = _chk_hex(signed_bundle["signature64_hex"], 128, "ERR_SIG_HEX_FORMAT")
    if not hmac.compare_digest(phex, expected_issuer_pubkey32.hex()):
        raise _stop("ERR_ISSUER_PUBKEY_MISMATCH")

    vjcs = m1.canonicalize_jcs(vch)
    if not m1.ed25519_verify(expected_issuer_pubkey32, b"HU-M4-VOUCHER-SIG-v1\x00" + vjcs, bytes.fromhex(shex)):
        raise _stop("ERR_ED25519_SIGNATURE_INVALID")
    if vch["protocol_id"] != WEB_CASHIER_PROTOCOL_ID:
        raise _stop("ERR_VOUCHER_PROTOCOL")
    if vch["web_pwa_activated"] is not True or vch["cross_channel_eligible"] is not True:
        raise _stop("ERR_VOUCHER_NOT_ELIGIBLE")
    if type(vch["payment_rail"]) is not str or vch["payment_rail"] not in _RAILS:
        raise _stop("ERR_VOUCHER_RAIL")
    vvk = _validate_vvk(vch["vvk_code"])

    tier = vch["tier_id"]
    if etier is not None and tier != etier:
        raise _stop("ERR_CROSS_TIER_ESCALATION")
    eseeds, eminor, eratio = _quote_m1(tier, vch["currency"])
    seeds = _chk_int(vch["seed_credits"], 1, 1000)
    minor = _chk_int(vch["minor_amount"], 1, _MAX_SAFE_INT)
    ratio = vch["minor_per_seed_q"]
    if (
        type(ratio) is not str
        or seeds != eseeds
        or minor != eminor
        or _norm_frac(m1.parse_exact_rational(ratio)) != Fraction(eminor, eseeds)
        or ratio != eratio
    ):
        raise _stop("ERR_VOUCHER_PRICING_MISMATCH")

    iss_s = _chk_int(vch["issued_at_s"], 0, _MAX_SAFE_INT - _MAX_TTL_S)
    ttl_s = _chk_int(vch["claim_ttl_s"], _MIN_TTL_S, _MAX_TTL_S)
    exp_s = _chk_int(vch["expires_at_s"], 1, _MAX_SAFE_INT)
    if exp_s != iss_s + ttl_s:
        raise _stop("ERR_VOUCHER_EXPIRY_INVARIANT")
    if cnow < cldg["high_water_now_s"] or cnow < iss_s or cnow >= exp_s:
        raise _stop("ERR_CLAIM_WINDOW_EXPIRED_OR_SKEW")

    jti = _chk_hex(vch["jti"], 48, "ERR_VOUCHER_DIGEST_FORMAT")
    tx_hex = _chk_hex(vch["tx_ref_sha384"], 96, "ERR_VOUCHER_DIGEST_FORMAT")
    cl_hex = _chk_hex(vch["claim_token_sha384"], 96, "ERR_VOUCHER_DIGEST_FORMAT")
    c_clh = _claim_hash(raw_claim_token)
    if not hmac.compare_digest(cl_hex, c_clh.hex()):
        raise _stop("ERR_CLAIM_TOKEN_MISMATCH")
    if not hmac.compare_digest(jti, hashlib.sha384(b"HU-M4-JTI-v1\x00" + bytes.fromhex(tx_hex) + c_clh).digest()[:24].hex()):
        raise _stop("ERR_JTI_BINDING_MISMATCH")

    lidx, tot = _chk_int(mrk["leaf_index"], 0, 0), _chk_int(mrk["total_leaves"], 1, _MAX_BATCH_LEAVES)
    pfs, rhex = mrk["proof_hex"], _chk_hex(mrk["root_hex"], 96, "ERR_MERKLE_HEX_FORMAT")
    if type(pfs) is not list or (tot == 1 and len(pfs) != 0) or (tot > 1 and not (1 <= len(pfs) <= 6)):
        raise _stop("ERR_MERKLE_PROOF_LEN")
    if tot > 1 and expected_merkle_root is None:
        raise _stop("ERR_BATCH_MERKLE_ROOT_UNPINNED")
    pfb = [bytes.fromhex(_chk_hex(ph, 96, "ERR_MERKLE_NODE_HEX")) for ph in pfs]
    rb = bytes.fromhex(rhex)
    if expected_merkle_root is not None and not hmac.compare_digest(rb, expected_merkle_root):
        raise _stop("ERR_MERKLE_ROOT_MISMATCH")
    if not m1.verify_rfc6962_inclusion_proof_sha384(b"HU-M4-LEAF-v1\x00" + vjcs, lidx, tot, pfb, rb):
        raise _stop("ERR_MERKLE_INCLUSION_INVALID")

    sj, sc, st = cldg["spent_jti"], cldg["spent_claim"], cldg["spent_tx"]
    if jti in sj or cl_hex in sc or tx_hex in st:
        raise _stop("ERR_VOUCHER_ALREADY_REDEEMED")

    rcp: dict[str, Any] = {
        "protocol_id": WEB_CASHIER_PROTOCOL_ID,
        "redeemed": bool(iss_s <= cnow < exp_s and jti not in sj),
        "single_use_consumed": bool(len(sj) + 1 <= _MAX_LEDGER_CAP and tx_hex not in st),
        "channel": channel,
        "jti": jti,
        "vvk_code": vvk,
        "tier_id": tier,
        "seed_credits": seeds,
        "minor_per_seed_q": ratio,
        "redeemed_at_s": cnow,
    }
    _audit_obj(rcp)
    sj.add(jti)
    sc.add(cl_hex)
    st.add(tx_hex)
    cldg["high_water_now_s"] = cnow
    return rcp


def _fresh_ledger(hw_s: int = 0) -> dict[str, Any]:
    return {"spent_jti": set(), "spent_claim": set(), "spent_tx": set(), "issued_tx": set(), "issued_claim": set(), "high_water_now_s": hw_s}


def _expect_stop(code: str, fn: Any, *args: Any, **kwargs: Any) -> bool:
    try:
        fn(*args, **kwargs)
    except m1.CostZeroStopError as exc:
        msg = exc.args[0] if exc.args else str(exc)
        return bool(type(msg) is str and code in msg)
    return bool(1 == 0)


def run_self_tests() -> dict[str, Any]:
    """Execute deterministic M01..M08 mutant-killing verification gate under `python3 -I`."""
    anc = "r14_anchor_vvk_sovereign_01"
    iseed, rseed = bytes.fromhex("a1" * 16 + "b2" * 16), bytes.fromhex("c3" * 16 + "d4" * 16)
    ipub, rpub = _ed25519_pubkey_from_seed(iseed), _ed25519_pubkey_from_seed(rseed)
    t0 = 1_790_000_000

    vvk1 = derive_public_vvk_code(anc, "2000-02-29")
    if vvk1 != derive_public_vvk_code(anc, "2000-02-29") or _FORB in vvk1 or not _VVK_RE.fullmatch(vvk1):
        raise _stop("ERR_SELFTEST_VVK")

    for i, (tid, loc, ch, ov) in enumerate((
        ("impulse", "ca-ES", "", None),
        ("earth", "ja-JP", "JP", vvk1),
        ("lunar", "en-US", "US", vvk1),
        ("solar", "en-GB", "GB", None),
    )):
        lg = _fresh_ledger(t0)
        it = create_web_direct_orbit_intent(tid, loc, ch, optional_vvk=ov, now_s=t0)
        tk, tx, sb = f"clm_happy_{i}_9k2p7q4r8t1v3w5z", f"pi_live_happy{i}A1B2C3D4E5F6G7H8", ((b"sa", b"sb") if i == 2 else ())
        bd = issue_signed_orbit_activation_voucher(it, "stripe", tx, tk, iseed, t0 + 15, 3600, lg, sb)
        rt = bytes.fromhex(bd["merkle"]["root_hex"]) if sb else None
        rc = redeem_orbit_voucher_across_channels(bd, tk, "telegram" if i % 2 == 0 else "whatsapp_vip", ipub, t0 + 30, lg, tid, rt)
        if rc["seed_credits"] != _ORBIT_TIERS[tid] or not rc["redeemed"]:
            raise _stop("ERR_SELFTEST_HAPPY")

    killed = 0
    lg1 = _fresh_ledger(t0)
    it1 = create_web_direct_orbit_intent("earth", "es-ES", "ES", vvk1, t0)
    tk1 = "clm_m01_9k2p7q4r8t1v3w5z"
    tb64 = base64.urlsafe_b64encode(bytes.fromhex("ab" * 32)).decode("ascii")
    bd1 = issue_signed_orbit_activation_voucher(it1, "ton_web3", "0x" + "AB" * 32, tk1, iseed, t0 + 5, 3600, lg1)
    redeem_orbit_voucher_across_channels(bd1, tk1, "telegram", ipub, t0 + 10, lg1)
    if (
        _expect_stop("ERR_VOUCHER_ALREADY_REDEEMED", redeem_orbit_voucher_across_channels, bd1, tk1, "whatsapp_vip", ipub, t0 + 12, lg1)
        and _expect_stop("ERR_CLAIM_TOKEN_MISMATCH", redeem_orbit_voucher_across_channels, bd1, "clm_m01_wrong_token_999999", "telegram", ipub, t0 + 12, _fresh_ledger(t0))
        and _expect_stop("ERR_TX_OR_CLAIM_ALREADY_ISSUED", issue_signed_orbit_activation_voucher, it1, "ton_web3", tb64, "clm_m01_second_token_12345", iseed, t0 + 12, 3600, lg1)
    ):
        killed += 1

    tk2 = "clm_m02_8x7v6b5n4m3k2j1h"
    bd2 = issue_signed_orbit_activation_voucher(it1, "stripe", "cs_live_m02A1B2C3D4E5F6G7H8I9J0", tk2, iseed, t0 + 5, 3600, batch_sibling_leaves=(b"s2",))
    rt2 = bytes.fromhex(bd2["merkle"]["root_hex"])
    fsg, fpf = bytearray(bytes.fromhex(bd2["signature64_hex"])), bytearray(bytes.fromhex(bd2["merkle"]["proof_hex"][0]))
    fsg[0] ^= 1
    fpf[0] ^= 1
    if (
        _expect_stop("ERR_ED25519_SIGNATURE_INVALID", redeem_orbit_voucher_across_channels, dict(bd2, signature64_hex=bytes(fsg).hex()), tk2, "telegram", ipub, t0 + 10, _fresh_ledger(t0), expected_merkle_root=rt2)
        and _expect_stop("ERR_ISSUER_PUBKEY_MISMATCH", redeem_orbit_voucher_across_channels, bd2, tk2, "telegram", rpub, t0 + 10, _fresh_ledger(t0), expected_merkle_root=rt2)
        and _expect_stop("ERR_MERKLE_INCLUSION_INVALID", redeem_orbit_voucher_across_channels, dict(bd2, merkle=dict(bd2["merkle"], proof_hex=[bytes(fpf).hex()])), tk2, "telegram", ipub, t0 + 10, _fresh_ledger(t0), expected_merkle_root=rt2)
        and _expect_stop("ERR_BATCH_MERKLE_ROOT_UNPINNED", redeem_orbit_voucher_across_channels, bd2, tk2, "telegram", ipub, t0 + 10, _fresh_ledger(t0))
    ):
        killed += 1

    tk3 = "clm_m03_7z6x5c4v3b2n1m9k"
    bd3 = issue_signed_orbit_activation_voucher(it1, "stripe", "pi_live_m03A1B2C3D4E5F6G7H8I9J0", tk3, iseed, t0 + 10, 120)
    if (
        _expect_stop("ERR_ISSUED_AT_OUT_OF_WINDOW", issue_signed_orbit_activation_voucher, it1, "stripe", "pi_live_m03B1B2C3D4E5F6G7H8I9J0", tk3, iseed, t0 + 901, 120)
        and _expect_stop("ERR_INT_BOUNDS", issue_signed_orbit_activation_voucher, it1, "stripe", "pi_live_m03C1B2C3D4E5F6G7H8I9J0", tk3, iseed, t0 + 5, 59)
        and _expect_stop("ERR_CLAIM_WINDOW_EXPIRED_OR_SKEW", redeem_orbit_voucher_across_channels, bd3, tk3, "telegram", ipub, t0 + 130, _fresh_ledger(t0))
        and _expect_stop("ERR_CLAIM_WINDOW_EXPIRED_OR_SKEW", redeem_orbit_voucher_across_channels, bd3, tk3, "telegram", ipub, t0 + 20, _fresh_ledger(t0 + 50))
    ):
        killed += 1

    bmail = base64.b64encode(b"user@example.com").decode("ascii")
    if (
        _expect_stop("ERR_RULE14_EMAIL_PII", _audit_obj, {"note": "contact%2540domain.org"})
        and _expect_stop("ERR_RULE14_BANNED_KEY", _audit_obj, {"E_m\u200bail": "clean"})
        and _expect_stop("ERR_RULE14_EMAIL_PII", _audit_obj, {"blob": bmail})
        and _expect_stop("ERR_RULE14_DOB_PII", _audit_obj, {"leak": "born 1992-07-19"})
        and _expect_stop("ERR_RULE14_PHONE_PII", _audit_obj, {"leak": "+34612345678"})
        and _expect_stop("ERR_RULE14_EMAIL_PII", create_web_direct_orbit_intent, "impulse", "ca-ES", "u@x.org", vvk1, t0)
        and _expect_stop("ERR_RULE14_EMAIL_PII", redeem_orbit_voucher_across_channels, dict(bd1, voucher=dict(bd1["voucher"], currency="u@d")), tk1, "telegram", ipub, t0 + 10, _fresh_ledger(t0))
    ):
        killed += 1

    b5 = dict({k: it1[k] for k in _INTENT_BODY_KEYS}, seed_credits=72)
    tit5 = dict(b5, intent_seal_sha384=_intent_seal(b5))
    tk5 = "clm_m05_5t4r3e2w1q9p8o7i"
    bd5 = issue_signed_orbit_activation_voucher(create_web_direct_orbit_intent("lunar", "en-US", "US", vvk1, t0), "stripe", "pi_live_m05A1B2C3D4E5F6G7H8I9J0", tk5, iseed, t0 + 5, 3600)
    bv5 = dict(bd5["voucher"], seed_credits=25)
    bj5 = m1.canonicalize_jcs(bv5)
    fbd5 = {
        "voucher": bv5,
        "issuer_pubkey32_hex": ipub.hex(),
        "signature64_hex": m1.ed25519_sign(iseed, b"HU-M4-VOUCHER-SIG-v1\x00" + bj5).hex(),
        "merkle": {"leaf_index": 0, "total_leaves": 1, "proof_hex": [], "root_hex": m1.rfc6962_merkle_root_sha384([b"HU-M4-LEAF-v1\x00" + bj5]).hex()},
    }
    if (
        _expect_stop("ERR_INTENT_SEEDS_TAMPERED", issue_signed_orbit_activation_voucher, tit5, "stripe", "pi_live_m05S1B2C3D4E5F6G7H8I9J0", tk5, iseed, t0 + 5, 3600)
        and _expect_stop("ERR_VOUCHER_PRICING_MISMATCH", redeem_orbit_voucher_across_channels, fbd5, tk5, "telegram", ipub, t0 + 10, _fresh_ledger(t0))
    ):
        killed += 1

    it6 = create_web_direct_orbit_intent("impulse", "ca-ES", "ES", vvk1, t0)
    tk6 = "clm_m06_3m2n1b9v8c7x6z5l"
    bd6 = issue_signed_orbit_activation_voucher(it6, "stripe", "pi_live_m06A1B2C3D4E5F6G7H8I9J0", tk6, iseed, t0 + 5, 3600)
    if (
        _expect_stop("ERR_CROSS_TIER_ESCALATION", redeem_orbit_voucher_across_channels, bd6, tk6, "telegram", ipub, t0 + 10, _fresh_ledger(t0), expected_tier_id="solar")
        and _expect_stop("ERR_INVALID_CHANNEL", redeem_orbit_voucher_across_channels, bd6, tk6, "web", ipub, t0 + 10, _fresh_ledger(t0))
    ):
        killed += 1

    if (
        _expect_stop("ERR_VVK_FORMAT", create_web_direct_orbit_intent, "impulse", "ca-ES", "ES", "VVK-\u0410BCD-EFGH", t0)
        and _expect_stop("ERR_VVK_FORBIDDEN_SEQ", create_web_direct_orbit_intent, "impulse", "ca-ES", "ES", "VVK-" + _FORB + "A-BCDE", t0)
        and _expect_stop("ERR_DATE_CALENDAR", derive_public_vvk_code, anc, "1900-02-29")
        and _expect_stop("ERR_ANCHOR_ENTROPY_LEN", derive_public_vvk_code, b"short", "2026-05-10")
        and _expect_stop("ERR_ANCHOR_DEGENERATE", derive_public_vvk_code, b"\xff" * 8, "2026-05-10")
    ):
        killed += 1

    fldg = _fresh_ledger(t0)
    fldg["spent_jti"] = {f"j_{i}" for i in range(_MAX_LEDGER_CAP)}
    cyc: dict[str, Any] = {}
    cyc["self"] = cyc
    if (
        _expect_stop("ERR_LEDGER_CAPACITY", redeem_orbit_voucher_across_channels, bd6, tk6, "telegram", ipub, t0 + 10, fldg)
        and _expect_stop("ERR_INT_BOUNDS", create_web_direct_orbit_intent, "impulse", "ca-ES", "ES", vvk1, bool(1 == 1))
        and _expect_stop("ERR_INT_BOUNDS", create_web_direct_orbit_intent, "impulse", "ca-ES", "ES", vvk1, 1 << 53)
        and _expect_stop("ERR_BATCH_SIBLINGS_CAP", issue_signed_orbit_activation_voucher, it6, "stripe", "pi_live_m08A1B2C3D4E5F6G7H8I9J0", tk6, iseed, t0 + 5, 3600, batch_sibling_leaves=[b"x"] * _MAX_BATCH_LEAVES)
        and _expect_stop("ERR_CYCLE_DETECTED", _audit_obj, cyc)
    ):
        killed += 1

    passed = bool(killed == 8 and len(fldg["spent_jti"]) == _MAX_LEDGER_CAP)
    return {"protocol_id": WEB_CASHIER_PROTOCOL_ID, "mutants_killed": killed, "all_passed": passed}


if __name__ == "__main__":
    res = run_self_tests()
    if not res["all_passed"]:
        raise SystemExit(1)
    print(json.dumps(res))
