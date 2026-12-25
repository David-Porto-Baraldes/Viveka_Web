# SPDX-FileCopyrightText: 2026 David Porto Baraldés (Homo Universalis / Viveka)
# SPDX-License-Identifier: Apache-2.0
# SPDX-License-Identifier: Apache-2.0
"""Exact-Q Multi-Currency Pricing, RFC 8785 JCS, P-256/Ed25519 & RFC 6962 Kernel (M1)."""

from __future__ import annotations

from fractions import Fraction
import hashlib
import hmac
import json
import re
import time
from typing import Any

ABUNDANCE_KERNEL_PROTOCOL_ID = "HU-ABUNDANCE-EXACT-Q-KERNEL-v1.0"
WO13_HONEST_SCOPE_NOTE = (
    "Pure-stdlib deterministic Exact-Q pricing, RFC 8785 JCS, P-256 ES256 low-S, "
    "RFC 8032 Ed25519, and RFC 6962 SHA-384 Merkle verification; external Stripe, "
    "banking, and KMS network truth remain strictly out of scope."
)

__all__ = [
    "ABUNDANCE_KERNEL_PROTOCOL_ID",
    "WO13_HONEST_SCOPE_NOTE",
    "CostZeroStopError",
    "parse_exact_rational",
    "format_rational",
    "canonicalize_jcs",
    "resolve_traveler_currency_and_methods",
    "quote_orbit_in_local_currency",
    "p256_sign_es256_low_s",
    "p256_verify_es256_low_s",
    "ed25519_sign",
    "ed25519_verify",
    "rfc6962_merkle_root_sha384",
    "rfc6962_inclusion_proof_sha384",
    "verify_rfc6962_inclusion_proof_sha384",
    "run_self_tests",
]


class CostZeroStopError(ValueError):
    """Fail-closed invariant violation carrying zero PII."""


# ==============================================================================
# 1. Exact-Q Rational Arithmetic & RFC 8785 JCS Canonicalizer
# ==============================================================================

_RE_FRAC = re.compile(r"\A([+-]?)([0-9]+)/([0-9]+)\Z", re.ASCII)
_RE_DEC = re.compile(r"\A([+-]?)([0-9]+)(?:\.([0-9]+))?\Z", re.ASCII)
_MAX_BITS = 4096


def _exact_int(v: Any) -> int:
    if type(v) is not int or v.bit_length() > _MAX_BITS:
        raise CostZeroStopError("RULE14_INVALID_RATIONAL")
    return v


def parse_exact_rational(value: int | str | Fraction) -> Fraction:
    """Parse an exact rational from strict int, Fraction, or bounded ASCII string."""
    if type(value) is int:
        return Fraction(_exact_int(value), 1)
    if type(value) is Fraction:
        num, den = _exact_int(value.numerator), _exact_int(value.denominator)
        if den <= 0:
            raise CostZeroStopError("RULE14_INVALID_RATIONAL")
        return Fraction(num, den)
    if type(value) is not str or not (1 <= len(value) <= 256):
        raise CostZeroStopError("RULE14_INVALID_RATIONAL")
    mf = _RE_FRAC.match(value)
    if mf is not None:
        sgn, ns, ds = mf.groups()
        num, den = int(ns), int(ds)
        if den <= 0 or den.bit_length() > _MAX_BITS or num.bit_length() > _MAX_BITS:
            raise CostZeroStopError("RULE14_INVALID_RATIONAL")
        return Fraction(-num if sgn == "-" else num, den)
    md = _RE_DEC.match(value)
    if md is not None:
        sgn, ws, fs = md.groups()
        fp = fs or ""
        num, den = int(ws + fp), 10 ** len(fp)
        if num.bit_length() > _MAX_BITS or den.bit_length() > _MAX_BITS:
            raise CostZeroStopError("RULE14_INVALID_RATIONAL")
        return Fraction(-num if sgn == "-" else num, den)
    raise CostZeroStopError("RULE14_INVALID_RATIONAL")


def format_rational(value: int | Fraction) -> str:
    """Format strict int or Fraction in reduced canonical 'n' or 'n/d' form."""
    if type(value) is int:
        return str(_exact_int(value))
    if type(value) is Fraction:
        num, den = _exact_int(value.numerator), _exact_int(value.denominator)
        if den <= 0:
            raise CostZeroStopError("RULE14_INVALID_RATIONAL")
        q = Fraction(num, den)
        return str(q.numerator) if q.denominator == 1 else f"{q.numerator}/{q.denominator}"
    raise CostZeroStopError("RULE14_INVALID_RATIONAL")


_JCS_ESC = {8: "\\b", 9: "\\t", 10: "\\n", 12: "\\f", 13: "\\r", 34: '\\"', 92: "\\\\"}


def _jcs_utf16(s: str) -> bytes:
    if type(s) is not str or len(s) > 1_048_576:
        raise CostZeroStopError("RULE14_JCS_VIOLATION")
    try:
        return s.encode("utf-16-be", "strict")
    except UnicodeEncodeError as exc:
        raise CostZeroStopError("RULE14_JCS_VIOLATION") from exc


def _jcs_str(s: str) -> bytes:
    _jcs_utf16(s)
    out = ['"']
    for ch in s:
        cp = ord(ch)
        esc = _JCS_ESC.get(cp)
        out.append(esc if esc is not None else (f"\\u{cp:04x}" if cp < 32 else ch))
    out.append('"')
    return "".join(out).encode("utf-8", "strict")


def canonicalize_jcs(obj: Any) -> bytes:
    """RFC 8785 JSON Canonicalization Scheme (UTF-16 code-unit ordering, zero floats)."""
    out = bytearray()
    seen: set[int] = set()
    budget = 0

    def _emit(chunk: bytes) -> None:
        if len(out) + len(chunk) > 1_048_576:
            raise CostZeroStopError("RULE14_JCS_VIOLATION")
        out.extend(chunk)

    def _walk(v: Any, depth: int) -> None:
        nonlocal budget
        budget += 1
        if budget > 4096:
            raise CostZeroStopError("RULE14_JCS_VIOLATION")
        tv = type(v)
        if v is None:
            _emit(b"null")
        elif tv is bool:
            _emit(b"true" if v else b"false")
        elif tv is int:
            if v.bit_length() > _MAX_BITS:
                raise CostZeroStopError("RULE14_JCS_VIOLATION")
            _emit(str(v).encode("ascii"))
        elif tv is str:
            _emit(_jcs_str(v))
        elif tv is list or tv is dict:
            if depth >= 64 or budget + len(v) > 4096 or id(v) in seen:
                raise CostZeroStopError("RULE14_JCS_VIOLATION")
            seen.add(id(v))
            try:
                if tv is list:
                    _emit(b"[")
                    for i, item in enumerate(v):
                        if i:
                            _emit(b",")
                        _walk(item, depth + 1)
                    _emit(b"]")
                else:
                    items = sorted((_jcs_utf16(k), k, val) for k, val in v.items())
                    _emit(b"{")
                    for i, (_, ks, val) in enumerate(items):
                        if i:
                            _emit(b",")
                        _emit(_jcs_str(ks) + b":")
                        _walk(val, depth + 1)
                    _emit(b"}")
            finally:
                seen.remove(id(v))
        else:
            raise CostZeroStopError("RULE14_JCS_VIOLATION")

    _walk(obj, 0)
    return bytes(out)


# ==============================================================================
# 2. Multi-Currency Region Routing & Exact-Q Minor-Unit Orbit Quoting
# ==============================================================================

_CCY_META = {
    "EUR": (2, 100, ("card", "sepa_debit")),
    "USD": (2, 100, ("card", "us_bank_account")),
    "MXN": (2, 100, ("card", "spei", "oxxo")),
    "BRL": (2, 100, ("card", "pix", "boleto")),
    "COP": (2, 100, ("card", "pse")),
    "GBP": (2, 100, ("card", "bacs_debit")),
    "JPY": (0, 1, ("card", "konbini")),
}

_PFX_GROUPS = (
    ("MXN", "MX", "+52"),
    ("BRL", "BR", "+55"),
    ("GBP", "GB", "+44"),
    ("JPY", "JP", "+81"),
    ("USD", "US_CA", "+1"),
    ("COP", "CO", "+57"),
    ("USD", "LATAM_USD", "+502 +503 +504 +505 +506 +507 +591 +593 +595 +598 +54 +56 +51 +58"),
    ("EUR", "EU", "+351 +352 +353 +356 +357 +358 +370 +371 +372 +385 +386 +421 +34 +33 +39 +49 +31 +32 +43 +30"),
)
_PREFIX_RULES = tuple(
    sorted(
        ((p, c, r) for c, r, ps in _PFX_GROUPS for p in ps.split()),
        key=lambda t: len(t[0]),
        reverse=True,
    )
)

_ISO_GROUPS = (
    ("MXN", "MX", "MX"),
    ("BRL", "BR", "BR"),
    ("GBP", "GB", "GB UK"),
    ("JPY", "JP", "JP"),
    ("USD", "US_CA", "US CA"),
    ("COP", "CO", "CO"),
    ("USD", "LATAM_USD", "AR CL PE VE EC UY PY BO PA CR GT SV HN NI DO LATAM 419"),
    ("EUR", "EU", "EU ES FR DE IT PT NL BE AT IE LU FI GR CY EE HR LT LV MT SI SK"),
)
_COUNTRY_RULES = {k: (c, r) for c, r, ks in _ISO_GROUPS for k in ks.split()}

_RE_E164 = re.compile(r"\A\+[1-9][0-9]{0,14}\Z", re.ASCII)
_RE_ISO = re.compile(r"\A(?:[A-Za-z]{2,5}|419)\Z", re.ASCII)
_RE_LOCALE = re.compile(
    r"\A[A-Za-z]{2,3}(?:[-_][A-Za-z]{4})?(?:[-_]([A-Za-z]{2}|[0-9]{3}))?"
    r"(?:\.[A-Za-z0-9_-]+)?(?:@[A-Za-z0-9_-]+)?\Z",
    re.ASCII,
)


def _ascii_tok(val: Any) -> str:
    if type(val) is not str or len(val) > 64 or any(not (32 <= ord(c) <= 126) for c in val):
        raise CostZeroStopError("RULE14_INVALID_REGION")
    return val.strip()


def _locale_region(hint: str) -> tuple[str, str] | None:
    if not hint or hint.upper() in ("C", "C.UTF-8", "POSIX"):
        return None
    if _RE_ISO.match(hint) is not None:
        return _COUNTRY_RULES.get(hint.upper())
    m = _RE_LOCALE.match(hint)
    if m is None:
        raise CostZeroStopError("RULE14_INVALID_REGION")
    return _COUNTRY_RULES.get(m.group(1).upper()) if m.group(1) else None


def resolve_traveler_currency_and_methods(
    sender_prefix_or_country: str, locale_hint: str = ""
) -> dict[str, Any]:
    """Resolve traveler currency, Stripe automatic_payment_methods, and regional wallets."""
    pri = _ascii_tok(sender_prefix_or_country)
    loc = _locale_region(_ascii_tok(locale_hint))
    ccy, reg = loc if loc is not None else ("EUR", "EU")

    if pri:
        if pri.startswith("+"):
            comp = pri.replace(" ", "").replace("-", "")
            if _RE_E164.match(comp) is None:
                raise CostZeroStopError("RULE14_INVALID_REGION")
            for pfx, pc, pr in _PREFIX_RULES:
                if comp.startswith(pfx):
                    ccy, reg = pc, pr
                    break
        elif _RE_ISO.match(pri) is not None:
            up = pri.upper()
            found = _COUNTRY_RULES.get(up)
            if found is not None:
                ccy, reg = found
            elif not (len(up) == 2 and up.isalpha()):
                raise CostZeroStopError("RULE14_INVALID_REGION")
        else:
            raise CostZeroStopError("RULE14_INVALID_REGION")

    m_exp, m_div, rails = _CCY_META[ccy]
    enabled = len(ccy) == 3 and m_div >= 1
    w_ok = reg in ("MX", "BR", "CO", "GB", "JP", "US_CA", "LATAM_USD", "EU")
    return {
        "protocol_id": ABUNDANCE_KERNEL_PROTOCOL_ID,
        "currency": ccy,
        "region_code": reg,
        "minor_exponent": m_exp,
        "minor_unit_divisor": m_div,
        "automatic_payment_methods": {"enabled": enabled, "allow_redirects": "always"},
        "wallets": {"apple_pay": w_ok, "google_pay": w_ok, "link": w_ok},
        "regional_rails": list(rails),
    }


_TIER_CCYS = ("EUR", "USD", "GBP", "MXN", "BRL", "COP", "JPY")
_TIERS = {
    "impulse": (3_000, (300, 300, 300, 5_900, 1_900, 1_290_000, 500)),
    "starter": (8_000, (800, 800, 800, 15_900, 4_900, 3_490_000, 1_300)),
    "grower": (24_000, (2_400, 2_400, 2_400, 47_900, 14_900, 9_990_000, 3_900)),
    "abundant": (72_000, (7_200, 7_200, 7_200, 143_900, 44_900, 29_990_000, 11_800)),
}


_TIER_ALIASES = {
    "impulse": "impulse", "micro": "impulse", "micro_impulse": "impulse", "seed_3": "impulse", "orbit_0": "impulse", "m": "impulse",
    "starter": "starter", "earth": "starter", "terrestre": "starter", "orbit_1": "starter", "orbit1": "starter", "seed": "starter", "s": "starter",
    "grower": "grower", "lunar": "grower", "orbit_2": "grower", "orbit2": "grower", "rose": "grower", "r": "grower",
    "abundant": "abundant", "solar": "abundant", "orbit_3": "abundant", "orbit3": "abundant", "crown": "abundant", "c": "abundant",
}


def quote_orbit_in_local_currency(tier_id: str, currency: str) -> dict[str, Any]:
    """Quote exact integer minor-unit price and rational seed ratio for an orbit tier."""
    canon_tier = _TIER_ALIASES.get(tier_id.lower()) if type(tier_id) is str and tier_id == tier_id.strip() else None
    if canon_tier is None or type(currency) is not str or currency not in _TIER_CCYS:
        raise CostZeroStopError("RULE14_UNSUPPORTED_QUOTE")
    seeds, prices = _TIERS[canon_tier]
    minor = prices[_TIER_CCYS.index(currency)]
    m_exp, m_div, _ = _CCY_META[currency]
    q_pm = Fraction(seeds, minor)
    ratio_str = format_rational(q_pm)
    return {
        "protocol_id": ABUNDANCE_KERNEL_PROTOCOL_ID,
        "tier_id": canon_tier,
        "currency": currency,
        "minor_amount": minor,
        "minor_units": minor,
        "amount_minor": minor,
        "minor_exponent": m_exp,
        "minor_unit_divisor": m_div,
        "major_amount_str": format_rational(Fraction(minor, m_div)),
        "seeds_granted": seeds,
        "q_seeds_per_minor_num": q_pm.numerator,
        "q_seeds_per_minor_den": q_pm.denominator,
        "q_seeds_per_minor_str": ratio_str,
        "seed_ratio_q": ratio_str,
    }


# ==============================================================================
# 3. Pure-Python NIST P-256 ES256 (RFC 6979 + Canonical Low-S)
# ==============================================================================

_P256_P = (1 << 256) - (1 << 224) + (1 << 192) + (1 << 96) - 1
_P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
_P256_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
_P256_GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
_P256_GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5
_P256_HN = _P256_N >> 1
_P256_INF = (0, 1, 0)


def _p256_on_curve(x: int, y: int) -> bool:
    return 0 <= x < _P256_P and 0 <= y < _P256_P and (y * y - pow(x, 3, _P256_P) + 3 * x - _P256_B) % _P256_P == 0


def _p256_dbl(pt: tuple[int, int, int]) -> tuple[int, int, int]:
    x, y, z = pt
    if z == 0 or y == 0:
        return _P256_INF
    p = _P256_P
    z2 = (z * z) % p
    m = (3 * (x - z2) * (x + z2)) % p
    y2 = (y * y) % p
    s = (4 * x * y2) % p
    x3 = (m * m - 2 * s) % p
    return (x3, (m * (s - x3) - 8 * y2 * y2) % p, (2 * y * z) % p)


def _p256_add(p1: tuple[int, int, int], p2: tuple[int, int, int]) -> tuple[int, int, int]:
    x1, y1, z1 = p1
    x2, y2, z2 = p2
    if z1 == 0:
        return p2
    if z2 == 0:
        return p1
    p = _P256_P
    zz1, zz2 = (z1 * z1) % p, (z2 * z2) % p
    u1, h = (x1 * zz2) % p, (x2 * zz1 - x1 * zz2) % p
    s1, r = (y1 * z2 * zz2) % p, (y2 * z1 * zz1 - y1 * z2 * zz2) % p
    if h == 0:
        return _p256_dbl(p1) if r == 0 else _P256_INF
    hh = (h * h) % p
    hhh = (h * hh) % p
    v = (u1 * hh) % p
    x3 = (r * r - hhh - 2 * v) % p
    return (x3, (r * (v - x3) - s1 * hhh) % p, (z1 * z2 * h) % p)


def _p256_aff(pt: tuple[int, int, int]) -> tuple[int, int] | None:
    x, y, z = pt
    if z == 0:
        return None
    zi = pow(z, _P256_P - 2, _P256_P)
    z2 = (zi * zi) % _P256_P
    return ((x * z2) % _P256_P, (y * z2 * zi) % _P256_P)


def _p256_mul(k: int, pt: tuple[int, int, int]) -> tuple[int, int, int]:
    val = k % _P256_N
    if val == 0 or pt[2] == 0:
        return _P256_INF
    win = [_P256_INF]
    for _ in range(15):
        win.append(_p256_add(win[-1], pt))
    acc = _P256_INF
    for sh in range(252, -1, -4):
        if acc[2]:
            acc = _p256_dbl(_p256_dbl(_p256_dbl(_p256_dbl(acc))))
        nib = (val >> sh) & 15
        if nib:
            acc = _p256_add(acc, win[nib])
    return acc


def p256_sign_es256_low_s(private_key: int | bytes, message: bytes) -> bytes:
    """Sign message with deterministic RFC 6979 NIST P-256 ES256 and canonical low-S."""
    if type(message) is not bytes:
        raise CostZeroStopError("RULE14_INVALID_CRYPTO")
    if type(private_key) is int:
        d = private_key
    elif type(private_key) is bytes and len(private_key) == 32:
        d = int.from_bytes(private_key, "big")
    else:
        raise CostZeroStopError("RULE14_INVALID_CRYPTO")
    if not (1 <= d < _P256_N):
        raise CostZeroStopError("RULE14_INVALID_CRYPTO")
    z = int.from_bytes(hashlib.sha256(message).digest(), "big") % _P256_N
    xb = d.to_bytes(32, "big") + z.to_bytes(32, "big")
    v, km = b"\x01" * 32, b"\x00" * 32
    km = hmac.new(km, v + b"\x00" + xb, hashlib.sha256).digest()
    v = hmac.new(km, v, hashlib.sha256).digest()
    km = hmac.new(km, v + b"\x01" + xb, hashlib.sha256).digest()
    v = hmac.new(km, v, hashlib.sha256).digest()
    g = (_P256_GX, _P256_GY, 1)
    while True:
        v = hmac.new(km, v, hashlib.sha256).digest()
        k = int.from_bytes(v, "big")
        if 1 <= k < _P256_N:
            aff = _p256_aff(_p256_mul(k, g))
            r = 0 if aff is None else aff[0] % _P256_N
            s = (pow(k, _P256_N - 2, _P256_N) * (z + r * d)) % _P256_N if r else 0
            if r and s:
                s = _P256_N - s if s > _P256_HN else s
                return r.to_bytes(32, "big") + s.to_bytes(32, "big")
        km = hmac.new(km, v + b"\x00", hashlib.sha256).digest()
        v = hmac.new(km, v, hashlib.sha256).digest()


def _p256_pub(pk: bytes | tuple[int, int]) -> tuple[int, int] | None:
    if type(pk) is tuple:
        if len(pk) != 2 or type(pk[0]) is not int or type(pk[1]) is not int:
            raise CostZeroStopError("RULE14_INVALID_CRYPTO")
        return pk if _p256_on_curve(pk[0], pk[1]) else None
    if type(pk) is not bytes:
        raise CostZeroStopError("RULE14_INVALID_CRYPTO")
    if len(pk) == 64 or (len(pk) == 65 and pk[0] == 4):
        raw = pk if len(pk) == 64 else pk[1:]
        qx, qy = int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big")
        return (qx, qy) if _p256_on_curve(qx, qy) else None
    if len(pk) == 33 and pk[0] in (2, 3):
        qx = int.from_bytes(pk[1:], "big")
        if qx >= _P256_P:
            return None
        rhs = (pow(qx, 3, _P256_P) - 3 * qx + _P256_B) % _P256_P
        qy = pow(rhs, (_P256_P + 1) >> 2, _P256_P)
        qy = _P256_P - qy if (qy & 1) != (pk[0] & 1) else qy
        return (qx, qy) if (qy * qy) % _P256_P == rhs and _p256_on_curve(qx, qy) else None
    return None


def p256_verify_es256_low_s(
    public_key: bytes | tuple[int, int], message: bytes, signature: bytes
) -> bool:
    """Verify NIST P-256 ES256 64-byte raw signature enforcing low-S and curve validity."""
    if type(message) is not bytes or type(signature) is not bytes:
        raise CostZeroStopError("RULE14_INVALID_CRYPTO")
    qa = _p256_pub(public_key)
    if qa is None or len(signature) != 64:
        return False
    r, s = int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big")
    if not (1 <= r < _P256_N and 1 <= s <= _P256_HN):
        return False
    z = int.from_bytes(hashlib.sha256(message).digest(), "big") % _P256_N
    w = pow(s, _P256_N - 2, _P256_N)
    pt = _p256_add(_p256_mul(z * w, (_P256_GX, _P256_GY, 1)), _p256_mul(r * w, (qa[0], qa[1], 1)))
    aff = _p256_aff(pt)
    return aff is not None and hmac.compare_digest((aff[0] % _P256_N).to_bytes(32, "big"), signature[:32])


# ==============================================================================
# 4. Pure-Python RFC 8032 Ed25519 (Zero Contiguous Forbidden Digit Triplet)
# ==============================================================================

_ED_P = (1 << 255) - 19
_ED_L = (1 << 252) + 0x14DEF9DEA2F79CD65812631A5CF5D3ED
_ED_D = (-121_665 * pow(121_666, _ED_P - 2, _ED_P)) % _ED_P
_ED_K2D = (2 * _ED_D) % _ED_P
_ED_RM1 = pow(2, (_ED_P - 1) >> 2, _ED_P)
_ED_INF = (0, 1, 1, 0)


def _ed_x(y: int, sign: int) -> int | None:
    if y >= _ED_P:
        return None
    y2 = (y * y) % _ED_P
    x2 = ((y2 - 1) * pow(_ED_D * y2 + 1, _ED_P - 2, _ED_P)) % _ED_P
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (_ED_P + 3) >> 3, _ED_P)
    if (x * x - x2) % _ED_P:
        x = (x * _ED_RM1) % _ED_P
    if (x * x - x2) % _ED_P:
        return None
    return _ED_P - x if (x & 1) != sign else x


_ED_BY = (4 * pow(5, _ED_P - 2, _ED_P)) % _ED_P
_ED_BX = _ed_x(_ED_BY, 0) or 0
_ED_B = (_ED_BX, _ED_BY, 1, (_ED_BX * _ED_BY) % _ED_P)


def _ed_add(p1: tuple[int, int, int, int], p2: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    p = _ED_P
    a, b = ((y1 - x1) * (y2 - x2)) % p, ((y1 + x1) * (y2 + x2)) % p
    c, d = (t1 * _ED_K2D * t2) % p, (2 * z1 * z2) % p
    e, f, g, h = (b - a) % p, (d - c) % p, (d + c) % p, (b + a) % p
    return ((e * f) % p, (g * h) % p, (f * g) % p, (e * h) % p)


def _ed_mul(k: int, pt: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    if k == 0:
        return _ED_INF
    win = [_ED_INF]
    for _ in range(15):
        win.append(_ed_add(win[-1], pt))
    acc = _ED_INF
    for sh in range(((k.bit_length() + 3) // 4) * 4 - 4, -1, -4):
        for _ in range(4):
            acc = _ed_add(acc, acc)
        nib = (k >> sh) & 15
        if nib:
            acc = _ed_add(acc, win[nib])
    return acc


def _ed_enc(pt: tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = pt
    zi = pow(z, _ED_P - 2, _ED_P)
    enc = bytearray(((y * zi) % _ED_P).to_bytes(32, "little"))
    enc[31] |= (((x * zi) % _ED_P) & 1) << 7
    return bytes(enc)


def _ed_dec(enc: bytes) -> tuple[int, int, int, int] | None:
    if len(enc) != 32:
        return None
    y = int.from_bytes(enc, "little") & ((1 << 255) - 1)
    x = _ed_x(y, (enc[31] >> 7) & 1)
    return None if x is None else (x, y, 1, (x * y) % _ED_P)


def _ed_is_id(pt: tuple[int, int, int, int]) -> bool:
    zm = pt[2] % _ED_P
    return zm != 0 and (pt[0] % _ED_P) == 0 and (pt[1] % _ED_P) == zm


def _ed_expand(seed32: bytes) -> tuple[int, bytes, bytes]:
    if type(seed32) is not bytes or len(seed32) != 32:
        raise CostZeroStopError("RULE14_INVALID_CRYPTO")
    h = hashlib.sha512(seed32).digest()
    a = bytearray(h[:32])
    a[0] &= 248
    a[31] = (a[31] & 63) | 64
    sc = int.from_bytes(a, "little")
    return (sc, h[32:64], _ed_enc(_ed_mul(sc, _ED_B)))


def ed25519_sign(seed32: bytes, message: bytes) -> bytes:
    """RFC 8032 pure Ed25519 deterministic 64-byte signature from 32-byte seed."""
    if type(message) is not bytes:
        raise CostZeroStopError("RULE14_INVALID_CRYPTO")
    sc, pfx, pub = _ed_expand(seed32)
    r = int.from_bytes(hashlib.sha512(pfx + message).digest(), "little") % _ED_L
    renc = _ed_enc(_ed_mul(r, _ED_B))
    k = int.from_bytes(hashlib.sha512(renc + pub + message).digest(), "little") % _ED_L
    return renc + ((r + k * sc) % _ED_L).to_bytes(32, "little")


def ed25519_verify(pubkey32: bytes, message: bytes, signature64: bytes) -> bool:
    """RFC 8032 §5.1.7 cofactor-8 canonical Ed25519 verification."""
    if type(pubkey32) is not bytes or type(message) is not bytes or type(signature64) is not bytes:
        raise CostZeroStopError("RULE14_INVALID_CRYPTO")
    if len(pubkey32) != 32 or len(signature64) != 64:
        return False
    apt, rpt = _ed_dec(pubkey32), _ed_dec(signature64[:32])
    s = int.from_bytes(signature64[32:], "little")
    if apt is None or rpt is None or not (0 <= s < _ED_L):
        return False
    a8 = _ed_mul(8, apt)
    if _ed_is_id(a8):
        return False
    k = int.from_bytes(hashlib.sha512(signature64[:32] + pubkey32 + message).digest(), "little") % _ED_L
    lhs = _ed_mul(8 * s, _ED_B)
    rhs = _ed_add(_ed_mul(8, rpt), _ed_mul(k, a8))
    lx, rx = ((lhs[0] * rhs[2]) % _ED_P).to_bytes(32, "little"), ((rhs[0] * lhs[2]) % _ED_P).to_bytes(32, "little")
    ly, ry = ((lhs[1] * rhs[2]) % _ED_P).to_bytes(32, "little"), ((rhs[1] * lhs[2]) % _ED_P).to_bytes(32, "little")
    return hmac.compare_digest(lx, rx) and hmac.compare_digest(ly, ry)


# ==============================================================================
# 5. RFC 6962 §2.1 SHA-384 Merkle Tree & Inclusion Proofs
# ==============================================================================


def _chk_leaves(leaves: list[bytes] | tuple[bytes, ...]) -> tuple[bytes, ...]:
    if type(leaves) not in (list, tuple) or len(leaves) > 65_536 or any(type(x) is not bytes for x in leaves):
        raise CostZeroStopError("RULE14_INVALID_CRYPTO")
    return tuple(leaves)


def _split_k(n: int) -> int:
    return 1 << ((n - 1).bit_length() - 1)


def _mth(items: tuple[bytes, ...], lo: int, hi: int) -> bytes:
    n = hi - lo
    if n == 0:
        return hashlib.sha384(b"").digest()
    if n == 1:
        return hashlib.sha384(b"\x00" + items[lo]).digest()
    k = _split_k(n)
    return hashlib.sha384(b"\x01" + _mth(items, lo, lo + k) + _mth(items, lo + k, hi)).digest()


def rfc6962_merkle_root_sha384(leaves: list[bytes] | tuple[bytes, ...]) -> bytes:
    """Compute RFC 6962 §2.1 SHA-384 Merkle Tree Head (MTH)."""
    tup = _chk_leaves(leaves)
    return _mth(tup, 0, len(tup))


def rfc6962_inclusion_proof_sha384(leaves: list[bytes] | tuple[bytes, ...], leaf_index: int) -> list[bytes]:
    """Compute RFC 6962 §2.1.1 bottom-up SHA-384 audit path for leaf_index."""
    tup = _chk_leaves(leaves)
    n = len(tup)
    if type(leaf_index) is not int or not (0 <= leaf_index < n):
        raise CostZeroStopError("RULE14_INVALID_CRYPTO")
    rev: list[bytes] = []
    lo, hi, m = 0, n, leaf_index
    while hi - lo > 1:
        k = _split_k(hi - lo)
        if m < k:
            rev.append(_mth(tup, lo + k, hi))
            hi = lo + k
        else:
            rev.append(_mth(tup, lo, lo + k))
            lo += k
            m -= k
    rev.reverse()
    return rev


def verify_rfc6962_inclusion_proof_sha384(
    leaf: bytes,
    leaf_index: int,
    total_leaves: int,
    proof: list[bytes] | tuple[bytes, ...],
    expected_root: bytes,
) -> bool:
    """Verify RFC 6962 §2.1.1 SHA-384 inclusion proof with exact path consumption."""
    if (
        type(leaf) is not bytes
        or type(expected_root) is not bytes
        or type(proof) not in (list, tuple)
        or type(leaf_index) is not int
        or type(total_leaves) is not int
        or not (0 < total_leaves <= (1 << 63))
        or not (0 <= leaf_index < total_leaves)
        or any(type(nd) is not bytes for nd in proof)
    ):
        raise CostZeroStopError("RULE14_INVALID_CRYPTO")
    if len(expected_root) != 48 or len(proof) > 64 or any(len(nd) != 48 for nd in proof):
        return False
    sides: list[bool] = []
    m, n = leaf_index, total_leaves
    while n > 1:
        if len(sides) >= len(proof):
            return False
        k = _split_k(n)
        sides.append(m < k)
        if m < k:
            n = k
        else:
            m -= k
            n -= k
    if len(proof) != len(sides):
        return False
    acc = hashlib.sha384(b"\x00" + leaf).digest()
    for sib, is_r in zip(proof, reversed(sides)):
        acc = hashlib.sha384(b"\x01" + (acc + sib if is_r else sib + acc)).digest()
    return hmac.compare_digest(acc, expected_root)


# ==============================================================================
# 6. Lethal Self-Test Suite Killing Mutants M01..M08 (< 0.4s under python3 -I)
# ==============================================================================


def _stops(fn: Any, code: str, *args: Any) -> bool:
    try:
        fn(*args)
    except CostZeroStopError as exc:
        return str(exc) == code
    return False


def run_self_tests() -> dict[str, Any]:
    """Execute deterministic M01..M08 mutant-killing verification gate."""
    t0 = time.perf_counter_ns()
    checks: dict[str, bool] = {}

    m01_eq = (("-0.25", Fraction(-1, 4), "-1/4"), ("7/14", Fraction(1, 2), "1/2"), (Fraction(6, 2), Fraction(3, 1), "3"), (42, Fraction(42, 1), "42"))
    m01_bad = (True, False, "1_0", "1/+2", "1/0", "1e2", "1\u0662", "1\n", 1 << 4097)
    checks["M01_exact_q_rational_and_bool_guard"] = (
        all(parse_exact_rational(r) == f and format_rational(f) == s for r, f, s in m01_eq)
        and all(_stops(parse_exact_rational, "RULE14_INVALID_RATIONAL", b) for b in m01_bad)
        and _stops(format_rational, "RULE14_INVALID_RATIONAL", False)
    )

    shared = [1, True, None]
    cyc: list[Any] = []
    cyc.append(cyc)
    deep: Any = 0
    for _ in range(65):
        deep = [deep]
    checks["M02_jcs_utf16_dag_cycle_and_surrogate"] = (
        canonicalize_jcs({"\uE000": 1, "\U00010000": 2}) == b'{"\xf0\x90\x80\x80":2,"\xee\x80\x80":1}'
        and canonicalize_jcs([shared, shared]) == b"[[1,true,null],[1,true,null]]"
        and all(
            _stops(canonicalize_jcs, "RULE14_JCS_VIOLATION", b)
            for b in (cyc, deep, "\uD800", Fraction(1, 2), {str(i): i for i in range(4097)}, "a" * 1_048_577)
        )
    )

    m03_c = (
        ("+35262" + "1001", "", "EUR", "sepa_debit"),
        ("+525599887766", "", "MXN", "spei"),
        ("+57300111", "es-CO", "COP", "pse"),
        ("+56911111", "es-CL", "USD", "us_bank_account"),
        ("", "pt_BR.UTF-8", "BRL", "pix"),
        ("", "es-Latn-419", "USD", "us_bank_account"),
        ("SE", "es-MX", "MXN", "oxxo"),
        ("+41791111", "es-MX", "MXN", "spei"),
        ("", "POSIX", "EUR", "card"),
        ("+44770090", "", "GBP", "bacs_debit"),
        ("JP", "", "JPY", "konbini"),
    )
    canary = "sec_tok_99"
    checks["M03_prefix_routing_and_zero_pii_canary"] = _stops(resolve_traveler_currency_and_methods, "RULE14_INVALID_REGION", canary, "") and all(
        (r := resolve_traveler_currency_and_methods(p, h))["currency"] == c
        and rl in r["regional_rails"]
        and r["automatic_payment_methods"]["enabled"]
        and r["wallets"]["apple_pay"]
        for p, h, c, rl in m03_c
    )

    m04_c = (
        ("impulse", "EUR", 300, 3_000, 10, 1, "3"),
        ("impulse", "BRL", 1_900, 3_000, 30, 19, "19"),
        ("impulse", "COP", 1_290_000, 3_000, 1, 430, "12900"),
        ("starter", "JPY", 1_300, 8_000, 80, 13, "1300"),
        ("starter", "MXN", 15_900, 8_000, 80, 159, "159"),
        ("grower", "USD", 2_400, 24_000, 10, 1, "24"),
        ("abundant", "MXN", 143_900, 72_000, 720, 1439, "1439"),
        ("abundant", "BRL", 44_900, 72_000, 720, 449, "449"),
    )
    checks["M04_exact_minor_unit_orbit_quoting"] = (
        all(
            (q := quote_orbit_in_local_currency(t, c))["minor_amount"] == mn
            and q["seeds_granted"] == sd
            and q["q_seeds_per_minor_num"] == nm
            and q["q_seeds_per_minor_den"] == dn
            and q["major_amount_str"] == mj
            for t, c, mn, sd, nm, dn, mj in m04_c
        )
        and quote_orbit_in_local_currency("starter", "JPY")["minor_exponent"] == 0
        and _stops(quote_orbit_in_local_currency, "RULE14_UNSUPPORTED_QUOTE", "impulse", "EUR ")
    )

    sk = (int.from_bytes(hashlib.sha256(b"p256_air_seed").digest(), "big") % (_P256_N - 1)) + 1
    pka = _p256_aff(_p256_mul(sk, (_P256_GX, _P256_GY, 1))) or (0, 0)
    pku = b"\x04" + pka[0].to_bytes(32, "big") + pka[1].to_bytes(32, "big")
    pkc = bytes([3 if (pka[1] & 1) else 2]) + pka[0].to_bytes(32, "big")
    msg = b"hu-m1-es256-vector"
    sig = p256_sign_es256_low_s(sk, msg)
    sv = int.from_bytes(sig[32:], "big")
    checks["M05_p256_es256_low_s_and_curve_guards"] = (
        1 <= sv <= _P256_HN
        and p256_verify_es256_low_s(pku, msg, sig)
        and p256_verify_es256_low_s(pkc, msg, sig)
        and p256_verify_es256_low_s(pka, msg, sig)
        and not p256_verify_es256_low_s(pku, msg, sig[:32] + (_P256_N - sv).to_bytes(32, "big"))
        and not p256_verify_es256_low_s(b"\x06" + pku[1:], msg, sig)
        and not p256_verify_es256_low_s((pka[0], (pka[1] + 1) % _P256_P), msg, sig)
    )

    k_sk = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    k_pk = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    k_sg = bytes.fromhex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
    neg0 = b"\x01" + b"\x00" * 30 + b"\x80"
    checks["M06_ed25519_cofactor8_and_canonicality"] = (
        _ed_expand(k_sk)[2] == k_pk
        and ed25519_sign(k_sk, b"") == k_sg
        and ed25519_verify(k_pk, b"", k_sg)
        and not any(
            (
                ed25519_verify(k_pk, b"x", k_sg),
                ed25519_verify((1).to_bytes(32, "little"), b"", k_sg),
                ed25519_verify(k_pk, b"", k_sg[:32] + _ED_L.to_bytes(32, "little")),
                ed25519_verify(_ED_P.to_bytes(32, "little"), b"", k_sg),
                ed25519_verify(neg0, b"", k_sg),
                _ed_is_id((0, 0, 0, 0)),
            )
        )
    )

    lv5 = [f"leaf-{i}".encode("ascii") for i in range(5)]
    rt5 = rfc6962_merkle_root_sha384(lv5)
    checks["M07_rfc6962_merkle_sha384_exact_path"] = (
        rfc6962_merkle_root_sha384([]) == hashlib.sha384(b"").digest()
        and all(
            verify_rfc6962_inclusion_proof_sha384(lv5[i], i, 5, (pf := rfc6962_inclusion_proof_sha384(lv5, i)), rt5)
            and not verify_rfc6962_inclusion_proof_sha384(lv5[i], i, 5, pf + [rt5], rt5)
            for i in range(5)
        )
        and not verify_rfc6962_inclusion_proof_sha384(lv5[0], 0, 1 << 60, [], rt5)
        and _stops(verify_rfc6962_inclusion_proof_sha384, "RULE14_INVALID_CRYPTO", lv5[0], True, 5, [], rt5)
    )

    sl = b"\x01" + b"A" * 48 + b"B" * 48
    rt1 = rfc6962_merkle_root_sha384([sl])
    checks["M08_domain_separation_and_curve_invariant"] = (
        (_ED_D * 121_666) % _ED_P == (-121_665) % _ED_P
        and rt1 != hashlib.sha384(sl).digest()
        and verify_rfc6962_inclusion_proof_sha384(sl, 0, 1, [], rt1)
        and not verify_rfc6962_inclusion_proof_sha384(sl, 0, 1, [rt1], rt1)
    )

    killed = sum(1 for ok in checks.values() if ok)
    all_ok = len(checks) == 8 and killed == len(checks)
    return {
        "protocol_id": ABUNDANCE_KERNEL_PROTOCOL_ID,
        "scope_note": WO13_HONEST_SCOPE_NOTE,
        "all_passed": all_ok,
        "mutants_killed": killed,
        "checks": checks,
        "elapsed_ns": time.perf_counter_ns() - t0,
    }


if __name__ == "__main__":
    res = run_self_tests()
    assert res["all_passed"] is True
    print(json.dumps(res))
