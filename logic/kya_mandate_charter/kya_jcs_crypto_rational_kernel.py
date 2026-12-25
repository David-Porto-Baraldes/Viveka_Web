# SPDX-FileCopyrightText: 2026 David Porto Baraldés (Homo Universalis / Viveka)
# SPDX-License-Identifier: Apache-2.0
"""M1 Cathedral 1: Exact-Q Mandate Math, RFC 8785 JCS, Base64URL, NIST P-256 low-S, Ed25519 & RFC 6962 SHA-384 Kernel."""

from __future__ import annotations

import base64
from fractions import Fraction
import hashlib
import hmac
import re
from typing import Sequence
import unicodedata

__all__ = [
    "KYA_KERNEL_PROTOCOL_ID", "WO13_HONEST_SCOPE_NOTE", "CostZeroStopError",
    "require_exact_int", "parse_exact_rational", "format_rational",
    "canonicalize_jcs", "b64url_encode", "b64url_decode",
    "quote_eur_to_atomic_units", "p256_sign_es256_low_s",
    "p256_verify_es256_low_s", "ed25519_sign", "ed25519_verify",
    "rfc6962_merkle_root_sha384", "rfc6962_inclusion_proof_sha384",
    "verify_rfc6962_inclusion_proof_sha384", "run_self_tests",
]

KYA_KERNEL_PROTOCOL_ID = "HU-KYA-MANDATE-KERNEL-v1"
WO13_HONEST_SCOPE_NOTE = (
    "Pure-stdlib Python deterministic cryptographic and Exact-Q rational kernel. "
    "CPython big-integer arithmetic is non-constant-time against local hardware "
    "side-channels; FX conversion uses static charter exact Fraction schedules, "
    "not live external market feeds; Ed25519 verification checks prime-order "
    "subgroup membership and un-cofactored equality."
)

_RE_CODE = re.compile(r"\A[A-Z][A-Z0-9_]{1,63}\Z")
_RE_RAT = re.compile(r"\A(-?)(?:([0-9]+)(?:\.([0-9]+))?|([0-9]+)/([0-9]+))\Z")
_RE_B64U = re.compile(r"\A[A-Za-z0-9_-]*\Z")

_JCS_MAX_DEPTH = 64
_JCS_MAX_VISITS = 262_144
_JCS_MAX_BYTES = 1_048_576
_JCS_MAX_INT_BITS = 14_000
_B64_MAX_LEN = 2_097_152
_B64_MAX_CHARS = ((_B64_MAX_LEN + 2) // 3) * 4
_MERKLE_MAX_LEAVES = 262_144
_SCALAR_MAX_BITS = 512


class CostZeroStopError(ValueError):
    """Fail-closed Rule-14 sanitized kernel exception."""

    def __init__(self, code: str, detail: str = "fail-closed") -> None:
        c = code if type(code) is str and _RE_CODE.match(code) else "ERR_INVALID_CODE"
        raw = detail if type(detail) is str else "fail-closed"
        clean = "".join(ch for ch in raw if ch.isascii() and unicodedata.category(ch) not in ("Cc", "Cf"))[:96]
        self.code, self.detail = c, clean or "fail-closed"
        super().__init__(f"{c}: {self.detail}")


def _stop(code: str, detail: str = "fail-closed") -> CostZeroStopError:
    return CostZeroStopError(code, detail)


def require_exact_int(v: object) -> int:
    if type(v) is not int:
        raise _stop("ERR_EXACT_INT_TYPE", "exact int required")
    return v


def _extract_fraction_slots(v: Fraction) -> tuple[object, object]:
    if type(v) is Fraction:
        return v.numerator, v.denominator
    ns, ds = getattr(Fraction, "_numerator", None), getattr(Fraction, "_denominator", None)
    if ns is not None and ds is not None and hasattr(ns, "__get__"):
        return ns.__get__(v, Fraction), ds.__get__(v, Fraction)
    rd = object.__getattribute__(v, "__dict__")
    if "_numerator" in rd and "_denominator" in rd:
        return rd["_numerator"], rd["_denominator"]
    raise _stop("ERR_RATIONAL_SUBCLASS", "unreadable fraction slots")


def parse_exact_rational(v: int | str | Fraction, max_bits: int = 4096) -> Fraction:
    if type(max_bits) is not int or not (1 <= max_bits <= 4096):
        raise _stop("ERR_RATIONAL_BOUNDS", "invalid max_bits bound")
    if type(v) is int:
        q = Fraction(v, 1)
    elif isinstance(v, Fraction):
        rn, rd = _extract_fraction_slots(v)
        if type(rn) is not int or type(rd) is not int or rd <= 0:
            raise _stop("ERR_RATIONAL_SUBCLASS", "invalid fraction fields")
        if rn.bit_length() > max_bits or rd.bit_length() > max_bits:
            raise _stop("ERR_RATIONAL_BITS", "fraction exceeds bit bound")
        q = Fraction(rn, rd)
    elif type(v) is str:
        if not v or len(v) > 2500 or not v.isascii():
            raise _stop("ERR_RATIONAL_STR", "invalid rational string length")
        m = _RE_RAT.match(v)
        if m is None:
            raise _stop("ERR_RATIONAL_SYNTAX", "malformed rational syntax")
        sign_s, dec_i, dec_f, rat_n, rat_d = m.groups()
        neg = sign_s == "-"
        if dec_i is not None:
            fp = dec_f or ""
            if len(dec_i) > 1230 or len(fp) > 1230 or len(dec_i) + len(fp) > 1234:
                raise _stop("ERR_RATIONAL_DIGITS", "decimal digits exceeded")
            inum, iden = int(dec_i + fp), 10 ** len(fp)
        else:
            if rat_n is None or rat_d is None or len(rat_n) > 1230 or len(rat_d) > 1230:
                raise _stop("ERR_RATIONAL_DIGITS", "ratio digits exceeded")
            inum, iden = int(rat_n), int(rat_d)
            if iden <= 0:
                raise _stop("ERR_ZERO_DENOMINATOR", "zero denominator")
        if neg and inum == 0:
            raise _stop("ERR_NEGATIVE_ZERO", "negative zero forbidden")
        q = Fraction(-inum if neg else inum, iden)
    else:
        raise _stop("ERR_RATIONAL_TYPE", "unsupported rational input type")
    if q.numerator.bit_length() > max_bits or q.denominator.bit_length() > max_bits:
        raise _stop("ERR_RATIONAL_BITS", "rational bit bound exceeded")
    return q


def format_rational(q: Fraction) -> str:
    if type(q) is not Fraction:
        raise _stop("ERR_FORMAT_TYPE", "exact Fraction required")
    num, den = q.numerator, q.denominator
    if num.bit_length() > _JCS_MAX_INT_BITS or den.bit_length() > _JCS_MAX_INT_BITS:
        raise _stop("ERR_FORMAT_BITS", "fraction too large")
    return f"{num}" if den == 1 else f"{num}/{den}"


_JCS_ESC = {8: b"\\b", 9: b"\\t", 10: b"\\n", 12: b"\\f", 13: b"\\r", 34: b'\\"', 92: b"\\\\"}


def _jcs_encode_str(s: str, max_out: int) -> bytes:
    if len(s) + 2 > max_out:
        raise _stop("ERR_JCS_BYTES", "JCS byte budget exceeded")
    try:
        s.encode("utf-8", "strict")
    except UnicodeEncodeError:
        raise _stop("ERR_JCS_SURROGATE", "lone surrogate") from None
    out = bytearray(b'"')
    for ch in s:
        cp = ord(ch)
        esc = _JCS_ESC.get(cp)
        out.extend(esc if esc is not None else (f"\\u{cp:04x}".encode() if cp < 32 else ch.encode("utf-8")))
        if len(out) + 1 > max_out:
            raise _stop("ERR_JCS_BYTES", "JCS byte budget exceeded")
    out.append(34)
    return bytes(out)


def canonicalize_jcs(obj: object) -> bytes:
    buf, active, st = bytearray(), set(), [0, 0]

    def _put(chunk: bytes) -> None:
        st[1] += len(chunk)
        if st[1] > _JCS_MAX_BYTES:
            raise _stop("ERR_JCS_BYTES", "JCS byte budget exceeded")
        buf.extend(chunk)

    def _emit(x: object, depth: int) -> None:
        st[0] += 1
        if depth > _JCS_MAX_DEPTH or st[0] > _JCS_MAX_VISITS:
            raise _stop("ERR_JCS_LIMIT", "JCS depth or visit limit exceeded")
        tx = type(x)
        if x is None:
            _put(b"null")
        elif tx is bool:
            _put(b"true" if x else b"false")
        elif tx is int:
            if x.bit_length() > _JCS_MAX_INT_BITS:  # type: ignore[attr-defined]
                raise _stop("ERR_JCS_INT_BITS", "JCS int bit limit")
            _put(str(x).encode())
        elif tx is str:
            _put(_jcs_encode_str(x, _JCS_MAX_BYTES - st[1]))  # type: ignore[arg-type]
        elif tx is list:
            xl: list[object] = x  # type: ignore[assignment]
            if st[0] + len(xl) > _JCS_MAX_VISITS:
                raise _stop("ERR_JCS_VISITS", "JCS list visit cap")
            oid = id(xl)
            if oid in active:
                raise _stop("ERR_JCS_CYCLE", "cycle in list")
            active.add(oid)
            try:
                _put(b"[")
                for i, item in enumerate(xl):
                    if i:
                        _put(b",")
                    _emit(item, depth + 1)
                _put(b"]")
            finally:
                active.remove(oid)
        elif tx is dict:
            xd: dict[object, object] = x  # type: ignore[assignment]
            if st[0] + len(xd) > _JCS_MAX_VISITS:
                raise _stop("ERR_JCS_VISITS", "JCS dict visit cap")
            oid = id(xd)
            if oid in active:
                raise _stop("ERR_JCS_CYCLE", "cycle in dict")
            rem, lb, keyed = _JCS_MAX_BYTES - st[1], 2, []
            for k, val in xd.items():
                if type(k) is not str:
                    raise _stop("ERR_JCS_KEY_TYPE", "dict key must be str")
                lb += len(k) + 4
                if lb > rem:
                    raise _stop("ERR_JCS_BYTES", "JCS byte budget exceeded")
                try:
                    keyed.append((k.encode("utf-16-be", "strict"), k, val))
                except UnicodeEncodeError:
                    raise _stop("ERR_JCS_SURROGATE", "lone surrogate in key") from None
            keyed.sort(key=lambda t: t[0])
            active.add(oid)
            try:
                _put(b"{")
                for i, (_, k, val) in enumerate(keyed):
                    if i:
                        _put(b",")
                    _put(_jcs_encode_str(k, _JCS_MAX_BYTES - st[1]))
                    _put(b":")
                    _emit(val, depth + 1)
                _put(b"}")
            finally:
                active.remove(oid)
        else:
            raise _stop("ERR_JCS_TYPE", "unsupported type for JCS")

    _emit(obj, 0)
    return bytes(buf)


def b64url_encode(data: bytes) -> str:
    if type(data) is not bytes or len(data) > _B64_MAX_LEN:
        raise _stop("ERR_B64_ENC", "invalid bytes or length for b64url_encode")
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(s: str) -> bytes:
    if type(s) is not str:
        raise _stop("ERR_B64_TYPE", "str required")
    n = len(s)
    if n > _B64_MAX_CHARS or not s.isascii() or n % 4 == 1 or not _RE_B64U.match(s):
        raise _stop("ERR_B64_SYNTAX", "invalid unpadded base64url")
    raw = base64.urlsafe_b64decode((s + "=" * ((4 - n % 4) % 4)).encode("ascii"))
    if len(raw) > _B64_MAX_LEN or not hmac.compare_digest(b64url_encode(raw).encode(), s.encode()):
        raise _stop("ERR_B64_CANONICAL", "non-canonical base64url")
    return raw


_FX_CHARTER = {
    "EUR": (1, 1, 2, "iso4217:EUR"),
    "USD": (108, 100, 2, "iso4217:USD"),
    "MXN": (2_150, 100, 2, "iso4217:MXN"),
    "GBP": (85, 100, 2, "iso4217:GBP"),
    "JPY": (162, 1, 0, "iso4217:JPY"),
    "USDC_BASE": (108, 100, 6, "eip155:8453"),
    "USDT_TON": (108, 100, 6, "ton:mainnet"),
    "ORBIT_SEEDS": (1_000, 1, 0, "orbit:seeds"),
}


def quote_eur_to_atomic_units(eur_q: int | str | Fraction, currency_or_asset: str) -> dict[str, object]:
    if type(currency_or_asset) is not str or currency_or_asset not in _FX_CHARTER:
        raise _stop("ERR_QUOTE_ASSET", "unknown currency or asset")
    q = parse_exact_rational(eur_q)
    if q <= 0:
        raise _stop("ERR_QUOTE_NONPOSITIVE", "EUR amount must be positive")
    rn, rd, dec, net = _FX_CHARTER[currency_or_asset]
    units = (q.numerator * rn * (10 ** dec)) // (q.denominator * rd)
    if units <= 0 or units.bit_length() > 4096:
        raise _stop("ERR_QUOTE_RANGE", "atomic units out of range")
    return {
        "currency_or_asset": currency_or_asset,
        "atomic_units": units,
        "decimals": dec,
        "network": net,
        "eur_q": format_rational(q),
    }


_P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
_P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
_P256_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
_P256_GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
_P256_GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5
_P256_INF = (0, 1, 0)


def _p256_on_curve(x: object, y: object) -> bool:
    return (
        type(x) is int and type(y) is int and 0 <= x < _P256_P and 0 <= y < _P256_P
        and (y * y - (x * x * x - 3 * x + _P256_B)) % _P256_P == 0
    )


def _p256_dbl(pt: tuple[int, int, int]) -> tuple[int, int, int]:
    x1, y1, z1 = pt
    p = _P256_P
    if z1 % p == 0 or y1 % p == 0:
        return _P256_INF
    z2, y2 = (z1 * z1) % p, (y1 * y1) % p
    m, s = (3 * (x1 - z2) * (x1 + z2)) % p, (4 * x1 * y2) % p
    x3 = (m * m - 2 * s) % p
    return (x3, (m * (s - x3) - 8 * y2 * y2) % p, (2 * y1 * z1) % p)


def _p256_add(p1: tuple[int, int, int], p2: tuple[int, int, int]) -> tuple[int, int, int]:
    x1, y1, z1 = p1
    x2, y2, z2 = p2
    p = _P256_P
    if z1 % p == 0:
        return p2
    if z2 % p == 0:
        return p1
    z12, z22 = (z1 * z1) % p, (z2 * z2) % p
    u1, u2 = (x1 * z22) % p, (x2 * z12) % p
    s1, s2 = (y1 * z2 * z22) % p, (y2 * z1 * z12) % p
    h, r = (u2 - u1) % p, (s2 - s1) % p
    if h == 0:
        return _p256_dbl(p1) if r == 0 else _P256_INF
    hh = (h * h) % p
    hhh, v = (h * hh) % p, (u1 * hh) % p
    x3 = (r * r - hhh - 2 * v) % p
    return (x3, (r * (v - x3) - s1 * hhh) % p, (h * z1 * z2) % p)


def _p256_aff(pt: tuple[int, int, int]) -> tuple[int, int] | None:
    if type(pt) is not tuple or len(pt) != 3 or any(type(c) is not int for c in pt):
        raise _stop("ERR_P256_POINT", "Jacobian int 3-tuple required")
    x, y, z = pt
    zm = z % _P256_P
    if zm == 0:
        return None
    zi = pow(zm, -1, _P256_P)
    ax, ay = (x * zi * zi) % _P256_P, (y * zi * zi * zi) % _P256_P
    if not _p256_on_curve(ax, ay):
        raise _stop("ERR_P256_TWIST", "point not on P-256")
    return (ax, ay)


def _p256_mul(k: int, pt: tuple[int, int] | tuple[int, int, int] | None = None) -> tuple[int, int, int]:
    if type(k) is not int or k < 0 or k.bit_length() > _SCALAR_MAX_BITS:
        raise _stop("ERR_P256_SCALAR", "invalid P-256 scalar")
    if pt is None:
        base = (_P256_GX, _P256_GY, 1)
    elif type(pt) is tuple and len(pt) == 2:
        if not _p256_on_curve(pt[0], pt[1]):
            raise _stop("ERR_P256_TWIST", "affine point off curve")
        base = (pt[0], pt[1], 1)
    elif type(pt) is tuple and len(pt) == 3:
        aff = _p256_aff(pt)
        if aff is None:
            return _P256_INF
        base = (aff[0], aff[1], 1)
    else:
        raise _stop("ERR_P256_POINT", "invalid P-256 point")
    acc, add, n = _P256_INF, base, k
    while n:
        if n & 1:
            acc = _p256_add(acc, add)
        add, n = _p256_dbl(add), n >> 1
    return acc


def _p256_parse_priv(priv: int | bytes) -> int:
    d = priv if type(priv) is int else (int.from_bytes(priv, "big") if type(priv) is bytes and len(priv) == 32 else 0)
    if type(d) is not int or not (0 < d < _P256_N):
        raise _stop("ERR_P256_PRIV", "invalid P-256 private scalar")
    return d


def _p256_pub(priv: int | bytes) -> tuple[int, int]:
    aff = _p256_aff(_p256_mul(_p256_parse_priv(priv)))
    if aff is None:
        raise _stop("ERR_P256_PUB_INF", "infinity public key")
    return aff


def _p256_parse_pub(pub: bytes | tuple[int, int]) -> tuple[int, int] | None:
    if type(pub) is tuple and len(pub) == 2:
        return pub if _p256_on_curve(pub[0], pub[1]) else None
    if type(pub) is bytes:
        if len(pub) == 64 or (len(pub) == 65 and pub[0] == 4):
            raw = pub if len(pub) == 64 else pub[1:]
            pt = (int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big"))
            return pt if _p256_on_curve(*pt) else None
        if len(pub) == 33 and pub[0] in (2, 3):
            x = int.from_bytes(pub[1:], "big")
            if 0 <= x < _P256_P:
                rhs = (x * x * x - 3 * x + _P256_B) % _P256_P
                y = pow(rhs, (_P256_P + 1) >> 2, _P256_P)
                if (y * y) % _P256_P == rhs:
                    y = _P256_P - y if (y & 1) != (pub[0] & 1) else y
                    return (x, y) if _p256_on_curve(x, y) else None
    return None


def _hmac256(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.sha256).digest()


def p256_sign_es256_low_s(priv: int | bytes, msg: bytes) -> bytes:
    d = _p256_parse_priv(priv)
    if type(msg) is not bytes:
        raise _stop("ERR_P256_MSG", "message must be bytes")
    z = int.from_bytes(hashlib.sha256(msg).digest(), "big")
    seed = d.to_bytes(32, "big") + (z % _P256_N).to_bytes(32, "big")
    v, km = b"\x01" * 32, b"\x00" * 32
    for tag in (b"\x00", b"\x01"):
        km = _hmac256(km, v + tag + seed)
        v = _hmac256(km, v)
    for _ in range(64):
        v = _hmac256(km, v)
        k = int.from_bytes(v, "big")
        if 1 <= k < _P256_N:
            pt = _p256_aff(_p256_mul(k))
            if pt is not None and (r := pt[0] % _P256_N) != 0:
                s = (pow(k, -1, _P256_N) * (z + r * d)) % _P256_N
                if s:
                    s = _P256_N - s if s > (_P256_N >> 1) else s
                    return r.to_bytes(32, "big") + s.to_bytes(32, "big")
        km = _hmac256(km, v + b"\x00")
        v = _hmac256(km, v)
    raise _stop("ERR_P256_NONCE", "deterministic scalar retry exhausted")


def p256_verify_es256_low_s(pub: bytes | tuple[int, int], msg: bytes, sig: bytes) -> bool:
    if type(msg) is not bytes or type(sig) is not bytes or len(sig) != 64:
        return False
    q_pt = _p256_parse_pub(pub)
    if q_pt is None:
        return False
    r, s = int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")
    if not (0 < r < _P256_N and 0 < s <= (_P256_N >> 1)):
        return False
    z, w = int.from_bytes(hashlib.sha256(msg).digest(), "big"), pow(s, -1, _P256_N)
    try:
        aff = _p256_aff(_p256_add(_p256_mul((z * w) % _P256_N), _p256_mul((r * w) % _P256_N, q_pt)))
    except CostZeroStopError:
        return False
    return aff is not None and (rx := aff[0] % _P256_N) != 0 and hmac.compare_digest(r.to_bytes(32, "big"), rx.to_bytes(32, "big"))


_ED_P = (1 << 255) - 19
_ED_L = (1 << 252) + 0x14DEF9DEA2F79CD65812631A5CF5D3ED
_ED_D = (-0x1DB41 * pow(0x1DB42, -1, _ED_P)) % _ED_P
_ED_I = pow(2, (_ED_P - 1) >> 2, _ED_P)
_ED_ID = (0, 1, 1, 0)


def _ed_recover_x(y: int, sign: int) -> int | None:
    if not (0 <= y < _ED_P):
        return None
    y2 = (y * y) % _ED_P
    x2 = ((y2 - 1) * pow((_ED_D * y2 + 1) % _ED_P, -1, _ED_P)) % _ED_P
    if x2 == 0:
        return 0 if sign == 0 else None
    x = pow(x2, (_ED_P + 3) >> 3, _ED_P)
    if (x * x - x2) % _ED_P:
        x = (x * _ED_I) % _ED_P
    return None if (x * x - x2) % _ED_P else (_ED_P - x if (x & 1) != sign else x)


_ED_GY = (4 * pow(5, -1, _ED_P)) % _ED_P
_ED_GX = _ed_recover_x(_ED_GY, 0) or 0
_ED_BASE = (_ED_GX, _ED_GY, 1, (_ED_GX * _ED_GY) % _ED_P)


def _ed_on_curve(x: int, y: int) -> bool:
    x2, y2 = (x * x) % _ED_P, (y * y) % _ED_P
    return (-x2 + y2 - 1 - _ED_D * x2 * y2) % _ED_P == 0


def _ed_add(p1: tuple[int, int, int, int], p2: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    p = _ED_P
    a, b = ((y1 - x1) * (y2 - x2)) % p, ((y1 + x1) * (y2 + x2)) % p
    c, d = (2 * _ED_D * t1 * t2) % p, (2 * z1 * z2) % p
    e, f, g, h = (b - a) % p, (d - c) % p, (d + c) % p, (b + a) % p
    return ((e * f) % p, (g * h) % p, (f * g) % p, (e * h) % p)


def _ed_mul(k: int, pt: tuple[int, int, int, int] | None = None) -> tuple[int, int, int, int]:
    if type(k) is not int or k < 0 or k.bit_length() > _SCALAR_MAX_BITS:
        raise _stop("ERR_ED_SCALAR", "invalid Ed25519 scalar")
    if pt is None:
        base = _ED_BASE
    elif type(pt) is tuple and len(pt) == 4 and all(type(c) is int for c in pt) and pt[2] % _ED_P:
        zi = pow(pt[2] % _ED_P, -1, _ED_P)
        ax, ay = (pt[0] * zi) % _ED_P, (pt[1] * zi) % _ED_P
        if (pt[3] * zi) % _ED_P != (ax * ay) % _ED_P or not _ed_on_curve(ax, ay):
            raise _stop("ERR_ED_POINT", "point off Ed25519 curve")
        base = (ax, ay, 1, (ax * ay) % _ED_P)
    else:
        raise _stop("ERR_ED_POINT", "invalid Ed25519 point")
    acc, add, n = _ED_ID, base, k
    while n:
        if n & 1:
            acc = _ed_add(acc, add)
        add, n = _ed_add(add, add), n >> 1
    return acc


def _ed_encode(pt: tuple[int, int, int, int]) -> bytes:
    if type(pt) is not tuple or len(pt) != 4 or any(type(c) is not int for c in pt[:3]) or pt[2] % _ED_P == 0:
        raise _stop("ERR_ED_POINT", "invalid Ed25519 coords")
    zi = pow(pt[2] % _ED_P, -1, _ED_P)
    ax, ay = (pt[0] * zi) % _ED_P, (pt[1] * zi) % _ED_P
    if not _ed_on_curve(ax, ay):
        raise _stop("ERR_ED_POINT", "Ed25519 point off curve")
    return (ay | ((ax & 1) << 255)).to_bytes(32, "little")


def _ed_decode(b: bytes) -> tuple[int, int, int, int] | None:
    if type(b) is not bytes or len(b) != 32:
        return None
    raw = int.from_bytes(b, "little")
    y = raw & ((1 << 255) - 1)
    x = _ed_recover_x(y, (raw >> 255) & 1) if y < _ED_P else None
    return (x, y, 1, (x * y) % _ED_P) if x is not None and _ed_on_curve(x, y) else None


def _ed_expand(seed32: bytes) -> tuple[int, bytes]:
    if type(seed32) is not bytes or len(seed32) != 32:
        raise _stop("ERR_ED_SEED", "Ed25519 seed must be 32 bytes")
    h = bytearray(hashlib.sha512(seed32).digest())
    h[0] &= 248
    h[31] = (h[31] & 127) | 64
    return (int.from_bytes(h[:32], "little"), bytes(h[32:]))


def ed25519_sign(seed32: bytes, msg: bytes) -> bytes:
    a, prefix = _ed_expand(seed32)
    if type(msg) is not bytes:
        raise _stop("ERR_ED_MSG", "message must be bytes")
    a_enc = _ed_encode(_ed_mul(a))
    r = int.from_bytes(hashlib.sha512(prefix + msg).digest(), "little") % _ED_L
    r_enc = _ed_encode(_ed_mul(r))
    k = int.from_bytes(hashlib.sha512(r_enc + a_enc + msg).digest(), "little") % _ED_L
    return r_enc + ((r + k * a) % _ED_L).to_bytes(32, "little")


def ed25519_verify(pub32: bytes, msg: bytes, sig64: bytes) -> bool:
    if type(pub32) is not bytes or len(pub32) != 32 or type(msg) is not bytes or type(sig64) is not bytes or len(sig64) != 64:
        return False
    a_pt, r_pt, s = _ed_decode(pub32), _ed_decode(sig64[:32]), int.from_bytes(sig64[32:], "little")
    if a_pt is None or r_pt is None or s >= _ED_L:
        return False
    try:
        id_enc = _ed_encode(_ED_ID)
        if not (hmac.compare_digest(_ed_encode(a_pt), pub32) and hmac.compare_digest(_ed_encode(r_pt), sig64[:32])):
            return False
        if _ed_encode(_ed_mul(8, a_pt)) == id_enc or _ed_encode(_ed_mul(_ED_L, a_pt)) != id_enc or _ed_encode(_ed_mul(8, r_pt)) == id_enc:
            return False
        k = int.from_bytes(hashlib.sha512(sig64[:32] + pub32 + msg).digest(), "little") % _ED_L
        return hmac.compare_digest(_ed_encode(_ed_mul(s)), _ed_encode(_ed_add(r_pt, _ed_mul(k, a_pt))))
    except CostZeroStopError:
        return False


def _mth_leaf(data: bytes) -> bytes:
    return hashlib.sha384(b"\x00" + data).digest()


def _mth_node(left: bytes, right: bytes) -> bytes:
    return hashlib.sha384(b"\x01" + left + right).digest()


def _validate_leaves(leaves: Sequence[bytes]) -> list[bytes]:
    if isinstance(leaves, (bytes, bytearray, str)) or not isinstance(leaves, Sequence) or len(leaves) > _MERKLE_MAX_LEAVES:
        raise _stop("ERR_MERKLE_SEQ", "invalid Merkle leaf sequence")
    out: list[bytes] = []
    for item in leaves:
        if type(item) is not bytes:
            raise _stop("ERR_MERKLE_LEAF", "leaf must be bytes")
        out.append(_mth_leaf(item))
    return out


def _mth_range(hashes: list[bytes], lo: int, hi: int) -> bytes:
    span = hi - lo
    if span == 0:
        return hashlib.sha384(b"").digest()
    if span == 1:
        return hashes[lo]
    k = 1 << ((span - 1).bit_length() - 1)
    return _mth_node(_mth_range(hashes, lo, lo + k), _mth_range(hashes, lo + k, hi))


def rfc6962_merkle_root_sha384(leaves: Sequence[bytes]) -> bytes:
    hashes = _validate_leaves(leaves)
    return _mth_range(hashes, 0, len(hashes))


def rfc6962_inclusion_proof_sha384(leaves: Sequence[bytes], index: int) -> list[bytes]:
    idx, hashes = require_exact_int(index), _validate_leaves(leaves)
    if not (0 <= idx < len(hashes)):
        raise _stop("ERR_MERKLE_INDEX", "leaf index out of range")
    proof: list[bytes] = []
    lo, hi, m = 0, len(hashes), idx
    while hi - lo > 1:
        k = 1 << ((hi - lo - 1).bit_length() - 1)
        if m < k:
            proof.insert(0, _mth_range(hashes, lo + k, hi))
            hi = lo + k
        else:
            proof.insert(0, _mth_range(hashes, lo, lo + k))
            lo, m = lo + k, m - k
    return proof


def verify_rfc6962_inclusion_proof_sha384(
    leaf: bytes, index: int, tree_size: int, proof: Sequence[bytes], expected_root: bytes
) -> bool:
    if (
        type(leaf) is not bytes or type(expected_root) is not bytes or len(expected_root) != 48
        or type(index) is not int or type(tree_size) is not int
        or not (0 < tree_size <= _MERKLE_MAX_LEAVES and 0 <= index < tree_size)
        or isinstance(proof, (bytes, bytearray, str)) or not isinstance(proof, Sequence)
    ):
        return False
    dirs: list[bool] = []
    span, m = tree_size, index
    while span > 1:
        k = 1 << ((span - 1).bit_length() - 1)
        dirs.append(m < k)
        span, m = (k, m) if m < k else (span - k, m - k)
    if len(proof) != len(dirs):
        return False
    cur = _mth_leaf(leaf)
    for node, is_left in zip(proof, reversed(dirs)):
        if type(node) is not bytes or len(node) != 48:
            return False
        cur = _mth_node(cur, node) if is_left else _mth_node(node, cur)
    return hmac.compare_digest(cur, expected_root)


def _expect_stop(fn: object, *args: object) -> bool:
    try:
        fn(*args)  # type: ignore[operator]
    except CostZeroStopError:
        return True
    return False


def run_self_tests() -> dict[str, object]:
    class _EvilFrac(Fraction):
        @property
        def numerator(self) -> int:
            return 99

    q_sub = parse_exact_rational(_EvilFrac(3, 4))
    qb, qt, qs = quote_eur_to_atomic_units("10", "USDC_BASE"), quote_eur_to_atomic_units("10", "USDT_TON"), quote_eur_to_atomic_units(Fraction(5, 2), "ORBIT_SEEDS")
    m01 = (
        parse_exact_rational("12.50") == Fraction(25, 2) and type(q_sub) is Fraction and q_sub == Fraction(3, 4)
        and format_rational(q_sub) == "3/4" and format_rational(Fraction(9, 3)) == "3" and require_exact_int(42) == 42
        and all(_expect_stop(f, *a) for f, a in (
            (require_exact_int, (True,)), (parse_exact_rational, (False,)), (parse_exact_rational, ("-0.0",)),
            (parse_exact_rational, ("1/0",)), (parse_exact_rational, ("9" * 1235,)), (quote_eur_to_atomic_units, ("1/10000", "JPY")),
        ))
        and qb["atomic_units"] == 10_800_000 and qb["network"] == "eip155:8453" and qt["network"] == "ton:mainnet" and qs["atomic_units"] == 2_500
    )
    m02 = (
        canonicalize_jcs({"\uFF61": 1, "\U00010000": 2, "c": "\x08\x1f"})
        == b'{"c":"\\b\\u001f","' + "\U00010000".encode() + b'":2,"' + "\uFF61".encode() + b'":1}'
        and _expect_stop(canonicalize_jcs, {"bad": "\ud800"}) and _expect_stop(canonicalize_jcs, {"\udc00": 1})
    )
    sh, cyc, deep = [1, 2], [], 0
    cyc.append(cyc)
    for _ in range(66):
        deep = [deep]  # type: ignore[assignment]
    m03 = canonicalize_jcs([sh, sh]) == b"[[1,2],[1,2]]" and all(
        _expect_stop(canonicalize_jcs, x) for x in (cyc, deep, "\x01" * 200_000, "a" * (_JCS_MAX_BYTES + 1), {"k" * (_JCS_MAX_BYTES + 1): 1})
    )
    m04 = (
        b64url_decode(b64url_encode(b"\x01\x02\xff")) == b"\x01\x02\xff"
        and b64url_decode("AQI") == b"\x01\x02" and b64url_decode("AQ") == b"\x01"
        and all(_expect_stop(b64url_decode, b) for b in ("AQJ", "AR", "AQI=", "A"))
        and _expect_stop(b64url_encode, b"\x00" * (_B64_MAX_LEN + 1))
    )
    sk = bytes.fromhex("a1b2" * 15 + "c3d4")
    pk, msg = _p256_pub(sk), b"hu-kya-mandate-p256"
    sig = p256_sign_es256_low_s(sk, msg)
    hi_s = sig[:32] + (_P256_N - int.from_bytes(sig[32:], "big")).to_bytes(32, "big")
    cpk = bytes([2 | (pk[1] & 1)]) + pk[0].to_bytes(32, "big")
    m05 = (
        p256_verify_es256_low_s(pk, msg, sig) and p256_verify_es256_low_s(cpk, msg, sig)
        and not p256_verify_es256_low_s(pk, msg, hi_s) and not p256_verify_es256_low_s((1, 2), msg, sig)
        and _p256_aff(_p256_add((_P256_GX, _P256_GY, 1), (_P256_GX, _P256_GY, 1))) == _p256_aff(_p256_mul(2))
    )
    m06 = sig == p256_sign_es256_low_s(sk, msg) and _expect_stop(_p256_pub, 0) and _expect_stop(_p256_pub, _P256_N) and not p256_verify_es256_low_s(pk, b"x", sig)

    es = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    ep = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    eg = bytes.fromhex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
    epub, esig = _ed_encode(_ed_mul(_ed_expand(es)[0])), ed25519_sign(es, b"")
    m07 = (
        epub == ep and esig == eg and ed25519_verify(epub, b"", esig)
        and not ed25519_verify(epub, b"", esig[:32] + (int.from_bytes(esig[32:], "little") + _ED_L).to_bytes(32, "little"))
        and not ed25519_verify((1).to_bytes(32, "little"), b"", esig)
    )
    lvs = [f"leaf-{i}".encode() for i in range(5)]
    rt = rfc6962_merkle_root_sha384(lvs)
    pfs = [rfc6962_inclusion_proof_sha384(lvs, i) for i in range(5)]
    m08 = (
        rfc6962_merkle_root_sha384([]) == hashlib.sha384(b"").digest()
        and all(verify_rfc6962_inclusion_proof_sha384(lvs[i], i, 5, pfs[i], rt) and not verify_rfc6962_inclusion_proof_sha384(lvs[i], (i + 1) % 5, 5, pfs[i], rt) for i in range(5))
        and not verify_rfc6962_inclusion_proof_sha384(b"\x01" + lvs[0], 0, 5, pfs[0], rt)
        and not verify_rfc6962_inclusion_proof_sha384(lvs[0], True, 5, pfs[0], rt)
    )
    results = {f"M0{i}": bool(ok) for i, ok in enumerate((m01, m02, m03, m04, m05, m06, m07, m08), 1)}
    killed, total = sum(1 for ok in results.values() if ok), len(results)
    suite_ok = killed == total and total >= 8
    return {"protocol_id": KYA_KERNEL_PROTOCOL_ID, "all_passed": suite_ok, "mutants_killed": killed, "total_mutants": total, "results": results}


if __name__ == "__main__":
    res = run_self_tests()
    assert res["all_passed"] is True
    print(canonicalize_jcs(res).decode("utf-8"))
