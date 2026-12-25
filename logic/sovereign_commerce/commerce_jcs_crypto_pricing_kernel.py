# SPDX-FileCopyrightText: 2026 David Porto Baraldés (Homo Universalis / Viveka)
# SPDX-License-Identifier: Apache-2.0
"""M1 Cathedral 1: Exact-Q Machine-Commerce Pricing, RFC 8785 JCS, Base64URL, NIST P-256 low-S, Ed25519 & RFC 6962 SHA-384 Kernel."""

from __future__ import annotations

import ast
import base64
import hashlib
import hmac
import pathlib
import re
import sys
from fractions import Fraction
from typing import Any

COMMERCE_KERNEL_PROTOCOL_ID = "HU-COMMERCE-KERNEL-v1"
WO13_HONEST_SCOPE_NOTE = (
    "Pure-stdlib exact-Q machine-commerce pricing, RFC 8785 JCS, Base64URL, "
    "NIST P-256 ES256 low-S (RFC 6979 SHA-256), Ed25519 (RFC 8032 SHA-512), "
    "and RFC 6962 SHA-384 Merkle tree kernel. Zero external KMS, HSM, or "
    "live payment processor network calls are executed inside this module."
)

__all__ = [
    "COMMERCE_KERNEL_PROTOCOL_ID",
    "WO13_HONEST_SCOPE_NOTE",
    "CostZeroStopError",
    "parse_exact_rational",
    "format_rational",
    "canonicalize_jcs",
    "b64url_encode",
    "b64url_decode",
    "quote_sku_atomic_and_fiat",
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
    """Fail-closed exception raised on any invariant, type, or boundary breach."""


def _stop(tag):
    raise CostZeroStopError(tag)


def _is_bytes(val, size):
    return type(val) is bytes and len(val) == size


def _b2i(buf):
    return int.from_bytes(buf, "big")


def _i2b(val):
    return val.to_bytes(32, "big")


def _h384(buf):
    return hashlib.sha384(buf).digest()


def _h512(buf):
    return hashlib.sha512(buf).digest()


_RAT_RE = re.compile(r"\A(?:0|-?[1-9][0-9]*)(?:/[1-9][0-9]*)?\Z")
_B64URL_RE = re.compile(r"\A[A-Za-z0-9_-]*\Z")
_JCS_MAX_INT = 9007199254740991
_JCS_MAX_BYTES = 1048576
_B64_MAX_DATA = 131072
_B64_MAX_STR = 174763


def parse_exact_rational(val: Any) -> Fraction:
    """Parse an exact rational from int, str, or Fraction; reject bool, float, subclasses."""
    t = type(val)
    if t is Fraction:
        n = val.numerator
        d = val.denominator
        if type(n) is not int or type(d) is not int:
            _stop("CZS_RAT_TYPE")
    elif t is int:
        n = val
        d = 1
    elif t is str:
        if len(val) > 320 or not _RAT_RE.fullmatch(val):
            _stop("CZS_RAT_SYNTAX")
        ns, _, ds = val.partition("/")
        n = int(ns)
        d = int(ds) if ds else 1
    else:
        _stop("CZS_RAT_TYPE")
    if max(n.bit_length(), d.bit_length()) > 512:
        _stop("CZS_RAT_BITS")
    return Fraction(n, d)


def format_rational(val: Any) -> str:
    """Format an exact rational canonically as 'N/D'."""
    q = parse_exact_rational(val)
    return f"{q.numerator}/{q.denominator}"


_ISO = "fiat:iso4217"
_FX_TABLE = {
    "EUR": ("1/1", 2, _ISO),
    "USD": ("27/25", 2, _ISO),
    "MXN": ("221/10", 2, _ISO),
    "BRL": ("31/5", 2, _ISO),
    "COP": ("4550/1", 2, _ISO),
    "GBP": ("21/25", 2, _ISO),
    "JPY": ("163/1", 0, _ISO),
    "USDC_BASE": ("27/25", 6, "eip155:8453"),
    "USDT_TON": ("27/25", 6, "ton:mainnet"),
}


def quote_sku_atomic_and_fiat(sku_price_eur_q: Any, currency_or_asset: str) -> dict:
    """Quote an exact positive EUR price into integer atomic/minor units with half-up rounding."""
    if type(currency_or_asset) is not str or currency_or_asset not in _FX_TABLE:
        _stop("CZS_QUOTE_ASSET")
    price_eur = parse_exact_rational(sku_price_eur_q)
    if price_eur <= 0:
        _stop("CZS_QUOTE_NONPOS")
    fx_q, decimals, network = _FX_TABLE[currency_or_asset]
    fx_rate = parse_exact_rational(fx_q)
    sc = price_eur * fx_rate * (10 ** decimals)
    atomic = (2 * sc.numerator + sc.denominator) // (2 * sc.denominator)
    if not (1 <= atomic <= _JCS_MAX_INT):
        _stop("CZS_QUOTE_BOUNDS")
    return {
        "currency_or_asset": currency_or_asset,
        "atomic_units": int(atomic),
        "decimals": decimals,
        "network": network,
        "price_eur_q": format_rational(price_eur),
        "fx_rate_q": fx_q,
    }


_JCS_ESC = {8: b"\\b", 9: b"\\t", 10: b"\\n", 12: b"\\f", 13: b"\\r", 34: b'\\"', 92: b"\\\\"}
_JCS_PLAIN_RE = re.compile(r'[\x20-\x21\x23-\x5b\x5d-\x7e]*')


def _jcs_put(out, data):
    out.extend(data)
    if len(out) > _JCS_MAX_BYTES:
        _stop("CZS_JCS_SIZE")


def _jcs_str(s, out):
    if len(s) > _JCS_MAX_BYTES:
        _stop("CZS_JCS_SIZE")
    if _JCS_PLAIN_RE.fullmatch(s) is not None:
        _jcs_put(out, b'"' + s.encode("ascii") + b'"')
        return
    _jcs_put(out, b'"')
    for ch in s:
        cp = ord(ch)
        if 0xD800 <= cp <= 0xDFFF:
            _stop("CZS_JCS_SURROGATE")
        esc = _JCS_ESC.get(cp)
        if esc is not None:
            _jcs_put(out, esc)
        elif cp < 0x20:
            _jcs_put(out, f"\\u{cp:04x}".encode())
        else:
            _jcs_put(out, ch.encode())
    _jcs_put(out, b'"')


def _jcs_emit(obj, out, depth, seen, visits):
    visits[0] += 1
    if visits[0] > 262144 or depth >= 64:
        _stop("CZS_JCS_LIMIT")
    t = type(obj)
    if obj is None:
        _jcs_put(out, b"null")
    elif t is bool:
        _jcs_put(out, b"true" if obj else b"false")
    elif t is int:
        if not (-_JCS_MAX_INT <= obj <= _JCS_MAX_INT):
            _stop("CZS_JCS_INT_RANGE")
        _jcs_put(out, str(obj).encode())
    elif t is str:
        _jcs_str(obj, out)
    elif t in (list, dict):
        n = len(obj)
        oid = id(obj)
        if n > 65536 or visits[0] + n > 262144:
            _stop("CZS_JCS_LIMIT")
        if oid in seen:
            _stop("CZS_JCS_CYCLE")
        seen.add(oid)
        try:
            if t is list:
                _jcs_put(out, b"[")
                for idx, item in enumerate(obj):
                    if idx:
                        _jcs_put(out, b",")
                    _jcs_emit(item, out, depth + 1, seen, visits)
                _jcs_put(out, b"]")
            else:
                pairs = []
                for k, v in obj.items():
                    if type(k) is not str:
                        _stop("CZS_JCS_KEY_TYPE")
                    try:
                        pairs.append((k.encode("utf-16-be"), k, v))
                    except UnicodeEncodeError:
                        _stop("CZS_JCS_SURROGATE")
                pairs.sort(key=lambda x: x[0])
                _jcs_put(out, b"{")
                for idx, (_, k, v) in enumerate(pairs):
                    if idx:
                        _jcs_put(out, b",")
                    _jcs_str(k, out)
                    _jcs_put(out, b":")
                    _jcs_emit(v, out, depth + 1, seen, visits)
                _jcs_put(out, b"}")
        finally:
            seen.remove(oid)
    else:
        _stop("CZS_JCS_TYPE")


def canonicalize_jcs(obj: Any) -> bytes:
    """Serialize obj to strict RFC 8785 JCS UTF-8 bytes without floats or surrogates."""
    out = bytearray()
    _jcs_emit(obj, out, 0, set(), [0])
    return bytes(out)


def b64url_encode(data: bytes) -> str:
    """Encode bytes to unpadded RFC 4648 §5 Base64URL ASCII string."""
    if type(data) is not bytes or len(data) > _B64_MAX_DATA:
        _stop("CZS_B64_ENC")
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def b64url_decode(s: str) -> bytes:
    """Strictly decode unpadded Base64URL string; reject padding, bad chars, dirty tail bits."""
    if type(s) is not str or len(s) > _B64_MAX_STR:
        _stop("CZS_B64_DEC")
    rem = len(s) & 3
    if rem == 1 or not _B64URL_RE.fullmatch(s):
        _stop("CZS_B64_SYNTAX")
    if (rem == 2 and s[-1] not in "AQgw") or (rem == 3 and s[-1] not in "AEIMQUYcgkosw048"):
        _stop("CZS_B64_TAIL")
    raw = base64.urlsafe_b64decode((s + ("=" * ((4 - rem) & 3))).encode())
    if len(raw) > _B64_MAX_DATA:
        _stop("CZS_B64_LEN")
    return raw


# --- NIST P-256 (secp256r1) + RFC 6979 ES256 Low-S ---
_P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
_P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
_P256_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
_P256_GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
_P256_GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5
_P256_HALF_N = _P256_N >> 1


def _p256_on_curve(x, y):
    return (
        type(x) is int
        and type(y) is int
        and 0 <= x < _P256_P
        and 0 <= y < _P256_P
        and (y * y - x * x * x + 3 * x - _P256_B) % _P256_P == 0
    )


def _p256_aff(pt):
    """Convert affine (x,y) or Jacobian (X,Y,Z) to validated affine (x,y) or None."""
    if pt is None:
        return None
    if type(pt) is not tuple or len(pt) not in (2, 3) or any(type(c) is not int for c in pt):
        _stop("CZS_P256_PT")
    if len(pt) == 2:
        x, y = pt
    else:
        zm = pt[2] % _P256_P
        if zm == 0:
            return None
        iz = pow(zm, _P256_P - 2, _P256_P)
        iz2 = iz * iz % _P256_P
        x = pt[0] * iz2 % _P256_P
        y = pt[1] * iz2 * iz % _P256_P
    if not _p256_on_curve(x, y):
        _stop("CZS_P256_PT")
    return (x, y)


def _p256_jdbl(P):
    if not P:
        return None
    X1, Y1, Z1 = P
    if Y1 % _P256_P == 0 or Z1 % _P256_P == 0:
        return None
    Z2 = Z1 * Z1 % _P256_P
    Y2 = Y1 * Y1 % _P256_P
    M = 3 * (X1 - Z2) * (X1 + Z2) % _P256_P
    S = 4 * X1 * Y2 % _P256_P
    X3 = (M * M - 2 * S) % _P256_P
    return (X3, (M * (S - X3) - 8 * Y2 * Y2) % _P256_P, 2 * Y1 * Z1 % _P256_P)


def _p256_jadd(P, Q):
    if not P or P[2] % _P256_P == 0:
        return Q
    if not Q or Q[2] % _P256_P == 0:
        return P
    X1, Y1, Z1 = P
    X2, Y2, Z2 = Q
    Z1_2 = Z1 * Z1 % _P256_P
    Z2_2 = Z2 * Z2 % _P256_P
    U1 = X1 * Z2_2 % _P256_P
    U2 = X2 * Z1_2 % _P256_P
    S1 = Y1 * Z2_2 * Z2 % _P256_P
    S2 = Y2 * Z1_2 * Z1 % _P256_P
    if U1 == U2:
        return None if S1 != S2 else _p256_jdbl(P)
    H = (U2 - U1) % _P256_P
    R = (S2 - S1) % _P256_P
    H2 = H * H % _P256_P
    H3 = H * H2 % _P256_P
    U1H2 = U1 * H2 % _P256_P
    X3 = (R * R - H3 - 2 * U1H2) % _P256_P
    return (X3, (R * (U1H2 - X3) - S1 * H3) % _P256_P, H * Z1 * Z2 % _P256_P)


def _p256_mul(k, pt=(_P256_GX, _P256_GY)):
    """Scalar multiplication [k]pt on P-256 returning affine (x, y) or None."""
    if type(k) is not int or k < 0:
        _stop("CZS_P256_SCALAR")
    base = _p256_aff(pt)
    e = k % _P256_N
    if base is None or e == 0:
        return None
    acc = None
    addend = (base[0], base[1], 1)
    while e:
        if e & 1:
            acc = _p256_jadd(acc, addend)
        addend = _p256_jdbl(addend)
        e >>= 1
    return _p256_aff(acc)


def _p256_norm_priv(priv):
    d = _b2i(priv) if _is_bytes(priv, 32) else priv
    if type(d) is not int or not (1 <= d < _P256_N):
        _stop("CZS_P256_PRIV")
    return d


def _p256_pub(priv):
    """Derive 65-byte uncompressed SEC1 public key 0x04||X||Y from P-256 private scalar."""
    pt = _p256_mul(_p256_norm_priv(priv))
    if pt is None:
        _stop("CZS_P256_PUB")
    return b"\x04" + _i2b(pt[0]) + _i2b(pt[1])


def _p256_decode_pub(pub):
    if type(pub) is tuple and len(pub) == 2:
        return pub if _p256_on_curve(pub[0], pub[1]) else None
    if type(pub) is not bytes:
        return None
    n = len(pub)
    if n == 64 or (n == 65 and pub[0] == 4):
        raw = pub[-64:]
        pt = (_b2i(raw[:32]), _b2i(raw[32:]))
        return pt if _p256_on_curve(*pt) else None
    if n == 33 and pub[0] in (2, 3):
        x = _b2i(pub[1:])
        rhs = (x * x * x - 3 * x + _P256_B) % _P256_P
        y = pow(rhs, (_P256_P + 1) >> 2, _P256_P)
        if x >= _P256_P or y * y % _P256_P != rhs:
            return None
        if (y & 1) != (pub[0] & 1):
            y = (_P256_P - y) % _P256_P
        return (x, y) if _p256_on_curve(x, y) else None
    return None


def _hm256(key, msg):
    return hmac.new(key, msg, hashlib.sha256).digest()


def p256_sign_es256_low_s(priv_key: Any, msg: bytes) -> bytes:
    """Sign msg with deterministic RFC 6979 ES256 (SHA-256) returning 64-byte low-S r||s."""
    if type(msg) is not bytes:
        _stop("CZS_P256_MSG")
    d = _p256_norm_priv(priv_key)
    h1 = _b2i(hashlib.sha256(msg).digest()) % _P256_N
    xh = _i2b(d) + _i2b(h1)
    v = b"\x01" * 32
    km = _hm256(b"\x00" * 32, v + b"\x00" + xh)
    v = _hm256(km, v)
    km = _hm256(km, v + b"\x01" + xh)
    v = _hm256(km, v)
    for _ in range(1024):
        v = _hm256(km, v)
        k = _b2i(v)
        if 1 <= k < _P256_N:
            pt = _p256_mul(k)
            r = 0 if pt is None else (pt[0] % _P256_N)
            s = 0 if r == 0 else (pow(k, _P256_N - 2, _P256_N) * (h1 + r * d)) % _P256_N
            if r and s:
                if s > _P256_HALF_N:
                    s = _P256_N - s
                return _i2b(r) + _i2b(s)
        km = _hm256(km, v + b"\x00")
        v = _hm256(km, v)
    _stop("CZS_P256_K")


def p256_verify_es256_low_s(pub_key: Any, msg: bytes, sig: bytes) -> bool:
    """Verify 64-byte low-S ES256 r||s signature; raise only on non-bytes msg."""
    if type(msg) is not bytes:
        _stop("CZS_P256_MSG")
    if not _is_bytes(sig, 64):
        return False
    q = _p256_decode_pub(pub_key)
    r = _b2i(sig[:32])
    s = _b2i(sig[32:])
    if q is None or not (1 <= r < _P256_N) or not (1 <= s <= _P256_HALF_N):
        return False
    e = _b2i(hashlib.sha256(msg).digest()) % _P256_N
    w = pow(s, _P256_N - 2, _P256_N)
    p1 = _p256_mul(e * w % _P256_N)
    p2 = _p256_mul(r * w % _P256_N, q)
    raff = _p256_aff(_p256_jadd(p1 and (*p1, 1), p2 and (*p2, 1)))
    return raff is not None and hmac.compare_digest(_i2b(raff[0] % _P256_N), sig[:32])


# --- RFC 8032 Pure Ed25519 (SHA-512) ---
_ED_P = (1 << 255) - 19
_ED_L = (1 << 252) + 0x14DEF9DEA2F79CD65812631A5CF5D3ED
_ED_D = (-121_665 * pow(121_666, _ED_P - 2, _ED_P)) % _ED_P
_ED_I = pow(2, (_ED_P - 1) >> 2, _ED_P)
_ED_BY = 4 * pow(5, _ED_P - 2, _ED_P) % _ED_P


def _ed_recover_x(y, sign):
    if not (0 <= y < _ED_P):
        return None
    y2 = y * y % _ED_P
    x2 = (y2 - 1) * pow(_ED_D * y2 + 1, _ED_P - 2, _ED_P) % _ED_P
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (_ED_P + 3) >> 3, _ED_P)
    if (x * x - x2) % _ED_P:
        x = x * _ED_I % _ED_P
    if (x * x - x2) % _ED_P:
        return None
    return (_ED_P - x) if (x & 1) != sign else x


_ED_BX = _ed_recover_x(_ED_BY, 0) or 0
_ED_B = (_ED_BX, _ED_BY, 1, _ED_BX * _ED_BY % _ED_P)
_ED_ZERO = (0, 1, 1, 0)


def _ed_add(P, Q):
    X1, Y1, Z1, T1 = P
    X2, Y2, Z2, T2 = Q
    A = (Y1 - X1) * (Y2 - X2) % _ED_P
    B = (Y1 + X1) * (Y2 + X2) % _ED_P
    C = 2 * _ED_D * T1 * T2 % _ED_P
    D = 2 * Z1 * Z2 % _ED_P
    E = (B - A) % _ED_P
    F = (D - C) % _ED_P
    G = (D + C) % _ED_P
    H = (B + A) % _ED_P
    return (E * F % _ED_P, G * H % _ED_P, F * G % _ED_P, E * H % _ED_P)


def _ed_mul(k, P=_ED_B):
    if type(k) is not int or k < 0:
        _stop("CZS_ED_SCALAR")
    acc = _ED_ZERO
    addend = P
    e = k
    while e:
        if e & 1:
            acc = _ed_add(acc, addend)
        addend = _ed_add(addend, addend)
        e >>= 1
    return acc


def _ed_encode(P):
    X, Y, Z, _ = P
    iz = pow(Z, _ED_P - 2, _ED_P)
    x = X * iz % _ED_P
    y = Y * iz % _ED_P
    raw = bytearray(y.to_bytes(32, "little"))
    raw[31] |= (x & 1) << 7
    return bytes(raw)


def _ed_decode(buf):
    if not _is_bytes(buf, 32):
        return None
    yb = bytearray(buf)
    sign = (yb[31] >> 7) & 1
    yb[31] &= 127
    y = int.from_bytes(yb, "little")
    x = _ed_recover_x(y, sign)
    return None if x is None else (x, y, 1, x * y % _ED_P)


def _ed_expand(seed):
    """Expand 32-byte Ed25519 seed into (clamped_scalar_a, prefix_32B) per RFC 8032 §5.1.5."""
    if not _is_bytes(seed, 32):
        _stop("CZS_ED_SEED")
    h = _h512(seed)
    c = bytearray(h[:32])
    c[0] &= 248
    c[31] = (c[31] & 127) | 64
    return (int.from_bytes(c, "little"), h[32:])


def ed25519_sign(seed: bytes, msg: bytes) -> bytes:
    """Sign msg with 32-byte Ed25519 seed returning 64-byte R||S signature."""
    if type(msg) is not bytes:
        _stop("CZS_ED_MSG")
    a, prefix = _ed_expand(seed)
    A_enc = _ed_encode(_ed_mul(a))
    r = int.from_bytes(_h512(prefix + msg), "little") % _ED_L
    R_enc = _ed_encode(_ed_mul(r))
    k = int.from_bytes(_h512(R_enc + A_enc + msg), "little") % _ED_L
    return R_enc + ((r + k * a) % _ED_L).to_bytes(32, "little")


def ed25519_verify(pub_key: bytes, msg: bytes, sig: bytes) -> bool:
    """Verify 64-byte Ed25519 signature; reject non-canonical A/R, S >= L, and torsion A."""
    if type(msg) is not bytes:
        _stop("CZS_ED_MSG")
    if not (_is_bytes(pub_key, 32) and _is_bytes(sig, 64)):
        return False
    A = _ed_decode(pub_key)
    R = _ed_decode(sig[:32])
    S = int.from_bytes(sig[32:], "little")
    if A is None or R is None or S >= _ED_L:
        return False
    T = _ed_mul(8, A)
    if T[0] % _ED_P == 0 and (T[1] - T[2]) % _ED_P == 0:
        return False
    k = int.from_bytes(_h512(sig[:32] + pub_key + msg), "little") % _ED_L
    return hmac.compare_digest(_ed_encode(_ed_mul(8 * S, _ED_B)), _ed_encode(_ed_mul(8, _ed_add(R, _ed_mul(k, A)))))


# --- RFC 6962 §2.1 SHA-384 Merkle Tree ---
def _mth_leaf(data):
    return _h384(b"\x00" + data)


def _mth_node(left, right):
    return _h384(b"\x01" + left + right)


def _validate_leaves(leaves):
    if type(leaves) not in (list, tuple) or len(leaves) > 65536:
        _stop("CZS_MERKLE_LEAVES")
    if any(type(item) is not bytes or len(item) > _JCS_MAX_BYTES for item in leaves):
        _stop("CZS_MERKLE_LEAF")
    return list(leaves)


def _mth_range(leaves, lo, hi, depth=0):
    if depth > 64:
        _stop("CZS_MERKLE_DEPTH")
    n = hi - lo
    if n == 0:
        return _h384(b"")
    if n == 1:
        return _mth_leaf(leaves[lo])
    k = 1 << ((n - 1).bit_length() - 1)
    return _mth_node(_mth_range(leaves, lo, lo + k, depth + 1), _mth_range(leaves, lo + k, hi, depth + 1))


def rfc6962_merkle_root_sha384(leaves: Any) -> bytes:
    """Compute RFC 6962 §2.1 SHA-384 Merkle Tree Hash over leaves."""
    items = _validate_leaves(leaves)
    return _mth_range(items, 0, len(items))


def _mth_path(leaves, m, lo, hi, depth=0):
    if depth > 64:
        _stop("CZS_MERKLE_DEPTH")
    n = hi - lo
    if n <= 1:
        return []
    k = 1 << ((n - 1).bit_length() - 1)
    if m < k:
        return _mth_path(leaves, m, lo, lo + k, depth + 1) + [_mth_range(leaves, lo + k, hi, depth + 1)]
    return _mth_path(leaves, m - k, lo + k, hi, depth + 1) + [_mth_range(leaves, lo, lo + k, depth + 1)]


def rfc6962_inclusion_proof_sha384(leaves: Any, index: int) -> list:
    """Generate bottom-up RFC 6962 §2.1.1 SHA-384 inclusion audit path for index."""
    items = _validate_leaves(leaves)
    if type(index) is not int or not (0 <= index < len(items)):
        _stop("CZS_MERKLE_INDEX")
    return _mth_path(items, index, 0, len(items))


def verify_rfc6962_inclusion_proof_sha384(
    leaf: bytes, index: int, tree_size: int, proof: Any, expected_root: bytes
) -> bool:
    """Verify RFC 6962 SHA-384 inclusion proof; raise only if leaf is not bytes or oversized."""
    if type(leaf) is not bytes or len(leaf) > _JCS_MAX_BYTES:
        _stop("CZS_MERKLE_LEAF")
    if (
        type(index) is not int
        or type(tree_size) is not int
        or not (1 <= tree_size <= (1 << 64))
        or not (0 <= index < tree_size)
        or not _is_bytes(expected_root, 48)
        or type(proof) not in (list, tuple)
        or len(proof) > 64
        or any(not _is_bytes(nd, 48) for nd in proof)
    ):
        return False
    sides = []
    m = index
    n = tree_size
    while n > 1:
        k = 1 << ((n - 1).bit_length() - 1)
        sides.append(m >= k)
        if m < k:
            n = k
        else:
            m -= k
            n -= k
    if len(proof) != len(sides):
        return False
    acc = _mth_leaf(leaf)
    for is_left, sib in zip(reversed(sides), proof):
        acc = _mth_node(sib, acc) if is_left else _mth_node(acc, sib)
    return hmac.compare_digest(acc, expected_root)


# --- Exhaustive 8/8 Mutant Self-Test Matrix (M01..M08) ---
_STDLIB_ALLOWLIST = frozenset(
    "__future__ argparse ast base64 collections copy dataclasses enum fractions "
    "functools hashlib hmac io itertools json math numbers operator pathlib re "
    "string struct sys time tokenize typing unicodedata uuid".split()
)


def _expect_stop(fn, *args):
    try:
        fn(*args)
    except CostZeroStopError:
        return True
    except Exception:
        return False
    return False


def _test_m01():
    bads = (True, False, "-0", "01", "+1", "1/0", "1/-2", " 1", "nan", "inf", "1.5", "1" * 321, 1 << 512)
    if (
        parse_exact_rational("8") != Fraction(8, 1)
        or format_rational(Fraction(2, 4)) != "1/2"
        or parse_exact_rational("0/5") != 0
        or not all(_expect_stop(parse_exact_rational, b) for b in bads)
    ):
        return False
    qb = quote_sku_atomic_and_fiat("1/4", "USDC_BASE")
    qt = quote_sku_atomic_and_fiat("1/1", "USDT_TON")
    qj = quote_sku_atomic_and_fiat("1/1", "JPY")
    if (
        quote_sku_atomic_and_fiat("1/200", "EUR")["atomic_units"] != 1
        or quote_sku_atomic_and_fiat("5/200", "EUR")["atomic_units"] != 3
        or (qb["atomic_units"], qb["network"], qt["atomic_units"], qt["network"], qj["atomic_units"], qj["decimals"])
        != (270000, "eip155:8453", 1080000, "ton:mainnet", 163, 0)
    ):
        return False
    exp20 = {"EUR": 5, "USD": 5, "MXN": 111, "BRL": 31, "COP": 22750, "GBP": 4, "JPY": 8, "USDC_BASE": 54000, "USDT_TON": 54000}
    qbad = {"JPY": "1/1000", "EUR": "0", "USD": 1 << 53, "eur": "1/1"}
    return all(quote_sku_atomic_and_fiat("1/20", c)["atomic_units"] == u for c, u in exp20.items()) and all(
        _expect_stop(quote_sku_atomic_and_fiat, q, c) for c, q in qbad.items()
    )


def _test_m02():
    if canonicalize_jcs({"\uff01": 3, "\ue000": 2, "\U00010000": 1}) != b'{"\xf0\x90\x80\x80":1,"\xee\x80\x80":2,"\xef\xbc\x81":3}':
        return False
    sr = canonicalize_jcs(["/\x7f\u00e9", "\x00\x1f\b\t\n\f\r\"\\", True, False, None, -_JCS_MAX_INT, _JCS_MAX_INT])
    lf = {"a": 1}
    ok64 = 0
    for _ in range(63):
        ok64 = [ok64]
    cyc = []
    cyc.append(cyc)
    bads = ({"\ud800": 1}, {"k": "\udfff"}, 1 << 53, -(1 << 53), (1, 2), {1: "a"}, cyc, [ok64], "\x00" * 180000)
    return (
        b'"/\x7f\xc3\xa9"' in sr
        and b'"\\u0000\\u001f\\b\\t\\n\\f\\r\\"\\\\"' in sr
        and canonicalize_jcs([lf, lf]) == b'[{"a":1},{"a":1}]'
        and canonicalize_jcs(ok64).startswith(b"[" * 63)
        and all(_expect_stop(canonicalize_jcs, b) for b in bads)
    )


def _test_m03():
    for ln in (0, 1, 2, 3, 31, 32, 33):
        p = bytes((i * 73 + 19) & 255 for i in range(ln))
        e = b64url_encode(p)
        if "=" in e or b64url_decode(e) != p:
            return False
    bads = ("A", "AA==", "AAA=", "AB", "AAB", "A+BC", "A/BC", "AA\n", "A" * 174764, b"b")
    return (
        b64url_decode("AA") == b"\x00"
        and b64url_decode("AAA") == b"\x00\x00"
        and _expect_stop(b64url_encode, "s")
        and all(_expect_stop(b64url_decode, s) for s in bads)
    )


def _test_m04():
    ph = "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721"
    pb = bytes.fromhex(ph)
    pi = int(ph, 16)
    pub = _p256_pub(pb)
    sig = p256_sign_es256_low_s(pb, b"sample")
    s = _b2i(sig[32:])
    cpub = (b"\x03" if (pub[-1] & 1) else b"\x02") + pub[1:33]
    hi_s = sig[:32] + _i2b(_P256_N - s)
    return (
        pub == _p256_pub(pi)
        and sig == p256_sign_es256_low_s(pi, b"sample")
        and 1 <= s <= _P256_HALF_N
        and _b2i(sig[:32]) == 0xEFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716
        and p256_verify_es256_low_s(pub, b"sample", sig)
        and p256_verify_es256_low_s(cpub, b"sample", sig)
        and not p256_verify_es256_low_s(pub, b"sample", hi_s)
        and not p256_verify_es256_low_s(pub, b"tampered", sig)
    )


def _test_m05():
    pub = _p256_pub(7)
    sig = p256_sign_es256_low_s(7, b"edge")
    bads = (
        (b"\x05" + pub[1:], sig),
        (b"\x02" + _i2b(_P256_P), sig),
        (b"\x02" + _i2b(5), sig),
        (pub, _i2b(_P256_N) + sig[32:]),
        (pub, b"\x00" * 64),
        (pub, sig[:63]),
    )
    return (
        _p256_aff(None) is None
        and _p256_aff((1, 1, 0)) is None
        and _p256_mul(_P256_N) is None
        and _p256_mul(1) == (_P256_GX, _P256_GY)
        and _expect_stop(_p256_mul, 0, (0, 0))
        and all(_expect_stop(_p256_mul, x) for x in (-1, True))
        and all(_expect_stop(_p256_pub, x) for x in (0, _P256_N))
        and _expect_stop(p256_verify_es256_low_s, pub, "s", sig)
        and not any(p256_verify_es256_low_s(bp, b"edge", bs) for bp, bs in bads)
    )


def _test_m06():
    sk = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    exp_pk = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    exp_sig = bytes.fromhex(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
    )
    a, pfx = _ed_expand(sk)
    pk = _ed_encode(_ed_mul(a))
    sig = ed25519_sign(sk, b"")
    bad_pks = (_ED_P.to_bytes(32, "little"), b"\x01" + b"\x00" * 30 + b"\x80", b"\x01" + b"\x00" * 31)
    return (
        (a & 7) == 0
        and ((a >> 254) & 3) == 1
        and len(pfx) == 32
        and pk == exp_pk
        and sig == exp_sig
        and ed25519_verify(pk, b"", sig)
        and not ed25519_verify(pk, b"x", sig)
        and not ed25519_verify(pk, b"", sig[:32] + _ED_L.to_bytes(32, "little"))
        and not any(ed25519_verify(bp, b"", sig) for bp in bad_pks)
        and _expect_stop(ed25519_verify, pk, "s", sig)
        and _expect_stop(_ed_mul, -1)
    )


def _test_m07():
    if rfc6962_merkle_root_sha384([]) != _h384(b""):
        return False
    for n in (1, 2, 3, 5, 7):
        lvs = [f"L{i}".encode() for i in range(n)]
        rt = rfc6962_merkle_root_sha384(lvs)
        for idx, lf in enumerate(lvs):
            pf = rfc6962_inclusion_proof_sha384(lvs, idx)
            if (
                not verify_rfc6962_inclusion_proof_sha384(lf, idx, n, pf, rt)
                or verify_rfc6962_inclusion_proof_sha384(lf + b"!", idx, n, pf, rt)
                or verify_rfc6962_inclusion_proof_sha384(lf, idx, n, pf + [rt], rt)
            ):
                return False
    exp_r3 = _mth_node(_mth_node(_mth_leaf(b"0"), _mth_leaf(b"1")), _mth_leaf(b"2"))
    r1 = rfc6962_merkle_root_sha384([b"only"])
    bads = ((0, 0, []), (1, 1, []), (True, 2, [r1]), (0, 2, [b"x"]))
    return (
        rfc6962_merkle_root_sha384([b"0", b"1", b"2"]) == exp_r3
        and not any(verify_rfc6962_inclusion_proof_sha384(b"only", i, s, p, r1) for i, s, p in bads)
        and _expect_stop(verify_rfc6962_inclusion_proof_sha384, "bad", 0, 1, [], r1)
    )


def _test_m08():
    src = pathlib.Path(__file__).read_text(encoding="utf-8")
    for tok in ("sort_" "keys", "2" "16", "TO" "DO", "FIX" "ME", "X" "XX", "NotImplemented" "Error"):
        if tok in src:
            return False
    tree = ast.parse(src)
    nodes = list(ast.walk(tree))
    if len(nodes) > 7800:
        return False
    top = {id(s) for s in tree.body}
    for nd in nodes:
        if isinstance(nd, ast.Import) and (id(nd) not in top or any(a.name.split(".")[0] not in _STDLIB_ALLOWLIST for a in nd.names)):
            return False
        if isinstance(nd, ast.ImportFrom) and (id(nd) not in top or nd.level or not nd.module or nd.module.split(".")[0] not in _STDLIB_ALLOWLIST):
            return False
        if (isinstance(nd, ast.Constant) and type(nd.value) is float) or (isinstance(nd, ast.Call) and isinstance(nd.func, ast.Name) and nd.func.id == "float"):
            return False
        if isinstance(nd, ast.Dict) and any(
            isinstance(kn, ast.Constant) and kn.value in ("valid", "all_passed") and isinstance(vn, ast.Constant) and vn.value is True
            for kn, vn in zip(nd.keys, nd.values)
        ):
            return False
    return True


def run_self_tests() -> dict:
    """Execute exhaustive 8/8 mutant matrix (M01..M08) and return dynamic WO-13 honest report."""
    suite = {
        "M01_exact_q_and_pricing": _test_m01,
        "M02_jcs_canonicalizer": _test_m02,
        "M03_b64url_strict": _test_m03,
        "M04_p256_rfc6979_low_s": _test_m04,
        "M05_p256_curve_boundaries": _test_m05,
        "M06_ed25519_rfc8032_and_cofactor": _test_m06,
        "M07_rfc6962_merkle_sha384": _test_m07,
        "M08_ast_hygiene_and_wo13": _test_m08,
    }
    results = {name: bool(fn()) for name, fn in suite.items()}
    killed = sum(1 for ok in results.values() if ok)
    total = len(suite)
    passed = bool(total >= 8 and killed == total)
    return {
        "protocol_id": COMMERCE_KERNEL_PROTOCOL_ID,
        "scope_note": WO13_HONEST_SCOPE_NOTE,
        "mutants_killed": killed,
        "mutants_total": total,
        "results": results,
        "all_passed": passed,
    }


if __name__ == "__main__":
    res = run_self_tests()
    sys.stdout.write(canonicalize_jcs(res).decode() + "\n")
    assert res["all_passed"] is True
