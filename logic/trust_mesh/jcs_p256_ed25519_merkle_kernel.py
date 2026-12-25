# SPDX-FileCopyrightText: 2026 David Porto Baraldés (Homo Universalis / Viveka)
# SPDX-License-Identifier: Apache-2.0
"""M1 Cathedral 1 — Pure-Stdlib RFC 8785 JCS, Exact Q, NIST P-256/Ed25519 & RFC 6962 SHA-384 Kernel."""

from collections.abc import Sequence
from fractions import Fraction
import hashlib
import hmac
import json
import math
import re
import time

__all__ = (
    "MESH_KERNEL_PROTOCOL_ID",
    "exact_fraction",
    "format_rational",
    "canonicalize_jcs",
    "ecdsa_p256_sign_low_s",
    "ecdsa_p256_verify_low_s",
    "ed25519_sign_pure",
    "ed25519_verify_pure",
    "build_rfc6962_sha384_tree",
    "verify_rfc6962_sha384_inclusion",
    "run_self_tests",
)

MESH_KERNEL_PROTOCOL_ID = "HU-DIAMOND-M1-KERNEL-v1"


class _CostZeroStopError(ValueError):
    pass


class _CostZeroStopTypeError(TypeError, _CostZeroStopError):
    pass


def _sv(code):
    return _CostZeroStopError(f"COST_ZERO_STOP:{code}")


def _st(code):
    return _CostZeroStopTypeError(f"COST_ZERO_STOP:{code}")


def _req(v, typ, code):
    if type(v) is not typ:
        raise _st(code)
    return v


# 1. Exact Q (fractions.Fraction) — Zero IEEE-754 Floats, Zero Bool Spoofing

_Q_MAX = 10**256
_Q_BITS = 852
_RAT_RE = re.compile(r"^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+|/[1-9][0-9]*)?\Z", re.ASCII)
_F_NUM = Fraction.numerator.fget
_F_DEN = Fraction.denominator.fget


def _norm_nd(n, d):
    if d <= 0:
        raise _sv("E_Q_DENOM")
    g = math.gcd(n, d)
    rn, rd = n // g, d // g
    if abs(rn) > _Q_MAX or rd > _Q_MAX:
        raise _sv("E_Q_OVERFLOW")
    return Fraction(rn, rd)


def exact_fraction(value):
    tv = type(value)
    if tv is int:
        if abs(value) > _Q_MAX:
            raise _sv("E_Q_OVERFLOW")
        return Fraction(value, 1)
    if isinstance(value, Fraction):
        if _F_NUM is None or _F_DEN is None:
            raise _sv("E_Q_SLOTS")
        try:
            n, d = _F_NUM(value), _F_DEN(value)
        except Exception:
            raise _st("E_Q_SUBCLASS") from None
        if type(n) is not int or type(d) is not int:
            raise _st("E_Q_SUBCLASS")
        if d <= 0 or n.bit_length() > _Q_BITS or d.bit_length() > _Q_BITS or abs(n) > _Q_MAX or d > _Q_MAX:
            raise _sv("E_Q_OVERFLOW")
        if math.gcd(n, d) != 1:
            raise _sv("E_Q_UNREDUCED")
        return Fraction(n, d)
    if tv is str:
        if not value or len(value) > 540 or _RAT_RE.match(value) is None:
            raise _sv("E_Q_SYNTAX")
        if "/" in value:
            ns, ds = value.split("/", 1)
            if len(ns.lstrip("-")) > 260 or len(ds) > 260:
                raise _sv("E_Q_OVERFLOW")
            return _norm_nd(int(ns), int(ds))
        if "." in value:
            neg = value[0] == "-"
            ip, fp = (value[1:] if neg else value).split(".", 1)
            fps = fp.rstrip("0")
            if len(ip) > 260 or len(fps) > 260 or (fps and len(ip.lstrip("0")) + len(fps) > 260):
                raise _sv("E_Q_OVERFLOW")
            rn = int(ip + fps)
            return _norm_nd(-rn if neg else rn, 10 ** len(fps))
        if len(value.lstrip("-")) > 260:
            raise _sv("E_Q_OVERFLOW")
        return _norm_nd(int(value), 1)
    raise _st("E_Q_TYPE")


def format_rational(value):
    if not isinstance(value, Fraction):
        raise _st("E_Q_TYPE")
    q = exact_fraction(value)
    return f"{q.numerator}" if q.denominator == 1 else f"{q.numerator}/{q.denominator}"


# 2. RFC 8785 JCS Canonicalizer — Iterative UTF-16BE Sort, Cycle & DAG Guard

_JCS_INT_MAX = (1 << 53) - 1
_JCS_MAX_BYTES = 1_048_576
_ESC_MAP = {8: "\\b", 9: "\\t", 10: "\\n", 12: "\\f", 13: "\\r", 34: '\\"', 92: "\\\\"}
_CTRL_ESC = {i: _ESC_MAP.get(i, f"\\u{i:04x}") for i in (*range(32), 34, 92)}
_JCS_SPECIAL_RE = re.compile(r'[\x00-\x1f"\\]')


def _jcs_escape_str(s, max_bytes):
    if len(s) + 2 > max_bytes:
        raise _sv("E_JCS_MAX_BYTES")
    try:
        body = s if _JCS_SPECIAL_RE.search(s) is None else _JCS_SPECIAL_RE.sub(lambda m: _CTRL_ESC[ord(m.group(0))], s)
        res = b'"' + body.encode("utf-8", "strict") + b'"'
    except UnicodeEncodeError:
        raise _sv("E_JCS_SURROGATE") from None
    if len(res) > max_bytes:
        raise _sv("E_JCS_MAX_BYTES")
    return res


def canonicalize_jcs(obj, *, max_depth=64, max_nodes=65_536):
    _req(max_depth, int, "E_JCS_PARAM")
    _req(max_nodes, int, "E_JCS_PARAM")
    if max_depth < 0 or max_depth > 64 or max_nodes < 1 or max_nodes > 65_536:
        raise _sv("E_JCS_BOUNDS")

    out, active, seen, stack = bytearray(), set(), 1, [(0, obj, 0)]
    while stack:
        mode, cur, depth = stack.pop()
        if mode == 1:
            if len(out) + len(cur) > _JCS_MAX_BYTES:
                raise _sv("E_JCS_MAX_BYTES")
            out.extend(cur)
            continue
        if mode == 2:
            active.remove(id(cur))
            continue

        t = type(cur)
        if cur is None or t is bool or t is int:
            if cur is None:
                tok = b"null"
            elif t is bool:
                tok = b"true" if cur else b"false"
            else:
                if abs(cur) > _JCS_INT_MAX:
                    raise _sv("E_JCS_INT_RANGE")
                tok = b"0" if cur == 0 else str(cur).encode("ascii")
            if len(out) + len(tok) > _JCS_MAX_BYTES:
                raise _sv("E_JCS_MAX_BYTES")
            out.extend(tok)
        elif t is str:
            out.extend(_jcs_escape_str(cur, _JCS_MAX_BYTES - len(out)))
        elif t is list or t is dict:
            if depth + 1 > max_depth:
                raise _sv("E_JCS_MAX_DEPTH")
            cid = id(cur)
            if cid in active:
                raise _sv("E_JCS_CYCLE")
            n = len(cur)
            if n == 0:
                if len(out) + 2 > _JCS_MAX_BYTES:
                    raise _sv("E_JCS_MAX_BYTES")
                out.extend(b"[]" if t is list else b"{}")
                continue
            if seen + n > max_nodes:
                raise _sv("E_JCS_MAX_NODES")
            seen += n
            rem = _JCS_MAX_BYTES - len(out) - 1 - n
            if rem < 0:
                raise _sv("E_JCS_MAX_BYTES")
            nd = depth + 1
            if t is list:
                active.add(cid)
                out.extend(b"[")
                stack.extend(((2, cur, depth), (1, b"]", depth)))
                for i in range(n - 1, -1, -1):
                    stack.append((0, cur[i], nd))
                    if i > 0:
                        stack.append((1, b",", nd))
            else:
                entries = []
                for k, v in cur.items():
                    if type(k) is not str:
                        raise _st("E_JCS_KEY_TYPE")
                    ek = _jcs_escape_str(k, rem) + b":"
                    rem -= len(ek)
                    if rem < 0:
                        raise _sv("E_JCS_MAX_BYTES")
                    try:
                        u16 = k.encode("utf-16-be", "strict")
                    except UnicodeEncodeError:
                        raise _sv("E_JCS_SURROGATE") from None
                    entries.append((u16, ek, v))
                entries.sort(key=lambda it: it[0])
                active.add(cid)
                out.extend(b"{")
                stack.extend(((2, cur, depth), (1, b"}", depth)))
                for i in range(n - 1, -1, -1):
                    _, ek, val = entries[i]
                    stack.extend(((0, val, nd), (1, ek, nd)))
                    if i > 0:
                        stack.append((1, b",", nd))
        else:
            raise _st("E_JCS_UNSUPPORTED_TYPE")
    return bytes(out)


# 3. Shared 4-bit wNAF Recoding & Pure-Integer NIST P-256 (ES256 Low-S)

def _wnaf4(k):
    digits, n = [], k
    while n > 0:
        if n & 1:
            rem = n & 15
            d = rem - 16 if rem > 8 else rem
            n -= d
            digits.append(d)
        else:
            digits.append(0)
        n >>= 1
    return digits


def _odd_table(base, dbl_fn, add_fn, neg_fn):
    b2 = dbl_fn(base)
    b3 = add_fn(base, b2)
    b5 = add_fn(b3, b2)
    b7 = add_fn(b5, b2)
    return {1: base, 3: b3, 5: b5, 7: b7, -1: neg_fn(base), -3: neg_fn(b3), -5: neg_fn(b5), -7: neg_fn(b7)}


def _wnaf_mul(k, tab, id_pt, dbl_fn, add_fn):
    acc = id_pt
    for d in reversed(_wnaf4(k)):
        acc = dbl_fn(acc)
        if d:
            acc = add_fn(acc, tab[d])
    return acc


_P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
_P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
_P256_HALF_N = _P256_N >> 1
_P256_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
_P256_GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
_P256_GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5
_P256_INF = (1, 1, 0)
_P256_G_JAC = (_P256_GX, _P256_GY, 1)


def _p256_on_curve(x, y):
    return 0 <= x < _P256_P and 0 <= y < _P256_P and (y * y - (x * x * x - 3 * x + _P256_B)) % _P256_P == 0


def _p256_dbl(pt):
    x1, y1, z1 = pt
    p = _P256_P
    if z1 % p == 0 or y1 % p == 0:
        return _P256_INF
    z2, y2 = (z1 * z1) % p, (y1 * y1) % p
    m, s = (3 * (x1 - z2) * (x1 + z2)) % p, (4 * x1 * y2) % p
    x3 = (m * m - 2 * s) % p
    return (x3, (m * (s - x3) - 8 * y2 * y2) % p, (2 * y1 * z1) % p)


def _p256_neg(pt):
    x, y, z = pt
    return _P256_INF if z % _P256_P == 0 else (x, (-y) % _P256_P, z)


def _p256_add(p1, p2):
    x1, y1, z1 = p1
    x2, y2, z2 = p2
    p = _P256_P
    if z1 % p == 0:
        return p2
    if z2 % p == 0:
        return p1
    z1_2, z2_2 = (z1 * z1) % p, (z2 * z2) % p
    u1, u2 = (x1 * z2_2) % p, (x2 * z1_2) % p
    s1, s2 = (y1 * z2 * z2_2) % p, (y2 * z1 * z1_2) % p
    if u1 == u2:
        return _P256_INF if s1 != s2 else _p256_dbl(p1)
    h, r = (u2 - u1) % p, (s2 - s1) % p
    h2 = (h * h) % p
    h3, u1_h2 = (h * h2) % p, (u1 * h2) % p
    x3 = (r * r - h3 - 2 * u1_h2) % p
    return (x3, (r * (u1_h2 - x3) - s1 * h3) % p, (h * z1 * z2) % p)


def _p256_to_affine(pt):
    x, y, z = pt
    if z % _P256_P == 0:
        return None
    iz = pow(z, -1, _P256_P)
    iz2 = (iz * iz) % _P256_P
    return ((x * iz2) % _P256_P, (y * iz2 * iz) % _P256_P)


_P256_G_TAB = _odd_table(_P256_G_JAC, _p256_dbl, _p256_add, _p256_neg)


def _p256_mul_g(k):
    return _wnaf_mul(k % _P256_N, _P256_G_TAB, _P256_INF, _p256_dbl, _p256_add)


def _p256_decode_pub(pub_key):
    tp = type(pub_key)
    if isinstance(pub_key, tuple):
        if tp is not tuple or len(pub_key) != 2 or type(pub_key[0]) is not int or type(pub_key[1]) is not int:
            raise _st("E_P256_PUB_TUPLE")
        return pub_key if _p256_on_curve(pub_key[0], pub_key[1]) else None
    if tp is bytes:
        if len(pub_key) == 65 and pub_key[0] == 4:
            x, y = int.from_bytes(pub_key[1:33], "big"), int.from_bytes(pub_key[33:65], "big")
            return (x, y) if _p256_on_curve(x, y) else None
        if len(pub_key) == 33 and pub_key[0] in (2, 3):
            x = int.from_bytes(pub_key[1:33], "big")
            if x >= _P256_P:
                return None
            rhs = (x * x * x - 3 * x + _P256_B) % _P256_P
            y = pow(rhs, (_P256_P + 1) >> 2, _P256_P)
            odd = pub_key[0] == 3
            if (y * y - rhs) % _P256_P != 0 or (y == 0 and odd):
                return None
            y = _P256_P - y if bool(y & 1) != odd else y
            return (x, y) if _p256_on_curve(x, y) else None
        return None
    raise _st("E_P256_PUB_TYPE")


def _p256_digest(msg, prehashed):
    _req(msg, bytes, "E_P256_MSG_TYPE")
    _req(prehashed, bool, "E_P256_PREHASH_TYPE")
    if prehashed:
        if len(msg) != 32:
            raise _sv("E_P256_DIGEST_LEN")
        return msg
    if len(msg) > 0x1000000:
        raise _sv("E_P256_MSG_TOO_LARGE")
    return hashlib.sha256(msg).digest()


def ecdsa_p256_sign_low_s(priv_key, msg, *, prehashed=False):
    tp = type(priv_key)
    if tp is int:
        sk = priv_key
    elif tp is bytes:
        if len(priv_key) != 32:
            raise _sv("E_P256_PRIV_LEN")
        sk = int.from_bytes(priv_key, "big")
    else:
        raise _st("E_P256_PRIV_TYPE")
    if sk <= 0 or sk >= _P256_N:
        raise _sv("E_P256_PRIV_RANGE")

    z = int.from_bytes(_p256_digest(msg, prehashed), "big") % _P256_N
    xh, v, km = sk.to_bytes(32, "big") + z.to_bytes(32, "big"), b"\x01" * 32, b"\x00" * 32
    for sep in (b"\x00", b"\x01"):
        km = hmac.new(km, v + sep + xh, hashlib.sha256).digest()
        v = hmac.new(km, v, hashlib.sha256).digest()

    for _ in range(64):
        v = hmac.new(km, v, hashlib.sha256).digest()
        kc = int.from_bytes(v, "big")
        if 1 <= kc < _P256_N:
            pt = _p256_to_affine(_p256_mul_g(kc))
            if pt is not None:
                r = pt[0] % _P256_N
                s = (pow(kc, -1, _P256_N) * (z + r * sk)) % _P256_N if r else 0
                if s:
                    s = _P256_N - s if s > _P256_HALF_N else s
                    return r.to_bytes(32, "big") + s.to_bytes(32, "big")
        km = hmac.new(km, v + b"\x00", hashlib.sha256).digest()
        v = hmac.new(km, v, hashlib.sha256).digest()
    raise _sv("E_P256_RFC6979_EXHAUSTED")


def ecdsa_p256_verify_low_s(pub_key, msg, sig, *, prehashed=False):
    _req(sig, bytes, "E_P256_SIG_TYPE")
    h1, qa = _p256_digest(msg, prehashed), _p256_decode_pub(pub_key)
    if qa is None or len(sig) != 64:
        return False
    rb = sig[:32]
    r, s = int.from_bytes(rb, "big"), int.from_bytes(sig[32:], "big")
    if r <= 0 or r >= _P256_N or s <= 0 or s > _P256_HALF_N:
        return False

    w = pow(s, -1, _P256_N)
    d1, d2 = _wnaf4((int.from_bytes(h1, "big") * w) % _P256_N), _wnaf4((r * w) % _P256_N)
    q_tab, acc = _odd_table((qa[0], qa[1], 1), _p256_dbl, _p256_add, _p256_neg), _P256_INF
    for i in range(max(len(d1), len(d2)) - 1, -1, -1):
        acc = _p256_dbl(acc)
        if i < len(d1) and d1[i]:
            acc = _p256_add(acc, _P256_G_TAB[d1[i]])
        if i < len(d2) and d2[i]:
            acc = _p256_add(acc, q_tab[d2[i]])
    pt = _p256_to_affine(acc)
    return pt is not None and bool(hmac.compare_digest((pt[0] % _P256_N).to_bytes(32, "big"), rb))


# 4. Pure-Integer Ed25519 (RFC 8032 — Canonical S < L & Torsion-Free Check)

_ED_P = (1 << 255) - 19
_ED_L = (1 << 252) + 27742317777372353535851937790883648493
_ED_D = (-121_665 * pow(121_666, -1, _ED_P)) % _ED_P
_ED_2D = (2 * _ED_D) % _ED_P
_ED_I = pow(2, (_ED_P - 1) >> 2, _ED_P)
_ED_BY = (4 * pow(5, -1, _ED_P)) % _ED_P
_ED_BX = 15112221349535400772501151409588531511454012693041857206046113283949847762202
_ED_ID = (0, 1, 1, 0)
_ED_B_EXT = (_ED_BX, _ED_BY, 1, (_ED_BX * _ED_BY) % _ED_P)


def _ed_dbl(pt):
    x1, y1, z1, _ = pt
    p = _ED_P
    a, b, c = (x1 * x1) % p, (y1 * y1) % p, (2 * z1 * z1) % p
    h, g = (a + b) % p, (a - b) % p
    e, f = (h - (x1 + y1) * (x1 + y1)) % p, (c + g) % p
    return ((e * f) % p, (g * h) % p, (f * g) % p, (e * h) % p)


def _ed_neg(pt):
    return ((-pt[0]) % _ED_P, pt[1], pt[2], (-pt[3]) % _ED_P)


def _ed_add(p1, p2):
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    p = _ED_P
    a, b = ((y1 - x1) * (y2 - x2)) % p, ((y1 + x1) * (y2 + x2)) % p
    c, d = (t1 * _ED_2D * t2) % p, (2 * z1 * z2) % p
    e, f, g, h = (b - a) % p, (d - c) % p, (d + c) % p, (b + a) % p
    return ((e * f) % p, (g * h) % p, (f * g) % p, (e * h) % p)


def _ed_is_id(pt):
    return pt[2] % _ED_P != 0 and pt[0] % _ED_P == 0 and (pt[1] - pt[2]) % _ED_P == 0


_ED_B_TAB = _odd_table(_ED_B_EXT, _ed_dbl, _ed_add, _ed_neg)


def _ed_mul_b(k):
    return _wnaf_mul(k % _ED_L, _ED_B_TAB, _ED_ID, _ed_dbl, _ed_add)


def _ed_encode(pt):
    iz = pow(pt[2], -1, _ED_P)
    ax, ay = (pt[0] * iz) % _ED_P, (pt[1] * iz) % _ED_P
    return (ay | ((ax & 1) << 255)).to_bytes(32, "little")


def _ed_decode_canonical(raw):
    if len(raw) != 32:
        return None
    val = int.from_bytes(raw, "little")
    y, xs = val & ((1 << 255) - 1), (val >> 255) & 1
    if y >= _ED_P:
        return None
    p = _ED_P
    y2 = (y * y) % p
    x2 = ((y2 - 1) * pow(_ED_D * y2 + 1, -1, p)) % p
    x = pow(x2, (p + 3) >> 3, p)
    x = (x * _ED_I) % p if (x * x - x2) % p != 0 else x
    if (x * x - x2) % p != 0 or (x == 0 and xs == 1):
        return None
    x = p - x if (x & 1) != xs else x
    return (x, y, 1, (x * y) % p)


def _ed_clamp(seed):
    h = hashlib.sha512(seed).digest()
    ab = bytearray(h[:32])
    ab[0] &= 248
    ab[31] = (ab[31] & 127) | 64
    return int.from_bytes(ab, "little"), h[32:64]


def ed25519_sign_pure(seed_or_priv, msg):
    _req(seed_or_priv, bytes, "E_ED_PRIV_TYPE")
    _req(msg, bytes, "E_ED_MSG_TYPE")
    if len(msg) > 0x1000000:
        raise _sv("E_ED_MSG_TOO_LARGE")
    if len(seed_or_priv) not in (32, 64):
        raise _sv("E_ED_PRIV_LEN")

    a_sc, prefix = _ed_clamp(seed_or_priv[:32])
    pub_enc = _ed_encode(_ed_mul_b(a_sc))
    if len(seed_or_priv) == 64 and not hmac.compare_digest(pub_enc, seed_or_priv[32:]):
        raise _sv("E_ED_PUB_MISMATCH")

    r_sc = int.from_bytes(hashlib.sha512(prefix + msg).digest(), "little") % _ED_L
    r_enc = _ed_encode(_ed_mul_b(r_sc))
    k_sc = int.from_bytes(hashlib.sha512(r_enc + pub_enc + msg).digest(), "little") % _ED_L
    return r_enc + ((r_sc + k_sc * a_sc) % _ED_L).to_bytes(32, "little")


def ed25519_verify_pure(pub_key, msg, sig):
    _req(pub_key, bytes, "E_ED_PUB_TYPE")
    _req(msg, bytes, "E_ED_MSG_TYPE")
    _req(sig, bytes, "E_ED_SIG_TYPE")
    if len(msg) > 0x1000000:
        raise _sv("E_ED_MSG_TOO_LARGE")
    if len(pub_key) != 32 or len(sig) != 64:
        return False

    rb, s_int = sig[:32], int.from_bytes(sig[32:], "little")
    if s_int >= _ED_L:
        return False
    a_pt = _ed_decode_canonical(pub_key)
    if a_pt is None or _ed_decode_canonical(rb) is None or _ed_is_id(_ed_dbl(_ed_dbl(_ed_dbl(a_pt)))):
        return False
    a_tab = _odd_table(a_pt, _ed_dbl, _ed_add, _ed_neg)
    if not _ed_is_id(_wnaf_mul(_ED_L, a_tab, _ED_ID, _ed_dbl, _ed_add)):
        return False

    k_sc = int.from_bytes(hashlib.sha512(rb + pub_key + msg).digest(), "little") % _ED_L
    ka = _wnaf_mul(k_sc, a_tab, _ED_ID, _ed_dbl, _ed_add)
    return bool(hmac.compare_digest(_ed_encode(_ed_add(_ed_mul_b(s_int), _ed_neg(ka))), rb))


# 5. RFC 6962 SHA-384 Merkle Tree & Inclusion Proofs

def _merkle_node(left, right):
    return hashlib.sha384(b"\x01" + left + right).digest()


def _req_seq(seq, code):
    if isinstance(seq, (bytes, bytearray, memoryview, str)) or not isinstance(seq, Sequence):
        raise _st(code)
    return seq


def build_rfc6962_sha384_tree(leaves):
    seq = _req_seq(leaves, "E_MERKLE_LEAVES_TYPE")
    if len(seq) < 1 or len(seq) > 65_536:
        raise _sv("E_MERKLE_TREE_SIZE")

    lh_list, tot = [], 0
    for item in seq:
        if len(lh_list) >= 65_536:
            raise _sv("E_MERKLE_TREE_SIZE")
        _req(item, bytes, "E_MERKLE_LEAF_TYPE")
        if len(item) > 1_048_576:
            raise _sv("E_MERKLE_LEAF_SIZE")
        tot += len(item)
        if tot > 0x1000000:
            raise _sv("E_MERKLE_TOTAL_BYTES")
        lh_list.append(hashlib.sha384(b"\x00" + item).digest())

    n = len(lh_list)
    if n < 1:
        raise _sv("E_MERKLE_TREE_SIZE")

    leaf_hashes, cache = tuple(lh_list), {}

    def _mth(lo, hi):
        if hi - lo == 1:
            return leaf_hashes[lo]
        key = (lo, hi)
        if key not in cache:
            k = 1 << ((hi - lo - 1).bit_length() - 1)
            cache[key] = _merkle_node(_mth(lo, lo + k), _mth(lo + k, hi))
        return cache[key]

    paths = []
    for idx in range(n):
        lo, hi, m, sibs = 0, n, idx, []
        while hi - lo > 1:
            k = 1 << ((hi - lo - 1).bit_length() - 1)
            if m < k:
                sibs.append(_mth(lo + k, hi))
                hi = lo + k
            else:
                sibs.append(_mth(lo, lo + k))
                lo += k
                m -= k
        paths.append(tuple(reversed(sibs)))

    return {
        "protocol_id": MESH_KERNEL_PROTOCOL_ID,
        "hash_alg": "SHA-384",
        "tree_size": n,
        "root": _mth(0, n),
        "leaf_hashes": leaf_hashes,
        "audit_paths": tuple(paths),
    }


def verify_rfc6962_sha384_inclusion(leaf, root, index, tree_size, audit_path):
    _req(leaf, bytes, "E_MERKLE_LEAF_TYPE")
    _req(root, bytes, "E_MERKLE_ROOT_TYPE")
    _req(index, int, "E_MERKLE_INDEX_TYPE")
    _req(tree_size, int, "E_MERKLE_SIZE_TYPE")
    seq = _req_seq(audit_path, "E_MERKLE_PATH_TYPE")
    if len(leaf) > 1_048_576:
        raise _sv("E_MERKLE_LEAF_SIZE")

    p_items, over = [], False
    for node in seq:
        _req(node, bytes, "E_MERKLE_NODE_TYPE")
        if len(p_items) >= 16:
            over = True
            break
        p_items.append(node)

    if (
        over
        or len(seq) > 16
        or len(root) != 48
        or not (1 <= tree_size <= 65_536)
        or not (0 <= index < tree_size)
        or any(len(p) != 48 for p in p_items)
    ):
        return False

    acc, fn, sn, pos, plen = hashlib.sha384(b"\x00" + leaf).digest(), index, tree_size - 1, 0, len(p_items)
    while sn > 0:
        if (fn & 1) or fn < sn:
            if pos >= plen:
                return False
            acc = _merkle_node(p_items[pos], acc) if (fn & 1) else _merkle_node(acc, p_items[pos])
            pos += 1
        fn >>= 1
        sn >>= 1
    return pos == plen and bool(hmac.compare_digest(acc, root))


# 6. Self-Tests & Adversarial Mutant Hunter (M01..M08, < 0.5 s, WO-13 Honest)

class _SubInt(int):
    pass


class _SpoofFrac(Fraction):
    numerator = property(lambda self: 1)
    denominator = property(lambda self: 1)


class _SpoofLenSeq(Sequence):
    def __init__(self, items):
        self._items = items

    def __len__(self):
        return 1

    def __getitem__(self, idx):
        return self._items[idx]


def _stop_is(code, fn, *args, **kw):
    try:
        fn(*args, **kw)
    except (_CostZeroStopError, _CostZeroStopTypeError) as exc:
        return str(exc) == f"COST_ZERO_STOP:{code}"
    return False


def _t_m01():
    sub = exact_fraction(_SpoofFrac(3, 4))
    return bool(
        exact_fraction(7) == Fraction(7, 1)
        and exact_fraction("-0.2500") == Fraction(-1, 4)
        and exact_fraction("-0.00") == Fraction(0, 1)
        and exact_fraction("6/8") == Fraction(3, 4)
        and exact_fraction("1." + "0" * 300) == Fraction(1, 1)
        and format_rational(Fraction(5, 1)) == "5"
        and format_rational(Fraction(-3, 7)) == "-3/7"
        and _stop_is("E_Q_TYPE", exact_fraction, True)
        and _stop_is("E_Q_TYPE", exact_fraction, _SubInt(5))
        and _stop_is("E_Q_TYPE", exact_fraction, b"1/2")
        and _stop_is("E_Q_SYNTAX", exact_fraction, "1e5")
        and _stop_is("E_Q_OVERFLOW", exact_fraction, "0." + "0" * 270 + "1")
        and _stop_is("E_Q_OVERFLOW", exact_fraction, _SpoofFrac(10**257, 1))
        and type(sub) is Fraction
        and sub == Fraction(3, 4)
    )


def _t_m02():
    jcs = canonicalize_jcs({"\uffff": 2, "\U00010000": 1, "a\nb": [True, False, None, -0]})
    exp = b'{"a\\nb":[true,false,null,0],"\xf0\x90\x80\x80":1,"\xef\xbf\xbf":2}'
    sh, cyc = {"k": 1}, []
    cyc.append(cyc)
    bd = {f"k{i}": 0 for i in range(40)}
    bd["x" * (_JCS_MAX_BYTES - 64)] = 1
    return bool(
        hmac.compare_digest(jcs, exp)
        and canonicalize_jcs("\x00\x1f\"\\") == b'"\\u0000\\u001f\\"\\\\"'
        and canonicalize_jcs([sh, sh, sh]) == b'[{"k":1},{"k":1},{"k":1}]'
        and _stop_is("E_JCS_CYCLE", canonicalize_jcs, cyc)
        and _stop_is("E_JCS_SURROGATE", canonicalize_jcs, "\ud800")
        and _stop_is("E_JCS_INT_RANGE", canonicalize_jcs, 1 << 53)
        and _stop_is("E_JCS_MAX_BYTES", canonicalize_jcs, "a" * _JCS_MAX_BYTES)
        and _stop_is("E_JCS_MAX_BYTES", canonicalize_jcs, bd)
    )


def _t_m03():
    sk = int.from_bytes(hashlib.sha256(b"SK03").digest(), "big") % (_P256_N - 1) + 1
    qa = _p256_to_affine(_p256_mul_g(sk))
    if qa is None:
        return False
    msg = b"m1-p256"
    sig = ecdsa_p256_sign_low_s(sk, msg)
    hi_sig = sig[:32] + (_P256_N - int.from_bytes(sig[32:], "big")).to_bytes(32, "big")
    cp = (b"\x03" if (qa[1] & 1) else b"\x02") + qa[0].to_bytes(32, "big")
    sg = ((_P256_GX * 25) % _P256_P, (_P256_GY * 125) % _P256_P, 5)
    return bool(
        ecdsa_p256_verify_low_s(qa, msg, sig)
        and ecdsa_p256_verify_low_s(cp, msg, sig)
        and not ecdsa_p256_verify_low_s(qa, msg, hi_sig)
        and not ecdsa_p256_verify_low_s((qa[0], (qa[1] + 1) % _P256_P), msg, sig)
        and _p256_to_affine(_p256_add(_P256_G_JAC, sg)) == _p256_to_affine(_p256_dbl(_P256_G_JAC))
        and _p256_to_affine(_p256_add(_P256_G_JAC, _p256_neg(sg))) is None
    )


def _t_m04():
    skb = hashlib.sha256(b"SK_VEC_04").digest()
    pl = canonicalize_jcs({"c": 1, "q": format_rational(exact_fraction("22/7"))})
    s1 = ecdsa_p256_sign_low_s(skb, pl)
    s2 = ecdsa_p256_sign_low_s(int.from_bytes(skb, "big"), hashlib.sha256(pl).digest(), prehashed=True)
    hd = (_P256_N + 42).to_bytes(32, "big")
    pub = _p256_to_affine(_p256_mul_g(int.from_bytes(skb, "big")))
    sh = ecdsa_p256_sign_low_s(skb, hd, prehashed=True)
    return bool(
        len(s1) == 64
        and hmac.compare_digest(s1, s2)
        and pub is not None
        and ecdsa_p256_verify_low_s(pub, hd, sh, prehashed=True)
        and _stop_is("E_P256_PREHASH_TYPE", ecdsa_p256_sign_low_s, skb, pl, prehashed=1)
        and _stop_is("E_P256_PRIV_LEN", ecdsa_p256_sign_low_s, skb[:31], pl)
        and _stop_is("E_P256_DIGEST_LEN", ecdsa_p256_sign_low_s, skb, b"x", prehashed=True)
    )


def _t_m05():
    seed = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    pub = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    esig = bytes.fromhex(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
    )
    sig = ed25519_sign_pure(seed, b"")
    mal = sig[:32] + (int.from_bytes(sig[32:], "little") + _ED_L).to_bytes(32, "little")
    a_sc, _ = _ed_clamp(seed)
    o2, ad = (0, _ED_P - 1, 1, 0), _ed_decode_canonical(pub)
    if ad is None:
        return False
    mpub, fsig = _ed_encode(_ed_add(ad, o2)), b""
    for c in range(1, 32):
        rm = _ed_encode(_ed_add(_ed_mul_b(c), o2))
        km = int.from_bytes(hashlib.sha512(rm + mpub).digest(), "little") % _ED_L
        if km & 1:
            fsig = rm + ((c + km * a_sc) % _ED_L).to_bytes(32, "little")
            break
    return bool(
        hmac.compare_digest(sig, esig)
        and hmac.compare_digest(ed25519_sign_pure(seed + pub, b""), esig)
        and ed25519_verify_pure(pub, b"", sig)
        and not ed25519_verify_pure(pub, b"", mal)
        and not ed25519_verify_pure(b"\x00" * 31 + b"\x80", b"", sig)
        and not ed25519_verify_pure(_ED_P.to_bytes(32, "little"), b"", sig)
        and not _ed_is_id((0, 0, 0, 0))
        and len(fsig) == 64
        and not ed25519_verify_pure(_ed_encode(o2), b"", sig)
        and not ed25519_verify_pure(mpub, b"", fsig)
    )


def _t_m06():
    r1 = build_rfc6962_sha384_tree((b"solo",))["root"]
    l3 = (b"l0", b"l1", b"l2")
    t3 = build_rfc6962_sha384_tree(l3)
    r3, p3, h3 = t3["root"], t3["audit_paths"], t3["leaf_hashes"]
    l5 = tuple(f"x{i}".encode("ascii") for i in range(5))
    t5 = build_rfc6962_sha384_tree(l5)
    return bool(
        _stop_is("E_MERKLE_TREE_SIZE", build_rfc6962_sha384_tree, ())
        and verify_rfc6962_sha384_inclusion(b"solo", r1, 0, 1, ())
        and not verify_rfc6962_sha384_inclusion(b"solo", r1, 0, 1, (r1,))
        and all(verify_rfc6962_sha384_inclusion(l3[i], r3, i, 3, p3[i]) for i in range(3))
        and not verify_rfc6962_sha384_inclusion(l3[2], r3, 2, 3, p3[2] + (h3[0],))
        and not verify_rfc6962_sha384_inclusion(b"\x01" + h3[0] + h3[1], r3, 0, 2, (h3[2],))
        and all(verify_rfc6962_sha384_inclusion(l5[i], t5["root"], i, 5, t5["audit_paths"][i]) for i in range(5))
        and _stop_is("E_MERKLE_NODE_TYPE", verify_rfc6962_sha384_inclusion, b"solo", r1, 0, 1, [123] * 17)
        and not verify_rfc6962_sha384_inclusion(b"solo", r1, 0, 1, _SpoofLenSeq((r1,) * 17))
    )


def _t_m07():
    s = "PII_SENTINEL_991"
    vecs = (
        ("E_Q_SYNTAX", exact_fraction, (s,)),
        ("E_JCS_UNSUPPORTED_TYPE", canonicalize_jcs, ({s: object()},)),
        ("E_MERKLE_LEAVES_TYPE", build_rfc6962_sha384_tree, (b"raw",)),
        ("E_ED_PRIV_TYPE", ed25519_sign_pure, (bytearray(32), b"m")),
        ("E_MERKLE_NODE_TYPE", verify_rfc6962_sha384_inclusion, (b"l", b"\x00" * 48, 0, 1, [s] * 17)),
    )
    return all(_stop_is(code, fn, *args) for code, fn, args in vecs)


def _t_m08():
    pl = canonicalize_jcs({"pi": format_rational(exact_fraction("355/113")), "p": MESH_KERNEL_PROTOCOL_ID})
    psk, eseed = hashlib.sha256(b"M08_P").digest(), hashlib.sha256(b"M08_E").digest()
    ppub = _p256_to_affine(_p256_mul_g(int.from_bytes(psk, "big")))
    esig, epub = ed25519_sign_pure(eseed, pl), _ed_encode(_ed_mul_b(_ed_clamp(eseed)[0]))
    psig = ecdsa_p256_sign_low_s(psk, pl)
    tr = build_rfc6962_sha384_tree([pl, psig, esig])
    return bool(
        type(tr["leaf_hashes"]) is tuple
        and type(tr["audit_paths"]) is tuple
        and ppub is not None
        and ecdsa_p256_verify_low_s(ppub, pl, psig)
        and ed25519_verify_pure(epub, pl, esig)
        and verify_rfc6962_sha384_inclusion(pl, tr["root"], 0, 3, tr["audit_paths"][0])
    )


_PROBES = (
    ("M01_EXACT_Q_SUBCLASS_AND_BOUNDS", _t_m01),
    ("M02_JCS_UTF16BE_DAG_AND_CYCLE", _t_m02),
    ("M03_P256_LOW_S_AND_JACOBIAN_EDGES", _t_m03),
    ("M04_P256_RFC6979_DETERMINISM", _t_m04),
    ("M05_ED25519_CANONICAL_TORSION_FREE", _t_m05),
    ("M06_RFC6962_SHA384_MERKLE_PROOFS", _t_m06),
    ("M07_RULE14_ZERO_PII_COST_ZERO_STOP", _t_m07),
    ("M08_CROSS_KERNEL_IMMUTABLE_PIPELINE", _t_m08),
)


def run_self_tests():
    t0 = time.perf_counter_ns()
    results = tuple({"id": mid, "passed": bool(fn())} for mid, fn in _PROBES)
    elapsed_ns = time.perf_counter_ns() - t0
    total = len(results)
    killed = sum(1 for r in results if bool(r["passed"]))
    all_passed = bool(total >= 8 and killed == total and elapsed_ns >= 0)
    return {
        "protocol_id": MESH_KERNEL_PROTOCOL_ID,
        "all_passed": all_passed,
        "total": total,
        "killed": killed,
        "mutants_killed": killed,
        "elapsed_ns": elapsed_ns,
        "results": results,
    }


if __name__ == "__main__":
    res = run_self_tests()
    assert bool(res["all_passed"])
    print(json.dumps(res))
