# SPDX-FileCopyrightText: 2026 David Porto Baraldés (Homo Universalis / Viveka)
# SPDX-License-Identifier: Apache-2.0
"""
HU-UNIVERSAL-PQC-ARMOR v1.0 (`logic/crypto/pqc_classical_curves.py`):
Pure-Stdlib Classical Elliptic-Curve Wing (`ES256` P-256 low-S & `Ed25519`, `0` PyPI deps, `0` floats, `< 3,500` AST).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import sys
from typing import Any

ALLOWED_CLASSICAL_ALGS = ("ES256", "Ed25519")

P256_P = (1 << 256) - (1 << 224) + (1 << 192) + (1 << 96) - 1
P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
P256_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
P256_GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
P256_GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5

ED_P = (1 << 255) - 19
ED_L = (1 << 252) + 27742317777372353535851937790883648493
ED_D = (-121_665 * pow(121_666, ED_P - 2, ED_P)) % ED_P
ED_BY = (4 * pow(5, ED_P - 2, ED_P)) % ED_P
_ED_SQRT_M1 = pow(2, (ED_P - 1) // 4, ED_P)

_LOWER_HEX_RE = re.compile(r"^[0-9a-f]+\Z", re.ASCII)
_B64U_RE = re.compile(r"^[A-Za-z0-9_-]+\Z", re.ASCII)


def valid_kid(k: Any) -> bool:
    return type(k) is str and bool(k.strip()) and len(k) <= 256 and k.isascii()


def decode_lower_hex(s: Any, n: int) -> bytes | None:
    return bytes.fromhex(s) if type(s) is str and len(s) == n * 2 and _LOWER_HEX_RE.fullmatch(s) else None


def b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64u_decode_strict(s: Any) -> bytes | None:
    if type(s) is not str or not s or len(s) % 4 == 1 or not _B64U_RE.fullmatch(s):
        return None
    raw = base64.urlsafe_b64decode(s + "=" * ((4 - len(s) % 4) % 4))
    return raw if hmac.compare_digest(b64u_encode(raw), s) else None


def _p256_add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % P256_P == 0:
            return None
        lam = ((3 * x1 * x1 - 3) * pow(2 * y1, P256_P - 2, P256_P)) % P256_P
    else:
        lam = ((y2 - y1) * pow(x2 - x1, P256_P - 2, P256_P)) % P256_P
    x3 = (lam * lam - x1 - x2) % P256_P
    return x3, (lam * (x1 - x3) - y1) % P256_P


def _p256_mul(k: int, pt):
    res, add = None, pt
    while k > 0:
        if k & 1:
            res = _p256_add(res, add)
        add = _p256_add(add, add)
        k >>= 1
    return res


def _ed_add(p1, p2):
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a, b = ((y1 - x1) * (y2 - x2)) % ED_P, ((y1 + x1) * (y2 + x2)) % ED_P
    c, d = (2 * ED_D * t1 * t2) % ED_P, (2 * z1 * z2) % ED_P
    e, f, g, h = (b - a) % ED_P, (d - c) % ED_P, (d + c) % ED_P, (b + a) % ED_P
    return (e * f) % ED_P, (g * h) % ED_P, (f * g) % ED_P, (e * h) % ED_P


def _ed_mul(k: int, pt):
    res, add = (0, 1, 1, 0), pt
    while k > 0:
        if k & 1:
            res = _ed_add(res, add)
        add = _ed_add(add, add)
        k >>= 1
    return res


def _ed_encode(pt) -> bytes:
    x, y, z, _ = pt
    zi = pow(z, ED_P - 2, ED_P)
    xp, yp = (x * zi) % ED_P, (y * zi) % ED_P
    b = bytearray(yp.to_bytes(32, "little"))
    b[31] |= (xp & 1) << 7
    return bytes(b)


def _ed_decode(b: bytes):
    if len(b) != 32:
        return None
    y = int.from_bytes(b, "little") & ((1 << 255) - 1)
    sign = b[31] >> 7
    if y >= ED_P:
        return None
    u, v = (y * y - 1) % ED_P, (ED_D * y * y + 1) % ED_P
    x = (u * v * v * v * pow(u * pow(v, 7, ED_P), (ED_P - 5) // 8, ED_P)) % ED_P
    if (v * x * x - u) % ED_P != 0:
        if (v * x * x + u) % ED_P != 0:
            return None
        x = (x * _ED_SQRT_M1) % ED_P
    if x == 0 and sign == 1:
        return None
    if (x & 1) != sign:
        x = ED_P - x
    return x, y, 1, (x * y) % ED_P


def _ed_base():
    u, v = (ED_BY * ED_BY - 1) % ED_P, (ED_D * ED_BY * ED_BY + 1) % ED_P
    bx = (u * v * v * v * pow(u * pow(v, 7, ED_P), (ED_P - 5) // 8, ED_P)) % ED_P
    if (v * bx * bx - u) % ED_P != 0:
        bx = (bx * _ED_SQRT_M1) % ED_P
    if bx & 1:
        bx = ED_P - bx
    return bx, ED_BY, 1, (bx * ED_BY) % ED_P


_ED_B = _ed_base()


def derive_classical_keypair(master_seed: bytes, key_id: str, alg: str = "ES256") -> dict[str, Any]:
    if not isinstance(master_seed, (bytes, bytearray)) or len(master_seed) < 16 or not valid_kid(key_id):
        raise ValueError("Invalid master_seed or key_id")
    if alg not in ALLOWED_CLASSICAL_ALGS:
        raise ValueError("Unsupported classical alg")
    kb = key_id.encode("utf-8")
    raw = hashlib.shake_256(
        b"HU-PQC-CLASSIC-KEYGEN-v1\x00" + alg.encode() + len(master_seed).to_bytes(4, "big") + bytes(master_seed) + len(kb).to_bytes(4, "big") + kb
    ).digest(64)
    if alg == "ES256":
        d = (int.from_bytes(raw, "big") % (P256_N - 1)) + 1
        pt = _p256_mul(d, (P256_GX, P256_GY))
        assert pt is not None
        qx, qy = pt
        tp = hashlib.sha384(b"HU-ES256-PKHASH-v1\x00" + kb + qx.to_bytes(32, "big") + qy.to_bytes(32, "big")).hexdigest()
        return {
            "pk": {"key_id": key_id, "alg": "ES256", "qx_hex": f"{qx:064x}", "qy_hex": f"{qy:064x}", "thumbprint_sha384_hex": tp},
            "sk": {"key_id": key_id, "alg": "ES256", "d_hex": f"{d:064x}", "qx_hex": f"{qx:064x}", "qy_hex": f"{qy:064x}"},
        }
    seed32 = raw[:32]
    h = bytearray(hashlib.sha512(seed32).digest())
    h[0] &= 248
    h[31] = (h[31] & 127) | 64
    a = int.from_bytes(h[:32], "little")
    pub_bytes = _ed_encode(_ed_mul(a, _ED_B))
    pub_hex = pub_bytes.hex()
    tp = hashlib.sha384(b"HU-ED25519-PKHASH-v1\x00" + kb + pub_bytes).hexdigest()
    return {
        "pk": {"key_id": key_id, "alg": "Ed25519", "pub_hex": pub_hex, "thumbprint_sha384_hex": tp},
        "sk": {"key_id": key_id, "alg": "Ed25519", "seed_hex": seed32.hex(), "pub_hex": pub_hex},
    }


def _deterministic_hmac_p256_nonce(d: int, h_bytes: bytes) -> int:
    x = d.to_bytes(32, "big")
    h1 = (int.from_bytes(h_bytes, "big") % P256_N).to_bytes(32, "big")
    v, k = b"\x01" * 32, b"\x00" * 32
    k = hmac.new(k, v + b"\x00" + x + h1, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    k = hmac.new(k, v + b"\x01" + x + h1, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    while bool(1):
        v = hmac.new(k, v, hashlib.sha256).digest()
        cand = int.from_bytes(v, "big")
        if 1 <= cand < P256_N:
            return cand
        k = hmac.new(k, v + b"\x00", hashlib.sha256).digest()
        v = hmac.new(k, v, hashlib.sha256).digest()
    return 1


def classical_sign_digest(sk_bundle: dict[str, Any], message_digest_48: bytes) -> dict[str, Any]:
    if not isinstance(message_digest_48, (bytes, bytearray)) or len(message_digest_48) != 48 or not isinstance(sk_bundle, dict):
        raise ValueError("Invalid classical sign inputs")
    alg, key_id = sk_bundle.get("alg"), sk_bundle.get("key_id")
    if alg not in ALLOWED_CLASSICAL_ALGS or not valid_kid(key_id):
        raise ValueError("Invalid classical key")
    msg = b"HU-PQC-CLASSIC-MSG-v1\x00" + bytes(message_digest_48)
    if alg == "ES256":
        db = decode_lower_hex(sk_bundle.get("d_hex"), 32)
        if db is None:
            raise ValueError("Malformed ES256 key")
        d = int.from_bytes(db, "big")
        if not (1 <= d < P256_N):
            raise ValueError("Out-of-range ES256 scalar")
        hm = hashlib.sha256(msg).digest()
        z = int.from_bytes(hm, "big")
        k = _deterministic_hmac_p256_nonce(d, hm)
        pt = _p256_mul(k, (P256_GX, P256_GY))
        assert pt is not None
        r = pt[0] % P256_N
        s = (pow(k, P256_N - 2, P256_N) * (z + r * d)) % P256_N
        if s > (P256_N >> 1):
            s = P256_N - s
        return {"alg": "ES256", "key_id": key_id, "sig_b64u": b64u_encode(r.to_bytes(32, "big") + s.to_bytes(32, "big"))}
    seed32 = decode_lower_hex(sk_bundle.get("seed_hex"), 32)
    pub = decode_lower_hex(sk_bundle.get("pub_hex"), 32)
    if not (seed32 and pub):
        raise ValueError("Malformed Ed25519 key")
    h = bytearray(hashlib.sha512(seed32).digest())
    h[0] &= 248
    h[31] = (h[31] & 127) | 64
    a = int.from_bytes(h[:32], "little")
    r_sc = int.from_bytes(hashlib.sha512(bytes(h[32:]) + msg).digest(), "little") % ED_L
    r_enc = _ed_encode(_ed_mul(r_sc, _ED_B))
    k_sc = int.from_bytes(hashlib.sha512(r_enc + pub + msg).digest(), "little") % ED_L
    s_sc = (r_sc + k_sc * a) % ED_L
    return {"alg": "Ed25519", "key_id": key_id, "sig_b64u": b64u_encode(r_enc + s_sc.to_bytes(32, "little"))}


def classical_verify_digest(pk_bundle: dict[str, Any], message_digest_48: bytes, sig: dict[str, Any]) -> bool:
    if not isinstance(message_digest_48, (bytes, bytearray)) or len(message_digest_48) != 48:
        return bool(0)
    if not isinstance(pk_bundle, dict) or not isinstance(sig, dict):
        return bool(0)
    alg, key_id = pk_bundle.get("alg"), pk_bundle.get("key_id")
    if alg not in ALLOWED_CLASSICAL_ALGS or sig.get("alg") != alg or not valid_kid(key_id) or sig.get("key_id") != key_id:
        return bool(0)
    raw = b64u_decode_strict(sig.get("sig_b64u"))
    if raw is None or len(raw) != 64:
        return bool(0)
    msg = b"HU-PQC-CLASSIC-MSG-v1\x00" + bytes(message_digest_48)
    if alg == "ES256":
        qxb, qyb = decode_lower_hex(pk_bundle.get("qx_hex"), 32), decode_lower_hex(pk_bundle.get("qy_hex"), 32)
        if not (qxb and qyb):
            return bool(0)
        qx, qy = int.from_bytes(qxb, "big"), int.from_bytes(qyb, "big")
        if not (0 < qx < P256_P and 0 < qy < P256_P and (qy * qy - (qx * qx * qx - 3 * qx + P256_B)) % P256_P == 0):
            return bool(0)
        r, s = int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big")
        if not (1 <= r < P256_N and 1 <= s <= (P256_N >> 1)):
            return bool(0)
        w = pow(s, P256_N - 2, P256_N)
        z = int.from_bytes(hashlib.sha256(msg).digest(), "big")
        pt = _p256_add(_p256_mul((z * w) % P256_N, (P256_GX, P256_GY)), _p256_mul((r * w) % P256_N, (qx, qy)))
        return pt is not None and (pt[0] % P256_N) == r
    pub = decode_lower_hex(pk_bundle.get("pub_hex"), 32)
    if pub is None:
        return bool(0)
    a_pt, r_pt = _ed_decode(pub), _ed_decode(raw[:32])
    s_sc = int.from_bytes(raw[32:], "little")
    if a_pt is None or r_pt is None or s_sc >= ED_L or _ed_encode(r_pt) != raw[:32] or _ed_encode(a_pt) != pub:
        return bool(0)
    k_sc = int.from_bytes(hashlib.sha512(raw[:32] + pub + msg).digest(), "little") % ED_L
    return hmac.compare_digest(_ed_encode(_ed_mul(s_sc, _ED_B)), _ed_encode(_ed_add(r_pt, _ed_mul(k_sc, a_pt))))


def sign_jws_compact_pure(alg: str, sk_hex_32: str, payload_bytes: bytes, header_extra: dict[str, Any] | None = None) -> str:
    """Drop-in IETF RFC 7515 / RFC 8037 Compact JWS signer (`ES256` low-S or `EdDSA` Ed25519, zero prefixes)."""
    if alg not in ("ES256", "EdDSA") or not isinstance(payload_bytes, (bytes, bytearray)):
        raise ValueError("Unsupported JWS alg or payload")
    hdr_dict = {"alg": alg, **(header_extra or {})}
    hdr_json = "{" + ",".join(f"{json.dumps(k)}:{json.dumps(hdr_dict[k])}" for k in hdr_dict) + "}"
    signing_input = (b64u_encode(hdr_json.encode("utf-8")) + "." + b64u_encode(bytes(payload_bytes))).encode("ascii")
    kb = decode_lower_hex(sk_hex_32, 32)
    if kb is None:
        raise ValueError("sk_hex_32 must be 64 lowercase hex chars")
    if alg == "ES256":
        d = int.from_bytes(kb, "big")
        if not (1 <= d < P256_N):
            raise ValueError("Out-of-range ES256 scalar")
        hm = hashlib.sha256(signing_input).digest()
        z = int.from_bytes(hm, "big")
        k = _deterministic_hmac_p256_nonce(d, hm)
        pt = _p256_mul(k, (P256_GX, P256_GY))
        assert pt is not None
        r = pt[0] % P256_N
        s = (pow(k, P256_N - 2, P256_N) * (z + r * d)) % P256_N
        if s > (P256_N >> 1):
            s = P256_N - s
        sig_b = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    else:
        h = bytearray(hashlib.sha512(kb).digest())
        h[0] &= 248
        h[31] = (h[31] & 127) | 64
        a = int.from_bytes(h[:32], "little")
        pub = _ed_encode(_ed_mul(a, _ED_B))
        r_sc = int.from_bytes(hashlib.sha512(bytes(h[32:]) + signing_input).digest(), "little") % ED_L
        r_enc = _ed_encode(_ed_mul(r_sc, _ED_B))
        k_sc = int.from_bytes(hashlib.sha512(r_enc + pub + signing_input).digest(), "little") % ED_L
        s_sc = (r_sc + k_sc * a) % ED_L
        sig_b = r_enc + s_sc.to_bytes(32, "little")
    return signing_input.decode("ascii") + "." + b64u_encode(sig_b)


def verify_jws_compact_pure(jws_compact: str, alg: str, pk_jwk: dict[str, Any], *, strict_low_s: bool = bool(0)) -> bool:
    """Drop-in IETF RFC 7515 / RFC 8037 Compact JWS verifier (`ES256` or `EdDSA` Ed25519, zero prefixes)."""
    if (
        type(jws_compact) is not str
        or jws_compact.count(".") != 2
        or alg not in ("ES256", "EdDSA")
        or not isinstance(pk_jwk, dict)
    ):
        return bool(0)
    h_b64, p_b64, s_b64 = jws_compact.split(".")
    h_raw, p_raw, sig_raw = b64u_decode_strict(h_b64), b64u_decode_strict(p_b64), b64u_decode_strict(s_b64)
    if h_raw is None or p_raw is None or sig_raw is None or len(sig_raw) != 64:
        return bool(0)
    try:
        hdr = json.loads(h_raw.decode("utf-8"))
    except Exception:
        return bool(0)
    if not isinstance(hdr, dict) or hdr.get("alg") != alg or "crit" in hdr:
        return bool(0)
    signing_input = (h_b64 + "." + p_b64).encode("ascii")
    if alg == "ES256":
        if pk_jwk.get("kty") != "EC" or pk_jwk.get("crv") != "P-256":
            return bool(0)
        xb, yb = b64u_decode_strict(pk_jwk.get("x")), b64u_decode_strict(pk_jwk.get("y"))
        if xb is None or yb is None or len(xb) != 32 or len(yb) != 32:
            return bool(0)
        qx, qy = int.from_bytes(xb, "big"), int.from_bytes(yb, "big")
        if not (0 < qx < P256_P and 0 < qy < P256_P and (qy * qy - (qx * qx * qx - 3 * qx + P256_B)) % P256_P == 0):
            return bool(0)
        r, s = int.from_bytes(sig_raw[:32], "big"), int.from_bytes(sig_raw[32:], "big")
        s_hi = (P256_N >> 1) if strict_low_s else (P256_N - 1)
        if not (1 <= r < P256_N and 1 <= s <= s_hi):
            return bool(0)
        w = pow(s, P256_N - 2, P256_N)
        z = int.from_bytes(hashlib.sha256(signing_input).digest(), "big")
        pt = _p256_add(_p256_mul((z * w) % P256_N, (P256_GX, P256_GY)), _p256_mul((r * w) % P256_N, (qx, qy)))
        return pt is not None and (pt[0] % P256_N) == r
    if pk_jwk.get("kty") != "OKP" or pk_jwk.get("crv") != "Ed25519":
        return bool(0)
    pub = b64u_decode_strict(pk_jwk.get("x"))
    if pub is None or len(pub) != 32:
        return bool(0)
    a_pt, r_pt = _ed_decode(pub), _ed_decode(sig_raw[:32])
    s_sc = int.from_bytes(sig_raw[32:], "little")
    if a_pt is None or r_pt is None or s_sc >= ED_L or _ed_encode(r_pt) != sig_raw[:32] or _ed_encode(a_pt) != pub:
        return bool(0)
    k_sc = int.from_bytes(hashlib.sha512(sig_raw[:32] + pub + signing_input).digest(), "little") % ED_L
    return hmac.compare_digest(_ed_encode(_ed_mul(s_sc, _ED_B)), _ed_encode(_ed_add(r_pt, _ed_mul(k_sc, a_pt))))


def jcs_bytes_for_cli(obj: dict[str, Any]) -> str:
    """Minimal deterministic key-sorted JSON serializer for CLI output (WO-08)."""
    pairs = [f"{json.dumps(k)}:{json.dumps(obj[k])}" for k in sorted(obj.keys())]
    return "{" + ",".join(pairs) + "}"


def run_classical_curves_self_test() -> dict[str, Any]:
    seed = hashlib.sha384(b"HU-PQC-CLASSICAL-CURVES-KAT-v1").digest()
    msg48 = hashlib.sha384(b"HU-PQC-CLASSICAL-MSG-KAT-v1").digest()
    ek = derive_classical_keypair(seed, "kat:es256", "ES256")
    dk = derive_classical_keypair(seed, "kat:ed25519", "Ed25519")
    es = classical_sign_digest(ek["sk"], msg48)
    ds = classical_sign_digest(dk["sk"], msg48)
    ok = classical_verify_digest(ek["pk"], msg48, es) and classical_verify_digest(dk["pk"], msg48, ds)
    return {"self_test_only": bool(1), "all_passed": ok}


if __name__ == "__main__":
    r = run_classical_curves_self_test()
    assert r["all_passed"]
    sys.stdout.write(jcs_bytes_for_cli(r) + "\n")
