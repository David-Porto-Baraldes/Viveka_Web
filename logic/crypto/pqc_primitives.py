# SPDX-FileCopyrightText: 2026 David Porto Baraldés & Moisès Porto Baraldés (Homo Universalis)
# SPDX-License-Identifier: Apache-2.0
"""
HU-UNIVERSAL-PQC-ARMOR v2.0 (`logic/crypto/pqc_primitives.py`):
Pure-Stdlib Exact NIST FIPS 204 & NIST FIPS 205 Post-Quantum Signatures (`0` PyPI deps, `0` floats, `< 7,500` AST):
  1. `ML-DSA-44` (NIST FIPS 204 exact parameter set `k=4, l=4, eta=2, gamma1=2^17, gamma2=(q-1)/88, d=13, omega=80`,
     `1,312`-byte raw public key, `2,420`-byte raw signature — byte-for-byte interoperable with OpenSSL 3.5+ / `cryptography`).
  2. `SLH-DSA-SHAKE-128f` (NIST FIPS 205 exact parameter set `n=16, h=66, d=22, h'=3, a=6, k=33, w=16, len=35, m=34`,
     $2^{66}$-leaf stateless hypertree, `32`-byte raw public key, `17,088`-byte raw signature — byte-for-byte interoperable
     with OpenSSL 3.5+).
"""

from __future__ import annotations

from fractions import Fraction
import hashlib
import hmac
import os
import sys
from typing import Any

import sys as _hu_sy; _hu_sy.path.append(__file__.rsplit("/", 1)[0] + "/../..")
from logic.crypto.pqc_classical_curves import (
    ALLOWED_CLASSICAL_ALGS,
    b64u_decode_strict,
    b64u_encode,
    classical_sign_digest,
    classical_verify_digest,
    decode_lower_hex,
    derive_classical_keypair,
    jcs_bytes_for_cli,
    valid_kid,
)

ALG_LATTICE, ALG_SLH = "ML-DSA-44", "SLH-DSA-SHAKE-128f"

# Exact NIST FIPS 204 Table 1: ML-DSA-44 (Security Category 2)
MLDSA_Q, MLDSA_N, MLDSA_ZETA, MLDSA_N_INV = 8380417, 256, 1753, 8347681
MLDSA_D, MLDSA_K, MLDSA_L, MLDSA_ETA, MLDSA_TAU, MLDSA_OMEGA = 13, 4, 4, 2, 39, 80
MLDSA_BETA = MLDSA_TAU * MLDSA_ETA  # 78
MLDSA_GAMMA1, MLDSA_GAMMA2, MLDSA_TWO_GAMMA2 = 1 << 17, 95232, 190464
MLDSA_M_ALPHA = (MLDSA_Q - 1) // MLDSA_TWO_GAMMA2  # 44
MLDSA_Z_BOUND, MLDSA_R0_BOUND = MLDSA_GAMMA1 - MLDSA_BETA, MLDSA_GAMMA2 - MLDSA_BETA
MLDSA_PK_BYTES = 32 + MLDSA_K * ((MLDSA_N * 10) >> 3)  # 1,312 bytes
MLDSA_SK_BYTES = 32 + 32 + 64 + (MLDSA_L + MLDSA_K) * ((MLDSA_N * 3) >> 3) + MLDSA_K * ((MLDSA_N * 13) >> 3)  # 2,560 bytes
MLDSA_PACKED_BYTES = 32 + MLDSA_L * ((MLDSA_N * 18) >> 3) + MLDSA_OMEGA + MLDSA_K  # 2,420 bytes

assert Fraction(MLDSA_Q - 1, MLDSA_TWO_GAMMA2) == Fraction(44, 1)
assert (MLDSA_N * MLDSA_N_INV) % MLDSA_Q == 1 and pow(MLDSA_ZETA, MLDSA_N, MLDSA_Q) == MLDSA_Q - 1

_ZETAS = tuple(pow(MLDSA_ZETA, int(f"{i:08b}"[::-1], 2), MLDSA_Q) for i in range(MLDSA_N))
_A_HAT_CACHE: dict[bytes, Any] = {}

# Exact NIST FIPS 205 Table 2: SLH-DSA-SHAKE-128f (Security Category 1, 2^66 hypertree leaves)
SLH_N = 16
SLH_H_FULL, SLH_D, SLH_H_SUB = 66, 22, 3
SLH_SUB_LEAVES = 1 << SLH_H_SUB  # 8
FORS_A, FORS_K, FORS_LEAVES = 6, 33, 64
WOTS_W, WOTS_LEN = 16, 35
SLH_M_BYTES = 34  # ceil(33*6/8) + ceil(63/8) + ceil(3/8) = 25 + 8 + 1
SLH_PK_BYTES = 2 * SLH_N  # 32 bytes (PK.seed || PK.root)
SLH_PACKED_BYTES = SLH_N + FORS_K * (1 + FORS_A) * SLH_N + SLH_D * (WOTS_LEN + SLH_H_SUB) * SLH_N  # 17,088 bytes
ADRS_WOTS_HASH, ADRS_WOTS_PK, ADRS_TREE, ADRS_FORS_TREE, ADRS_FORS_ROOTS, ADRS_WOTS_PRF, ADRS_FORS_PRF = range(7)
_SLH_SUBTREE_CACHE: dict[Any, Any] = {}


def ntt_256(poly: list[int]) -> list[int]:
    if not isinstance(poly, list) or len(poly) != MLDSA_N:
        raise ValueError("ntt_256 requires 256 coefficients")
    if any(type(c) is not int for c in poly):
        raise TypeError("NTT coefficients must be exact int")
    q = MLDSA_Q
    a = [c % q for c in poly]
    k, length = 0, 128
    while length >= 1:
        for start in range(0, MLDSA_N, 2 * length):
            k += 1
            zeta = _ZETAS[k]
            for j in range(start, start + length):
                t = (zeta * a[j + length]) % q
                a[j + length] = (a[j] - t) % q
                a[j] = (a[j] + t) % q
        length >>= 1
    return a


def inv_ntt_256(a_hat: list[int]) -> list[int]:
    if not isinstance(a_hat, list) or len(a_hat) != MLDSA_N:
        raise ValueError("inv_ntt_256 requires 256 coefficients")
    if any(type(c) is not int for c in a_hat):
        raise TypeError("INTT coefficients must be exact int")
    q = MLDSA_Q
    a = [c % q for c in a_hat]
    k, length = 256, 1
    while length < MLDSA_N:
        for start in range(0, MLDSA_N, 2 * length):
            k -= 1
            zeta = (-_ZETAS[k]) % q
            for j in range(start, start + length):
                t = a[j]
                a[j] = (t + a[j + length]) % q
                a[j + length] = (zeta * (t - a[j + length])) % q
        length <<= 1
    return [(x * MLDSA_N_INV) % q for x in a]


assert inv_ntt_256(ntt_256(list(range(MLDSA_N)))) == list(range(MLDSA_N))


def _ntt_mul_acc(row_hat: list[list[int]], vec_hat: list[list[int]]) -> list[int]:
    q = MLDSA_Q
    return [sum(row_hat[c][i] * vec_hat[c][i] for c in range(len(vec_hat))) % q for i in range(MLDSA_N)]


def _center_mod_q(x: int) -> int:
    r = x % MLDSA_Q
    return r - MLDSA_Q if r > (MLDSA_Q >> 1) else r


def power2round_q(r: int) -> tuple[int, int]:
    rp = r % MLDSA_Q
    d2 = 1 << MLDSA_D
    r0 = rp % d2
    if r0 > (d2 >> 1):
        r0 -= d2
    return (rp - r0) >> MLDSA_D, r0


def decompose_q(r: int) -> tuple[int, int]:
    rp = r % MLDSA_Q
    r0 = rp % MLDSA_TWO_GAMMA2
    if r0 > MLDSA_GAMMA2:
        r0 -= MLDSA_TWO_GAMMA2
    return (0, r0 - 1) if rp - r0 == MLDSA_Q - 1 else ((rp - r0) // MLDSA_TWO_GAMMA2, r0)


def high_bits_q(r: int) -> int:
    return decompose_q(r)[0]


def make_hint_q(z: int, r: int) -> int:
    return 1 if decompose_q(r)[0] != decompose_q((r + z) % MLDSA_Q)[0] else 0


def use_hint_q(h: int, r: int) -> int:
    r1, r0 = decompose_q(r)
    if h == 1:
        return (r1 + 1) % MLDSA_M_ALPHA if r0 > 0 else (r1 - 1) % MLDSA_M_ALPHA
    return r1


def _simple_bit_pack(poly: list[int], bits: int) -> bytes:
    acc = 0
    shift = 0
    for c in poly:
        acc |= c << shift
        shift += bits
    return acc.to_bytes((MLDSA_N * bits) >> 3, "little")


def _simple_bit_unpack(buf: bytes, bits: int) -> list[int]:
    acc = int.from_bytes(buf, "little")
    mask = (1 << bits) - 1
    return [(acc >> (bits * i)) & mask for i in range(MLDSA_N)]


def _bit_pack(poly: list[int], a_lo: int, b_hi: int) -> bytes:
    bits = (a_lo + b_hi).bit_length()
    return _simple_bit_pack([b_hi - c for c in poly], bits)


def _bit_unpack(buf: bytes, a_lo: int, b_hi: int) -> list[int]:
    bits = (a_lo + b_hi).bit_length()
    return [b_hi - u for u in _simple_bit_unpack(buf, bits)]


def _hint_bit_pack(h: list[list[int]]) -> bytes:
    y = bytearray(MLDSA_OMEGA + MLDSA_K)
    idx = 0
    for i in range(MLDSA_K):
        for j in range(MLDSA_N):
            if h[i][j] != 0:
                y[idx] = j
                idx += 1
        y[MLDSA_OMEGA + i] = idx
    return bytes(y)


def _hint_bit_unpack(y: bytes) -> list[list[int]] | None:
    if len(y) != MLDSA_OMEGA + MLDSA_K:
        return None
    h = [[0] * MLDSA_N for _ in range(MLDSA_K)]
    idx = 0
    for i in range(MLDSA_K):
        end = y[MLDSA_OMEGA + i]
        if end < idx or end > MLDSA_OMEGA:
            return None
        first = idx
        while idx < end:
            if idx > first and y[idx - 1] >= y[idx]:
                return None
            h[i][y[idx]] = 1
            idx += 1
    if any(y[i] != 0 for i in range(idx, MLDSA_OMEGA)):
        return None
    return h


def _expand_a_hat_fips204(rho: bytes) -> list[list[list[int]]]:
    if rho in _A_HAT_CACHE:
        return _A_HAT_CACHE[rho]
    mat: list[list[list[int]]] = []
    for r in range(MLDSA_K):
        row: list[list[int]] = []
        for s in range(MLDSA_L):
            xof = hashlib.shake_128(rho + bytes([s, r])).digest(1024)
            poly: list[int] = []
            idx = 0
            while len(poly) < MLDSA_N:
                if idx + 3 > len(xof):
                    xof = hashlib.shake_128(rho + bytes([s, r])).digest(len(xof) * 2)
                v = (xof[idx] | (xof[idx + 1] << 8) | (xof[idx + 2] << 16)) & 0x7FFFFF
                idx += 3
                if v < MLDSA_Q:
                    poly.append(v)
            row.append(poly)
        mat.append(row)
    if len(_A_HAT_CACHE) < 64:
        _A_HAT_CACHE[rho] = mat
    return mat


def _rej_bounded_poly_eta2(rho_p: bytes, nonce: int) -> list[int]:
    buf = hashlib.shake_256(rho_p + nonce.to_bytes(2, "little")).digest(512)
    poly: list[int] = []
    for b in buf:
        for nib in (b & 0x0F, b >> 4):
            if nib < 15:
                poly.append(2 - (nib % 5))
                if len(poly) == MLDSA_N:
                    return poly
    raise RuntimeError("Insufficient SHAKE-256 bytes in RejBoundedPoly")


def sample_in_ball_256(c_tilde32: bytes) -> list[int]:
    if not isinstance(c_tilde32, (bytes, bytearray)) or len(c_tilde32) != 32:
        raise ValueError("sample_in_ball_256 requires 32 bytes")
    buf = hashlib.shake_256(bytes(c_tilde32)).digest(512)
    signs, pos, c = int.from_bytes(buf[:8], "little"), 8, [0] * MLDSA_N
    for i in range(MLDSA_N - MLDSA_TAU, MLDSA_N):
        while buf[pos] > i:
            pos += 1
        j = buf[pos]
        pos += 1
        c[i] = c[j]
        c[j] = -1 if (signs & 1) else 1
        signs >>= 1
    return c


def mldsa44_keygen_from_seed(xi32: bytes) -> tuple[bytes, dict[str, Any]]:
    """Exact NIST FIPS 204 Algorithm 1 & 6 (`ML-DSA-44` KeyGen_internal from 32-byte seed `xi`)."""
    if not isinstance(xi32, (bytes, bytearray)) or len(xi32) != 32:
        raise ValueError("ML-DSA-44 seed xi must be 32 bytes")
    exp = hashlib.shake_256(bytes(xi32) + bytes([MLDSA_K, MLDSA_L])).digest(128)
    rho, rho_p, k_prf = exp[:32], exp[32:96], exp[96:128]
    a_hat = _expand_a_hat_fips204(rho)
    s1 = [_rej_bounded_poly_eta2(rho_p, i) for i in range(MLDSA_L)]
    s2 = [_rej_bounded_poly_eta2(rho_p, MLDSA_L + i) for i in range(MLDSA_K)]
    s1_hat = [ntt_256(p) for p in s1]
    t = [
        [(u + v) % MLDSA_Q for u, v in zip(inv_ntt_256(_ntt_mul_acc(a_hat[r], s1_hat)), s2[r])]
        for r in range(MLDSA_K)
    ]
    t1 = [[power2round_q(v)[0] for v in p] for p in t]
    t0 = [[power2round_q(v)[1] for v in p] for p in t]
    pk_bytes = rho + b"".join(_simple_bit_pack(p, 10) for p in t1)
    tr = hashlib.shake_256(pk_bytes).digest(64)
    return pk_bytes, {
        "rho": rho,
        "k_prf": k_prf,
        "tr": tr,
        "s1": s1,
        "s2": s2,
        "t0": t0,
        "pk_bytes": pk_bytes,
    }


def mldsa44_sk_encode(st: dict[str, Any]) -> bytes:
    """Exact NIST FIPS 204 Algorithm 24 (`skEncode`, `2,560`-byte raw secret key for `ML-DSA-44`)."""
    d_hi = 1 << (MLDSA_D - 1)
    return (
        st["rho"]
        + st["k_prf"]
        + st["tr"]
        + b"".join(_bit_pack(p, MLDSA_ETA, MLDSA_ETA) for p in (st["s1"] + st["s2"]))
        + b"".join(_bit_pack(p, d_hi - 1, d_hi) for p in st["t0"])
    )


def mldsa44_sk_decode(sk_bytes: bytes) -> dict[str, Any]:
    """Exact NIST FIPS 204 Algorithm 25 (`skDecode`, `2,560`-byte raw secret key for `ML-DSA-44`)."""
    if not isinstance(sk_bytes, (bytes, bytearray)) or len(sk_bytes) != MLDSA_SK_BYTES:
        raise ValueError("ML-DSA-44 encoded secret key must be 2,560 bytes")
    b, d_hi = bytes(sk_bytes), 1 << (MLDSA_D - 1)
    eta_vecs = [_bit_unpack(b[128 + 96 * i : 128 + 96 * (i + 1)], MLDSA_ETA, MLDSA_ETA) for i in range(MLDSA_L + MLDSA_K)]
    if any(abs(v) > MLDSA_ETA for p in eta_vecs for v in p):
        raise ValueError("Non-canonical ML-DSA-44 secret vector coefficient")
    t0 = [_bit_unpack(b[896 + 416 * i : 896 + 416 * (i + 1)], d_hi - 1, d_hi) for i in range(MLDSA_K)]
    return {"rho": b[:32], "k_prf": b[32:64], "tr": b[64:128], "s1": eta_vecs[:MLDSA_L], "s2": eta_vecs[MLDSA_L:], "t0": t0}


def mldsa44_sign_pure(
    sk_state: dict[str, Any] | bytes,
    message: bytes,
    ctx: bytes = b"",
    deterministic: bool = bool(1),
    rnd: bytes | None = None,
) -> bytes:
    """Exact NIST FIPS 204 Algorithm 2 & 7 (`ML-DSA-44.Sign` pure mode: both hedged `rnd` and deterministic `0^32`)."""
    if len(ctx) > 255:
        raise ValueError("FIPS 204 context string must be <= 255 bytes")
    st = mldsa44_sk_decode(sk_state) if isinstance(sk_state, (bytes, bytearray)) else sk_state
    if rnd is not None:
        if not isinstance(rnd, (bytes, bytearray)) or len(rnd) != 32:
            raise ValueError("FIPS 204 explicit rnd must be 32 bytes")
        rnd_bytes = bytes(rnd)
    else:
        rnd_bytes = (b"\x00" * 32) if deterministic else os.urandom(32)
    rho, k_prf, tr = st["rho"], st["k_prf"], st["tr"]
    a_hat = _expand_a_hat_fips204(rho)
    s1_hat = [ntt_256(p) for p in st["s1"]]
    s2_hat = [ntt_256(p) for p in st["s2"]]
    t0_hat = [ntt_256(p) for p in st["t0"]]
    mu = hashlib.shake_256(tr + bytes([0, len(ctx)]) + bytes(ctx) + bytes(message)).digest(64)
    rho_pp = hashlib.shake_256(k_prf + rnd_bytes + mu).digest(64)
    for kappa in range(0, 4096, MLDSA_L):
        y = [
            _bit_unpack(hashlib.shake_256(rho_pp + (kappa + r).to_bytes(2, "little")).digest(576), MLDSA_GAMMA1 - 1, MLDSA_GAMMA1)
            for r in range(MLDSA_L)
        ]
        y_hat = [ntt_256(p) for p in y]
        w = [inv_ntt_256(_ntt_mul_acc(a_hat[r], y_hat)) for r in range(MLDSA_K)]
        w1 = [[decompose_q(v)[0] for v in p] for p in w]
        w1_packed = b"".join(_simple_bit_pack(p, 6) for p in w1)
        c_tilde = hashlib.shake_256(mu + w1_packed).digest(32)
        c_hat = ntt_256(sample_in_ball_256(c_tilde))
        z_vec: list[list[int]] = []
        for c in range(MLDSA_L):
            cs1 = inv_ntt_256([(c_hat[i] * s1_hat[c][i]) % MLDSA_Q for i in range(MLDSA_N)])
            zc = [_center_mod_q(y[c][i] + cs1[i]) for i in range(MLDSA_N)]
            if any(abs(v) >= MLDSA_Z_BOUND for v in zc):
                break
            z_vec.append(zc)
        if len(z_vec) < MLDSA_L:
            continue
        r0_fail = bool(0)
        cs2_all: list[list[int]] = []
        for r in range(MLDSA_K):
            cs2 = inv_ntt_256([(c_hat[i] * s2_hat[r][i]) % MLDSA_Q for i in range(MLDSA_N)])
            if any(abs(decompose_q((w[r][i] - cs2[i]) % MLDSA_Q)[1]) >= MLDSA_R0_BOUND for i in range(MLDSA_N)):
                r0_fail = bool(1)
                break
            cs2_all.append(cs2)
        if r0_fail:
            continue
        ct0_fail = bool(0)
        h_mat: list[list[int]] = []
        ones_count = 0
        for r in range(MLDSA_K):
            ct0 = inv_ntt_256([(c_hat[i] * t0_hat[r][i]) % MLDSA_Q for i in range(MLDSA_N)])
            if any(abs(_center_mod_q(v)) >= MLDSA_GAMMA2 for v in ct0):
                ct0_fail = bool(1)
                break
            hr = [
                make_hint_q((-ct0[i]) % MLDSA_Q, (w[r][i] - cs2_all[r][i] + ct0[i]) % MLDSA_Q)
                for i in range(MLDSA_N)
            ]
            ones_count += sum(hr)
            if ones_count > MLDSA_OMEGA:
                ct0_fail = bool(1)
                break
            h_mat.append(hr)
        if ct0_fail:
            continue
        return c_tilde + b"".join(_bit_pack(p, MLDSA_GAMMA1 - 1, MLDSA_GAMMA1) for p in z_vec) + _hint_bit_pack(h_mat)
    raise RuntimeError("ML-DSA-44 rejection sampling loop exceeded")


def mldsa44_verify_pure(pk_bytes: bytes, message: bytes, sig_bytes: bytes, ctx: bytes = b"") -> bool:
    """Exact NIST FIPS 204 Algorithm 3 & 8 (`ML-DSA-44.Verify` pure mode, interoperable with OpenSSL 3.5+)."""
    if (
        not isinstance(pk_bytes, (bytes, bytearray))
        or len(pk_bytes) != MLDSA_PK_BYTES
        or not isinstance(sig_bytes, (bytes, bytearray))
        or len(sig_bytes) != MLDSA_PACKED_BYTES
        or len(ctx) > 255
    ):
        return bool(0)
    pk_b, sig_b = bytes(pk_bytes), bytes(sig_bytes)
    rho = pk_b[:32]
    t1 = [_simple_bit_unpack(pk_b[32 + 320 * r : 32 + 320 * (r + 1)], 10) for r in range(MLDSA_K)]
    c_tilde = sig_b[:32]
    z_vec = [_bit_unpack(sig_b[32 + 576 * c : 32 + 576 * (c + 1)], MLDSA_GAMMA1 - 1, MLDSA_GAMMA1) for c in range(MLDSA_L)]
    if any(abs(v) >= MLDSA_Z_BOUND for p in z_vec for v in p):
        return bool(0)
    h_mat = _hint_bit_unpack(sig_b[32 + 576 * MLDSA_L :])
    if h_mat is None:
        return bool(0)
    a_hat = _expand_a_hat_fips204(rho)
    tr = hashlib.shake_256(pk_b).digest(64)
    m_prime = bytes([0, len(ctx)]) + bytes(ctx) + bytes(message)
    mu = hashlib.shake_256(tr + m_prime).digest(64)
    c_hat = ntt_256(sample_in_ball_256(c_tilde))
    z_hat = [ntt_256(p) for p in z_vec]
    w1_p: list[list[int]] = []
    for r in range(MLDSA_K):
        t1_2d_hat = ntt_256([(v << MLDSA_D) % MLDSA_Q for v in t1[r]])
        az = _ntt_mul_acc(a_hat[r], z_hat)
        w_approx = inv_ntt_256([(az[i] - c_hat[i] * t1_2d_hat[i]) % MLDSA_Q for i in range(MLDSA_N)])
        w1_p.append([use_hint_q(h_mat[r][i], w_approx[i]) for i in range(MLDSA_N)])
    c_check = hashlib.shake_256(mu + b"".join(_simple_bit_pack(p, 6) for p in w1_p)).digest(32)
    return hmac.compare_digest(c_tilde, c_check)


def compute_lattice_pk_thumbprint(pk_bundle: dict[str, Any]) -> str:
    key_id = str(pk_bundle.get("key_id") or "")
    pk_raw = b64u_decode_strict(pk_bundle.get("pk_b64u"))
    if not valid_kid(key_id) or pk_raw is None or len(pk_raw) != MLDSA_PK_BYTES:
        raise ValueError("Invalid ML-DSA-44 public key bundle")
    kb = key_id.encode("utf-8")
    return hashlib.sha384(b"HU-FIPS204-MLDSA44-PKHASH-v2\x00" + len(kb).to_bytes(4, "big") + kb + pk_raw).hexdigest()


def derive_lattice_keypair(master_seed: bytes, key_id: str) -> dict[str, Any]:
    if not isinstance(master_seed, (bytes, bytearray)) or len(master_seed) < 16 or not valid_kid(key_id):
        raise ValueError("Invalid master_seed or key_id")
    kb = key_id.encode("utf-8")
    xi32 = hashlib.shake_256(
        b"HU-FIPS204-MLDSA44-SEED-v2\x00" + len(master_seed).to_bytes(4, "big") + bytes(master_seed) + len(kb).to_bytes(4, "big") + kb
    ).digest(32)
    pk_bytes, _ = mldsa44_keygen_from_seed(xi32)
    pk = {"key_id": key_id, "alg": ALG_LATTICE, "pk_b64u": b64u_encode(pk_bytes)}
    pk["thumbprint_sha384_hex"] = compute_lattice_pk_thumbprint(pk)
    return {
        "pk": pk,
        "sk": {
            "key_id": key_id,
            "alg": ALG_LATTICE,
            "seed_hex": xi32.hex(),
            "pk_b64u": pk["pk_b64u"],
        },
    }


def lattice_sign_digest(sk_bundle: dict[str, Any], message_digest_48: bytes) -> dict[str, Any]:
    if not isinstance(message_digest_48, (bytes, bytearray)) or len(message_digest_48) != 48:
        raise ValueError("message_digest_48 must be 48 bytes")
    if not isinstance(sk_bundle, dict) or sk_bundle.get("alg") != ALG_LATTICE:
        raise ValueError("Invalid ML-DSA-44 secret key")
    key_id = sk_bundle.get("key_id")
    xi32 = decode_lower_hex(sk_bundle.get("seed_hex"), 32)
    if not valid_kid(key_id) or xi32 is None:
        raise ValueError("Malformed ML-DSA-44 secret key")
    _, sk_state = mldsa44_keygen_from_seed(xi32)
    sig_bytes = mldsa44_sign_pure(sk_state, bytes(message_digest_48))
    return {"alg": ALG_LATTICE, "key_id": key_id, "sig_b64u": b64u_encode(sig_bytes)}


def lattice_verify_digest(pk_bundle: dict[str, Any], message_digest_48: bytes, sig: dict[str, Any]) -> bool:
    if not isinstance(message_digest_48, (bytes, bytearray)) or len(message_digest_48) != 48:
        return bool(0)
    if not isinstance(pk_bundle, dict) or not isinstance(sig, dict):
        return bool(0)
    key_id = pk_bundle.get("key_id")
    if (
        pk_bundle.get("alg") != ALG_LATTICE
        or sig.get("alg") != ALG_LATTICE
        or not valid_kid(key_id)
        or sig.get("key_id") != key_id
    ):
        return bool(0)
    pk_raw = b64u_decode_strict(pk_bundle.get("pk_b64u"))
    sig_raw = b64u_decode_strict(sig.get("sig_b64u"))
    if pk_raw is None or sig_raw is None:
        return bool(0)
    return mldsa44_verify_pure(pk_raw, bytes(message_digest_48), sig_raw)


def pack_lattice_sig_b64u(sig: dict[str, Any]) -> str:
    raw = b64u_decode_strict(sig.get("sig_b64u"))
    if raw is None or len(raw) != MLDSA_PACKED_BYTES:
        raise ValueError("Invalid ML-DSA-44 signature for packing")
    return b64u_encode(raw)


def unpack_lattice_sig_b64u(key_id: str, b64u_str: Any) -> dict[str, Any] | None:
    raw = b64u_decode_strict(b64u_str)
    if raw is None or len(raw) != MLDSA_PACKED_BYTES or not valid_kid(key_id):
        return None
    return {"alg": ALG_LATTICE, "key_id": key_id, "sig_b64u": b64u_encode(raw)}


# =====================================================================
# Exact NIST FIPS 205 SLH-DSA-SHAKE-128f (`n=16, h=66, d=22, h'=3, a=6, k=33`)
# =====================================================================
def _slh_adrs(layer: int, tree: int, atype: int, w1: int = 0, w2: int = 0, w3: int = 0) -> bytes:
    return (
        layer.to_bytes(4, "big")
        + tree.to_bytes(12, "big")
        + atype.to_bytes(4, "big")
        + w1.to_bytes(4, "big")
        + w2.to_bytes(4, "big")
        + w3.to_bytes(4, "big")
    )


def _slh_f(pk_seed: bytes, adrs: bytes, m1: bytes) -> bytes:
    return hashlib.shake_256(pk_seed + adrs + m1).digest(SLH_N)


def _slh_prf(pk_seed: bytes, sk_seed: bytes, adrs: bytes) -> bytes:
    return hashlib.shake_256(pk_seed + adrs + sk_seed).digest(SLH_N)


def _slh_wots_digits(msg16: bytes) -> list[int]:
    digs = [n for b in msg16 for n in (b >> 4, b & 0x0F)]
    csum = sum(WOTS_W - 1 - d for d in digs)
    return digs + [(csum >> 8) & 0x0F, (csum >> 4) & 0x0F, csum & 0x0F]


def _slh_wots_chain(x: bytes, start: int, steps: int, pk_seed: bytes, layer: int, tree: int, kp: int, chain_idx: int) -> bytes:
    cur = x
    pfx = (
        layer.to_bytes(4, "big")
        + tree.to_bytes(12, "big")
        + ADRS_WOTS_HASH.to_bytes(4, "big")
        + kp.to_bytes(4, "big")
        + chain_idx.to_bytes(4, "big")
    )
    for step in range(start, start + steps):
        cur = hashlib.shake_256(pk_seed + pfx + step.to_bytes(4, "big") + cur).digest(SLH_N)
    return cur


def _slh_wots_pk_gen(sk_seed: bytes, pk_seed: bytes, layer: int, tree: int, kp: int) -> bytes:
    ends = b"".join(
        _slh_wots_chain(
            _slh_prf(pk_seed, sk_seed, _slh_adrs(layer, tree, ADRS_WOTS_PRF, kp, c, 0)),
            0,
            WOTS_W - 1,
            pk_seed,
            layer,
            tree,
            kp,
            c,
        )
        for c in range(WOTS_LEN)
    )
    return _slh_f(pk_seed, _slh_adrs(layer, tree, ADRS_WOTS_PK, kp, 0, 0), ends)


def _slh_build_subtree(pk_seed: bytes, sk_seed: bytes, layer: int, tree: int) -> list[list[bytes]]:
    ck = (pk_seed, sk_seed, layer, tree)
    if ck in _SLH_SUBTREE_CACHE:
        return _SLH_SUBTREE_CACHE[ck]
    cur = [_slh_wots_pk_gen(sk_seed, pk_seed, layer, tree, kp) for kp in range(SLH_SUB_LEAVES)]
    levels = [cur]
    for h in range(1, SLH_H_SUB + 1):
        cur = [_slh_f(pk_seed, _slh_adrs(layer, tree, ADRS_TREE, 0, h, i), cur[2 * i] + cur[2 * i + 1]) for i in range(len(cur) >> 1)]
        levels.append(cur)
    if len(_SLH_SUBTREE_CACHE) < 128:
        _SLH_SUBTREE_CACHE[ck] = levels
    return levels


def _slh_split_digest34(digest34: bytes) -> tuple[list[int], int, int]:
    md = digest34[:25]
    bits = int.from_bytes(md, "big") >> (25 * 8 - FORS_K * FORS_A)
    indices = [(bits >> (FORS_A * (FORS_K - 1 - j))) & (FORS_LEAVES - 1) for j in range(FORS_K)]
    idx_tree = int.from_bytes(digest34[25:33], "big") & ((1 << (SLH_H_FULL - SLH_H_SUB)) - 1)
    idx_leaf = digest34[33] & (SLH_SUB_LEAVES - 1)
    return indices, idx_tree, idx_leaf


def slh_shake_128f_keygen(sk_seed16: bytes, sk_prf16: bytes, pk_seed16: bytes) -> tuple[bytes, bytes]:
    """Exact NIST FIPS 205 Algorithm 18 (`slh_keygen_internal`) for `SLH-DSA-SHAKE-128f`."""
    if not all(isinstance(x, (bytes, bytearray)) and len(x) == SLH_N for x in (sk_seed16, sk_prf16, pk_seed16)):
        raise ValueError("SLH-DSA-SHAKE-128f seeds must each be 16 bytes")
    pk_root = _slh_build_subtree(bytes(pk_seed16), bytes(sk_seed16), SLH_D - 1, 0)[SLH_H_SUB][0]
    pk_bytes = bytes(pk_seed16) + pk_root
    sk_bytes = bytes(sk_seed16) + bytes(sk_prf16) + pk_bytes
    return pk_bytes, sk_bytes


def slh_shake_128f_sign_pure(
    sk_bytes64: bytes,
    message: bytes,
    ctx: bytes = b"",
    deterministic: bool = bool(1),
    addrnd: bytes | None = None,
) -> bytes:
    """Exact NIST FIPS 205 Algorithm 19 & 22 (`slh_sign` pure mode: both hedged `addrnd` and deterministic `PK.seed`)."""
    if not isinstance(sk_bytes64, (bytes, bytearray)) or len(sk_bytes64) != 4 * SLH_N or len(ctx) > 255:
        raise ValueError("Invalid SLH-DSA-SHAKE-128f 64-byte secret key or context")
    sk_b = bytes(sk_bytes64)
    sk_seed, sk_prf, pk_seed, pk_root = sk_b[:16], sk_b[16:32], sk_b[32:48], sk_b[48:64]
    if addrnd is not None:
        if not isinstance(addrnd, (bytes, bytearray)) or len(addrnd) != SLH_N:
            raise ValueError("FIPS 205 explicit addrnd must be 16 bytes")
        opt_rand = bytes(addrnd)
    else:
        opt_rand = pk_seed if deterministic else os.urandom(SLH_N)
    m_prime = bytes([0, len(ctx)]) + bytes(ctx) + bytes(message)
    r_rand = hashlib.shake_256(sk_prf + opt_rand + m_prime).digest(SLH_N)
    digest = hashlib.shake_256(r_rand + pk_seed + pk_root + m_prime).digest(SLH_M_BYTES)
    indices, idx_tree, idx_leaf = _slh_split_digest34(digest)
    out = bytearray(r_rand)
    roots = bytearray()
    for t in range(FORS_K):
        base = t << FORS_A
        sks = [_slh_prf(pk_seed, sk_seed, _slh_adrs(0, idx_tree, ADRS_FORS_PRF, idx_leaf, 0, base + j)) for j in range(FORS_LEAVES)]
        cur = [_slh_f(pk_seed, _slh_adrs(0, idx_tree, ADRS_FORS_TREE, idx_leaf, 0, base + j), sks[j]) for j in range(FORS_LEAVES)]
        levels = [cur]
        for h_lvl in range(1, FORS_A + 1):
            pbase = t << (FORS_A - h_lvl)
            cur = [
                _slh_f(pk_seed, _slh_adrs(0, idx_tree, ADRS_FORS_TREE, idx_leaf, h_lvl, pbase + p), cur[2 * p] + cur[2 * p + 1])
                for p in range(len(cur) >> 1)
            ]
            levels.append(cur)
        out.extend(sks[indices[t]])
        for h_lvl in range(FORS_A):
            out.extend(levels[h_lvl][(indices[t] >> h_lvl) ^ 1])
        roots.extend(levels[FORS_A][0])
    cur_root = _slh_f(pk_seed, _slh_adrs(0, idx_tree, ADRS_FORS_ROOTS, idx_leaf, 0, 0), bytes(roots))
    for layer in range(SLH_D):
        for c, d in enumerate(_slh_wots_digits(cur_root)):
            sk_c = _slh_prf(pk_seed, sk_seed, _slh_adrs(layer, idx_tree, ADRS_WOTS_PRF, idx_leaf, c, 0))
            out.extend(_slh_wots_chain(sk_c, 0, d, pk_seed, layer, idx_tree, idx_leaf, c))
        levels = _slh_build_subtree(pk_seed, sk_seed, layer, idx_tree)
        for h_lvl in range(SLH_H_SUB):
            out.extend(levels[h_lvl][(idx_leaf >> h_lvl) ^ 1])
        cur_root = levels[SLH_H_SUB][0]
        idx_leaf = idx_tree & (SLH_SUB_LEAVES - 1)
        idx_tree >>= SLH_H_SUB
    assert len(out) == SLH_PACKED_BYTES
    return bytes(out)


def slh_shake_128f_verify_pure(pk_bytes32: bytes, message: bytes, sig_bytes: bytes, ctx: bytes = b"") -> bool:
    """Exact NIST FIPS 205 Algorithm 20 & 24 (`slh_verify` pure mode, interoperable with OpenSSL 3.5+)."""
    if (
        not isinstance(pk_bytes32, (bytes, bytearray))
        or len(pk_bytes32) != SLH_PK_BYTES
        or not isinstance(sig_bytes, (bytes, bytearray))
        or len(sig_bytes) != SLH_PACKED_BYTES
        or len(ctx) > 255
    ):
        return bool(0)
    pk_b, sig_b = bytes(pk_bytes32), bytes(sig_bytes)
    pk_seed, pk_root = pk_b[:16], pk_b[16:32]
    m_prime = bytes([0, len(ctx)]) + bytes(ctx) + bytes(message)
    r_rand = sig_b[:16]
    digest = hashlib.shake_256(r_rand + pk_seed + pk_root + m_prime).digest(SLH_M_BYTES)
    indices, idx_tree, idx_leaf = _slh_split_digest34(digest)
    off = 16
    roots = bytearray()
    for t in range(FORS_K):
        sk_t = sig_b[off : off + 16]
        off += 16
        idx = indices[t]
        node = _slh_f(pk_seed, _slh_adrs(0, idx_tree, ADRS_FORS_TREE, idx_leaf, 0, (t << FORS_A) + idx), sk_t)
        for h_lvl in range(FORS_A):
            auth_h = sig_b[off : off + 16]
            off += 16
            p_idx = (t << (FORS_A - 1 - h_lvl)) + (idx >> (h_lvl + 1))
            pair = (node + auth_h) if ((idx >> h_lvl) & 1) == 0 else (auth_h + node)
            node = _slh_f(pk_seed, _slh_adrs(0, idx_tree, ADRS_FORS_TREE, idx_leaf, h_lvl + 1, p_idx), pair)
        roots.extend(node)
    cur_node = _slh_f(pk_seed, _slh_adrs(0, idx_tree, ADRS_FORS_ROOTS, idx_leaf, 0, 0), bytes(roots))
    for layer in range(SLH_D):
        ends = bytearray()
        for c, d in enumerate(_slh_wots_digits(cur_node)):
            sig_c = sig_b[off : off + 16]
            off += 16
            ends.extend(_slh_wots_chain(sig_c, d, WOTS_W - 1 - d, pk_seed, layer, idx_tree, idx_leaf, c))
        node = _slh_f(pk_seed, _slh_adrs(layer, idx_tree, ADRS_WOTS_PK, idx_leaf, 0, 0), bytes(ends))
        for h_lvl in range(SLH_H_SUB):
            auth_h = sig_b[off : off + 16]
            off += 16
            p_idx = idx_leaf >> (h_lvl + 1)
            pair = (node + auth_h) if ((idx_leaf >> h_lvl) & 1) == 0 else (auth_h + node)
            node = _slh_f(pk_seed, _slh_adrs(layer, idx_tree, ADRS_TREE, 0, h_lvl + 1, p_idx), pair)
        cur_node = node
        idx_leaf = idx_tree & (SLH_SUB_LEAVES - 1)
        idx_tree >>= SLH_H_SUB
    return hmac.compare_digest(cur_node, pk_root)


def compute_slh_pk_thumbprint(pk_bundle: dict[str, Any]) -> str:
    key_id = str(pk_bundle.get("key_id") or "")
    pk_raw = b64u_decode_strict(pk_bundle.get("pk_b64u"))
    if not valid_kid(key_id) or pk_raw is None or len(pk_raw) != SLH_PK_BYTES:
        raise ValueError("Invalid SLH-DSA-SHAKE-128f public key bundle")
    kb = key_id.encode("utf-8")
    return hashlib.sha384(b"HU-FIPS205-SLHDSA128F-PKHASH-v2\x00" + len(kb).to_bytes(4, "big") + kb + pk_raw).hexdigest()


def derive_slh_keypair(master_seed: bytes, key_id: str) -> dict[str, Any]:
    if not isinstance(master_seed, (bytes, bytearray)) or len(master_seed) < 16 or not valid_kid(key_id):
        raise ValueError("Invalid master_seed or key_id")
    kb = key_id.encode("utf-8")
    mat = hashlib.shake_256(
        b"HU-FIPS205-SLHDSA128F-SEED-v2\x00" + len(master_seed).to_bytes(4, "big") + bytes(master_seed) + len(kb).to_bytes(4, "big") + kb
    ).digest(3 * SLH_N)
    sk_seed, sk_prf, pk_seed = mat[:16], mat[16:32], mat[32:48]
    pk_bytes, sk_bytes = slh_shake_128f_keygen(sk_seed, sk_prf, pk_seed)
    pk = {"key_id": key_id, "alg": ALG_SLH, "pk_b64u": b64u_encode(pk_bytes)}
    pk["thumbprint_sha384_hex"] = compute_slh_pk_thumbprint(pk)
    return {
        "pk": pk,
        "sk": {
            "key_id": key_id,
            "alg": ALG_SLH,
            "sk_seed_hex": sk_seed.hex(),
            "sk_prf_hex": sk_prf.hex(),
            "pk_b64u": pk["pk_b64u"],
            "seed_hex": sk_bytes[:32].hex(),
        },
    }


def slh_sign_digest(sk_bundle: dict[str, Any], message_digest_48: bytes) -> dict[str, Any]:
    if not isinstance(message_digest_48, (bytes, bytearray)) or len(message_digest_48) != 48:
        raise ValueError("message_digest_48 must be 48 bytes")
    if not isinstance(sk_bundle, dict) or sk_bundle.get("alg") != ALG_SLH:
        raise ValueError("Invalid SLH-DSA-SHAKE-128f secret key")
    key_id = sk_bundle.get("key_id")
    sk_seed = decode_lower_hex(sk_bundle.get("sk_seed_hex"), 16)
    sk_prf = decode_lower_hex(sk_bundle.get("sk_prf_hex"), 16)
    pk_raw = b64u_decode_strict(sk_bundle.get("pk_b64u"))
    if not valid_kid(key_id) or sk_seed is None or sk_prf is None or pk_raw is None or len(pk_raw) != SLH_PK_BYTES:
        raise ValueError("Malformed SLH-DSA-SHAKE-128f secret key")
    sig_bytes = slh_shake_128f_sign_pure(sk_seed + sk_prf + pk_raw, bytes(message_digest_48))
    return {"alg": ALG_SLH, "key_id": key_id, "sig_b64u": b64u_encode(sig_bytes)}


def slh_verify_digest(pk_bundle: dict[str, Any], message_digest_48: bytes, sig: dict[str, Any]) -> bool:
    if not isinstance(message_digest_48, (bytes, bytearray)) or len(message_digest_48) != 48:
        return bool(0)
    if not isinstance(pk_bundle, dict) or not isinstance(sig, dict):
        return bool(0)
    key_id = pk_bundle.get("key_id")
    if (
        pk_bundle.get("alg") != ALG_SLH
        or sig.get("alg") != ALG_SLH
        or not valid_kid(key_id)
        or sig.get("key_id") != key_id
    ):
        return bool(0)
    pk_raw = b64u_decode_strict(pk_bundle.get("pk_b64u"))
    sig_raw = b64u_decode_strict(sig.get("sig_b64u"))
    if pk_raw is None or sig_raw is None:
        return bool(0)
    return slh_shake_128f_verify_pure(pk_raw, bytes(message_digest_48), sig_raw)


def pack_slh_sig_b64u(sig: dict[str, Any]) -> str:
    raw = b64u_decode_strict(sig.get("sig_b64u"))
    if raw is None or len(raw) != SLH_PACKED_BYTES:
        raise ValueError("Invalid SLH-DSA-SHAKE-128f signature for packing")
    return b64u_encode(raw)


def unpack_slh_sig_b64u(key_id: str, b64u_str: Any) -> dict[str, Any] | None:
    raw = b64u_decode_strict(b64u_str)
    if raw is None or len(raw) != SLH_PACKED_BYTES or not valid_kid(key_id):
        return None
    return {"alg": ALG_SLH, "key_id": key_id, "sig_b64u": b64u_encode(raw)}


def run_primitives_self_test() -> dict[str, Any]:
    seed = hashlib.sha384(b"HU-PQC-PRIMITIVES-FIPS204-FIPS205-KAT-v2").digest()
    msg48 = hashlib.sha384(b"HU-PQC-PRIMITIVES-FIPS204-FIPS205-MSG-v2").digest()
    lk = derive_lattice_keypair(seed, "kat:mldsa44")
    sk = derive_slh_keypair(seed, "kat:slhdsa128f")
    ek = derive_classical_keypair(seed, "kat:es256", "ES256")
    ls = lattice_sign_digest(lk["sk"], msg48)
    ss = slh_sign_digest(sk["sk"], msg48)
    es = classical_sign_digest(ek["sk"], msg48)
    ls_u = unpack_lattice_sig_b64u("kat:mldsa44", pack_lattice_sig_b64u(ls))
    ss_u = unpack_slh_sig_b64u("kat:slhdsa128f", pack_slh_sig_b64u(ss))
    ok = (
        ls_u is not None
        and ss_u is not None
        and lattice_verify_digest(lk["pk"], msg48, ls_u)
        and slh_verify_digest(sk["pk"], msg48, ss_u)
        and classical_verify_digest(ek["pk"], msg48, es)
    )
    return {"self_test_only": bool(1), "all_passed": ok, "mldsa44_sig_bytes": MLDSA_PACKED_BYTES, "slhdsa128f_sig_bytes": SLH_PACKED_BYTES}


if __name__ == "__main__":
    r = run_primitives_self_test()
    assert r["all_passed"]
    sys.stdout.write(jcs_bytes_for_cli(r) + "\n")
