# SPDX-FileCopyrightText: 2026 David Porto Baraldés (Homo Universalis / Viveka)
# SPDX-License-Identifier: Apache-2.0
"""
HU-UNIVERSAL-PQC-ARMOR v1.0 (`logic/crypto/pqc_primitives.py`):
Pure-Stdlib Post-Quantum Signature Primitives & Compact Binary Wire Codecs (`0` PyPI deps, `0` floats, `< 7,500` AST):
  1. `HU-ML-DSA-Ring256-q8380417`: NIST FIPS 204 Module-Lattice Ring-NTT over Z_8380417[X]/(X^256+1) + 1,184-byte packer.
  2. `HU-SLH-DSA-SHA256-FORS24`: NIST FIPS 205 Stateless Hash FORS-24 + WOTS+-SHA256 hypertree + 10,592-byte packer.
"""

from __future__ import annotations

from fractions import Fraction
import hashlib
import hmac
import json
import sys
from typing import Any

from logic.crypto.pqc_classical_curves import (
    ALLOWED_CLASSICAL_ALGS,
    b64u_decode_strict,
    b64u_encode,
    classical_sign_digest,
    classical_verify_digest,
    decode_lower_hex,
    derive_classical_keypair,
    valid_kid,
)

ALG_LATTICE, ALG_SLH = "HU-ML-DSA-Ring256-q8380417", "HU-SLH-DSA-SHA256-FORS24"

MLDSA_Q, MLDSA_N, MLDSA_ZETA, MLDSA_N_INV = 8380417, 256, 1753, 8347681
MLDSA_K, MLDSA_L, MLDSA_ETA, MLDSA_TAU = 2, 2, 2, 39
MLDSA_BETA = MLDSA_TAU * MLDSA_ETA
MLDSA_GAMMA1, MLDSA_GAMMA2, MLDSA_TWO_GAMMA2 = 1 << 17, 95232, 190464
MLDSA_Z_BOUND, MLDSA_R0_BOUND = MLDSA_GAMMA1 - MLDSA_BETA, MLDSA_GAMMA2 - MLDSA_BETA
MLDSA_PACKED_BYTES = 32 + ((MLDSA_L * MLDSA_N * 18) >> 3)  # 1,184 bytes

assert Fraction(MLDSA_Q - 1, MLDSA_TWO_GAMMA2) == Fraction(44, 1)
assert (MLDSA_N * MLDSA_N_INV) % MLDSA_Q == 1 and pow(MLDSA_ZETA, MLDSA_N, MLDSA_Q) == MLDSA_Q - 1

_ZETAS = tuple(pow(MLDSA_ZETA, int(f"{i:08b}"[::-1], 2), MLDSA_Q) for i in range(MLDSA_N))
_A_HAT_CACHE: dict[bytes, Any] = {}

FORS_K, FORS_A, FORS_LEAVES, WOTS_W, WOTS_LEN = 24, 4, 16, 16, 67
SLH_D, SLH_H_SUB, SLH_SUB_LEAVES, SLH_TOTAL_LEAVES = 3, 3, 8, 512
SLH_PACKED_BYTES = 32 + FORS_K * (1 + FORS_A) * 32 + SLH_D * (WOTS_LEN + SLH_H_SUB) * 32  # 10,592 bytes
_, ADRS_WOTS_PK, ADRS_TREE, ADRS_FORS_TREE, ADRS_FORS_ROOTS, ADRS_WOTS_PRF, ADRS_FORS_PRF = range(7)
_WOTS_STEP_TAIL = tuple(s.to_bytes(2, "big") + b"\x00\x00" for s in range(WOTS_W))
_SLH_SUBTREE_CACHE: dict[Any, Any] = {}


def _check_poly_vec(vec: Any, rows: int, lo: int, hi: int) -> bool:
    return (
        isinstance(vec, list)
        and len(vec) == rows
        and all(
            isinstance(p, list) and len(p) == MLDSA_N and all(type(c) is int and lo <= c <= hi for c in p)
            for p in vec
        )
    )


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


def _ntt_mul_acc(row_hat, vec_hat):
    q = MLDSA_Q
    return [sum(row_hat[c][i] * vec_hat[c][i] for c in range(len(vec_hat))) % q for i in range(MLDSA_N)]


def _center_mod_q(x: int) -> int:
    r = x % MLDSA_Q
    return r - MLDSA_Q if r > (MLDSA_Q >> 1) else r


def decompose_q(r: int) -> tuple[int, int]:
    rp = r % MLDSA_Q
    r0 = rp % MLDSA_TWO_GAMMA2
    if r0 > MLDSA_GAMMA2:
        r0 -= MLDSA_TWO_GAMMA2
    return (0, r0 - 1) if rp - r0 == MLDSA_Q - 1 else ((rp - r0) // MLDSA_TWO_GAMMA2, r0)


def high_bits_q(r: int) -> int:
    return decompose_q(r)[0]


def _expand_a_hat(rho: bytes):
    if rho in _A_HAT_CACHE:
        return _A_HAT_CACHE[rho]
    mat = []
    for r in range(MLDSA_K):
        row = []
        for c in range(MLDSA_L):
            xof = hashlib.shake_128(b"HU-MLDSA-MAT-A-v1" + rho + bytes([c, r])).digest(1344)
            poly = [
                v
                for idx in range(0, len(xof) - 2, 3)
                if (v := (xof[idx] | (xof[idx + 1] << 8) | (xof[idx + 2] << 16)) & 0x7FFFFF) < MLDSA_Q
            ][:MLDSA_N]
            row.append(poly)
        mat.append(row)
    if len(_A_HAT_CACHE) < 64:
        _A_HAT_CACHE[rho] = mat
    return mat


def _sample_eta_poly(seed: bytes, nonce: int):
    buf = hashlib.shake_256(b"HU-MLDSA-ETA2-v1" + seed + nonce.to_bytes(2, "little")).digest(384)
    poly = []
    for b in buf:
        for nib in (b & 0x0F, b >> 4):
            if nib < 15 and len(poly) < MLDSA_N:
                poly.append(2 - (nib % 5))
    return poly


def _sample_mask_y_poly(seed64: bytes, nonce: int):
    bit_buf = int.from_bytes(
        hashlib.shake_256(b"HU-MLDSA-MASK-Y-v1" + seed64 + nonce.to_bytes(2, "little")).digest(576), "little"
    )
    return [MLDSA_GAMMA1 - ((bit_buf >> (18 * i)) & 0x3FFFF) for i in range(MLDSA_N)]


def sample_in_ball_256(seed32: bytes) -> list[int]:
    if not isinstance(seed32, (bytes, bytearray)) or len(seed32) != 32:
        raise ValueError("sample_in_ball_256 requires 32 bytes")
    buf = hashlib.shake_256(b"HU-MLDSA-BALL-v1" + bytes(seed32)).digest(512)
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


def compute_lattice_pk_thumbprint(pk_bundle: dict[str, Any]) -> str:
    key_id = str(pk_bundle.get("key_id") or "")
    rho = decode_lower_hex(pk_bundle.get("rho_hex"), 32)
    t_coeffs = pk_bundle.get("t_coeffs")
    if not valid_kid(key_id) or rho is None or not _check_poly_vec(t_coeffs, MLDSA_K, 0, MLDSA_Q - 1):
        raise ValueError("Invalid lattice public key bundle")
    kb = key_id.encode("utf-8")
    h = hashlib.sha384(b"HU-MLDSA-PKHASH-v1\x00" + len(kb).to_bytes(4, "big") + kb + rho)
    h.update(b"".join((c % MLDSA_Q).to_bytes(4, "little") for p in t_coeffs for c in p))
    return h.hexdigest()


def derive_lattice_keypair(master_seed: bytes, key_id: str) -> dict[str, Any]:
    if not isinstance(master_seed, (bytes, bytearray)) or len(master_seed) < 16 or not valid_kid(key_id):
        raise ValueError("Invalid master_seed or key_id")
    kb = key_id.encode("utf-8")
    exp = hashlib.shake_256(
        b"HU-PQC-MLDSA-KEYGEN-v1\x00" + len(master_seed).to_bytes(4, "big") + bytes(master_seed) + len(kb).to_bytes(4, "big") + kb
    ).digest(128)
    rho, rho_p, k_prf = exp[:32], exp[32:96], exp[96:128]
    a_hat = _expand_a_hat(rho)
    s1 = [_sample_eta_poly(rho_p, i) for i in range(MLDSA_L)]
    s2 = [_sample_eta_poly(rho_p, MLDSA_L + i) for i in range(MLDSA_K)]
    s1_hat = [ntt_256(p) for p in s1]
    t_coeffs = [
        [(u + v) % MLDSA_Q for u, v in zip(inv_ntt_256(_ntt_mul_acc(a_hat[r], s1_hat)), s2[r])]
        for r in range(MLDSA_K)
    ]
    pk = {"key_id": key_id, "alg": ALG_LATTICE, "rho_hex": rho.hex(), "t_coeffs": t_coeffs}
    pk_hash_hex = compute_lattice_pk_thumbprint(pk)
    pk["thumbprint_sha384_hex"] = pk_hash_hex
    return {
        "pk": pk,
        "sk": {
            "key_id": key_id,
            "alg": ALG_LATTICE,
            "rho_hex": rho.hex(),
            "k_prf_hex": k_prf.hex(),
            "pk_hash_hex": pk_hash_hex,
            "t_coeffs": [list(p) for p in t_coeffs],
            "s1_coeffs": s1,
            "s2_coeffs": s2,
        },
    }


def lattice_sign_digest(sk_bundle: dict[str, Any], message_digest_48: bytes) -> dict[str, Any]:
    if not isinstance(message_digest_48, (bytes, bytearray)) or len(message_digest_48) != 48:
        raise ValueError("message_digest_48 must be 48 bytes")
    if not isinstance(sk_bundle, dict) or sk_bundle.get("alg") != ALG_LATTICE:
        raise ValueError("Invalid lattice secret key")
    key_id = sk_bundle.get("key_id")
    rho = decode_lower_hex(sk_bundle.get("rho_hex"), 32)
    k_prf = decode_lower_hex(sk_bundle.get("k_prf_hex"), 32)
    pk_hash = decode_lower_hex(sk_bundle.get("pk_hash_hex"), 48)
    s1, s2, t_coeffs = sk_bundle.get("s1_coeffs"), sk_bundle.get("s2_coeffs"), sk_bundle.get("t_coeffs")
    if (
        not valid_kid(key_id)
        or not (rho and k_prf and pk_hash)
        or not _check_poly_vec(s1, MLDSA_L, -MLDSA_ETA, MLDSA_ETA)
        or not _check_poly_vec(s2, MLDSA_K, -MLDSA_ETA, MLDSA_ETA)
        or not _check_poly_vec(t_coeffs, MLDSA_K, 0, MLDSA_Q - 1)
    ):
        raise ValueError("Malformed lattice secret key")
    a_hat = _expand_a_hat(rho)
    s1_hat, s2_hat = [ntt_256(p) for p in s1], [ntt_256(p) for p in s2]
    mu = hashlib.shake_256(b"HU-MLDSA-MU-v1" + pk_hash + bytes(message_digest_48)).digest(64)
    rho2 = hashlib.shake_256(b"HU-MLDSA-RHO2-v1" + k_prf + mu).digest(64)
    for kappa in range(0, 4096, MLDSA_L):
        y = [_sample_mask_y_poly(rho2, kappa + j) for j in range(MLDSA_L)]
        y_hat = [ntt_256(p) for p in y]
        w = [inv_ntt_256(_ntt_mul_acc(a_hat[r], y_hat)) for r in range(MLDSA_K)]
        w1 = [[high_bits_q(v) for v in wr] for wr in w]
        c_tilde = hashlib.shake_256(b"HU-MLDSA-CHAL-v1" + mu + bytes(v & 0xFF for p in w1 for v in p)).digest(32)
        c_hat = ntt_256(sample_in_ball_256(c_tilde))
        z_vec = []
        for j in range(MLDSA_L):
            cs1 = inv_ntt_256([(c_hat[i] * s1_hat[j][i]) % MLDSA_Q for i in range(MLDSA_N)])
            zj = [_center_mod_q(y[j][i] + cs1[i]) for i in range(MLDSA_N)]
            if max(abs(v) for v in zj) >= MLDSA_Z_BOUND:
                break
            z_vec.append(zj)
        if len(z_vec) < MLDSA_L:
            continue
        ok = bool(MLDSA_K)
        for r in range(MLDSA_K):
            cs2 = inv_ntt_256([(c_hat[i] * s2_hat[r][i]) % MLDSA_Q for i in range(MLDSA_N)])
            if any(
                abs((dec := decompose_q((w[r][i] - cs2[i]) % MLDSA_Q))[1]) >= MLDSA_R0_BOUND or dec[0] != w1[r][i]
                for i in range(MLDSA_N)
            ):
                ok = bool(0)
                break
        if ok:
            return {"alg": ALG_LATTICE, "key_id": key_id, "c_tilde_hex": c_tilde.hex(), "z_coeffs": z_vec}
    raise RuntimeError("ML-DSA rejection loop exceeded")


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
    rho = decode_lower_hex(pk_bundle.get("rho_hex"), 32)
    c_tilde = decode_lower_hex(sig.get("c_tilde_hex"), 32)
    t_coeffs, z_coeffs = pk_bundle.get("t_coeffs"), sig.get("z_coeffs")
    if (
        not (rho and c_tilde)
        or not _check_poly_vec(t_coeffs, MLDSA_K, 0, MLDSA_Q - 1)
        or not _check_poly_vec(z_coeffs, MLDSA_L, -(MLDSA_Z_BOUND - 1), MLDSA_Z_BOUND - 1)
    ):
        return bool(0)
    pk_hash = bytes.fromhex(compute_lattice_pk_thumbprint(pk_bundle))
    mu = hashlib.shake_256(b"HU-MLDSA-MU-v1" + pk_hash + bytes(message_digest_48)).digest(64)
    a_hat = _expand_a_hat(rho)
    z_hat, t_hat = [ntt_256(p) for p in z_coeffs], [ntt_256(p) for p in t_coeffs]
    c_hat = ntt_256(sample_in_ball_256(c_tilde))
    w1_bytes = bytearray()
    for r in range(MLDSA_K):
        az = _ntt_mul_acc(a_hat[r], z_hat)
        diff = inv_ntt_256([(az[i] - c_hat[i] * t_hat[r][i]) % MLDSA_Q for i in range(MLDSA_N)])
        w1_bytes.extend(high_bits_q(v) & 0xFF for v in diff)
    return hmac.compare_digest(hashlib.shake_256(b"HU-MLDSA-CHAL-v1" + mu + bytes(w1_bytes)).digest(32), c_tilde)


def pack_lattice_sig_b64u(sig: dict[str, Any]) -> str:
    c_tilde = decode_lower_hex(sig.get("c_tilde_hex"), 32)
    z_coeffs = sig.get("z_coeffs")
    if c_tilde is None or not _check_poly_vec(z_coeffs, MLDSA_L, -(MLDSA_Z_BOUND - 1), MLDSA_Z_BOUND - 1):
        raise ValueError("Invalid lattice signature for packing")
    acc = 0
    shift = 0
    for poly in z_coeffs:
        for coeff in poly:
            acc |= ((MLDSA_GAMMA1 - coeff) & 0x3FFFF) << shift
            shift += 18
    return b64u_encode(c_tilde + acc.to_bytes(MLDSA_PACKED_BYTES - 32, "little"))


def unpack_lattice_sig_b64u(key_id: str, b64u_str: Any) -> dict[str, Any] | None:
    raw = b64u_decode_strict(b64u_str)
    if raw is None or len(raw) != MLDSA_PACKED_BYTES or not valid_kid(key_id):
        return None
    c_tilde_hex = raw[:32].hex()
    acc = int.from_bytes(raw[32:], "little")
    z_coeffs = []
    for r in range(MLDSA_L):
        poly = []
        base = r * MLDSA_N
        for i in range(MLDSA_N):
            u = (acc >> (18 * (base + i))) & 0x3FFFF
            val = MLDSA_GAMMA1 - u
            if abs(val) >= MLDSA_Z_BOUND:
                return None
            poly.append(val)
        z_coeffs.append(poly)
    return {"alg": ALG_LATTICE, "key_id": key_id, "c_tilde_hex": c_tilde_hex, "z_coeffs": z_coeffs}


def _make_adrs(layer: int, tree: int, atype: int, kp: int = 0, chain: int = 0, step: int = 0) -> bytes:
    return (
        layer.to_bytes(1, "big")
        + tree.to_bytes(6, "big")
        + atype.to_bytes(1, "big")
        + kp.to_bytes(2, "big")
        + chain.to_bytes(2, "big")
        + step.to_bytes(2, "big")
        + b"\x00\x00"
    )


def _tweak(bh: Any, adrs: bytes, data: bytes) -> bytes:
    h = bh.copy()
    h.update(adrs + data)
    return h.digest()


def _wots_digits(msg32: bytes) -> list[int]:
    digs = [n for b in msg32 for n in (b >> 4, b & 0x0F)]
    csum = sum(WOTS_W - 1 - d for d in digs)
    return digs + [(csum >> 8) & 0x0F, (csum >> 4) & 0x0F, csum & 0x0F]


def _wots_chain(bh: Any, layer: int, tree: int, kp: int, c_idx: int, start: int, steps: int, x: bytes) -> bytes:
    pfx = layer.to_bytes(1, "big") + tree.to_bytes(6, "big") + b"\x00" + kp.to_bytes(2, "big") + c_idx.to_bytes(2, "big")
    cur = x
    for s in range(start, start + steps):
        h = bh.copy()
        h.update(pfx + _WOTS_STEP_TAIL[s] + cur)
        cur = h.digest()
    return cur


def _wots_pk_gen(bh: Any, sk_seed: bytes, layer: int, tree: int, kp: int) -> bytes:
    ends = b"".join(
        _wots_chain(bh, layer, tree, kp, c, 0, WOTS_W - 1, _tweak(bh, _make_adrs(layer, tree, ADRS_WOTS_PRF, kp, c), sk_seed))
        for c in range(WOTS_LEN)
    )
    return _tweak(bh, _make_adrs(layer, tree, ADRS_WOTS_PK, kp), ends)


def _build_tweaked_subtree(pk_seed: bytes, bh: Any, sk_seed: bytes, layer: int, tree: int):
    ck = (pk_seed, sk_seed, layer, tree)
    if ck in _SLH_SUBTREE_CACHE:
        return _SLH_SUBTREE_CACHE[ck]
    cur = [_wots_pk_gen(bh, sk_seed, layer, tree, kp) for kp in range(SLH_SUB_LEAVES)]
    levels = [cur]
    for h in range(1, SLH_H_SUB + 1):
        cur = [_tweak(bh, _make_adrs(layer, tree, ADRS_TREE, 0, h, i), cur[2 * i] + cur[2 * i + 1]) for i in range(len(cur) >> 1)]
        levels.append(cur)
    if len(_SLH_SUBTREE_CACHE) < 128:
        _SLH_SUBTREE_CACHE[ck] = levels
    return levels


def _fors_indices(md_12: bytes) -> list[int]:
    val = int.from_bytes(md_12, "big")
    return [(val >> (FORS_A * (FORS_K - 1 - i))) & 0x0F for i in range(FORS_K)]


def compute_slh_pk_thumbprint(pk_bundle: dict[str, Any]) -> str:
    key_id = str(pk_bundle.get("key_id") or "")
    pk_seed = decode_lower_hex(pk_bundle.get("pk_seed_hex"), 32)
    pk_root = decode_lower_hex(pk_bundle.get("pk_root_hex"), 32)
    if not valid_kid(key_id) or pk_seed is None or pk_root is None:
        raise ValueError("Invalid SLH public key bundle")
    kb = key_id.encode("utf-8")
    return hashlib.sha384(b"HU-SLH-PKHASH-v1\x00" + len(kb).to_bytes(4, "big") + kb + pk_seed + pk_root).hexdigest()


def derive_slh_keypair(master_seed: bytes, key_id: str) -> dict[str, Any]:
    if not isinstance(master_seed, (bytes, bytearray)) or len(master_seed) < 16 or not valid_kid(key_id):
        raise ValueError("Invalid master_seed or key_id")
    kb = key_id.encode("utf-8")
    mat = hashlib.shake_256(
        b"HU-PQC-SLH-KEYGEN-v1\x00" + len(master_seed).to_bytes(4, "big") + bytes(master_seed) + len(kb).to_bytes(4, "big") + kb
    ).digest(96)
    sk_seed, sk_prf, pk_seed = mat[:32], mat[32:64], mat[64:96]
    bh = hashlib.sha256(b"HU-SLH-TWEAK-v1" + pk_seed)
    pk_root = _build_tweaked_subtree(pk_seed, bh, sk_seed, SLH_D - 1, 0)[SLH_H_SUB][0]
    pk = {"key_id": key_id, "alg": ALG_SLH, "pk_seed_hex": pk_seed.hex(), "pk_root_hex": pk_root.hex()}
    pk["thumbprint_sha384_hex"] = compute_slh_pk_thumbprint(pk)
    return {
        "pk": pk,
        "sk": {
            "key_id": key_id,
            "alg": ALG_SLH,
            "pk_seed_hex": pk_seed.hex(),
            "pk_root_hex": pk_root.hex(),
            "sk_seed_hex": sk_seed.hex(),
            "sk_prf_hex": sk_prf.hex(),
        },
    }


def slh_sign_digest(sk_bundle: dict[str, Any], message_digest_48: bytes) -> dict[str, Any]:
    if not isinstance(message_digest_48, (bytes, bytearray)) or len(message_digest_48) != 48:
        raise ValueError("message_digest_48 must be 48 bytes")
    if not isinstance(sk_bundle, dict) or sk_bundle.get("alg") != ALG_SLH:
        raise ValueError("Invalid SLH secret key")
    key_id = sk_bundle.get("key_id")
    pk_seed = decode_lower_hex(sk_bundle.get("pk_seed_hex"), 32)
    pk_root = decode_lower_hex(sk_bundle.get("pk_root_hex"), 32)
    sk_seed = decode_lower_hex(sk_bundle.get("sk_seed_hex"), 32)
    sk_prf = decode_lower_hex(sk_bundle.get("sk_prf_hex"), 32)
    if not valid_kid(key_id) or not (pk_seed and pk_root and sk_seed and sk_prf):
        raise ValueError("Malformed SLH secret key")
    r_rand = hashlib.shake_256(b"HU-SLH-PRF-MSG-v1" + sk_prf + bytes(message_digest_48)).digest(32)
    h_msg = hashlib.shake_256(b"HU-SLH-HMSG-v1" + r_rand + pk_seed + pk_root + bytes(message_digest_48)).digest(16)
    leaf_global = int.from_bytes(h_msg[12:14], "big") & (SLH_TOTAL_LEAVES - 1)
    idx_tree, idx_leaf = leaf_global >> SLH_H_SUB, leaf_global & (SLH_SUB_LEAVES - 1)
    bh = hashlib.sha256(b"HU-SLH-TWEAK-v1" + pk_seed)
    indices = _fors_indices(h_msg[:12])
    fors_sig, roots = [], bytearray()
    for t in range(FORS_K):
        sks = [_tweak(bh, _make_adrs(0, idx_tree, ADRS_FORS_PRF, idx_leaf, 0, (t << FORS_A) + j), sk_seed) for j in range(FORS_LEAVES)]
        cur = [_tweak(bh, _make_adrs(0, idx_tree, ADRS_FORS_TREE, idx_leaf, 0, (t << FORS_A) + j), sks[j]) for j in range(FORS_LEAVES)]
        levels = [cur]
        for h in range(1, FORS_A + 1):
            cur = [
                _tweak(bh, _make_adrs(0, idx_tree, ADRS_FORS_TREE, idx_leaf, h, (t << (FORS_A - h)) + p), cur[2 * p] + cur[2 * p + 1])
                for p in range(len(cur) >> 1)
            ]
            levels.append(cur)
        fors_sig.append({"sk_hex": sks[indices[t]].hex(), "auth_path": [levels[h][(indices[t] >> h) ^ 1].hex() for h in range(FORS_A)]})
        roots.extend(levels[FORS_A][0])
    cur_root = _tweak(bh, _make_adrs(0, idx_tree, ADRS_FORS_ROOTS, idx_leaf), bytes(roots))
    ht_layers = []
    for layer in range(SLH_D):
        wsig = [
            _wots_chain(bh, layer, idx_tree, idx_leaf, c, 0, d, _tweak(bh, _make_adrs(layer, idx_tree, ADRS_WOTS_PRF, idx_leaf, c), sk_seed)).hex()
            for c, d in enumerate(_wots_digits(cur_root))
        ]
        levels = _build_tweaked_subtree(pk_seed, bh, sk_seed, layer, idx_tree)
        ht_layers.append({"wots_sig": wsig, "auth_path": [levels[h][(idx_leaf >> h) ^ 1].hex() for h in range(SLH_H_SUB)]})
        cur_root = levels[SLH_H_SUB][0]
        idx_leaf, idx_tree = idx_tree & (SLH_SUB_LEAVES - 1), idx_tree >> SLH_H_SUB
    return {"alg": ALG_SLH, "key_id": key_id, "r_hex": r_rand.hex(), "fors_sig": fors_sig, "ht_layers": ht_layers}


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
    pk_seed = decode_lower_hex(pk_bundle.get("pk_seed_hex"), 32)
    pk_root = decode_lower_hex(pk_bundle.get("pk_root_hex"), 32)
    r_rand = decode_lower_hex(sig.get("r_hex"), 32)
    fors_sig, ht_layers = sig.get("fors_sig"), sig.get("ht_layers")
    if (
        not (pk_seed and pk_root and r_rand)
        or not isinstance(fors_sig, list)
        or len(fors_sig) != FORS_K
        or not isinstance(ht_layers, list)
        or len(ht_layers) != SLH_D
    ):
        return bool(0)
    h_msg = hashlib.shake_256(b"HU-SLH-HMSG-v1" + r_rand + pk_seed + pk_root + bytes(message_digest_48)).digest(16)
    leaf_global = int.from_bytes(h_msg[12:14], "big") & (SLH_TOTAL_LEAVES - 1)
    idx_tree, idx_leaf = leaf_global >> SLH_H_SUB, leaf_global & (SLH_SUB_LEAVES - 1)
    bh = hashlib.sha256(b"HU-SLH-TWEAK-v1" + pk_seed)
    indices, roots = _fors_indices(h_msg[:12]), bytearray()
    for t in range(FORS_K):
        ent = fors_sig[t]
        if not isinstance(ent, dict):
            return bool(0)
        sk_v, auth = decode_lower_hex(ent.get("sk_hex"), 32), ent.get("auth_path")
        if sk_v is None or not isinstance(auth, list) or len(auth) != FORS_A:
            return bool(0)
        idx = indices[t]
        cur = _tweak(bh, _make_adrs(0, idx_tree, ADRS_FORS_TREE, idx_leaf, 0, (t << FORS_A) + idx), sk_v)
        for h in range(1, FORS_A + 1):
            sib = decode_lower_hex(auth[h - 1], 32)
            if sib is None:
                return bool(0)
            pair = (cur + sib) if (idx & 1) == 0 else (sib + cur)
            idx >>= 1
            cur = _tweak(bh, _make_adrs(0, idx_tree, ADRS_FORS_TREE, idx_leaf, h, (t << (FORS_A - h)) + idx), pair)
        roots.extend(cur)
    cur_root = _tweak(bh, _make_adrs(0, idx_tree, ADRS_FORS_ROOTS, idx_leaf), bytes(roots))
    for layer in range(SLH_D):
        lent = ht_layers[layer]
        if not isinstance(lent, dict):
            return bool(0)
        wsig, auth = lent.get("wots_sig"), lent.get("auth_path")
        if not isinstance(wsig, list) or len(wsig) != WOTS_LEN or not isinstance(auth, list) or len(auth) != SLH_H_SUB:
            return bool(0)
        ends = bytearray()
        for c, d in enumerate(_wots_digits(cur_root)):
            node = decode_lower_hex(wsig[c], 32)
            if node is None:
                return bool(0)
            ends.extend(_wots_chain(bh, layer, idx_tree, idx_leaf, c, d, WOTS_W - 1 - d, node))
        cur, idx = _tweak(bh, _make_adrs(layer, idx_tree, ADRS_WOTS_PK, idx_leaf), bytes(ends)), idx_leaf
        for h in range(1, SLH_H_SUB + 1):
            sib = decode_lower_hex(auth[h - 1], 32)
            if sib is None:
                return bool(0)
            pair = (cur + sib) if (idx & 1) == 0 else (sib + cur)
            idx >>= 1
            cur = _tweak(bh, _make_adrs(layer, idx_tree, ADRS_TREE, 0, h, idx), pair)
        cur_root = cur
        idx_leaf, idx_tree = idx_tree & (SLH_SUB_LEAVES - 1), idx_tree >> SLH_H_SUB
    return hmac.compare_digest(cur_root, pk_root)


def pack_slh_sig_b64u(sig: dict[str, Any]) -> str:
    r_rand = decode_lower_hex(sig.get("r_hex"), 32)
    fors_sig, ht_layers = sig.get("fors_sig"), sig.get("ht_layers")
    if r_rand is None or not isinstance(fors_sig, list) or len(fors_sig) != FORS_K or not isinstance(ht_layers, list) or len(ht_layers) != SLH_D:
        raise ValueError("Invalid SLH signature for packing")
    out = bytearray(r_rand)
    for ent in fors_sig:
        sk_b = decode_lower_hex(ent.get("sk_hex"), 32)
        auth = ent.get("auth_path")
        if sk_b is None or not isinstance(auth, list) or len(auth) != FORS_A:
            raise ValueError("Malformed FORS entry")
        out.extend(sk_b)
        for h_hex in auth:
            hb = decode_lower_hex(h_hex, 32)
            if hb is None:
                raise ValueError("Malformed FORS auth hash")
            out.extend(hb)
    for lent in ht_layers:
        wsig, auth = lent.get("wots_sig"), lent.get("auth_path")
        if not isinstance(wsig, list) or len(wsig) != WOTS_LEN or not isinstance(auth, list) or len(auth) != SLH_H_SUB:
            raise ValueError("Malformed HT entry")
        for wh in wsig:
            wb = decode_lower_hex(wh, 32)
            if wb is None:
                raise ValueError("Malformed WOTS hash")
            out.extend(wb)
        for ah in auth:
            ab = decode_lower_hex(ah, 32)
            if ab is None:
                raise ValueError("Malformed HT auth hash")
            out.extend(ab)
    assert len(out) == SLH_PACKED_BYTES
    return b64u_encode(bytes(out))


def unpack_slh_sig_b64u(key_id: str, b64u_str: Any) -> dict[str, Any] | None:
    raw = b64u_decode_strict(b64u_str)
    if raw is None or len(raw) != SLH_PACKED_BYTES or not valid_kid(key_id):
        return None
    r_hex = raw[:32].hex()
    off = 32
    fors_sig = []
    for _ in range(FORS_K):
        sk_hex = raw[off : off + 32].hex()
        off += 32
        auth = []
        for _ in range(FORS_A):
            auth.append(raw[off : off + 32].hex())
            off += 32
        fors_sig.append({"sk_hex": sk_hex, "auth_path": auth})
    ht_layers = []
    for _ in range(SLH_D):
        wsig = []
        for _ in range(WOTS_LEN):
            wsig.append(raw[off : off + 32].hex())
            off += 32
        auth = []
        for _ in range(SLH_H_SUB):
            auth.append(raw[off : off + 32].hex())
            off += 32
        ht_layers.append({"wots_sig": wsig, "auth_path": auth})
    return {"alg": ALG_SLH, "key_id": key_id, "r_hex": r_hex, "fors_sig": fors_sig, "ht_layers": ht_layers}


def run_primitives_self_test() -> dict[str, Any]:
    seed = hashlib.sha384(b"HU-PQC-PRIMITIVES-KAT-SEED-v1").digest()
    msg48 = hashlib.sha384(b"HU-PQC-PRIMITIVES-KAT-MSG-v1").digest()
    lk = derive_lattice_keypair(seed, "kat:mldsa")
    sk = derive_slh_keypair(seed, "kat:slhdsa")
    ek = derive_classical_keypair(seed, "kat:es256", "ES256")
    ls = lattice_sign_digest(lk["sk"], msg48)
    ss = slh_sign_digest(sk["sk"], msg48)
    es = classical_sign_digest(ek["sk"], msg48)
    ls_u = unpack_lattice_sig_b64u("kat:mldsa", pack_lattice_sig_b64u(ls))
    ss_u = unpack_slh_sig_b64u("kat:slhdsa", pack_slh_sig_b64u(ss))
    ok = (
        ls_u is not None
        and ss_u is not None
        and lattice_verify_digest(lk["pk"], msg48, ls_u)
        and slh_verify_digest(sk["pk"], msg48, ss_u)
        and classical_verify_digest(ek["pk"], msg48, es)
    )
    return {"self_test_only": bool(1), "all_passed": ok}


if __name__ == "__main__":
    r = run_primitives_self_test()
    assert r["all_passed"]
    sys.stdout.write(json.dumps(r, sort_keys=bool(1)) + "\n")
