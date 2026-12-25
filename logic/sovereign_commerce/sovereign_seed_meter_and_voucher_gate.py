# SPDX-FileCopyrightText: 2026 David Porto Baraldés (Homo Universalis / Viveka)
# SPDX-License-Identifier: Apache-2.0
"""Cathedral 4 (M4): Sovereign Seed Meter and Single-Call Voucher Gate."""

from __future__ import annotations

import hashlib
import hmac
import re
from typing import Any
import unicodedata

import sys as _hu_sy; _hu_sy.path.append(__file__.rsplit("/", 1)[0] + "/../..")
from logic.sovereign_commerce import commerce_jcs_crypto_pricing_kernel as m1

CostZeroStopError = m1.CostZeroStopError
SEED_METER_PROTOCOL_ID: str = "hu-sovereign-seed-meter-v1"

__all__ = [
    "SEED_METER_PROTOCOL_ID",
    "issue_prepaid_seed_allowance_token",
    "meter_and_deduct_sku_seeds_cow",
    "build_direct_orbit_topup_options",
    "run_self_tests",
]

_MAX_I53: int = (1 << 53) - 1
_MAX_CAP: int = 4096
_ORBITS: dict[str, tuple[int, int]] = {
    "earth": (8, 8000),
    "lunar": (24, 24000),
    "solar": (72, 72000),
}
_ORBIT_TITLES: dict[str, dict[str, str]] = {
    "ca": {
        "earth": "Òrbita Terra (8.000 Llavors)",
        "lunar": "Òrbita Lunar (24.000 Llavors)",
        "solar": "Òrbita Solar (72.000 Llavors)",
    },
    "es": {
        "earth": "Órbita Tierra (8.000 Semillas)",
        "lunar": "Órbita Lunar (24.000 Semillas)",
        "solar": "Órbita Solar (72.000 Semillas)",
    },
    "en": {
        "earth": "Earth Orbit (8,000 Seeds)",
        "lunar": "Lunar Orbit (24,000 Seeds)",
        "solar": "Solar Orbit (72,000 Seeds)",
    },
    "fr": {
        "earth": "Orbite Terre (8 000 Graines)",
        "lunar": "Orbite Lunaire (24 000 Graines)",
        "solar": "Orbite Solaire (72 000 Graines)",
    },
}

_RE_VVK_CANON = re.compile(r"\AVVK-[A-Z0-9]{4}-[A-Z0-9]{4}\Z")
_RE_SAFE_ID = re.compile(r"\A[A-Za-z0-9._:-]{1,128}\Z")
_RE_CURRENCY = re.compile(r"\A[A-Za-z0-9_-]{2,16}\Z")
_RE_LANG = re.compile(r"\A[a-z]{2}\Z")
_RE_HEX2 = re.compile(r"\A[0-9A-Fa-f]{2}\Z")
_RE_HOST_LABEL = re.compile(r"\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
_RE_VVK_PII_FOLDED = re.compile(r"VVK[A-Z0-9]{8}")
_HOMOGLYPH_MAP = str.maketrans(
    "АВЕКМНОРСТУХІѴѲΑΒΕΖΗΙΚΜΝΟΡΤΥΧ",
    "ABEKMHOPCTYXIV0ABEZHIKMNOPTYX",
)

_ED_P: int = (1 << 255) - 19
_ED_D: int = (-0x1DB41 * pow(0x1DB42, _ED_P - 2, _ED_P)) % _ED_P
_ED_D2: int = (2 * _ED_D) % _ED_P
_ED_BY: int = (4 * pow(5, _ED_P - 2, _ED_P)) % _ED_P

_TOKEN_BUNDLE_KEYS = frozenset({"claims", "signature_b64u"})
_CLAIM_KEYS = frozenset(
    {
        "protocol",
        "token_id",
        "vvk_fp",
        "issuer_pk_fp",
        "orbit_tier",
        "initial_seeds",
        "issued_at_s",
        "expires_at_s",
        "token_nonce_b64u",
    }
)
_LEDGER_KEYS = frozenset(
    {"protocol", "balances", "token_bindings", "receipts", "receipt_order", "merkle_root_b64u"}
)
_BINDING_KEYS = frozenset(
    {"vvk_fp", "issuer_pk_fp", "orbit_tier", "initial_seeds", "issued_at_s", "expires_at_s"}
)
_RECEIPT_KEYS = frozenset(
    {
        "protocol",
        "request_id",
        "token_id",
        "vvk_fp",
        "orbit_tier",
        "sku_id",
        "deducted_seeds",
        "prior_seeds",
        "remaining_seeds",
        "now_s",
        "req_hash_b64u",
        "leaf_index",
        "leaf_b64u",
        "tree_size_at_commit",
        "merkle_root_b64u",
        "inclusion_proof_b64u",
        "idempotent_replay",
    }
)


def _is_i53(val: Any, lo: int = 0) -> bool:
    return type(val) is int and lo <= val <= _MAX_I53


def _ct_eq(a: str, b: str) -> bool:
    return type(a) is str and type(b) is str and hmac.compare_digest(a.encode(), b.encode())


def _ct_eq_bytes(a: bytes, b: bytes) -> bool:
    return type(a) is bytes and type(b) is bytes and hmac.compare_digest(a, b)


def _chk_dict(obj: Any, keys: frozenset[str] | None, code: str) -> dict[str, Any]:
    if type(obj) is not dict or any(type(k) is not str for k in obj):
        raise CostZeroStopError(code)
    if keys is not None and set(obj) != keys:
        raise CostZeroStopError(code)
    return obj


def _jcs_bytes(obj: Any, code: str = "INVALID_INPUT") -> bytes:
    try:
        return m1.canonicalize_jcs(obj)
    except (CostZeroStopError, ValueError, TypeError, OverflowError) as exc:
        raise CostZeroStopError(code) from exc


def _b64u_enc(raw: bytes, code: str = "INVALID_ENCODING") -> str:
    if type(raw) is not bytes:
        raise CostZeroStopError(code)
    try:
        return m1.b64url_encode(raw)
    except (CostZeroStopError, ValueError, TypeError) as exc:
        raise CostZeroStopError(code) from exc


def _b64u_dec(s: Any, expected_len: int | None = None, code: str = "INVALID_ENCODING") -> bytes:
    if type(s) is not str:
        raise CostZeroStopError(code)
    try:
        raw = m1.b64url_decode(s)
    except (CostZeroStopError, ValueError, TypeError) as exc:
        raise CostZeroStopError(code) from exc
    if expected_len is not None and len(raw) != expected_len:
        raise CostZeroStopError(code)
    return raw


def _ed_base_point() -> tuple[int, int, int, int]:
    y = _ED_BY
    y2 = (y * y) % _ED_P
    u, v = (y2 - 1) % _ED_P, (_ED_D * y2 + 1) % _ED_P
    v3 = (v * v * v) % _ED_P
    x = (u * v3 * pow(u * v3 * v3 * v, (_ED_P - 5) // 8, _ED_P)) % _ED_P
    if (v * x * x) % _ED_P == (-u % _ED_P):
        x = (x * pow(2, (_ED_P - 1) // 4, _ED_P)) % _ED_P
    x = (_ED_P - x) if (x & 1) else x
    return (x, y, 1, (x * y) % _ED_P)


_ED_B = _ed_base_point()


def _ed_add(p1: tuple[int, int, int, int], p2: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a, b = ((y1 - x1) * (y2 - x2)) % _ED_P, ((y1 + x1) * (y2 + x2)) % _ED_P
    c, d = (t1 * _ED_D2 * t2) % _ED_P, (2 * z1 * z2) % _ED_P
    e, f, g, h = (b - a) % _ED_P, (d - c) % _ED_P, (d + c) % _ED_P, (b + a) % _ED_P
    return ((e * f) % _ED_P, (g * h) % _ED_P, (f * g) % _ED_P, (e * h) % _ED_P)


def _cswap4(
    bit: int, r0: tuple[int, int, int, int], r1: tuple[int, int, int, int]
) -> tuple[tuple[int, int, int, int], tuple[int, int, int, int]]:
    m = -bit
    d0, d1, d2, d3 = m & (r0[0] ^ r1[0]), m & (r0[1] ^ r1[1]), m & (r0[2] ^ r1[2]), m & (r0[3] ^ r1[3])
    return (
        (r0[0] ^ d0, r0[1] ^ d1, r0[2] ^ d2, r0[3] ^ d3),
        (r1[0] ^ d0, r1[1] ^ d1, r1[2] ^ d2, r1[3] ^ d3),
    )


def _seed_to_pk32(seed32: bytes) -> bytes:
    if type(seed32) is not bytes or len(seed32) != 32 or _ct_eq_bytes(seed32, b"\x00" * 32):
        raise CostZeroStopError("INVALID_INPUT")
    h = bytearray(hashlib.sha512(seed32).digest()[:32])
    h[0] &= 248
    h[31] = (h[31] & 127) | 64
    scalar = int.from_bytes(h, "little")
    r0, r1 = (0, 1, 1, 0), _ED_B
    for i in range(254, -1, -1):
        bit = (scalar >> i) & 1
        r0, r1 = _cswap4(bit, r0, r1)
        r1 = _ed_add(r0, r1)
        r0 = _ed_add(r0, r0)
        r0, r1 = _cswap4(bit, r0, r1)
    z_inv = pow(r0[2], _ED_P - 2, _ED_P)
    ax, ay = (r0[0] * z_inv) % _ED_P, (r0[1] * z_inv) % _ED_P
    return (ay | ((ax & 1) << 255)).to_bytes(32, "little")


def _strict_pct_unquote_once(text: str) -> str:
    if "%" not in text:
        return text
    out, i, n = bytearray(), 0, len(text)
    while i < n:
        if text[i] == "%":
            hx = text[i + 1 : i + 3]
            if len(hx) != 2 or not _RE_HEX2.match(hx):
                raise CostZeroStopError("PII_LEAK_BLOCKED")
            out.append(int(hx, 16))
            i += 3
        else:
            out.extend(text[i].encode("utf-8"))
            i += 1
    try:
        return out.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise CostZeroStopError("PII_LEAK_BLOCKED") from exc


def _check_no_pii(*vals: str, allow_slash: bool = False) -> None:
    bad_cats = ("Cc", "Cf", "Cs", "Zl", "Zp")
    for val in vals:
        if type(val) is not str or not (1 <= len(val) <= 256):
            raise CostZeroStopError("INVALID_INPUT")
        if "@" in val or "\\" in val or any(unicodedata.category(c) in bad_cats for c in val):
            raise CostZeroStopError("PII_LEAK_BLOCKED")
        u2 = _strict_pct_unquote_once(_strict_pct_unquote_once(val))
        if "%" in u2 or "@" in u2 or "\\" in u2 or any(unicodedata.category(c) in bad_cats for c in u2):
            raise CostZeroStopError("PII_LEAK_BLOCKED")
        norm = unicodedata.normalize("NFKC", u2)
        if "@" in norm or "\\" in norm or ".." in norm or (not allow_slash and "/" in norm):
            raise CostZeroStopError("PII_LEAK_BLOCKED")
        folded = "".join(
            c for c in norm if unicodedata.category(c) not in ("Mn", "Me", "Mc")
        ).upper().translate(_HOMOGLYPH_MAP)
        alnum = "".join(c for c in folded if ("A" <= c <= "Z") or ("0" <= c <= "9"))
        if _RE_VVK_PII_FOLDED.search(alnum):
            raise CostZeroStopError("PII_LEAK_BLOCKED")


def _validate_safe_id(val: Any) -> str:
    if type(val) is not str or not (1 <= len(val) <= 128):
        raise CostZeroStopError("INVALID_INPUT")
    _check_no_pii(val)
    if not _RE_SAFE_ID.match(val):
        raise CostZeroStopError("INVALID_INPUT")
    return val


def _pk_fp(pk32: bytes) -> str:
    return _b64u_enc(hashlib.sha384(b"HU-ISSUER-PK-v1|" + pk32).digest())


def _hash_jcs_b64u(tag: bytes, items: list[Any], code: str = "INVALID_INPUT") -> str:
    return _b64u_enc(hashlib.sha384(tag + _jcs_bytes(items, code)).digest(), code)


def _compute_tid(
    vvk_fp: str, pk_fp: str, tier: str, seeds: int, iat: int, exp: int, nonce: str
) -> str:
    return _hash_jcs_b64u(
        b"HU-TOKEN-ID-v1|",
        [SEED_METER_PROTOCOL_ID, vvk_fp, pk_fp, tier, seeds, iat, exp, nonce],
    )


def _compute_req_hash(
    tid: str, vvk_fp: str, tier: str, sku: str, seeds: int, rid: str
) -> str:
    return _hash_jcs_b64u(
        b"HU-SEED-REQ-v1|",
        [SEED_METER_PROTOCOL_ID, tid, vvk_fp, tier, sku, seeds, rid],
    )


def _compute_leaf(
    idx: int, rid: str, tid: str, vvk_fp: str, tier: str, sku: str,
    pri: int, ded: int, rem: int, rhash: str, now_s: int,
) -> bytes:
    payload = [idx, rid, tid, vvk_fp, tier, sku, pri, ded, rem, rhash, now_s]
    return hashlib.sha384(b"HU-SEED-LEAF-v1|" + _jcs_bytes(payload, "COW_TAMPER_DETECTED")).digest()


def _m_root(leaves: list[bytes]) -> bytes:
    try:
        return m1.rfc6962_merkle_root_sha384(leaves)
    except (CostZeroStopError, ValueError, TypeError) as exc:
        raise CostZeroStopError("COW_TAMPER_DETECTED") from exc


def _m_proof(leaves: list[bytes], index: int) -> list[bytes]:
    try:
        return m1.rfc6962_inclusion_proof_sha384(leaves, index)
    except (CostZeroStopError, ValueError, TypeError) as exc:
        raise CostZeroStopError("COW_TAMPER_DETECTED") from exc


def _m_verify(leaf: bytes, idx: int, tsz: int, proof: list[bytes], root: bytes) -> bool:
    try:
        return m1.verify_rfc6962_inclusion_proof_sha384(leaf, idx, tsz, proof, root) is True
    except (CostZeroStopError, ValueError, TypeError):
        return False


def _frontier_push(frontier: list[tuple[int, bytes]], leaf: bytes) -> bytes:
    cur, lvl = hashlib.sha384(b"\x00" + leaf).digest(), 0
    while frontier and frontier[-1][0] == lvl:
        cur = hashlib.sha384(b"\x01" + frontier.pop()[1] + cur).digest()
        lvl += 1
    frontier.append((lvl, cur))
    acc = frontier[-1][1]
    for i in range(len(frontier) - 2, -1, -1):
        acc = hashlib.sha384(b"\x01" + frontier[i][1] + acc).digest()
    return acc


def issue_prepaid_seed_allowance_token(
    account_vvk: str,
    orbit_tier: str,
    initial_seeds: int,
    issued_at_s: int,
    expires_at_s: int,
    issuer_seed32: bytes,
) -> dict[str, Any]:
    """Issue an Ed25519-signed prepaid Orbit Seed capability token (Rule 14 Zero-PII)."""
    if type(account_vvk) is not str or not _RE_VVK_CANON.match(account_vvk):
        raise CostZeroStopError("INVALID_INPUT")
    if type(orbit_tier) is not str or orbit_tier not in _ORBITS:
        raise CostZeroStopError("INVALID_INPUT")
    if not _is_i53(initial_seeds, 1) or initial_seeds != _ORBITS[orbit_tier][1]:
        raise CostZeroStopError("INVALID_INPUT")
    if not (_is_i53(issued_at_s, 0) and _is_i53(expires_at_s, 1) and expires_at_s > issued_at_s):
        raise CostZeroStopError("INVALID_INPUT")

    pk32 = _seed_to_pk32(issuer_seed32)
    issuer_pk_fp = _pk_fp(pk32)
    sk_vvk = hashlib.sha512(b"HU-VVK-HMAC-KEY-v1|" + issuer_seed32).digest()
    vvk_fp = _b64u_enc(
        hmac.new(sk_vvk, b"HU-VVK-FP-v1|" + pk32 + b"|" + account_vvk.encode("ascii"), hashlib.sha384).digest()
    )
    sk_nc = hashlib.sha512(b"HU-NONCE-HMAC-KEY-v1|" + issuer_seed32).digest()
    nc_ctx = _jcs_bytes([vvk_fp, issuer_pk_fp, orbit_tier, initial_seeds, issued_at_s, expires_at_s])
    nonce_b64u = _b64u_enc(hmac.new(sk_nc, b"HU-TOKEN-NONCE-v1|" + nc_ctx, hashlib.sha384).digest())
    token_id = _compute_tid(vvk_fp, issuer_pk_fp, orbit_tier, initial_seeds, issued_at_s, expires_at_s, nonce_b64u)

    claims: dict[str, Any] = {
        "protocol": SEED_METER_PROTOCOL_ID,
        "token_id": token_id,
        "vvk_fp": vvk_fp,
        "issuer_pk_fp": issuer_pk_fp,
        "orbit_tier": orbit_tier,
        "initial_seeds": initial_seeds,
        "issued_at_s": issued_at_s,
        "expires_at_s": expires_at_s,
        "token_nonce_b64u": nonce_b64u,
    }
    try:
        sig64 = m1.ed25519_sign(issuer_seed32, b"HU-SEED-TOKEN-v1|" + _jcs_bytes(claims))
    except (CostZeroStopError, ValueError, TypeError) as exc:
        raise CostZeroStopError("INVALID_INPUT") from exc
    if type(sig64) is not bytes or len(sig64) != 64:
        raise CostZeroStopError("INVALID_INPUT")
    return {"claims": claims, "signature_b64u": _b64u_enc(sig64)}


def _verify_token_bundle(token_bundle: Any, now_s: int, issuer_pubkey32: Any) -> dict[str, Any]:
    if not _is_i53(now_s, 0):
        raise CostZeroStopError("INVALID_INPUT")
    if type(issuer_pubkey32) is not bytes or len(issuer_pubkey32) != 32 or _ct_eq_bytes(issuer_pubkey32, b"\x00" * 32):
        raise CostZeroStopError("FORGED_SIGNATURE")
    _chk_dict(token_bundle, _TOKEN_BUNDLE_KEYS, "FORGED_SIGNATURE")
    claims = _chk_dict(token_bundle["claims"], _CLAIM_KEYS, "FORGED_SIGNATURE")
    if any(not ((type(v) is str and len(v) <= 256) or _is_i53(v, 0)) for v in claims.values()):
        raise CostZeroStopError("FORGED_SIGNATURE")

    sig64 = _b64u_dec(token_bundle["signature_b64u"], 64, "FORGED_SIGNATURE")
    try:
        sig_ok = m1.ed25519_verify(issuer_pubkey32, b"HU-SEED-TOKEN-v1|" + _jcs_bytes(claims, "FORGED_SIGNATURE"), sig64) is True
    except (CostZeroStopError, ValueError, TypeError) as exc:
        raise CostZeroStopError("FORGED_SIGNATURE") from exc
    if not sig_ok:
        raise CostZeroStopError("FORGED_SIGNATURE")

    tier, init_s = claims["orbit_tier"], claims["initial_seeds"]
    iat, exp = claims["issued_at_s"], claims["expires_at_s"]
    if (
        not _ct_eq(claims["protocol"], SEED_METER_PROTOCOL_ID)
        or type(tier) is not str
        or tier not in _ORBITS
        or not _is_i53(init_s, 1)
        or init_s != _ORBITS[tier][1]
        or not (_is_i53(iat, 0) and _is_i53(exp, 1) and exp > iat)
    ):
        raise CostZeroStopError("TOKEN_TAMPERED")

    vvk_fp, pk_fp, nonce, tid = claims["vvk_fp"], claims["issuer_pk_fp"], claims["token_nonce_b64u"], claims["token_id"]
    for fld in (vvk_fp, pk_fp, nonce, tid):
        _b64u_dec(fld, 48, "TOKEN_TAMPERED")
    if not _ct_eq(pk_fp, _pk_fp(issuer_pubkey32)):
        raise CostZeroStopError("FORGED_SIGNATURE")
    if not _ct_eq(tid, _compute_tid(vvk_fp, pk_fp, tier, init_s, iat, exp, nonce)):
        raise CostZeroStopError("TOKEN_TAMPERED")
    if not (iat <= now_s < exp):
        raise CostZeroStopError("TOKEN_EXPIRED")
    return dict(claims)


def _clone_and_audit_ledger(ledger_state: dict[str, Any] | None) -> tuple[dict[str, Any], list[bytes]]:
    if ledger_state is None:
        return (
            {
                "protocol": SEED_METER_PROTOCOL_ID,
                "balances": {},
                "token_bindings": {},
                "receipts": {},
                "receipt_order": [],
                "merkle_root_b64u": _b64u_enc(_m_root([])),
            },
            [],
        )

    _chk_dict(ledger_state, _LEDGER_KEYS, "COW_TAMPER_DETECTED")
    if not _ct_eq(ledger_state["protocol"], SEED_METER_PROTOCOL_ID):
        raise CostZeroStopError("COW_TAMPER_DETECTED")
    in_bal = _chk_dict(ledger_state["balances"], None, "COW_TAMPER_DETECTED")
    in_bind = _chk_dict(ledger_state["token_bindings"], None, "COW_TAMPER_DETECTED")
    in_rec = _chk_dict(ledger_state["receipts"], None, "COW_TAMPER_DETECTED")
    in_ord = ledger_state["receipt_order"]
    in_root = ledger_state["merkle_root_b64u"]
    _b64u_dec(in_root, 48, "COW_TAMPER_DETECTED")
    if (
        type(in_ord) is not list
        or len(in_ord) > _MAX_CAP
        or len(in_ord) != len(in_rec)
        or len(in_bind) > _MAX_CAP
        or set(in_bal) != set(in_bind)
    ):
        raise CostZeroStopError("COW_TAMPER_DETECTED")

    c_bal: dict[str, int] = {}
    c_bind: dict[str, dict[str, Any]] = {}
    run_bal: dict[str, int] = {}
    for tid, bind in in_bind.items():
        _b64u_dec(tid, 48, "COW_TAMPER_DETECTED")
        _chk_dict(bind, _BINDING_KEYS, "COW_TAMPER_DETECTED")
        b_tier, b_init, b_iat, b_exp = bind["orbit_tier"], bind["initial_seeds"], bind["issued_at_s"], bind["expires_at_s"]
        if (
            type(b_tier) is not str
            or b_tier not in _ORBITS
            or not _is_i53(b_init, 1)
            or b_init != _ORBITS[b_tier][1]
            or not (_is_i53(b_iat, 0) and _is_i53(b_exp, 1) and b_exp > b_iat)
        ):
            raise CostZeroStopError("COW_TAMPER_DETECTED")
        _b64u_dec(bind["vvk_fp"], 48, "COW_TAMPER_DETECTED")
        _b64u_dec(bind["issuer_pk_fp"], 48, "COW_TAMPER_DETECTED")
        bv = in_bal[tid]
        if not _is_i53(bv, 0) or bv > b_init:
            raise CostZeroStopError("COW_TAMPER_DETECTED")
        c_bal[tid] = bv
        c_bind[tid] = dict(bind)
        run_bal[tid] = b_init

    c_rec: dict[str, dict[str, Any]] = {}
    c_ord: list[str] = []
    seen: set[str] = set()
    leaves: list[bytes] = []
    frontier: list[tuple[int, bytes]] = []

    for idx, rid in enumerate(in_ord):
        if type(rid) is not str or rid in seen or rid not in in_rec or not _RE_SAFE_ID.match(rid):
            raise CostZeroStopError("COW_TAMPER_DETECTED")
        _check_no_pii(rid)
        seen.add(rid)
        rec = _chk_dict(in_rec[rid], _RECEIPT_KEYS, "COW_TAMPER_DETECTED")
        r_tid, r_sku = rec["token_id"], rec["sku_id"]
        if (
            not _ct_eq(rec["protocol"], SEED_METER_PROTOCOL_ID)
            or not _ct_eq(rec["request_id"], rid)
            or rec["idempotent_replay"] is not False
            or type(r_tid) is not str
            or r_tid not in c_bind
            or type(r_sku) is not str
            or not _RE_SAFE_ID.match(r_sku)
        ):
            raise CostZeroStopError("COW_TAMPER_DETECTED")
        _check_no_pii(r_sku)
        tb = c_bind[r_tid]
        r_ded, r_pri, r_rem, r_now = rec["deducted_seeds"], rec["prior_seeds"], rec["remaining_seeds"], rec["now_s"]
        if (
            not _ct_eq(rec["vvk_fp"], tb["vvk_fp"])
            or rec["orbit_tier"] != tb["orbit_tier"]
            or not (_is_i53(r_ded, 1) and _is_i53(r_pri, 0) and _is_i53(r_rem, 0) and _is_i53(r_now, 0))
            or not (tb["issued_at_s"] <= r_now < tb["expires_at_s"])
            or rec["leaf_index"] != idx
            or rec["tree_size_at_commit"] != idx + 1
            or r_pri != run_bal[r_tid]
            or r_pri - r_ded != r_rem
        ):
            raise CostZeroStopError("COW_TAMPER_DETECTED")
        run_bal[r_tid] = r_rem

        exp_rh = _compute_req_hash(r_tid, tb["vvk_fp"], tb["orbit_tier"], r_sku, r_ded, rid)
        leaf = _compute_leaf(idx, rid, r_tid, tb["vvk_fp"], tb["orbit_tier"], r_sku, r_pri, r_ded, r_rem, exp_rh, r_now)
        exp_lb = _b64u_enc(leaf, "COW_TAMPER_DETECTED")
        if not (_ct_eq(rec["req_hash_b64u"], exp_rh) and _ct_eq(rec["leaf_b64u"], exp_lb)):
            raise CostZeroStopError("COW_TAMPER_DETECTED")
        leaves.append(leaf)
        exp_sr = _frontier_push(frontier, leaf)
        sr_raw = _b64u_dec(rec["merkle_root_b64u"], 48, "COW_TAMPER_DETECTED")
        in_pf = rec["inclusion_proof_b64u"]
        if not _ct_eq_bytes(sr_raw, exp_sr) or type(in_pf) is not list or len(in_pf) > (idx + 1).bit_length():
            raise CostZeroStopError("COW_TAMPER_DETECTED")
        pf_raw = [_b64u_dec(nd, 48, "COW_TAMPER_DETECTED") for nd in in_pf]
        if not _m_verify(leaf, idx, idx + 1, pf_raw, sr_raw):
            raise CostZeroStopError("COW_TAMPER_DETECTED")

        cp_rec = dict(rec)
        cp_rec["inclusion_proof_b64u"] = list(in_pf)
        c_ord.append(rid)
        c_rec[rid] = cp_rec

    if any(c_bal[t] != b for t, b in run_bal.items()):
        raise CostZeroStopError("COW_TAMPER_DETECTED")
    comp_root = _b64u_enc(_m_root(leaves), "COW_TAMPER_DETECTED")
    if not _ct_eq(in_root, comp_root) or (leaves and not _ct_eq(c_rec[c_ord[-1]]["merkle_root_b64u"], comp_root)):
        raise CostZeroStopError("COW_TAMPER_DETECTED")

    return (
        {
            "protocol": SEED_METER_PROTOCOL_ID,
            "balances": c_bal,
            "token_bindings": c_bind,
            "receipts": c_rec,
            "receipt_order": c_ord,
            "merkle_root_b64u": comp_root,
        },
        leaves,
    )


def meter_and_deduct_sku_seeds_cow(
    ledger_state: dict[str, Any] | None,
    token_bundle: dict[str, Any],
    sku_id: str,
    required_seeds: int,
    request_id: str,
    now_s: int,
    issuer_pubkey32: bytes,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Verify Ed25519 Orbit token and deduct SKU seeds under strict CoW conservation."""
    claims = _verify_token_bundle(token_bundle, now_s, issuer_pubkey32)
    clean_sku, clean_rid = _validate_safe_id(sku_id), _validate_safe_id(request_id)
    if not _is_i53(required_seeds, 1):
        raise CostZeroStopError("INVALID_INPUT")

    cloned, leaves = _clone_and_audit_ledger(ledger_state)
    tid, vvk_fp, tier = claims["token_id"], claims["vvk_fp"], claims["orbit_tier"]
    bind_obj = {k: claims[k] for k in _BINDING_KEYS}

    if tid in cloned["token_bindings"]:
        eb = cloned["token_bindings"][tid]
        if any(not _ct_eq(eb[k], bind_obj[k]) if type(eb[k]) is str else eb[k] != bind_obj[k] for k in _BINDING_KEYS):
            raise CostZeroStopError("COW_TAMPER_DETECTED")

    req_hash = _compute_req_hash(tid, vvk_fp, tier, clean_sku, required_seeds, clean_rid)
    if clean_rid in cloned["receipts"]:
        st_rec = cloned["receipts"][clean_rid]
        exact = _ct_eq(req_hash, st_rec["req_hash_b64u"])
        if not exact:
            raise CostZeroStopError("CONFLICTING_REQUEST_ID_REPLAY")
        cur_rt = _b64u_dec(cloned["merkle_root_b64u"], 48, "COW_TAMPER_DETECTED")
        cur_pf = _m_proof(leaves, st_rec["leaf_index"])
        if not _m_verify(leaves[st_rec["leaf_index"]], st_rec["leaf_index"], len(leaves), cur_pf, cur_rt):
            raise CostZeroStopError("COW_TAMPER_DETECTED")
        rep = dict(st_rec)
        rep["inclusion_proof_b64u"] = list(st_rec["inclusion_proof_b64u"])
        rep["current_merkle_root_b64u"] = cloned["merkle_root_b64u"]
        rep["current_inclusion_proof_b64u"] = [_b64u_enc(p) for p in cur_pf]
        rep["idempotent_replay"] = exact
        return (cloned, rep)

    if len(cloned["receipt_order"]) >= _MAX_CAP:
        raise CostZeroStopError("LEDGER_CAPACITY_EXCEEDED")
    if tid not in cloned["token_bindings"]:
        if len(cloned["token_bindings"]) >= _MAX_CAP:
            raise CostZeroStopError("LEDGER_CAPACITY_EXCEEDED")
        cloned["token_bindings"][tid] = bind_obj
        cloned["balances"][tid] = claims["initial_seeds"]

    prior = cloned["balances"][tid]
    if prior < required_seeds:
        raise CostZeroStopError("INSUFFICIENT_SEEDS")

    rem = prior - required_seeds
    l_idx = len(leaves)
    n_leaf = _compute_leaf(l_idx, clean_rid, tid, vvk_fp, tier, clean_sku, prior, required_seeds, rem, req_hash, now_s)
    n_leaves = [*leaves, n_leaf]
    n_rt_raw, n_pf_raw = _m_root(n_leaves), _m_proof(n_leaves, l_idx)
    if not _m_verify(n_leaf, l_idx, len(n_leaves), n_pf_raw, n_rt_raw):
        raise CostZeroStopError("COW_TAMPER_DETECTED")

    n_rt_b64u = _b64u_enc(n_rt_raw)
    n_pf_b64u = [_b64u_enc(p) for p in n_pf_raw]
    is_replay = clean_rid in cloned["receipts"]
    new_rec: dict[str, Any] = {
        "protocol": SEED_METER_PROTOCOL_ID,
        "request_id": clean_rid,
        "token_id": tid,
        "vvk_fp": vvk_fp,
        "orbit_tier": tier,
        "sku_id": clean_sku,
        "deducted_seeds": required_seeds,
        "prior_seeds": prior,
        "remaining_seeds": rem,
        "now_s": now_s,
        "req_hash_b64u": req_hash,
        "leaf_index": l_idx,
        "leaf_b64u": _b64u_enc(n_leaf),
        "tree_size_at_commit": len(n_leaves),
        "merkle_root_b64u": n_rt_b64u,
        "inclusion_proof_b64u": n_pf_b64u,
        "idempotent_replay": is_replay,
    }
    cloned["balances"][tid] = rem
    cloned["receipt_order"].append(clean_rid)
    cloned["receipts"][clean_rid] = new_rec
    cloned["merkle_root_b64u"] = n_rt_b64u

    ret_rec = dict(new_rec)
    ret_rec["inclusion_proof_b64u"] = list(n_pf_b64u)
    return (cloned, ret_rec)


def _validate_https_origin(origin: Any) -> str:
    if type(origin) is not str or not (9 <= len(origin) <= 256):
        raise CostZeroStopError("INVALID_INPUT")
    _check_no_pii(origin, allow_slash=True)
    if not origin.startswith("https://"):
        raise CostZeroStopError("INVALID_INPUT")
    rest = origin[8:]
    if not rest or any(c in rest for c in "/?#@[ ] \t"):
        raise CostZeroStopError("INVALID_INPUT")
    if ":" in rest:
        parts = rest.split(":")
        if len(parts) != 2 or not parts[1].isascii() or not parts[1].isdigit() or parts[1].startswith("0"):
            raise CostZeroStopError("INVALID_INPUT")
        if not (1 <= int(parts[1]) <= 65535):
            raise CostZeroStopError("INVALID_INPUT")
        raw_host, port_sfx = parts[0], f":{parts[1]}"
    else:
        raw_host, port_sfx = rest, ""
    if not raw_host.isascii():
        raise CostZeroStopError("INVALID_INPUT")
    host = raw_host.lower()
    labels = host.split(".")
    if (
        not host
        or len(host) > 253
        or (len(labels) < 2 and host != "localhost")
        or any(not _RE_HOST_LABEL.match(lb) for lb in labels)
    ):
        raise CostZeroStopError("INVALID_INPUT")
    return f"https://{host}{port_sfx}"


def build_direct_orbit_topup_options(origin: str, currency: str, lang: str) -> list[dict[str, Any]]:
    """Build localized Earth/Lunar/Solar Orbit top-up descriptors quoted via m1."""
    clean_origin = _validate_https_origin(origin)
    if type(currency) is not str or type(lang) is not str:
        raise CostZeroStopError("INVALID_INPUT")
    _check_no_pii(currency, lang)
    if not _RE_CURRENCY.match(currency) or not _RE_LANG.match(lang):
        raise CostZeroStopError("INVALID_INPUT")

    eff_lang = lang if lang in _ORBIT_TITLES else "en"
    titles = _ORBIT_TITLES[eff_lang]
    out: list[dict[str, Any]] = []
    for tier in ("earth", "lunar", "solar"):
        eur_int, seeds_int = _ORBITS[tier]
        raw_quote = None
        for ccy in (currency.upper(), currency):
            try:
                raw_quote = m1.quote_sku_atomic_and_fiat(eur_int, ccy)
                break
            except (CostZeroStopError, ValueError, TypeError):
                pass
        if type(raw_quote) is not dict:
            raise CostZeroStopError("INVALID_INPUT")
        out.append(
            {
                "orbit_tier": tier,
                "portal_url": f"{clean_origin}/o/{tier}/web/portal",
                "seeds": seeds_int,
                "eur": eur_int,
                "lang": eff_lang,
                "title": titles[tier],
                "quote": dict(raw_quote),
            }
        )
    return out


def _expect_err(code: str, fn: Any, *args: Any) -> bool:
    try:
        fn(*args)
    except CostZeroStopError as exc:
        return not code or code in str(exc)
    return False


def run_self_tests() -> dict[str, Any]:
    """Execute exhaustive 8/8 mutant matrix (M01..M08) and return dynamic WO-13 report."""
    sk1, sk2 = bytes.fromhex("3b" * 16 + "9c" * 16), bytes.fromhex("7a" * 16 + "1e" * 16)
    pk1, pk2 = _seed_to_pk32(sk1), _seed_to_pk32(sk2)
    rfc_sk = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    rfc_pk = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    vvk_s = "VVK-" + "AB12" + "-CD34"
    t0, t1 = 1_700_000_000, 1_700_086_400
    tok = issue_prepaid_seed_allowance_token(vvk_s, "earth", 8000, t0, t1, sk1)
    tid = tok["claims"]["token_id"]

    def _m01() -> bool:
        s1, r1 = meter_and_deduct_sku_seeds_cow(None, tok, "oracle.natal.v1", 500, "req-1", t0 + 10, pk1)
        s2, _ = meter_and_deduct_sku_seeds_cow(s1, tok, "oracle.natal.v1", 300, "req-2", t0 + 20, pk1)
        sr, rr = meter_and_deduct_sku_seeds_cow(s2, tok, "oracle.natal.v1", 500, "req-1", t0 + 30, pk1)
        pf = [_b64u_dec(p, 48) for p in rr["current_inclusion_proof_b64u"]]
        pf_ok = _m_verify(_b64u_dec(rr["leaf_b64u"], 48), 0, 2, pf, _b64u_dec(sr["merkle_root_b64u"], 48))
        return (
            r1["idempotent_replay"] is False
            and rr["idempotent_replay"] is True
            and sr["balances"][tid] == 7200
            and rr["remaining_seeds"] == 7500
            and len(sr["receipt_order"]) == 2
            and pf_ok
            and _ct_eq_bytes(_seed_to_pk32(rfc_sk), rfc_pk)
        )

    def _m02() -> bool:
        sf, rf = meter_and_deduct_sku_seeds_cow(None, tok, "oracle.full", 8000, "req-drain", t0 + 5, pk1)
        snap = _jcs_bytes(sf)
        err = _expect_err("INSUFFICIENT_SEEDS", meter_and_deduct_sku_seeds_cow, sf, tok, "oracle.x", 1, "req-ov", t0 + 6, pk1)
        return rf["remaining_seeds"] == 0 and err and _ct_eq_bytes(_jcs_bytes(sf), snap)

    def _m03() -> bool:
        sa, ra = meter_and_deduct_sku_seeds_cow(None, tok, "sku.a", 100, "req-ca", t0 + 1, pk1)
        sna, snra = _jcs_bytes(sa), _jcs_bytes(ra)
        sb, rb = meter_and_deduct_sku_seeds_cow(sa, tok, "sku.b", 200, "req-cb", t0 + 2, pk1)
        sb["balances"][tid] = 0
        sb["receipt_order"].append("mut")
        rb["inclusion_proof_b64u"].append("mut")
        return (
            _ct_eq_bytes(_jcs_bytes(sa), sna)
            and _ct_eq_bytes(_jcs_bytes(ra), snra)
            and _expect_err("COW_TAMPER_DETECTED", meter_and_deduct_sku_seeds_cow, {}, tok, "sku.c", 10, "req-cc", t0 + 3, pk1)
        )

    def _m04() -> bool:
        rs = bytearray(_b64u_dec(tok["signature_b64u"], 64))
        rs[0] ^= 1
        fg = {"claims": dict(tok["claims"]), "signature_b64u": _b64u_enc(bytes(rs))}
        tc = {**tok["claims"], "initial_seeds": 24000}
        tb = {"claims": tc, "signature_b64u": tok["signature_b64u"]}
        return all(
            _expect_err("FORGED_SIGNATURE", meter_and_deduct_sku_seeds_cow, None, bnd, "sku.au", 10, f"r-{i}", t0 + 1, k)
            for i, (bnd, k) in enumerate(((tok, pk2), (fg, pk1), (tb, pk1)))
        )

    def _m05() -> bool:
        sv, _ = meter_and_deduct_sku_seeds_cow(None, tok, "sku.ttl", 50, "req-t1", t0, pk1)
        return _expect_err("TOKEN_EXPIRED", meter_and_deduct_sku_seeds_cow, sv, tok, "sku.ttl", 50, "req-t1", t0 - 1, pk1) and _expect_err(
            "TOKEN_EXPIRED", meter_and_deduct_sku_seeds_cow, sv, tok, "sku.ttl", 50, "req-t1", t1, pk1
        )

    def _m06() -> bool:
        return all(
            _expect_err("INVALID_INPUT", meter_and_deduct_sku_seeds_cow, None, tok, "sku.n", bv, f"rn-{i}", t0 + 1, pk1)
            for i, bv in enumerate((0, -1, True, False, _MAX_I53 + 1))
        ) and _expect_err("INVALID_INPUT", issue_prepaid_seed_allowance_token, vvk_s, "earth", 8001, t0, t1, sk1)

    def _m07() -> bool:
        sp, rp = meter_and_deduct_sku_seeds_cow(None, tok, "sku.cl", 10, "req-cl", t0 + 1, pk1)
        no_pii = all(vvk_s not in _jcs_bytes(o).decode() for o in (tok, sp, rp))
        vvk_2x = "%" + "2556" + "%" + "56" + "%" + "4B-AB12-CD34"
        vecs = (vvk_s, vvk_2x, "ＶＶＫ－ＡＢ１２－ＣＤ３４", "ѴѴК-АВ12-СD34", "u@d.tld", "..//tr")
        blk = True
        for pv in vecs:
            try:
                meter_and_deduct_sku_seeds_cow(None, tok, pv, 10, "req-p", t0 + 2, pk1)
                blk = False
            except CostZeroStopError as exc:
                if pv in str(exc) or vvk_s in str(exc):
                    blk = False
        opts = build_direct_orbit_topup_options("https://HomoUniversalis.AI", "eur", "de")
        oca = build_direct_orbit_topup_options("https://homouniversalis.ai", "EUR", "ca")
        return (
            no_pii
            and blk
            and len(opts) == 3
            and opts[0]["portal_url"] == "https://homouniversalis.ai/o/earth/web/portal"
            and opts[0]["lang"] == "en"
            and oca[0]["lang"] == "ca"
            and oca[1]["seeds"] == 24000
            and _expect_err("INVALID_INPUT", build_direct_orbit_topup_options, "http://homouniversalis.ai", "EUR", "ca")
        )

    def _m08() -> bool:
        sa, _ = meter_and_deduct_sku_seeds_cow(None, tok, "sku.a", 100, "rm8-1", t0 + 1, pk1)
        sm, _ = meter_and_deduct_sku_seeds_cow(sa, tok, "sku.d", 100, "rm8-2", t0 + 2, pk1)
        t_bal = {**sm, "balances": {tid: 8000}}
        t_rt = {**sm, "merkle_root_b64u": _b64u_enc(b"\xaa" * 48)}
        return (
            _expect_err("CONFLICTING_REQUEST_ID_REPLAY", meter_and_deduct_sku_seeds_cow, sm, tok, "sku.b", 100, "rm8-1", t0 + 3, pk1)
            and _expect_err("CONFLICTING_REQUEST_ID_REPLAY", meter_and_deduct_sku_seeds_cow, sm, tok, "sku.a", 200, "rm8-1", t0 + 3, pk1)
            and _expect_err("COW_TAMPER_DETECTED", meter_and_deduct_sku_seeds_cow, t_bal, tok, "sku.g", 50, "rm8-3", t0 + 3, pk1)
            and _expect_err("COW_TAMPER_DETECTED", meter_and_deduct_sku_seeds_cow, t_rt, tok, "sku.g", 50, "rm8-4", t0 + 3, pk1)
        )

    cases = (("M01", _m01), ("M02", _m02), ("M03", _m03), ("M04", _m04), ("M05", _m05), ("M06", _m06), ("M07", _m07), ("M08", _m08))
    failed: list[str] = []
    killed = 0
    for mid, fn in cases:
        try:
            ok = fn() is True
        except Exception:
            ok = False
        if ok:
            killed += 1
        else:
            failed.append(mid)

    all_passed = killed == len(cases) and not failed
    return {
        "protocol_id": SEED_METER_PROTOCOL_ID,
        "mutants_killed": killed,
        "failed_mutants": failed,
        "all_passed": all_passed,
    }


if __name__ == "__main__":
    res = run_self_tests()
    assert res["all_passed"] is True
    print(m1.canonicalize_jcs(res).decode("utf-8"))
