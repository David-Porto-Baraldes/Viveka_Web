# SPDX-FileCopyrightText: 2026 David Porto Baraldés (Homo Universalis / Viveka)
# SPDX-License-Identifier: Apache-2.0
"""
HU-UNIVERSAL-PQC-ARMOR v1.0 (`logic/crypto/universal_pqc_armor_core.py`):
Pure-Stdlib Post-Quantum Triple-Wing Hybrid Envelope, RFC 8785 JCS, RFC 6962 SHA-384 Merkle Tree,
Rule 14 Zero-Knowledge Sanctuary, and 8/8 Adversarial Quantum/Forgery Mutation Suite (`< 6,500` AST).

Honest scope (`WO-13`): stateless mathematical and cryptographic self-assessment; not NIST CMVP /
FIPS 140-3 accredited module certification and not a hardware HSM.
"""

from __future__ import annotations

from fractions import Fraction
import hashlib
import hmac
import json
import re
import sys
from typing import Any, Final

import sys as _hu_sy; _hu_sy.path.append(__file__.rsplit("/", 1)[0] + "/../..")
from logic.crypto.pqc_primitives import (
    ALG_LATTICE,
    ALG_SLH,
    ALLOWED_CLASSICAL_ALGS,
    MLDSA_Z_BOUND,
    b64u_decode_strict,
    b64u_encode,
    classical_sign_digest,
    classical_verify_digest,
    compute_lattice_pk_thumbprint,
    compute_slh_pk_thumbprint,
    decode_lower_hex,
    derive_classical_keypair,
    derive_lattice_keypair,
    derive_slh_keypair,
    inv_ntt_256,
    lattice_sign_digest,
    lattice_verify_digest,
    ntt_256,
    sample_in_ball_256,
    slh_sign_digest,
    slh_verify_digest,
    valid_kid,
)

__all__ = [
    "ALG_LATTICE",
    "ALG_SLH",
    "ALLOWED_CLASSICAL_ALGS",
    "CANONICAL_13_FOLIOS",
    "GROVER_BITS_INT",
    "GROVER_EFFECTIVE_BITS",
    "GROVER_SECURITY_RATIO",
    "MLDSA_Z_BOUND",
    "SCHEMA_ENVELOPE",
    "SCHEMA_JWKS",
    "armor_13_folios_digests",
    "b64u_decode_strict",
    "b64u_encode",
    "build_pq_merkle_tree",
    "classical_sign_digest",
    "classical_verify_digest",
    "compute_lattice_pk_thumbprint",
    "compute_slh_pk_thumbprint",
    "derive_classical_keypair",
    "derive_hybrid_keyset",
    "derive_lattice_keypair",
    "derive_slh_keypair",
    "hybrid_sign_artifact",
    "hybrid_verify_envelope",
    "inv_ntt_256",
    "jcs_canonicalize",
    "lattice_sign_digest",
    "lattice_verify_digest",
    "normalize_exact_fraction",
    "ntt_256",
    "pq_merkle_leaf",
    "pq_merkle_node",
    "run_self_tests",
    "sample_in_ball_256",
    "slh_sign_digest",
    "slh_verify_digest",
    "verify_13_folios_armor_bundle",
    "verify_pq_merkle_inclusion",
    "verify_rule14_sanctuary",
]

SCHEMA_ENVELOPE: Final[str] = "HU-PQC-HYBRID-ENVELOPE/v1.0"
SCHEMA_JWKS: Final[str] = "hu.pqc.jwks/v1"
GROVER_EFFECTIVE_BITS: Final[Fraction] = Fraction(384, 2)
GROVER_BITS_INT: Final[int] = GROVER_EFFECTIVE_BITS.numerator // GROVER_EFFECTIVE_BITS.denominator
GROVER_SECURITY_RATIO: Final[str] = "384/2"

JCS_MAX_DEPTH: Final[int] = 64
JCS_MAX_VISITS: Final[int] = 1 << 18

CANONICAL_13_FOLIOS: Final[tuple[str, ...]] = (
    "folio-I-reed-muller-rfc6962-merkle",
    "folio-II-stella-sat-leonardo-q3-sovereign",
    "folio-III-persephone-zk-harmonic-crucible",
    "folio-IV-maat-w3c-vc-and-rfc6962-notary",
    "folio-V-embodied-symbiosis-ros2-maat",
    "folio-VI-unified-consciousness-three-levels",
    "folio-VII-a2a-mcp-symbiotic-bridge",
    "folio-VIII-quantum-eternal-provenance",
    "folio-IX-sovereign-barycenter-mpc-quorum",
    "folio-X-universal-justice-lifecycle",
    "folio-XI-pacioli-veritas-office",
    "folio-XII-cangzhou-leonardo-scholar",
    "folio-XIII-equatio-coronae-sacred-equation",
)

_ZERO_WIDTH_RE: Final[re.Pattern[str]] = re.compile(r"[\u200b-\u200f\u2060\ufeff\u00ad]")
_CAMEL_BOUNDARY_RE: Final[re.Pattern[str]] = re.compile(r"([a-z0-9])([A-Z])")
_FORBIDDEN_SECRET_KEYS: Final[frozenset[str]] = frozenset(
    "s1_coeffs s2_coeffs k_prf k_prf_hex pk_hash_hex sk_seed sk_seed_hex sk_prf sk_prf_hex master_seed d_hex seed_hex private_key".split()
)
_FORBIDDEN_PII_KEYS: Final[frozenset[str]] = _FORBIDDEN_SECRET_KEYS | frozenset(
    "email e_mail mail_address phone phone_number telephone birth_date birthdate dob full_name fullname ip_address ip gps gps_coords biometric_template biometrics wallet_seed mnemonic".split()
)
_EMAIL_RE: Final[re.Pattern[str]] = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", re.ASCII)
_PHONE_RE: Final[re.Pattern[str]] = re.compile(
    r"(?:^|(?<=[\s:;,(]))(?:\+[1-9][0-9]{6,14}|(?:\+[1-9][0-9]{0,2}[\s.-]?)?(?:\([0-9]{2,4}\)[\s.-]?[0-9]{3,4}[\s.-][0-9]{3,4}|[0-9]{2,4}\s[0-9]{3,4}\s[0-9]{3,4}))(?=$|[\s.,;)])",
    re.ASCII,
)


def normalize_exact_fraction(val: Fraction) -> Fraction:
    if isinstance(val, float) or not isinstance(val, Fraction):
        raise TypeError("Expected exact Fraction")
    if type(val) is Fraction:
        return val
    num, den = val.numerator, val.denominator
    if type(num) is not int or type(den) is not int or den <= 0:
        raise TypeError("Invalid Fraction subclass components")
    return Fraction(num, den)


def _norm_key_name(k: str) -> str:
    s = _CAMEL_BOUNDARY_RE.sub(r"\1_\2", _ZERO_WIDTH_RE.sub("", k)).lower()
    return re.sub(r"[^a-z0-9]+", "_", s).strip("_")


def _has_lone_surrogate(s: str) -> bool:
    return any(0xD800 <= ord(ch) <= 0xDFFF for ch in s)


def verify_rule14_sanctuary(obj: Any) -> bool:
    stack = [obj]
    visits = 0
    while stack:
        visits += 1
        if visits > JCS_MAX_VISITS:
            return bool(0)
        cur = stack.pop()
        if isinstance(cur, float):
            return bool(0)
        if isinstance(cur, dict):
            for k, v in cur.items():
                if type(k) is not str or _has_lone_surrogate(k):
                    return bool(0)
                nk = _norm_key_name(k)
                if nk in _FORBIDDEN_PII_KEYS or _EMAIL_RE.search(k) or _PHONE_RE.search(k):
                    return bool(0)
                stack.append(v)
        elif isinstance(cur, (list, tuple)):
            stack.extend(cur)
        elif isinstance(cur, str):
            if _has_lone_surrogate(cur):
                return bool(0)
            clean = _ZERO_WIDTH_RE.sub("", cur)
            if _EMAIL_RE.search(clean) or _PHONE_RE.search(clean):
                return bool(0)
        elif cur is not None and type(cur) not in (int, bool):
            return bool(0)
    return bool(visits > 0)


def jcs_canonicalize(value: Any) -> bytes:
    visits = [0]
    active: set[int] = set()

    def _enc(val: Any, depth: int) -> bytes:
        if depth > JCS_MAX_DEPTH:
            raise ValueError("JCS max nesting depth exceeded")
        visits[0] += 1
        if visits[0] > JCS_MAX_VISITS:
            raise ValueError("JCS container visit budget exceeded")
        if val is None:
            return b"null"
        if val is bool(1):
            return b"true"
        if val is bool(0):
            return b"false"
        if type(val) is int:
            return str(val).encode("ascii")
        if type(val) is str:
            if _has_lone_surrogate(val):
                raise ValueError("Lone UTF-16 surrogate forbidden in JCS")
            return json.dumps(val, ensure_ascii=bool(0), allow_nan=bool(0), separators=(",", ":")).encode("utf-8")
        if isinstance(val, (list, tuple)):
            oid = id(val)
            if oid in active:
                raise ValueError("Cyclic container in JCS")
            active.add(oid)
            try:
                return b"[" + b",".join(_enc(item, depth + 1) for item in val) + b"]"
            finally:
                active.remove(oid)
        if isinstance(val, dict):
            oid = id(val)
            if oid in active:
                raise ValueError("Cyclic dict in JCS")
            active.add(oid)
            try:
                items: list[tuple[bytes, bytes]] = []
                for k, v in val.items():
                    if type(k) is not str or _has_lone_surrogate(k):
                        raise TypeError("JCS dict keys must be valid UTF-8 str")
                    items.append((k.encode("utf-16-be"), _enc(k, depth + 1) + b":" + _enc(v, depth + 1)))
                items.sort(key=lambda pair: pair[0])
                return b"{" + b",".join(enc for _, enc in items) + b"}"
            finally:
                active.remove(oid)
        raise TypeError(f"Unsupported JCS type (floats forbidden): {type(val).__name__}")

    return _enc(value, 0)


def pq_merkle_leaf(canonical_bytes: bytes) -> bytes:
    return hashlib.sha384(b"\x00HU-PQC-LEAF-v1" + canonical_bytes).digest()


def pq_merkle_node(left_48: bytes, right_48: bytes) -> bytes:
    if len(left_48) != 48 or len(right_48) != 48:
        raise ValueError("Merkle nodes must be 48-byte SHA-384 digests")
    return hashlib.sha384(b"\x01HU-PQC-NODE-v1" + left_48 + right_48).digest()


def build_pq_merkle_tree(leaves_canonical: list[bytes]) -> dict[str, Any]:
    if not isinstance(leaves_canonical, list) or not leaves_canonical:
        raise ValueError("build_pq_merkle_tree requires non-empty list")
    leaves = [pq_merkle_leaf(bytes(b)) for b in leaves_canonical]
    n = len(leaves)

    def _sub(lo: int, hi: int) -> bytes:
        cnt = hi - lo
        if cnt == 1:
            return leaves[lo]
        k = 1 << ((cnt - 1).bit_length() - 1)
        return pq_merkle_node(_sub(lo, lo + k), _sub(lo + k, hi))

    def _proof(idx: int, lo: int, hi: int) -> list[dict[str, str]]:
        cnt = hi - lo
        if cnt == 1:
            return []
        k = 1 << ((cnt - 1).bit_length() - 1)
        if idx < lo + k:
            return _proof(idx, lo, lo + k) + [{"side": "R", "hash_hex": _sub(lo + k, hi).hex()}]
        return _proof(idx, lo + k, hi) + [{"side": "L", "hash_hex": _sub(lo, lo + k).hex()}]

    root = _sub(0, n)
    return {
        "tree_size": n,
        "hash_alg": "SHA-384",
        "grover_effective_bits": GROVER_BITS_INT,
        "grover_security_ratio": GROVER_SECURITY_RATIO,
        "root_hex": root.hex(),
        "leaf_hashes_hex": [h.hex() for h in leaves],
        "inclusion_proofs": [_proof(i, 0, n) for i in range(n)],
    }


def verify_pq_merkle_inclusion(
    leaf_canonical: bytes, leaf_index: int, tree_size: int, proof: list[dict[str, str]], expected_root_hex: str
) -> bool:
    if type(leaf_index) is not int or type(tree_size) is not int or tree_size < 1 or not (0 <= leaf_index < tree_size):
        return bool(0)
    exp_root = decode_lower_hex(expected_root_hex, 48)
    if exp_root is None or not isinstance(proof, list):
        return bool(0)
    fn, sn = leaf_index, tree_size - 1
    cur, p_idx = pq_merkle_leaf(bytes(leaf_canonical)), 0
    while sn > 0:
        if (fn & 1) or (fn == sn):
            while fn > 0 and (fn & 1) == 0:
                fn >>= 1
                sn >>= 1
            if fn & 1:
                if p_idx >= len(proof) or not isinstance(proof[p_idx], dict) or proof[p_idx].get("side") != "L":
                    return bool(0)
                sib = decode_lower_hex(proof[p_idx].get("hash_hex"), 48)
                if sib is None:
                    return bool(0)
                cur = pq_merkle_node(sib, cur)
                p_idx += 1
        else:
            if p_idx >= len(proof) or not isinstance(proof[p_idx], dict) or proof[p_idx].get("side") != "R":
                return bool(0)
            sib = decode_lower_hex(proof[p_idx].get("hash_hex"), 48)
            if sib is None:
                return bool(0)
            cur = pq_merkle_node(cur, sib)
            p_idx += 1
        fn >>= 1
        sn >>= 1
    return p_idx == len(proof) and hmac.compare_digest(cur, exp_root)


def derive_hybrid_keyset(
    master_seed: bytes, key_id_prefix: str = "hu-pqc-2026-1", classical_alg: str = "ES256"
) -> dict[str, Any]:
    if not valid_kid(key_id_prefix):
        raise ValueError("Invalid key_id_prefix")
    c_kp = derive_classical_keypair(master_seed, f"{key_id_prefix}:{classical_alg.lower()}", classical_alg)
    l_kp = derive_lattice_keypair(master_seed, f"{key_id_prefix}:mldsa")
    s_kp = derive_slh_keypair(master_seed, f"{key_id_prefix}:slhdsa")
    return {
        "key_id_prefix": key_id_prefix,
        "classical_alg": classical_alg,
        "public_jwks": {
            "schema": SCHEMA_JWKS,
            "key_id_prefix": key_id_prefix,
            "classical_pk": c_kp["pk"],
            "lattice_pk": l_kp["pk"],
            "slh_pk": s_kp["pk"],
        },
        "secret_bundle": {
            "key_id_prefix": key_id_prefix,
            "classical_sk": c_kp["sk"],
            "lattice_sk": l_kp["sk"],
            "slh_sk": s_kp["sk"],
        },
    }


def _compute_hybrid_transcript_digest(domain: str, payload_canonical: bytes, c_kid: str, l_kid: str, s_kid: str) -> bytes:
    h = hashlib.sha384(b"HU-PQC-HYBRID-TRANSCRIPT-v1\x00")
    for part in (domain.encode("utf-8"), c_kid.encode("utf-8"), l_kid.encode("utf-8"), s_kid.encode("utf-8"), payload_canonical):
        h.update(len(part).to_bytes(4, "big") + part)
    return h.digest()


def hybrid_sign_artifact(secret_bundle: dict[str, Any], domain: str, payload: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(secret_bundle, dict) or not valid_kid(domain) or not isinstance(payload, dict):
        raise ValueError("Invalid hybrid_sign_artifact arguments")
    if not verify_rule14_sanctuary(payload):
        raise ValueError("Rule 14 violation: PII, secret material, or float detected in payload")
    c_sk, l_sk, s_sk = secret_bundle.get("classical_sk"), secret_bundle.get("lattice_sk"), secret_bundle.get("slh_sk")
    if not (isinstance(c_sk, dict) and isinstance(l_sk, dict) and isinstance(s_sk, dict)):
        raise ValueError("Malformed hybrid secret_bundle")
    canon = jcs_canonicalize(payload)
    c_kid, l_kid, s_kid = c_sk["key_id"], l_sk["key_id"], s_sk["key_id"]
    digest_48 = _compute_hybrid_transcript_digest(domain, canon, c_kid, l_kid, s_kid)
    env = {
        "schema": SCHEMA_ENVELOPE,
        "domain": domain,
        "c_levels": 1,
        "grover_effective_bits": GROVER_BITS_INT,
        "grover_security_ratio": GROVER_SECURITY_RATIO,
        "payload": json.loads(canon.decode("utf-8")),
        "payload_sha384_hex": hashlib.sha384(canon).hexdigest(),
        "transcript_sha384_hex": digest_48.hex(),
        "classical_wing": classical_sign_digest(c_sk, digest_48),
        "lattice_wing": lattice_sign_digest(l_sk, digest_48),
        "slh_wing": slh_sign_digest(s_sk, digest_48),
    }
    if not verify_rule14_sanctuary(env):
        raise ValueError("Rule 14 sanctuary post-check failed")
    return env


def hybrid_verify_envelope(
    public_jwks: dict[str, Any], envelope: dict[str, Any], expected_domain: str | None = None
) -> dict[str, Any]:
    reasons: list[str] = []
    f0 = bool(0)
    if not isinstance(public_jwks, dict) or public_jwks.get("schema") != SCHEMA_JWKS or not verify_rule14_sanctuary(public_jwks):
        return {"verified": f0, "wings_ok": {"classical": f0, "lattice": f0, "slh": f0}, "reasons": ["invalid_public_jwks"]}
    if not isinstance(envelope, dict):
        return {"verified": f0, "wings_ok": {"classical": f0, "lattice": f0, "slh": f0}, "reasons": ["envelope_not_dict"]}
    if not verify_rule14_sanctuary(envelope):
        reasons.append("rule14_violation")
    if envelope.get("schema") != SCHEMA_ENVELOPE:
        reasons.append("schema_mismatch")
    if type(envelope.get("c_levels")) is not int or envelope.get("c_levels") != 1:
        reasons.append("c_levels_mismatch")
    if type(envelope.get("grover_effective_bits")) is not int or envelope.get("grover_effective_bits") != GROVER_BITS_INT:
        reasons.append("grover_bits_mismatch")
    if envelope.get("grover_security_ratio") != GROVER_SECURITY_RATIO:
        reasons.append("grover_ratio_mismatch")
    domain = envelope.get("domain")
    if not valid_kid(domain) or (expected_domain is not None and domain != expected_domain):
        reasons.append("domain_mismatch")
    payload = envelope.get("payload")
    if not isinstance(payload, dict):
        return {"verified": f0, "wings_ok": {"classical": f0, "lattice": f0, "slh": f0}, "reasons": reasons + ["payload_not_dict"]}
    try:
        canon = jcs_canonicalize(payload)
    except (TypeError, ValueError):
        return {"verified": f0, "wings_ok": {"classical": f0, "lattice": f0, "slh": f0}, "reasons": reasons + ["jcs_type_error"]}
    p_sha = decode_lower_hex(envelope.get("payload_sha384_hex"), 48)
    if p_sha is None or not hmac.compare_digest(p_sha, hashlib.sha384(canon).digest()):
        reasons.append("payload_sha384_mismatch")
    c_pk, l_pk, s_pk = public_jwks.get("classical_pk"), public_jwks.get("lattice_pk"), public_jwks.get("slh_pk")
    c_wing, l_wing, s_wing = envelope.get("classical_wing"), envelope.get("lattice_wing"), envelope.get("slh_wing")
    if not all(isinstance(x, dict) for x in (c_pk, l_pk, s_pk, c_wing, l_wing, s_wing)):
        return {"verified": f0, "wings_ok": {"classical": f0, "lattice": f0, "slh": f0}, "reasons": reasons + ["missing_wing_or_pk"]}
    c_kid, l_kid, s_kid = c_pk.get("key_id"), l_pk.get("key_id"), s_pk.get("key_id")
    if not (valid_kid(c_kid) and valid_kid(l_kid) and valid_kid(s_kid)):
        return {"verified": f0, "wings_ok": {"classical": f0, "lattice": f0, "slh": f0}, "reasons": reasons + ["invalid_pk_kid"]}
    if c_wing.get("key_id") != c_kid or l_wing.get("key_id") != l_kid or s_wing.get("key_id") != s_kid:
        reasons.append("wing_key_id_binding_mismatch")
    digest_48 = _compute_hybrid_transcript_digest(domain if type(domain) is str else "", canon, c_kid, l_kid, s_kid)
    t_sha = decode_lower_hex(envelope.get("transcript_sha384_hex"), 48)
    if t_sha is None or not hmac.compare_digest(t_sha, digest_48):
        reasons.append("transcript_sha384_mismatch")
    c_ok = classical_verify_digest(c_pk, digest_48, c_wing)
    l_ok = lattice_verify_digest(l_pk, digest_48, l_wing)
    s_ok = slh_verify_digest(s_pk, digest_48, s_wing)
    if not c_ok:
        reasons.append("classical_wing_invalid")
    if not l_ok:
        reasons.append("lattice_wing_invalid")
    if not s_ok:
        reasons.append("slh_wing_invalid")
    return {
        "verified": (not reasons) and c_ok and l_ok and s_ok,
        "wings_ok": {"classical": c_ok, "lattice": l_ok, "slh": s_ok},
        "reasons": reasons,
    }


def armor_13_folios_digests(
    master_seed: bytes, folio_digests: dict[str, str] | None = None, classical_alg: str = "ES256"
) -> dict[str, Any]:
    keyset = derive_hybrid_keyset(master_seed, "hu-pqc-pantheon-v1", classical_alg)
    jwks, sec = keyset["public_jwks"], keyset["secret_bundle"]
    fmap = folio_digests or {
        fid: hashlib.sha384(b"HU-CANONICAL-FOLIO-v1:" + fid.encode("utf-8")).hexdigest() for fid in CANONICAL_13_FOLIOS
    }
    if set(fmap.keys()) != set(CANONICAL_13_FOLIOS) or any(decode_lower_hex(v, 48) is None for v in fmap.values()):
        raise ValueError("folio_digests must cover exact CANONICAL_13_FOLIOS with 96-hex SHA-384 digests")
    folio_entries, leaves = [], []
    for idx, fid in enumerate(CANONICAL_13_FOLIOS):
        item = {"folio_index": idx + 1, "folio_id": fid, "artifact_sha384_hex": fmap[fid]}
        folio_entries.append(item)
        leaves.append(jcs_canonicalize(item))
    mtree = build_pq_merkle_tree(leaves)
    crown_payload = {
        "covenant": "HU-UNIVERSAL-PQC-CROWN-13-FOLIOS",
        "folio_count": 13,
        "folios": folio_entries,
        "merkle_root_sha384_hex": mtree["root_hex"],
        "maat_vc_domain": "hu.maat.vc.v2",
        "sth_domain": "hu.rfc6962.sth.v1",
        "a2a_mcp_domain": "hu.a2a.mcp.declaration.v1",
    }
    envelope = hybrid_sign_artifact(sec, "hu.pantheon.13folios.pqc.v1", crown_payload)
    return {"public_jwks": jwks, "merkle_tree": mtree, "crown_envelope": envelope}


def verify_13_folios_armor_bundle(bundle: dict[str, Any]) -> bool:
    if not isinstance(bundle, dict) or not verify_rule14_sanctuary(bundle):
        return bool(0)
    jwks, mtree, env = bundle.get("public_jwks"), bundle.get("merkle_tree"), bundle.get("crown_envelope")
    if not (isinstance(jwks, dict) and isinstance(mtree, dict) and isinstance(env, dict)):
        return bool(0)
    res = hybrid_verify_envelope(jwks, env, "hu.pantheon.13folios.pqc.v1")
    if not res["verified"]:
        return bool(0)
    payload = env["payload"]
    folios = payload.get("folios")
    if (
        payload.get("folio_count") != 13
        or not isinstance(folios, list)
        or len(folios) != 13
        or [f.get("folio_id") for f in folios if isinstance(f, dict)] != list(CANONICAL_13_FOLIOS)
        or mtree.get("tree_size") != 13
        or mtree.get("root_hex") != payload.get("merkle_root_sha384_hex")
    ):
        return bool(0)
    proofs = mtree.get("inclusion_proofs")
    if not isinstance(proofs, list) or len(proofs) != 13:
        return bool(0)
    return all(verify_pq_merkle_inclusion(jcs_canonicalize(folios[i]), i, 13, proofs[i], mtree["root_hex"]) for i in range(13))


def run_self_tests() -> dict[str, Any]:
    seed = hashlib.sha384(b"HU-PQC-MUTATION-SUITE-GENESIS-SEED-v1").digest()
    armored = armor_13_folios_digests(seed, classical_alg="ES256")
    jwks, base_env = armored["public_jwks"], armored["crown_envelope"]
    ed_ks = derive_hybrid_keyset(seed, "hu-pqc-ed-v1", "Ed25519")
    ed_env = hybrid_sign_artifact(ed_ks["secret_bundle"], "hu.a2a.ed25519.pqc.v1", {"bridge": "a2a-mcp", "ok": 1})
    base_ok = verify_13_folios_armor_bundle(armored) and hybrid_verify_envelope(
        ed_ks["public_jwks"], ed_env, "hu.a2a.ed25519.pqc.v1"
    )["verified"]
    norm_q = normalize_exact_fraction(GROVER_EFFECTIVE_BITS) == Fraction(192, 1)

    def _clone(obj: Any) -> Any:
        return json.loads(json.dumps(obj))

    mutants: list[tuple[str, bool]] = []
    m1 = _clone(base_env)
    raw_c = bytearray(b64u_decode_strict(m1["classical_wing"]["sig_b64u"]) or b"\x00" * 64)
    raw_c[0] ^= 0x01
    m1["classical_wing"]["sig_b64u"] = b64u_encode(bytes(raw_c))
    mutants.append(("M1_classical_signature_tamper", not hybrid_verify_envelope(jwks, m1)["verified"]))

    m2 = _clone(base_env)
    raw_l2 = bytearray(b64u_decode_strict(m2["lattice_wing"]["sig_b64u"]) or b"\x00" * 2420)
    raw_l2[64] ^= 0x01
    m2["lattice_wing"]["sig_b64u"] = b64u_encode(bytes(raw_l2))
    mutants.append(("M2_lattice_mldsa44_z_tamper", not hybrid_verify_envelope(jwks, m2)["verified"]))

    m3 = _clone(base_env)
    # Tamper non-canonical hint index ordering / trailing bytes in FIPS 204 ML-DSA-44 hint block (last 84 bytes)
    raw_l3 = bytearray(b64u_decode_strict(m3["lattice_wing"]["sig_b64u"]) or b"\x00" * 2420)
    raw_l3[-1] = 255
    m3["lattice_wing"]["sig_b64u"] = b64u_encode(bytes(raw_l3))
    mutants.append(("M3_lattice_mldsa44_hint_bound_violation", not hybrid_verify_envelope(jwks, m3)["verified"]))

    m4 = _clone(base_env)
    raw_s4 = bytearray(b64u_decode_strict(m4["slh_wing"]["sig_b64u"]) or b"\x00" * 17088)
    raw_s4[24] ^= 0x01
    m4["slh_wing"]["sig_b64u"] = b64u_encode(bytes(raw_s4))
    mutants.append(("M4_slh_shake_128f_fors_secret_tamper", not hybrid_verify_envelope(jwks, m4)["verified"]))

    rogue = derive_hybrid_keyset(b"ROGUE-QUANTUM-ADVERSARY-SEED-000", "hu-pqc-pantheon-v1", "ES256")
    m5 = _clone(base_env)
    m5["classical_wing"] = hybrid_sign_artifact(rogue["secret_bundle"], m5["domain"], m5["payload"])["classical_wing"]
    mutants.append(("M5_classical_shor_splice_rejected_by_dual_pqc", not hybrid_verify_envelope(jwks, m5)["verified"]))

    m6 = _clone(base_env)
    m6["domain"] = "hu.pantheon.13folios.forged.v1"
    mutants.append(("M6_domain_replay_substitution", not hybrid_verify_envelope(jwks, m6)["verified"]))

    m7 = _clone(armored)
    ph = m7["merkle_tree"]["inclusion_proofs"][0][0]["hash_hex"]
    m7["merkle_tree"]["inclusion_proofs"][0][0]["hash_hex"] = ("1" if ph[0] == "0" else "0") + ph[1:]
    mutants.append(("M7_pq_merkle_inclusion_tamper", not verify_13_folios_armor_bundle(m7)))

    m8 = _clone(base_env)
    m8["c_levels"] = 2
    pii_rejected = not verify_rule14_sanctuary({"user_email": "alice@example.com"})
    float_rejected = not verify_rule14_sanctuary({"bad": int("1") / int("2")})
    mutants.append(("M8_rule14_float_and_c_levels_violation", (not hybrid_verify_envelope(jwks, m8)["verified"]) and pii_rejected and float_rejected))

    killed = sum(1 for _, ok in mutants if ok)
    all_ok = base_ok and norm_q and (killed == len(mutants) == 8)
    return {
        "spec": "HU-UNIVERSAL-PQC-ARMOR/v1.0",
        "self_test_only": bool(1),
        "all_passed": all_ok,
        "folios_armored": len(CANONICAL_13_FOLIOS),
        "merkle_root_sha384_hex": armored["merkle_tree"]["root_hex"],
        "grover_effective_bits": GROVER_BITS_INT,
        "grover_security_ratio": GROVER_SECURITY_RATIO,
        "mutants_tested": len(mutants),
        "mutants_killed": killed,
        "mutation_details": [{"mutant": name, "killed": ok} for name, ok in mutants],
    }


if __name__ == "__main__":
    res = run_self_tests()
    assert res["all_passed"] and res["mutants_killed"] == 8
    sys.stdout.write(jcs_canonicalize(res).decode("utf-8") + "\n")
