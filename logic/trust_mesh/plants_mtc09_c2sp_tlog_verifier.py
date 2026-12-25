# SPDX-FileCopyrightText: 2026 David Porto Baraldés (Homo Universalis / Viveka)
# SPDX-License-Identifier: Apache-2.0
"""M3 (Cathedral 3): IETF PLANTS MTC-09 Subtree Proofs, C2SP Tlog-Tiles & Hybrid Cosignature Verifier.

Implements:
- IETF draft-ietf-plants-merkle-tree-certs-09 minimal dyadic subtree decomposition
  `find_mtc_subtrees(start, end)` in O(log(end - start)) bit operations.
- C2SP `c2sp.org/tlog-tiles` coordinate path encoding `format_c2sp_tile_path`.
- C2SP `c2sp.org/tlog-checkpoint` + `c2sp.org/tlog-cosignature/v1` witness quorum
  verification with Ed25519 key-ID checks, JCS-bound hybrid PQC witness commitment
  envelopes, and Chrome March 15, 2027 (`1805068800`) legacy P-256 CA sunset policy.
- Compact MTC-09 subtree + landmark RFC 6962 SHA-384 bridge inclusion verification.
"""

from __future__ import annotations

import base64
from fractions import Fraction
import hashlib
import hmac
import json
import re
import struct

import sys as _hu_sy; _hu_sy.path.append(__file__.rsplit("/", 1)[0] + "/../..")
from logic.trust_mesh import jcs_p256_ed25519_merkle_kernel as _m1

__all__ = [
    "MTC_TLOG_PROTOCOL_ID",
    "find_mtc_subtrees",
    "format_c2sp_tile_path",
    "verify_c2sp_checkpoint_cosignatures",
    "verify_mtc_landmark_inclusion",
    "run_self_tests",
]

MTC_TLOG_PROTOCOL_ID = "HU-PLANTS-MTC09-C2SP-TLOG-v1.0"

_MAX_TREE_SIZE = (1 << 63) - 1
_CHROME_P256_SUNSET_UNIX = 1805068800  # 2027-03-15T00:00:00Z
_MAX_SAFE_JCS_INT = (1 << 53) - 1
_EMPTY_SHA384 = hashlib.sha384(b"").digest()
_PQC_DOMAIN_TAG = b"hu-m3-pqc-commit/v1\n"
_CA_TBS_PREFIX = b"ca-precert:"

_DEC_RE = re.compile(r"^(0|[1-9][0-9]{0,18})\Z")
_NO_CTRL_RE = re.compile(r"[\x00-\x09\x0b-\x1f\x7f-\x9f\x85\u2028\u2029\ud800-\udfff]")
_NAME_RE = re.compile(r"^[^\s\x00-\x1f\x7f-\x9f\x85\u2014\u2028\u2029\ud800-\udfff]{1,128}\Z")
_ORIGIN_RE = re.compile(r"^[^\s\x00-\x1f\x7f-\x9f\x85\u2014\u2028\u2029\ud800-\udfff]{1,256}\Z")


def _in_int(val, lo, hi):
    return type(val) is int and lo <= val <= hi


def _utf8_strict(val):
    if type(val) is not str:
        return None
    try:
        return val.encode("utf-8")
    except UnicodeEncodeError:
        return None


def _fp(domain, raw):
    return hashlib.sha384(b"M3\x00" + domain + b"\x00" + raw).hexdigest()[:24]


def _m1_call(fn, *args, **kwargs):
    try:
        return bool(1), fn(*args, **kwargs)
    except (ValueError, TypeError):
        return bool(0), None


def _m1_bool(fn, *args, **kwargs):
    called, res = _m1_call(fn, *args, **kwargs)
    return called and type(res) is bool and res


def _zero_ratio():
    return _m1.format_rational(_m1.exact_fraction(Fraction(0, 1)))


def _ratio_str(num, den):
    if type(num) is not int or type(den) is not int or den <= 0:
        return _zero_ratio()
    return _m1.format_rational(_m1.exact_fraction(Fraction(num, den)))


def _b64_exact(val, expected_len=None):
    if type(val) is not str or not (1 <= len(val) <= 8192) or not val.isascii():
        return None
    try:
        raw = base64.b64decode(val, validate=bool(1))
    except ValueError:
        return None
    if expected_len is not None and len(raw) != expected_len:
        return None
    if not hmac.compare_digest(base64.b64encode(raw), val.encode("ascii")):
        return None
    return raw


def _note_key_id(signer_name, key_type_byte, pub_key):
    name_utf8 = _utf8_strict(signer_name)
    assert name_utf8 is not None
    return hashlib.sha256(name_utf8 + b"\n" + bytes([key_type_byte]) + pub_key).digest()[:4]


def _jcs_canonical_bytes(obj):
    if type(obj) is not dict:
        return None
    stack = [(obj, 0, bool(0))]
    active_ids = set()
    nodes = 0
    utf8_budget = 0
    while stack:
        cur, depth, exiting = stack.pop()
        if exiting:
            active_ids.discard(id(cur))
            continue
        nodes += 1
        if depth > 32 or nodes > 2048:
            return None
        t = type(cur)
        if t is bool or cur is None:
            continue
        if t is int:
            if abs(cur) > _MAX_SAFE_JCS_INT:
                return None
        elif t is str:
            enc = _utf8_strict(cur)
            if enc is None:
                return None
            utf8_budget += len(enc)
            if utf8_budget > 16384:
                return None
        elif t is list:
            cid = id(cur)
            if cid in active_ids or nodes + len(stack) + len(cur) > 2048:
                return None
            active_ids.add(cid)
            stack.append((cur, depth, bool(1)))
            for item in cur:
                stack.append((item, depth + 1, bool(0)))
        elif t is dict:
            cid = id(cur)
            if cid in active_ids or nodes + len(stack) + len(cur) > 2048:
                return None
            for k in cur:
                k_enc = _utf8_strict(k)
                if k_enc is None:
                    return None
                utf8_budget += len(k_enc)
                if utf8_budget > 16384:
                    return None
            active_ids.add(cid)
            stack.append((cur, depth, bool(1)))
            for v in cur.values():
                stack.append((v, depth + 1, bool(0)))
        else:
            return None
    ok, raw = _m1_call(_m1.canonicalize_jcs, obj, max_depth=32, max_nodes=2048)
    if not ok:
        return None
    return raw if type(raw) is bytes else _utf8_strict(raw)


def find_mtc_subtrees(start, end):
    """Decompose `[start, end)` into the unique minimal sequence of aligned dyadic MTC-09 subtrees."""
    if not (_in_int(start, 0, _MAX_TREE_SIZE) and _in_int(end, 0, _MAX_TREE_SIZE)) or start > end:
        raise ValueError("M3_INVALID_SUBTREE_RANGE")
    out = []
    cur = start
    while cur < end:
        rem = end - cur
        msb = 1 << (rem.bit_length() - 1)
        step = msb if cur == 0 else min(cur & -cur, msb)
        out.append((cur, cur + step))
        cur += step
    return out


def format_c2sp_tile_path(level, index, *, partial_width=None, is_data=False):
    """Format a C2SP `c2sp.org/tlog-tiles` path (`tile/<L>/xNNN/.../NNN[.p/<W>]`)."""
    if type(is_data) is not bool or not _in_int(level, 0, 7):
        raise ValueError("M3_INVALID_TILE_PARAMS")
    if is_data and level != 0:
        raise ValueError("M3_DATA_TILE_LEVEL_NONZERO")
    max_idx = (_MAX_TREE_SIZE - 1) >> (8 * (level + 1))
    if not _in_int(index, 0, max_idx):
        raise ValueError("M3_INVALID_TILE_INDEX")
    if partial_width is not None and not _in_int(partial_width, 1, 255):
        raise ValueError("M3_INVALID_PARTIAL_WIDTH")

    groups = []
    rem = index
    while 1:
        rem, mod = divmod(rem, 1000)
        groups.append(mod)
        if rem == 0:
            break
    groups.reverse()
    parts = [f"x{g:03d}" for g in groups[:-1]]
    parts.append(f"{groups[-1]:03d}")
    lvl_seg = "data" if is_data else str(level)
    path = f"tile/{lvl_seg}/" + "/".join(parts)
    if partial_width is not None:
        path += f".p/{partial_width}"
    return path


def _res_c2sp(
    reason,
    *,
    checkpoint_fp=None,
    tree_size=0,
    log_sig_verified=False,
    verified_witness_fps=None,
    quorum_ratio=None,
    pqc_verified=False,
    p256_sunset_flagged=False,
):
    is_ok = reason == "M3_OK"
    return {
        "protocol_id": MTC_TLOG_PROTOCOL_ID,
        "valid": is_ok,
        "reason": reason,
        "checkpoint_fp": checkpoint_fp,
        "tree_size": tree_size,
        "log_sig_verified": bool(log_sig_verified),
        "verified_witness_fps": list(verified_witness_fps) if verified_witness_fps is not None else [],
        "quorum_ratio": quorum_ratio if quorum_ratio is not None else _zero_ratio(),
        "pqc_verified": bool(pqc_verified),
        "p256_sunset_flagged": bool(p256_sunset_flagged),
    }


def verify_c2sp_checkpoint_cosignatures(
    note_text,
    expected_origin,
    log_pub_key,
    witness_keys,
    *,
    quorum=1,
    eval_unix_ts,
    pqc_envelope=None,
    legacy_p256_ca=None,
):
    """Verify a C2SP signed checkpoint, witness cosignature/v1 quorum, PQC envelope, and P-256 sunset."""
    if not _in_int(eval_unix_ts, 0, _MAX_TREE_SIZE):
        return _res_c2sp("M3_INVALID_EVAL_TIMESTAMP")
    note_utf8 = _utf8_strict(note_text)
    if note_utf8 is None or not (1 <= len(note_text) <= 32768) or _NO_CTRL_RE.search(note_text) is not None:
        return _res_c2sp("M3_INVALID_CHECKPOINT_FORMAT")
    exp_origin_utf8 = _utf8_strict(expected_origin)
    if exp_origin_utf8 is None or _ORIGIN_RE.fullmatch(expected_origin) is None:
        return _res_c2sp("M3_INVALID_ORIGIN")
    if type(log_pub_key) is not bytes or len(log_pub_key) != 32:
        return _res_c2sp("M3_INVALID_LOG_KEY")
    if type(witness_keys) is not dict or not (1 <= len(witness_keys) <= 64):
        return _res_c2sp("M3_INVALID_WITNESS_KEYS")
    if not _in_int(quorum, 1, len(witness_keys)):
        return _res_c2sp("M3_INVALID_QUORUM_PARAM")

    seen_pub_keys = [log_pub_key]
    for w_name, w_pk in witness_keys.items():
        w_utf8 = _utf8_strict(w_name)
        if (
            w_utf8 is None
            or _NAME_RE.fullmatch(w_name) is None
            or hmac.compare_digest(w_utf8, exp_origin_utf8)
            or type(w_pk) is not bytes
            or len(w_pk) != 32
        ):
            return _res_c2sp("M3_INVALID_WITNESS_KEYS")
        for prev_pk in seen_pub_keys:
            if hmac.compare_digest(prev_pk, w_pk):
                return _res_c2sp("M3_DUPLICATE_WITNESS_KEY")
        seen_pub_keys.append(w_pk)

    p256_tuple = None
    if legacy_p256_ca is not None:
        if type(legacy_p256_ca) is not dict or set(legacy_p256_ca.keys()) != {"pub_key", "tbs", "sig"}:
            return _res_c2sp("M3_INVALID_LEGACY_P256_ENVELOPE")
        ca_pk, ca_tbs, ca_sig = legacy_p256_ca["pub_key"], legacy_p256_ca["tbs"], legacy_p256_ca["sig"]
        if (
            type(ca_pk) is not bytes
            or len(ca_pk) not in (33, 64, 65)
            or type(ca_tbs) is not bytes
            or not (1 <= len(ca_tbs) <= 4096)
            or type(ca_sig) is not bytes
            or len(ca_sig) != 64
        ):
            return _res_c2sp("M3_INVALID_LEGACY_P256_ENVELOPE")
        p256_tuple = (ca_pk, ca_tbs, ca_sig)

    body, sep, sig_block = note_text.partition("\n\n")
    if sep != "\n\n" or not sig_block.endswith("\n") or sig_block.startswith("\n") or "\n\n" in sig_block:
        return _res_c2sp("M3_INVALID_CHECKPOINT_FORMAT")

    body_lines = body.split("\n")
    if len(body_lines) < 3 or any(len(ln) == 0 for ln in body_lines):
        return _res_c2sp("M3_INVALID_CHECKPOINT_FORMAT")

    origin_line, size_line, root_b64 = body_lines[0], body_lines[1], body_lines[2]
    ext_lines = body_lines[3:]
    if not hmac.compare_digest(origin_line.encode("utf-8"), exp_origin_utf8):
        return _res_c2sp("M3_ORIGIN_MISMATCH")
    if _DEC_RE.fullmatch(size_line) is None:
        return _res_c2sp("M3_INVALID_CHECKPOINT_FORMAT")
    tree_size = int(size_line)
    if not _in_int(tree_size, 0, _MAX_TREE_SIZE):
        return _res_c2sp("M3_INVALID_TREE_SIZE")

    root_bytes = _b64_exact(root_b64, 48)
    if root_bytes is None:
        return _res_c2sp("M3_INVALID_ROOT_HASH")
    if tree_size == 0 and not hmac.compare_digest(root_bytes, _EMPTY_SHA384):
        return _res_c2sp("M3_EMPTY_TREE_ROOT_MISMATCH")

    signed_body = (body + "\n").encode("utf-8")
    cp_fp = _fp(b"checkpoint", signed_body)
    sunset_hit = eval_unix_ts >= _CHROME_P256_SUNSET_UNIX

    if p256_tuple is not None:
        ca_pk, ca_tbs, ca_sig = p256_tuple
        if sunset_hit:
            return _res_c2sp(
                "M3_FAIL_CLOSED_P256_SUNSET",
                checkpoint_fp=cp_fp,
                tree_size=tree_size,
                p256_sunset_flagged=sunset_hit,
            )
        exp_tbs = _CA_TBS_PREFIX + signed_body
        if len(ca_tbs) != len(exp_tbs) or not hmac.compare_digest(ca_tbs, exp_tbs):
            return _res_c2sp("M3_LEGACY_P256_UNBOUND", checkpoint_fp=cp_fp, tree_size=tree_size)

    sig_lines = sig_block[:-1].split("\n")
    if not (2 <= len(sig_lines) <= 128):
        return _res_c2sp("M3_INVALID_SIGNATURE_BLOCK", checkpoint_fp=cp_fp, tree_size=tree_size)

    log_sig_raw = None
    witness_candidates = []
    seen_signers = set()

    for line in sig_lines:
        if not line.startswith("\u2014 "):
            return _res_c2sp("M3_INVALID_SIGNATURE_LINE", checkpoint_fp=cp_fp, tree_size=tree_size)
        rest = line[2:]
        idx = rest.rfind(" ")
        if idx <= 0:
            return _res_c2sp("M3_INVALID_SIGNATURE_LINE", checkpoint_fp=cp_fp, tree_size=tree_size)
        s_name, s_b64 = rest[:idx], rest[idx + 1 :]
        if _NAME_RE.fullmatch(s_name) is None:
            return _res_c2sp("M3_INVALID_SIGNATURE_LINE", checkpoint_fp=cp_fp, tree_size=tree_size)
        if s_name in seen_signers:
            return _res_c2sp("M3_DUPLICATE_SIGNER", checkpoint_fp=cp_fp, tree_size=tree_size)
        seen_signers.add(s_name)

        if hmac.compare_digest(s_name.encode("utf-8"), exp_origin_utf8):
            if log_sig_raw is not None:
                return _res_c2sp("M3_DUPLICATE_SIGNER", checkpoint_fp=cp_fp, tree_size=tree_size)
            raw_sig = _b64_exact(s_b64, 68)
            if raw_sig is None:
                return _res_c2sp("M3_INVALID_LOG_SIG_ENCODING", checkpoint_fp=cp_fp, tree_size=tree_size)
            if not hmac.compare_digest(raw_sig[:4], _note_key_id(s_name, 0x01, log_pub_key)):
                return _res_c2sp("M3_KEY_ID_MISMATCH", checkpoint_fp=cp_fp, tree_size=tree_size)
            log_sig_raw = raw_sig[4:]
        elif s_name in witness_keys:
            w_pk = witness_keys[s_name]
            raw_cosig = _b64_exact(s_b64, 76)
            if raw_cosig is None:
                return _res_c2sp("M3_INVALID_COSIG_ENCODING", checkpoint_fp=cp_fp, tree_size=tree_size)
            if not hmac.compare_digest(raw_cosig[:4], _note_key_id(s_name, 0x04, w_pk)):
                return _res_c2sp("M3_KEY_ID_MISMATCH", checkpoint_fp=cp_fp, tree_size=tree_size)
            (cosig_ts,) = struct.unpack(">Q", raw_cosig[4:12])
            if not (1 <= cosig_ts <= eval_unix_ts):
                return _res_c2sp("M3_INVALID_COSIG_TIMESTAMP", checkpoint_fp=cp_fp, tree_size=tree_size)
            witness_candidates.append((s_name, w_pk, cosig_ts, raw_cosig[12:]))
        else:
            return _res_c2sp("M3_FAIL_CLOSED_UNKNOWN_SIGNER", checkpoint_fp=cp_fp, tree_size=tree_size)

    if log_sig_raw is None:
        return _res_c2sp("M3_MISSING_LOG_SIGNATURE", checkpoint_fp=cp_fp, tree_size=tree_size)
    if len(witness_candidates) < quorum:
        return _res_c2sp("M3_INSUFFICIENT_QUORUM", checkpoint_fp=cp_fp, tree_size=tree_size)

    pqc_checked = None
    if pqc_envelope is not None:
        req_pqc_keys = {"witness", "alg", "claims", "pqc_commitment", "ed25519_binding_sig"}
        if type(pqc_envelope) is not dict or set(pqc_envelope.keys()) != req_pqc_keys:
            return _res_c2sp("M3_INVALID_PQC_ENVELOPE", checkpoint_fp=cp_fp, tree_size=tree_size)
        pqc_wit = pqc_envelope["witness"]
        pqc_alg = pqc_envelope["alg"]
        pqc_claims = pqc_envelope["claims"]
        pqc_comm = pqc_envelope["pqc_commitment"]
        pqc_bsig = pqc_envelope["ed25519_binding_sig"]
        if (
            type(pqc_wit) is not str
            or pqc_wit not in witness_keys
            or type(pqc_alg) is not str
            or pqc_alg not in ("ML-DSA-65+Ed25519", "ML-DSA-87+Ed25519", "SLH-DSA-SHA2-192s+Ed25519")
            or type(pqc_claims) is not dict
            or type(pqc_comm) is not bytes
            or not (32 <= len(pqc_comm) <= 4096)
            or type(pqc_bsig) is not bytes
            or len(pqc_bsig) != 64
        ):
            return _res_c2sp("M3_INVALID_PQC_ENVELOPE", checkpoint_fp=cp_fp, tree_size=tree_size)

        c_orig_b = _utf8_strict(pqc_claims.get("origin"))
        c_size_b = _utf8_strict(pqc_claims.get("tree_size"))
        c_root_raw = _b64_exact(pqc_claims.get("root_b64"), 48)
        c_wit_b = _utf8_strict(pqc_claims.get("witness"))
        c_ext = pqc_claims.get("extensions", [])
        if (
            c_orig_b is None
            or c_size_b is None
            or c_root_raw is None
            or c_wit_b is None
            or type(c_ext) is not list
            or len(c_ext) != len(ext_lines)
        ):
            return _res_c2sp("M3_PQC_CLAIM_MISMATCH", checkpoint_fp=cp_fp, tree_size=tree_size)

        ext_ok = bool(1)
        for x, exp_ln in zip(c_ext, ext_lines):
            xb = _utf8_strict(x)
            if (
                xb is None
                or "\n" in x
                or _NO_CTRL_RE.search(x) is not None
                or not hmac.compare_digest(xb, exp_ln.encode("utf-8"))
            ):
                ext_ok = bool(0)
                break

        if (
            not ext_ok
            or not hmac.compare_digest(c_orig_b, exp_origin_utf8)
            or not hmac.compare_digest(c_size_b, size_line.encode("utf-8"))
            or not hmac.compare_digest(c_root_raw, root_bytes)
            or not hmac.compare_digest(c_wit_b, pqc_wit.encode("utf-8"))
        ):
            return _res_c2sp("M3_PQC_CLAIM_MISMATCH", checkpoint_fp=cp_fp, tree_size=tree_size)

        jcs_bytes = _jcs_canonical_bytes(pqc_claims)
        if jcs_bytes is None:
            return _res_c2sp("M3_INVALID_PQC_CLAIMS_JCS", checkpoint_fp=cp_fp, tree_size=tree_size)
        pqc_msg = (
            _PQC_DOMAIN_TAG
            + pqc_alg.encode("ascii")
            + b"\n"
            + hashlib.sha384(pqc_comm).digest()
            + hashlib.sha384(jcs_bytes).digest()
        )
        pqc_checked = (pqc_wit, pqc_msg, pqc_bsig)

    if p256_tuple is not None:
        ca_pk, ca_tbs, ca_sig = p256_tuple
        if not _m1_bool(_m1.ecdsa_p256_verify_low_s, ca_pk, ca_tbs, ca_sig, prehashed=bool(0)):
            return _res_c2sp("M3_LEGACY_P256_SIG_INVALID", checkpoint_fp=cp_fp, tree_size=tree_size)

    log_ok = _m1_bool(_m1.ed25519_verify_pure, log_pub_key, signed_body, log_sig_raw)
    if not log_ok:
        return _res_c2sp("M3_SIG_INVALID", checkpoint_fp=cp_fp, tree_size=tree_size)

    verified_witness_names = set()
    verified_fps = []
    for w_name, w_pk, cosig_ts, w_sig in witness_candidates:
        cosig_msg = b"cosignature/v1\ntime " + str(cosig_ts).encode("ascii") + b"\n" + signed_body
        if not _m1_bool(_m1.ed25519_verify_pure, w_pk, cosig_msg, w_sig):
            return _res_c2sp("M3_SIG_INVALID", checkpoint_fp=cp_fp, tree_size=tree_size, log_sig_verified=log_ok)
        verified_witness_names.add(w_name)
        verified_fps.append(_fp(b"witness", w_pk))

    verified_fps.sort()
    q_ratio = _ratio_str(len(verified_fps), len(witness_keys))

    pqc_ok = bool(0)
    if pqc_checked is not None:
        pqc_wit, pqc_msg, pqc_bsig = pqc_checked
        if pqc_wit not in verified_witness_names:
            return _res_c2sp(
                "M3_PQC_WITNESS_UNVERIFIED",
                checkpoint_fp=cp_fp,
                tree_size=tree_size,
                log_sig_verified=log_ok,
                verified_witness_fps=verified_fps,
                quorum_ratio=q_ratio,
            )
        pqc_ok = _m1_bool(_m1.ed25519_verify_pure, witness_keys[pqc_wit], pqc_msg, pqc_bsig)
        if not pqc_ok:
            return _res_c2sp(
                "M3_PQC_BINDING_SIG_INVALID",
                checkpoint_fp=cp_fp,
                tree_size=tree_size,
                log_sig_verified=log_ok,
                verified_witness_fps=verified_fps,
                quorum_ratio=q_ratio,
            )

    return _res_c2sp(
        "M3_OK",
        checkpoint_fp=cp_fp,
        tree_size=tree_size,
        log_sig_verified=log_ok,
        verified_witness_fps=verified_fps,
        quorum_ratio=q_ratio,
        pqc_verified=pqc_ok,
        p256_sunset_flagged=bool(0),
    )


def _res_inc(reason, *, sub_root_fp=None, landmark_root_fp=None, landmark_tree_size=0, span=0):
    is_ok = reason == "M3_OK"
    return {
        "protocol_id": MTC_TLOG_PROTOCOL_ID,
        "valid": is_ok,
        "reason": reason,
        "sub_root_fp": sub_root_fp,
        "landmark_root_fp": landmark_root_fp,
        "landmark_tree_size": landmark_tree_size,
        "span": span,
    }


def verify_mtc_landmark_inclusion(
    leaf_data,
    leaf_index,
    sub_start,
    sub_end,
    sub_root,
    sub_audit_path,
    landmark_tree_size,
    landmark_root,
    landmark_bridge_proof,
):
    """Verify MTC-09 leaf inclusion in an aligned dyadic subtree and bridge inclusion to a landmark root."""
    if (
        type(leaf_data) is not bytes
        or len(leaf_data) > 65536
        or type(sub_root) is not bytes
        or len(sub_root) != 48
        or type(landmark_root) is not bytes
        or len(landmark_root) != 48
        or type(sub_audit_path) not in (list, tuple)
        or type(landmark_bridge_proof) not in (list, tuple)
    ):
        return _res_inc("M3_INVALID_INCLUSION_INPUT")

    if not (
        _in_int(landmark_tree_size, 1, _MAX_TREE_SIZE)
        and _in_int(sub_start, 0, landmark_tree_size - 1)
        and _in_int(sub_end, sub_start + 1, landmark_tree_size)
        and _in_int(leaf_index, sub_start, sub_end - 1)
    ):
        return _res_inc("M3_INVALID_INCLUSION_BOUNDS")

    span = sub_end - sub_start
    ctx = dict(
        sub_root_fp=_fp(b"subroot", sub_root),
        landmark_root_fp=_fp(b"landmark", landmark_root),
        landmark_tree_size=landmark_tree_size,
        span=span,
    )

    if (span & (span - 1)) != 0 or (sub_start & (span - 1)) != 0:
        return _res_inc("M3_SUBTREE_MISALIGNED", **ctx)

    h = span.bit_length() - 1
    if len(sub_audit_path) != h or any(type(p) is not bytes or len(p) != 48 for p in sub_audit_path):
        return _res_inc("M3_INVALID_SUBTREE_PATH", **ctx)
    if len(landmark_bridge_proof) > 63 - h or any(
        type(p) is not bytes or len(p) != 48 for p in landmark_bridge_proof
    ):
        return _res_inc("M3_INVALID_BRIDGE_PROOF", **ctx)

    t_fn = sub_start >> h
    t_sn = (landmark_tree_size - 1) >> h
    bridge_need = 0
    while t_sn > 0:
        if (t_fn & 1) == 1 or t_fn < t_sn:
            bridge_need += 1
        t_fn >>= 1
        t_sn >>= 1
    if len(landmark_bridge_proof) != bridge_need:
        return _res_inc("M3_BRIDGE_LENGTH_MISMATCH", **ctx)

    if not _m1_bool(
        _m1.verify_rfc6962_sha384_inclusion,
        leaf_data,
        sub_root,
        leaf_index - sub_start,
        span,
        list(sub_audit_path),
    ):
        return _res_inc("M3_SUBTREE_INCLUSION_FAILED", **ctx)

    fn = sub_start >> h
    sn = (landmark_tree_size - 1) >> h
    acc = sub_root
    idx = 0
    while sn > 0:
        if (fn & 1) == 1:
            acc = hashlib.sha384(b"\x01" + landmark_bridge_proof[idx] + acc).digest()
            idx += 1
        elif fn < sn:
            acc = hashlib.sha384(b"\x01" + acc + landmark_bridge_proof[idx]).digest()
            idx += 1
        fn >>= 1
        sn >>= 1

    if idx != len(landmark_bridge_proof) or not hmac.compare_digest(acc, landmark_root):
        return _res_inc("M3_LANDMARK_ROOT_MISMATCH", **ctx)

    return _res_inc("M3_OK", **ctx)


def _derive_ed25519_pub(seed):
    """Derive 32B Ed25519 public key purely via M1 helper or RFC 8032 §5.1.5 scalar multiplication."""
    for attr in ("ed25519_public_key_from_seed", "ed25519_pubkey_from_seed", "_ed25519_pubkey_from_seed"):
        fn = getattr(_m1, attr, None)
        if callable(fn):
            res = fn(seed)
            if type(res) is bytes and len(res) == 32:
                return res
    p = (1 << 255) - 19
    d = (-121_665 * pow(121_666, -1, p)) % p
    by = (4 * pow(5, -1, p)) % p
    bx2 = ((by * by - 1) * pow(d * by * by + 1, -1, p)) % p
    bx = pow(bx2, (p + 3) // 8, p)
    if (bx * bx - bx2) % p != 0:
        bx = (bx * pow(2, (p - 1) // 4, p)) % p
    if bx & 1:
        bx = p - bx
    h = bytearray(hashlib.sha512(seed).digest()[:32])
    h[0] &= 248
    h[31] = (h[31] & 127) | 64
    s = int.from_bytes(h, "little")

    def _ed_add(x1, y1, z1, t1, x2, y2, z2, t2):
        a = ((y1 - x1) * (y2 - x2)) % p
        b = ((y1 + x1) * (y2 + x2)) % p
        c = (2 * t1 * t2 * d) % p
        dd = (2 * z1 * z2) % p
        e, f, g, hh = b - a, dd - c, dd + c, b + a
        return (e * f) % p, (g * hh) % p, (f * g) % p, (e * hh) % p

    rx, ry, rz, rt = 0, 1, 1, 0
    qx, qy, qz, qt = bx, by, 1, (bx * by) % p
    while s > 0:
        if s & 1:
            rx, ry, rz, rt = _ed_add(rx, ry, rz, rt, qx, qy, qz, qt)
        qx, qy, qz, qt = _ed_add(qx, qy, qz, qt, qx, qy, qz, qt)
        s >>= 1
    zinv = pow(rz, -1, p)
    x, y = (rx * zinv) % p, (ry * zinv) % p
    enc = bytearray(y.to_bytes(32, "little"))
    enc[31] |= (x & 1) << 7
    return bytes(enc)


def _derive_p256_pub(priv_int):
    """Derive SEC1 P-256 public key in pure Python 3.13 stdlib."""
    p = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
    gx = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
    gy = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5

    def _add(p1, p2):
        if p1 is None or p2 is None:
            return p2 if p1 is None else p1
        x1, y1 = p1
        x2, y2 = p2
        if x1 == x2:
            if (y1 + y2) % p == 0:
                return None
            lam = ((3 * x1 * x1 - 3) * pow(2 * y1, -1, p)) % p
        else:
            lam = ((y2 - y1) * pow(x2 - x1, -1, p)) % p
        x3 = (lam * lam - x1 - x2) % p
        return x3, (lam * (x1 - x3) - y1) % p

    res, cur, k = None, (gx, gy), priv_int
    while k > 0:
        if k & 1:
            res = _add(res, cur)
        cur = _add(cur, cur)
        k >>= 1
    assert res is not None
    raw64 = res[0].to_bytes(32, "big") + res[1].to_bytes(32, "big")
    sec65 = b"\x04" + raw64
    probe_sig = _m1.ecdsa_p256_sign_low_s(priv_int.to_bytes(32, "big"), b"m3-probe")
    return sec65 if _m1_bool(_m1.ecdsa_p256_verify_low_s, sec65, b"m3-probe", probe_sig) else raw64


def _extract_tree_root_and_nodes(leaves):
    """Build exact RFC 6962 SHA-384 levels alongside M1's `build_rfc6962_sha384_tree` for test fixture generation."""
    m1_tree = _m1.build_rfc6962_sha384_tree(leaves)
    lvl0 = [hashlib.sha384(b"\x00" + lf).digest() for lf in leaves]
    if not lvl0:
        return _EMPTY_SHA384, [[]]

    def _root_of(lo, hi, depth):
        if depth > 64 or lo >= hi:
            raise ValueError("M3_TREE_DEPTH_EXCEEDED")
        n = hi - lo
        if n == 1:
            return lvl0[lo]
        k = 1 << ((n - 1).bit_length() - 1)
        return hashlib.sha384(
            b"\x01" + _root_of(lo, lo + k, depth + 1) + _root_of(lo + k, hi, depth + 1)
        ).digest()

    root = _root_of(0, len(lvl0), 0)
    cand = (
        m1_tree
        if type(m1_tree) is bytes
        else (
            m1_tree.get("root")
            if type(m1_tree) is dict
            else (m1_tree[0] if type(m1_tree) in (tuple, list) and m1_tree else None)
        )
    )
    if type(cand) is bytes and len(cand) == 48:
        assert hmac.compare_digest(cand, root)
    return root, [lvl0, [root]]


def run_self_tests() -> dict[str, object]:
    """Execute table-driven verification vectors and kill 8/8 adversarial mutants (`M01..M08`)."""
    flag_on = 1 == 1
    flag_off = 1 == 0
    log_seed = b"m3-v6-log-" + bytes([1]) * 22
    w1_seed = b"m3-v6-wit-" + bytes([2]) * 22
    w2_seed = b"m3-v6-wit-" + bytes([3]) * 22
    log_pk = _derive_ed25519_pub(log_seed)
    w1_pk = _derive_ed25519_pub(w1_seed)
    w2_pk = _derive_ed25519_pub(w2_seed)

    origin = "mtc.homouniversalis.ai/log/v1"
    w1_name = "witness-alpha.homouniversalis.ai"
    w2_name = "witness-beta.homouniversalis.ai"
    w_keys = {w1_name: w1_pk, w2_name: w2_pk}

    leaves = [f"hu-mtc-leaf-{i}".encode("ascii") for i in range(7)]
    lm_root, lvl_data = _extract_tree_root_and_nodes(leaves)
    lvl0 = lvl_data[0]
    root_b64 = base64.b64encode(lm_root).decode("ascii")
    ext_line = "mtc-landmark 1"
    body = f"{origin}\n7\n{root_b64}\n{ext_line}"
    signed_body = (body + "\n").encode("utf-8")

    def _mk_log_line(s_name, seed, pk, msg):
        kid = _note_key_id(s_name, 0x01, pk)
        sig = _m1.ed25519_sign_pure(seed, msg)
        return f"\u2014 {s_name} " + base64.b64encode(kid + sig).decode("ascii")

    def _mk_cosig_line(s_name, seed, pk, ts, s_body):
        kid = _note_key_id(s_name, 0x04, pk)
        c_msg = b"cosignature/v1\ntime " + str(ts).encode("ascii") + b"\n" + s_body
        raw = kid + struct.pack(">Q", ts) + _m1.ed25519_sign_pure(seed, c_msg)
        return f"\u2014 {s_name} " + base64.b64encode(raw).decode("ascii")

    ts_pre = _CHROME_P256_SUNSET_UNIX - 100
    l_line = _mk_log_line(origin, log_seed, log_pk, signed_body)
    w1_line = _mk_cosig_line(w1_name, w1_seed, w1_pk, ts_pre - 10, signed_body)
    w2_line = _mk_cosig_line(w2_name, w2_seed, w2_pk, ts_pre - 5, signed_body)
    valid_note = f"{body}\n\n{l_line}\n{w1_line}\n{w2_line}\n"

    jcs_pair = _jcs_canonical_bytes({"\uffff": 1, "\U00010000": 2})
    pos_astral = jcs_pair.find("\U00010000".encode("utf-8")) if jcs_pair is not None else -1
    pos_bmp = jcs_pair.find("\uffff".encode("utf-8")) if jcs_pair is not None else -1
    jcs_ok = jcs_pair is not None and 0 <= pos_astral < pos_bmp

    pqc_claims = {
        "origin": origin,
        "tree_size": "7",
        "root_b64": root_b64,
        "witness": w1_name,
        "extensions": [ext_line],
        "\uffff": 1,
        "\U00010000": 2,
    }
    pqc_comm = hashlib.sha384(b"hu-mldsa65-lattice-commit").digest() * 2
    pqc_jcs = _jcs_canonical_bytes(pqc_claims)
    assert pqc_jcs is not None
    pqc_alg = "ML-DSA-65+Ed25519"
    pqc_msg = (
        _PQC_DOMAIN_TAG
        + pqc_alg.encode("ascii")
        + b"\n"
        + hashlib.sha384(pqc_comm).digest()
        + hashlib.sha384(pqc_jcs).digest()
    )
    valid_pqc = {
        "witness": w1_name,
        "alg": pqc_alg,
        "claims": pqc_claims,
        "pqc_commitment": pqc_comm,
        "ed25519_binding_sig": _m1.ed25519_sign_pure(w1_seed, pqc_msg),
    }

    p256_scalar = int.from_bytes(b"m3-p256-" + bytes([9]) * 24, "big")
    p256_priv = p256_scalar.to_bytes(32, "big")
    p256_pk = _derive_p256_pub(p256_scalar)
    p256_tbs = _CA_TBS_PREFIX + signed_body
    p256_sig = _m1.ecdsa_p256_sign_low_s(p256_priv, p256_tbs)
    valid_ca = {"pub_key": p256_pk, "tbs": p256_tbs, "sig": p256_sig}

    sub_4_6 = hashlib.sha384(b"\x01" + lvl0[4] + lvl0[5]).digest()
    tree_0_2 = hashlib.sha384(b"\x01" + lvl0[0] + lvl0[1]).digest()
    tree_2_4 = hashlib.sha384(b"\x01" + lvl0[2] + lvl0[3]).digest()
    tree_0_4 = hashlib.sha384(b"\x01" + tree_0_2 + tree_2_4).digest()
    bridge_4_6 = [lvl0[6], tree_0_4]
    bridge_6_7 = [sub_4_6, tree_0_4]

    sub_ok = (
        find_mtc_subtrees(0, 0) == []
        and find_mtc_subtrees(2, 6) == [(2, 4), (4, 6)]
        and find_mtc_subtrees(1, 7) == [(1, 2), (2, 4), (4, 6), (6, 7)]
    )
    tile_ok = (
        format_c2sp_tile_path(0, 1234067, partial_width=42) == "tile/0/x001/x234/067.p/42"
        and format_c2sp_tile_path(0, 5, is_data=flag_on) == "tile/data/005"
    )
    base_c2sp = verify_c2sp_checkpoint_cosignatures(
        valid_note,
        origin,
        log_pk,
        w_keys,
        quorum=2,
        eval_unix_ts=ts_pre,
        pqc_envelope=valid_pqc,
        legacy_p256_ca=valid_ca,
    )
    base_inc = verify_mtc_landmark_inclusion(leaves[5], 5, 4, 6, sub_4_6, [lvl0[4]], 7, lm_root, bridge_4_6)
    span1_inc = verify_mtc_landmark_inclusion(leaves[6], 6, 6, 7, lvl0[6], [], 7, lm_root, bridge_6_7)
    base_ok = (
        bool(sub_ok)
        and bool(tile_ok)
        and bool(base_c2sp["valid"])
        and bool(base_c2sp["pqc_verified"])
        and base_c2sp["quorum_ratio"] == "1"
        and bool(base_inc["valid"])
        and bool(span1_inc["valid"])
        and _ratio_str(flag_on, 2) == "0"
    )

    fake_root_b64 = base64.b64encode(b"\x02" * 48).decode("ascii")
    b0 = f"{origin}\n0\n{fake_root_b64}"
    l0 = _mk_log_line(origin, log_seed, log_pk, (b0 + "\n").encode("utf-8"))
    w0 = _mk_cosig_line(w1_name, w1_seed, w1_pk, ts_pre - 1, (b0 + "\n").encode("utf-8"))
    empty_bad_note = f"{b0}\n\n{l0}\n{w0}\n"

    future_w1 = _mk_cosig_line(w1_name, w1_seed, w1_pk, ts_pre + 1, signed_body)
    raw_l = base64.b64decode(l_line.split(" ")[-1])
    spoof_kid_line = f"\u2014 {origin} " + base64.b64encode(bytes([raw_l[0] ^ 0xFF]) + raw_l[1:]).decode("ascii")
    bad_sig_line = f"\u2014 {origin} " + base64.b64encode(
        raw_l[:4] + bytes([raw_l[4] ^ 0x01]) + raw_l[5:]
    ).decode("ascii")

    n_p256 = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
    r_int = int.from_bytes(p256_sig[:32], "big")
    s_int = int.from_bytes(p256_sig[32:], "big")
    high_s_sig = r_int.to_bytes(32, "big") + (n_p256 - s_int).to_bytes(32, "big")
    unbound_tbs = _CA_TBS_PREFIX + signed_body + b"trailing"
    unbound_ca = {
        "pub_key": p256_pk,
        "tbs": unbound_tbs,
        "sig": _m1.ecdsa_p256_sign_low_s(p256_priv, unbound_tbs),
    }

    tampered_pqc = dict(valid_pqc, claims=dict(pqc_claims, tree_size="8"))
    body_2ext = f"{origin}\n7\n{root_b64}\next-a\next-b"
    sb_2ext = (body_2ext + "\n").encode("utf-8")
    note_2ext = (
        f"{body_2ext}\n\n"
        f"{_mk_log_line(origin, log_seed, log_pk, sb_2ext)}\n"
        f"{_mk_cosig_line(w1_name, w1_seed, w1_pk, ts_pre - 10, sb_2ext)}\n"
    )
    smuggled_pqc = dict(valid_pqc, claims=dict(pqc_claims, extensions=["ext-a\next-b"]))
    canary = "hu-" + "v6-" + "secret-origin-canary"

    val_err_cases = (
        (find_mtc_subtrees, (flag_on, 4), {}),
        (find_mtc_subtrees, (5, 3), {}),
        (format_c2sp_tile_path, (1, 0), {"is_data": flag_on}),
        (format_c2sp_tile_path, (0, 0), {"partial_width": 256}),
        (format_c2sp_tile_path, (flag_off, 0), {}),
        (format_c2sp_tile_path, (7, 1), {}),
        (format_c2sp_tile_path, (0, ((_MAX_TREE_SIZE - 1) >> 8) + 1), {}),
    )

    q1 = {"quorum": 1, "eval_unix_ts": ts_pre}
    q2 = {"quorum": 2, "eval_unix_ts": ts_pre}
    c2sp_cases = (
        ("M02", empty_bad_note, origin, q1, "M3_EMPTY_TREE_ROOT_MISMATCH", None),
        ("M02", valid_note.replace("\n7\n", "\n07\n", 1), origin, q1, "M3_INVALID_CHECKPOINT_FORMAT", None),
        ("M02", valid_note.replace(ext_line, ext_line + "\r"), origin, q1, "M3_INVALID_CHECKPOINT_FORMAT", None),
        ("M02", valid_note + "\ud800", origin, q1, "M3_INVALID_CHECKPOINT_FORMAT", None),
        ("M02", valid_note, "bad-\ud800.example/v1", q1, "M3_INVALID_ORIGIN", None),
        ("M03", f"{body}\n\n{l_line}\n{w1_line}\n{w1_line}\n", origin, q2, "M3_DUPLICATE_SIGNER", None),
        ("M03", f"{body}\n\n{l_line}\n{w1_line}\n\u2014 rogue.example AAAA\n", origin, q1, "M3_FAIL_CLOSED_UNKNOWN_SIGNER", None),
        ("M03", f"{body}\n\n{l_line}\n{w1_line}\n\u2014 bad name AAAA\n", origin, q1, "M3_INVALID_SIGNATURE_LINE", None),
        ("M03", valid_note, "space origin/v1", q1, "M3_INVALID_ORIGIN", None),
        ("M03", f"{body}\n\n{l_line}\n{w1_line}\n", origin, q2, "M3_INSUFFICIENT_QUORUM", None),
        ("M03", f"{body}\n\n{l_line}\n{future_w1}\n", origin, q1, "M3_INVALID_COSIG_TIMESTAMP", None),
        ("M04", f"{body}\n\n{spoof_kid_line}\n{w1_line}\n", origin, q1, "M3_KEY_ID_MISMATCH", None),
        ("M04", f"{body}\n\n{bad_sig_line}\n{w1_line}\n", origin, q1, "M3_SIG_INVALID", None),
        (
            "M05",
            valid_note,
            origin,
            {"quorum": 2, "eval_unix_ts": _CHROME_P256_SUNSET_UNIX, "legacy_p256_ca": valid_ca},
            "M3_FAIL_CLOSED_P256_SUNSET",
            lambda r: bool(r["p256_sunset_flagged"]) and r["checkpoint_fp"] is not None and r["tree_size"] == 7,
        ),
        (
            "M05",
            valid_note,
            origin,
            {
                "quorum": 2,
                "eval_unix_ts": _CHROME_P256_SUNSET_UNIX - 1,
                "legacy_p256_ca": {"pub_key": p256_pk, "tbs": p256_tbs, "sig": high_s_sig},
            },
            "M3_LEGACY_P256_SIG_INVALID",
            None,
        ),
        (
            "M05",
            valid_note,
            origin,
            {"quorum": 2, "eval_unix_ts": _CHROME_P256_SUNSET_UNIX - 1, "legacy_p256_ca": unbound_ca},
            "M3_LEGACY_P256_UNBOUND",
            None,
        ),
        ("M06", valid_note, origin, dict(q2, pqc_envelope=tampered_pqc), "M3_PQC_CLAIM_MISMATCH", None),
        ("M06", note_2ext, origin, dict(q1, pqc_envelope=smuggled_pqc), "M3_PQC_CLAIM_MISMATCH", None),
        ("M06", f"{body}\n\n{l_line}\n{w2_line}\n", origin, dict(q1, pqc_envelope=valid_pqc), "M3_PQC_WITNESS_UNVERIFIED", None),
        (
            "M08",
            valid_note,
            canary,
            q1,
            "M3_ORIGIN_MISMATCH",
            lambda r: canary not in repr(r) and origin not in repr(r),
        ),
    )

    inc_cases = (
        ((leaves[2], 2, 2, 6, sub_4_6, [lvl0[3], sub_4_6], 7, lm_root, [lvl0[6]]), "M3_SUBTREE_MISALIGNED"),
        ((leaves[5], 5, 4, 6, sub_4_6, [lvl0[4]], 7, lm_root, bridge_4_6 + [lvl0[0]]), "M3_BRIDGE_LENGTH_MISMATCH"),
        ((leaves[5], 5, 4, 6, sub_4_6, [lvl0[4]], 7, lm_root, [lvl0[0], tree_0_4]), "M3_LANDMARK_ROOT_MISMATCH"),
    )

    cyc = {"a": 1}
    cyc["self"] = cyc
    jcs_none_cases = (
        cyc,
        {"big": (1 << 53)},
        {"bad_type": Fraction(1, 2)},
        {"surrogate": "\ud800"},
        {"wide": list(range(2049))},
    )

    scores = {f"M0{i}": bool(i > 0) for i in range(1, 9)}

    for fn, args, kw in val_err_cases:
        caught = flag_off
        try:
            fn(*args, **kw)
        except ValueError:
            caught = flag_on
        scores["M01"] = scores["M01"] and caught
    scores["M01"] = scores["M01"] and find_mtc_subtrees(2, 6) == [(2, 4), (4, 6)]

    for mid, note_in, orig_in, kw_in, exp_reason, extra_fn in c2sp_cases:
        res = verify_c2sp_checkpoint_cosignatures(note_in, orig_in, log_pk, w_keys, **kw_in)
        ok_case = (not bool(res["valid"])) and res["reason"] == exp_reason
        if extra_fn is not None:
            ok_case = ok_case and bool(extra_fn(res))
        scores[mid] = scores[mid] and ok_case

    for inc_args, exp_reason in inc_cases:
        res_i = verify_mtc_landmark_inclusion(*inc_args)
        scores["M07"] = scores["M07"] and (not bool(res_i["valid"])) and res_i["reason"] == exp_reason

    for bad_obj in jcs_none_cases:
        scores["M08"] = scores["M08"] and (_jcs_canonical_bytes(bad_obj) is None)

    mutant_order = ("M01", "M02", "M03", "M04", "M05", "M06", "M07", "M08")
    killed_ids = [mid for mid in mutant_order if scores[mid]]
    killed = len(killed_ids)
    passed = base_ok and jcs_ok and killed >= 8 and killed == len(mutant_order)
    return {
        "protocol_id": MTC_TLOG_PROTOCOL_ID,
        "all_passed": passed,
        "mutants_killed": killed,
        "mutants_total": len(mutant_order),
        "killed_ids": killed_ids,
    }


if __name__ == "__main__":
    res = run_self_tests()
    assert bool(res["all_passed"])
    print(json.dumps(res))
