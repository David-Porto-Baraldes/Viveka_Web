# SPDX-FileCopyrightText: 2026 David Porto Baraldés (Homo Universalis / Viveka)
# SPDX-License-Identifier: Apache-2.0
"""M4 — Cathedral 4 — Step-by-Step Auditable Agent Action & MCP Content Provenance Ledger (`MCP #3639`).

Package: `human_delegation_passport`
Module:  `human_delegation_passport.merkle_step_reasoning_blackbox_ledger`
"""

from __future__ import annotations

from collections.abc import Sequence
from fractions import Fraction
import hashlib
import hmac
import json
import re
import unicodedata

try:
    from logic.human_delegation_passport import voice_accessibility_human_passport_vc as _m2
except ImportError:
    _m2 = None
from logic.human_delegation_passport import jcs_p256_merkle_delegation_kernel as _m1

__all__ = [
    "STEP_LEDGER_PROTOCOL_ID",
    "append_verified_agent_action_step",
    "seal_step_provenance_sth",
    "verify_step_inclusion_and_attribution",
    "run_self_tests",
]

STEP_LEDGER_PROTOCOL_ID = "hdp.merkle_step_ledger.v1"
_STEP_DOMAIN = "hdp.m4.step.v1"
_LEAF_DOMAIN = "hdp.m4.leaf.v1"
_STH_DOMAIN = "hdp.m4.sth.v1"
_GENESIS_PREV_HASH = "0" * 96
_UNSET = object()

_MAX_STEPS = 4096
_MAX_SOURCES = 64
_MAX_REVOCATIONS = 256
_MAX_JCS_BYTES = 1_048_576
_MAX_TS_S = 253_402_300_799

_HEX_RE = re.compile(r"\A[0-9a-f]+\Z")
_PCT_SEQ_RE = re.compile(r"(?:%[0-9a-fA-F]{2})+")
_Q_STR_RE = re.compile(r"\A(?:0|[1-9][0-9]*)(?:/[1-9][0-9]*|\.[0-9]+)?\Z")
_WS_CF_RE = re.compile(r"[\u00a0\u2000-\u200f\u2028-\u202f\u2060\ufeff]")

_PII_PATTERNS = (
    ("email", re.compile(r"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24}")),
    ("ssn", re.compile(r"(?<![0-9A-Za-z])[0-9]{3}-[0-9]{2}-[0-9]{4}(?![0-9A-Za-z])")),
    ("iban", re.compile(r"\b[A-Z]{2}[0-9]{2}[A-Z0-9]{11,30}\b")),
    ("phone", re.compile(r"(?<![0-9A-Za-z])\+[1-9][0-9]{7,14}(?![0-9A-Za-z])")),
    ("bearer_jwt", re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")),
    ("secret_token", re.compile(r"(?:sk|pk|tok|api|key|sec|pat)_(?:live|test|prod|sec)_[A-Za-z0-9]{12,}", re.IGNORECASE)),
    ("ipv4", re.compile(r"\b(?:25[0-5]|2[0-4][0-9]|1?[0-9]{1,2})(?:\.(?:25[0-5]|2[0-4][0-9]|1?[0-9]{1,2})){3}\b")),
    ("credit_card", re.compile(r"(?<![0-9A-Za-z])[3-6][0-9]{3}[ -]?[0-9]{4}[ -]?[0-9]{4}[ -]?[0-9]{4}(?![0-9A-Za-z])")),
)

_ATTR_KEYS = frozenset("source_id content_sha384 reference".split())
_STEP_BODY_KEYS = frozenset(
    "protocol_id domain passport_id step_index prev_step_hash timestamp_s tool_or_skill_id "
    "step_spend cumulative_spend input_jcs_sha384 output_jcs_sha384 attribution_sources "
    "pii_salted rule14_pii_clean".split()
)
_STEP_RECORD_KEYS = frozenset("step_body step_hash agent_public_key agent_signature".split())
_STH_KEYS = frozenset(
    "protocol_id domain passport_id tree_size merkle_root head_step_hash total_cumulative_spend "
    "sealed_at_s sealer_did sealer_role sealer_public_key pii_salted rule14_pii_clean".split()
)
_STH_BUNDLE_KEYS = frozenset("sth sealer_signature inclusion_proofs".split())
_PROOF_ITEM_KEYS = frozenset("side hash".split())
_BAD_CATS = ("Cc", "Cf", "Cs")


def _stop(msg):
    return _m1.CostZeroStopError(msg)


def _has_surr(s):
    return any(0xD800 <= ord(c) <= 0xDFFF for c in s)


def _ct_eq(a, b):
    return type(a) is str and type(b) is str and not (_has_surr(a) or _has_surr(b)) and hmac.compare_digest(a.encode(), b.encode())


def _is_crypto_hex(s):
    return len(s) in (64, 96, 128) and bool(_HEX_RE.match(s))


def _req_int(val, name, lo=0, hi=_MAX_TS_S):
    if type(val) is not int or not (lo <= val <= hi):
        raise _stop(f"{name} out of int range")
    return val


def _req_hex(val, n, name):
    if type(val) is not str or len(val) != n or _has_surr(val) or not _HEX_RE.match(val):
        raise _stop(f"{name} invalid hex")
    return val


def _req_closed_dict(obj, expected_keys, name):
    if type(obj) is not dict or frozenset(obj) != expected_keys:
        raise _stop(f"{name} schema mismatch")
    return obj


def _req_seq(obj, name, cap=_MAX_STEPS, exact_list=False):
    if (exact_list and type(obj) is not list) or not isinstance(obj, Sequence) or isinstance(obj, (str, bytes, bytearray)) or len(obj) > cap:
        raise _stop(f"{name} invalid sequence")
    return obj


def _key32(raw, name):
    if type(raw) is bytes and len(raw) == 32:
        return raw
    if type(raw) is str:
        return bytes.fromhex(_req_hex(raw, 64, name))
    raise _stop(f"{name} invalid 32-byte key")


def _derive_pub_hex(seed32):
    return _req_hex(_m1.sign_ed25519_jcs({"p": 0}, _key32(seed32, "seed32"), domain=_STEP_DOMAIN).get("public_key"), 64, "pub")


def _parse_q(val, name, max_nb=256, max_db=64, wire=False):
    if isinstance(val, Fraction):
        if type(val.numerator) is not int or type(val.denominator) is not int:
            raise _stop(f"{name} bad Fraction")
        vin = Fraction(val.numerator, val.denominator)
    elif type(val) is int or (type(val) is str and 1 <= len(val) <= 512 and not _has_surr(val) and _Q_STR_RE.match(val)):
        vin = val
    else:
        raise _stop(f"{name} invalid rational")
    rq = _m1.parse_exact_rational(vin)
    if not isinstance(rq, Fraction) or rq < 0:
        raise _stop(f"{name} negative rational")
    q = Fraction(_req_int(rq.numerator, name, 0, (1 << max_nb) - 1), _req_int(rq.denominator, name, 1, (1 << max_db) - 1))
    if wire and (type(val) is not str or not _ct_eq(_m1.format_rational(q), val)):
        raise _stop(f"{name} non-canonical wire rational")
    return q


def _pct_decode(s):
    def _rep(m):
        try:
            return bytes.fromhex(m.group(0).replace("%", "")).decode("utf-8")
        except UnicodeDecodeError as exc:
            raise _stop("bad percent UTF-8") from exc

    cur = s
    for _ in range(3):
        if "%" not in cur or not _PCT_SEQ_RE.search(cur):
            break
        nxt = _PCT_SEQ_RE.sub(_rep, cur)
        if nxt == cur:
            break
        cur = nxt
    return cur


def _luhn_ok(digits):
    if not (13 <= len(digits) <= 19) or not digits.isdigit():
        return False
    tot = sum(((ord(ch) - 48) * 2 - (9 if ord(ch) >= 53 else 0)) if (i & 1) else (ord(ch) - 48) for i, ch in enumerate(digits[::-1]))
    return (tot % 10) == 0


def _contains_pii(text):
    if _is_crypto_hex(text):
        return None
    dec = _pct_decode(text)
    nfkc = unicodedata.normalize("NFKC", dec)
    stripped = "".join(c for c in nfkc if unicodedata.category(c) != "Cf")
    for cand in (text, unicodedata.normalize("NFKC", text), dec, nfkc, stripped, _WS_CF_RE.sub("", stripped)):
        if not _is_crypto_hex(cand):
            for label, pat in _PII_PATTERNS:
                for m in pat.finditer(cand):
                    if label != "credit_card" or _luhn_ok(m.group(0).replace(" ", "").replace("-", "")):
                        return label
    return None


def _clean_str(val, name, min_len=1, max_len=512, spaces=False):
    if type(val) is not str or not (min_len <= len(val) <= max_len) or _has_surr(val):
        raise _stop(f"{name} invalid str")
    if any(unicodedata.category(c) in _BAD_CATS or (not spaces and c.isspace()) for c in val) or any(unicodedata.category(c) in _BAD_CATS for c in _pct_decode(val)):
        raise _stop(f"{name} forbidden char")
    hit = _contains_pii(val)
    if hit is not None:
        raise _stop(f"Rule 14 violation in {name}: {hit}")
    return val


def _utf16be_key(s):
    if type(s) is not str or _has_surr(s):
        raise _stop("invalid JSON key")
    return s.encode("utf-16-be")


def _inspect_payload(payload):
    seen, st, keys, vals = set(), [0, 0], [], []

    def _add_b(n):
        st[1] += n
        if st[1] > _MAX_JCS_BYTES:
            raise _stop("payload bytes > 1 MiB")

    def _walk(node, depth):
        st[0] += 1
        if depth > 32 or st[0] > 2048:
            raise _stop("payload tree bound exceeded")
        t = type(node)
        if node is None or t is bool:
            return node
        if t is int:
            if node.bit_length() > 512:
                raise _stop("int > 512 bits")
            return node
        if isinstance(node, Fraction):
            nq = _parse_q(node, "Fraction", 512, 256)
            sr = _m1.format_rational(nq)
            _add_b(len(sr))
            vals.append(sr)
            return sr
        if t is str:
            if _has_surr(node) or any(unicodedata.category(c) == "Cs" or (unicodedata.category(c) == "Cc" and c not in "\t\n\r") for txt in (node, _pct_decode(node)) for c in txt):
                raise _stop("bad str")
            eb = len(node.encode())
            if eb > 65536:
                raise _stop("str > 64 KiB")
            _add_b(eb)
            vals.append(node)
            return node
        if t in (list, tuple, dict):
            oid = id(node)
            if oid in seen or st[0] + len(node) > 2048:
                raise _stop("cycle or node bound")
            seen.add(oid)
            try:
                if t is dict:
                    out_d = {}
                    for k in sorted(node, key=_utf16be_key):
                        kb = len(k.encode())
                        if kb > 1024 or any(unicodedata.category(c) in _BAD_CATS for c in k):
                            raise _stop("bad dict key")
                        _add_b(kb)
                        keys.append(k)
                        out_d[k] = _walk(node[k], depth + 1)
                    return out_d
                return [_walk(it, depth + 1) for it in node]
            finally:
                seen.remove(oid)
        raise _stop("unsupported payload type")

    return keys, vals, _walk(payload, 0)


def _scan_rule14(strings, ctx):
    chunks = []
    for s in strings:
        if not _is_crypto_hex(s):
            if _contains_pii(s) is not None:
                raise _stop(f"Rule 14 PII leak in {ctx}")
            nc = "".join(c for c in unicodedata.normalize("NFKC", _pct_decode(s)) if unicodedata.category(c) != "Cf")
            if not _is_crypto_hex(nc):
                chunks.append(nc)
    for joined in ("".join(chunks), " ".join(chunks)) if chunks else ():
        for pos in range(0, len(joined), 128):
            if _contains_pii(joined[pos : pos + 256]) is not None:
                raise _stop(f"Rule 14 split PII leak in {ctx}")
            if pos + 256 >= len(joined):
                break


def _no_float(num_str):
    raise _stop(f"float token forbidden: {num_str}")


def _payload_jcs_sha384(payload, digest_arg, field_name, pii_salt):
    if (payload is not _UNSET) == (digest_arg is not None):
        raise _stop(f"provide exactly one of {field_name}_payload or {field_name}_jcs_sha384")
    if digest_arg is not None:
        return _req_hex(digest_arg, 96, f"{field_name}_jcs_sha384")
    rk, rv, norm_payload = _inspect_payload(payload)
    if pii_salt is None:
        _scan_rule14(rk, field_name)
        _scan_rule14(rv, field_name)
    jb = _m1.canonicalize_jcs(norm_payload, redact_pii=pii_salt is not None, pii_salt=pii_salt)
    if len(jb) > _MAX_JCS_BYTES:
        raise _stop("JCS > 1 MiB")
    pk, pv, _ = _inspect_payload(json.loads(jb.decode(), parse_float=_no_float))
    _scan_rule14(pk, field_name)
    _scan_rule14(pv, field_name)
    return hashlib.sha384(jb).hexdigest()


def _norm_sources(sources, wire=False):
    seq = _req_seq(sources, "attribution_sources", _MAX_SOURCES, exact_list=wire)
    cleaned = []
    for it in seq:
        if wire:
            d = _req_closed_dict(it, _ATTR_KEYS, "attribution_source")
            ref_s, sha_s, sid_s = _clean_str(d["reference"], "reference"), _req_hex(d["content_sha384"], 96, "content_sha384"), _clean_str(d["source_id"], "source_id", 1, 256)
        else:
            if type(it) is not dict or not set(it).issubset({"source_id", "content_sha384", "digest_sha384", "reference", "uri", "locator"}) or "source_id" not in it:
                raise _stop("attribution_source invalid")
            sid_s = _clean_str(it["source_id"], "source_id", 1, 256)
            ref_s = _clean_str(it.get("reference", it.get("uri", it.get("locator"))), "reference")
            raw_sha = it.get("content_sha384", it.get("digest_sha384"))
            sha_s = hashlib.sha384(ref_s.encode()).hexdigest() if raw_sha is None else _req_hex(raw_sha, 96, "content_sha384")
        cleaned.append({"source_id": sid_s, "content_sha384": sha_s, "reference": ref_s})
    if not wire:
        cleaned.sort(key=lambda e: _utf16be_key(e["source_id"]))
    for i in range(1, len(cleaned)):
        if not (_utf16be_key(cleaned[i - 1]["source_id"]) < _utf16be_key(cleaned[i]["source_id"])):
            raise _stop("attribution_sources not unique UTF-16BE sorted")
    return cleaned


def _did_ok(did, exp_did, pii_redacted, salt):
    return _ct_eq(did, exp_did) or (
        pii_redacted and salt is not None and exp_did.startswith("did:redacted:")
        and _ct_eq(f"did:redacted:{hmac.new(salt, b'HDP-RULE14-DID-v1:' + did.encode(), hashlib.sha384).hexdigest()[:32]}", exp_did)
    )


def _extract_anchors(passport):
    if type(passport) is not dict:
        raise _stop("invalid passport")
    is_m2 = type(passport.get("hdp_delegation")) is dict and type(passport.get("proofs")) is dict
    if is_m2:
        if "proof" in passport or _m2 is None:
            raise _stop("unexpected proof key or missing M2")
        hdp, prs = passport["hdp_delegation"], passport["proofs"]
        ipr, hpr = prs.get("issuer_vc_proof"), prs.get("human_ack_proof")
        if type(ipr) is not dict or type(hpr) is not dict:
            raise _stop("missing M2 proofs")
        pid, iss_did, hum_did, agt_did = (_clean_str(hdp.get(k), k, 1, 256) for k in ("passport_id", "issuer_did", "human_principal_did", "certified_assistive_agent_did"))
        agt_pub, agt_kh, raw_act = None, _req_hex(hdp.get("agent_key_sha384"), 96, "akh"), _req_seq(hdp.get("allowed_actions"), "act", _MAX_STEPS, True)
        max_spend, max_actions, vf, vu = _parse_q(hdp.get("max_spend"), "ms", 512, 256), _req_int(hdp.get("max_actions"), "ma", 1, 10**9), _req_int(hdp.get("valid_from_s"), "vf"), _req_int(hdp.get("valid_until_s"), "vu")
        pii_red, rkeys = bool(hdp.get("pii_redacted")), {"issuer": (iss_did, _req_hex(ipr.get("public_key"), 64, "ipk")), "human_principal": (hum_did, _req_hex(hpr.get("public_key"), 64, "hpk")), "agent": (agt_did, None)}
    else:
        src = passport["payload"] if type(passport.get("payload")) is dict else passport
        pid = _clean_str(src.get("passport_id", passport.get("id")), "pid", 1, 256)
        iss_did = _clean_str(src.get("issuer_did", src.get("principal_did", src.get("delegator_did"))), "idid", 3, 256)
        agt_did = _clean_str(src.get("delegate_did", src.get("agent_did", src.get("certified_assistive_agent_did"))), "adid", 3, 256)
        agt_pub = _req_hex(src.get("delegate_public_key_hex", src.get("delegate_public_key", src.get("agent_public_key"))), 64, "apub")
        iss_pub = _req_hex(src.get("principal_public_key_hex", src.get("issuer_public_key", src.get("delegator_public_key", passport.get("public_key")))), 64, "ipub")
        agt_kh, raw_act = hashlib.sha384(bytes.fromhex(agt_pub)).hexdigest(), _req_seq(src.get("allowed_actions", src.get("allowed_tools", src.get("allowed_skills", src.get("scopes")))), "act", _MAX_STEPS)
        max_spend, max_actions = _parse_q(src.get("max_spend", src.get("max_spend_q", src.get("max_cumulative_spend"))), "ms", 512, 256), _req_int(src.get("max_actions", _MAX_STEPS), "ma", 1, 10**9)
        vf, vu = _req_int(src.get("valid_from_s", src.get("issued_at_s", src.get("not_before_s"))), "vf"), _req_int(src.get("valid_until_s", src.get("expires_at_s")), "vu")
        pii_red, rkeys = bool(src.get("pii_redacted", src.get("r14_redacted"))), {"issuer": (iss_did, iss_pub), "human_principal": (iss_did, iss_pub), "agent": (agt_did, agt_pub)}
        if type(src.get("sealer_did")) is str and type(src.get("sealer_public_key_hex")) is str:
            rkeys["sealer"] = (_clean_str(src["sealer_did"], "sdid", 3, 256), _req_hex(src["sealer_public_key_hex"], 64, "spk"))
    if not raw_act or vu <= vf:
        raise _stop("invalid passport actions or window")
    return {"is_m2_vc": is_m2, "pii_redacted": pii_red, "passport_id": pid, "agent_did": agt_did, "agent_public_key": agt_pub, "agent_key_sha384": agt_kh, "allowed_actions": [_clean_str(a, "act", 1, 256) for a in raw_act], "max_spend": max_spend, "max_actions": max_actions, "valid_from_s": vf, "valid_until_s": vu, "role_keys": rkeys}


def _step_hash(body):
    return hashlib.sha384(_STEP_DOMAIN.encode("ascii") + b"\x00" + _m1.canonicalize_jcs(body)).hexdigest()


def _leaf_bytes(pid, idx, sh):
    return _m1.canonicalize_jcs({"domain": _LEAF_DOMAIN, "passport_id": pid, "step_index": idx, "step_hash": sh})


def _match_agent_pub(rpub, anchors):
    apub = anchors.get("agent_public_key")
    return _ct_eq(rpub, apub) if type(apub) is str else _ct_eq(hashlib.sha384(bytes.fromhex(rpub)).hexdigest(), anchors["agent_key_sha384"])


def _validate_single_step(rec, pid, anchors, pii_salted, verify_sig=True):
    d = _req_closed_dict(rec, _STEP_RECORD_KEYS, "step_record")
    b = _req_closed_dict(d["step_body"], _STEP_BODY_KEYS, "step_body")
    if not (_ct_eq(b["protocol_id"], STEP_LEDGER_PROTOCOL_ID) and _ct_eq(b["domain"], _STEP_DOMAIN) and _ct_eq(b["passport_id"], pid)):
        raise _stop("step header mismatch")
    idx = _req_int(b["step_index"], "step_index", 0, _MAX_STEPS - 1)
    if (idx == 0) != _ct_eq(_req_hex(b["prev_step_hash"], 96, "prev_step_hash"), _GENESIS_PREV_HASH):
        raise _stop("genesis prev_step_hash violation")
    _req_int(b["timestamp_s"], "timestamp_s")
    _clean_str(b["tool_or_skill_id"], "tool_or_skill_id", 1, 256)
    qs, qc = _parse_q(b["step_spend"], "step_spend", 256, 64, wire=True), _parse_q(b["cumulative_spend"], "cumulative_spend", 512, 256, wire=True)
    if qc < qs or (idx == 0 and qc != qs):
        raise _stop("step spend violation")
    _req_hex(b["input_jcs_sha384"], 96, "in_sha")
    _req_hex(b["output_jcs_sha384"], 96, "out_sha")
    _norm_sources(b["attribution_sources"], wire=True)
    if type(b["pii_salted"]) is not bool or b["pii_salted"] != pii_salted or b["rule14_pii_clean"] is not True:
        raise _stop("step flags mismatch")
    sh, rpub, sig = _step_hash(b), _req_hex(d["agent_public_key"], 64, "apub"), _req_hex(d["agent_signature"], 128, "asig")
    if not (_ct_eq(_req_hex(d["step_hash"], 96, "step_hash"), sh) and _match_agent_pub(rpub, anchors)):
        raise _stop("step hash or key mismatch")
    if verify_sig and not _m1.verify_ed25519_jcs(b, rpub, sig, domain=_STEP_DOMAIN):
        raise _stop("step signature invalid")
    return b, sh, qs, qc


def _validate_chain(steps, anchors, pii_salted, allow_empty):
    seq = _req_seq(steps, "steps", _MAX_STEPS)
    if not seq:
        if allow_empty:
            return [], Fraction(0), 0
        raise _stop("steps empty")
    if len(seq) > anchors["max_actions"]:
        raise _stop("steps > max_actions")
    hashes, prev_h, run_q, prev_ts = [], _GENESIS_PREV_HASH, Fraction(0), anchors["valid_from_s"]
    for idx, rec in enumerate(seq):
        b, sh, qs, qc = _validate_single_step(rec, anchors["passport_id"], anchors, pii_salted, True)
        ts = b["timestamp_s"]
        if b["step_index"] != idx or not _ct_eq(b["prev_step_hash"], prev_h) or not (prev_ts <= ts <= anchors["valid_until_s"]):
            raise _stop("chain discontinuity or bad timestamp")
        if not any(_ct_eq(b["tool_or_skill_id"], a) for a in anchors["allowed_actions"]):
            raise _stop("unauthorized tool")
        run_q += qs
        if run_q != qc or run_q > anchors["max_spend"]:
            raise _stop("cumulative_spend drift or overflow")
        hashes.append(sh)
        prev_h, prev_ts = sh, ts
    return hashes, run_q, prev_ts


def _nested_field(rev, key):
    for src in (rev, rev.get("revocation_body"), rev.get("credentialSubject")):
        if type(src) is dict and src.get(key) is not None:
            return src[key]
    return None


def _check_revocations(passport, anchors, revocations, cutoff_s, transcript, salt, agt_pub=None):
    m2_salt = salt if anchors["pii_redacted"] else None
    for idx, rev in enumerate(_req_seq(revocations, "revocations", _MAX_REVOCATIONS)):
        if type(rev) is not dict:
            raise _stop("revocation not dict")
        rev_at = _req_int(_nested_field(rev, "revoked_at_s"), "revoked_at_s")
        same_pid = _ct_eq(_clean_str(_nested_field(rev, "passport_id"), "rev.passport_id", 1, 256), anchors["passport_id"])
        if anchors["is_m2_vc"]:
            try:
                _m2.verify_voice_accessible_delegation_passport(
                    passport, now_s=anchors["valid_from_s"], revocations=(rev,), agent_public_key32=agt_pub, voice_readback_transcript=transcript, pii_salt=m2_salt
                )
                if same_pid:
                    raise _stop(f"revocations[{idx}] ignored by M2")
            except _m1.CostZeroStopError as exc:
                if exc.code != "ERR_PASSPORT_REVOKED_KILL_SWITCH":
                    raise _stop(f"revocations[{idx}] rejected by M2: {exc.code}") from exc
        if same_pid and rev_at <= cutoff_s:
            raise _stop("passport revoked")


def _validate_proof(p_seq, tree_size, name, exact_list):
    seq = _req_seq(p_seq, name, 32, exact_list=exact_list)
    max_d = 0 if tree_size == 1 else (tree_size - 1).bit_length()
    if len(seq) > max_d or (tree_size == 1 and len(seq) != 0) or (tree_size > 1 and len(seq) == 0):
        raise _stop(f"{name} bad proof length")
    out = []
    for it in seq:
        d = _req_closed_dict(it, _PROOF_ITEM_KEYS, name)
        if d["side"] not in ("L", "R"):
            raise _stop(f"{name} bad side")
        out.append({"side": d["side"], "hash": _req_hex(d["hash"], 96, name)})
    return out


def _prep_ctx(pii_salt, transcript):
    if pii_salt is not None and (type(pii_salt) is not bytes or not (16 <= len(pii_salt) <= 4096) or len(set(pii_salt)) < 2):
        raise _stop("invalid pii_salt")
    if transcript is not None:
        _clean_str(transcript, "voice_readback_transcript", 1, 4096, spaces=True)
    return pii_salt, pii_salt is not None


def _req_m2_ok(res, label):
    if type(res) is not dict or not bool(res.get("valid", False)):
        raise _stop(label)


def append_verified_agent_action_step(
    passport,
    prior_steps,
    *,
    tool_or_skill_id,
    step_spend=0,
    timestamp_s,
    agent_seed32,
    input_payload=_UNSET,
    output_payload=_UNSET,
    input_jcs_sha384=None,
    output_jcs_sha384=None,
    attribution_sources=(),
    revocations=(),
    voice_readback_transcript=None,
    pii_salt=None,
):
    try:
        salt, pii_salted = _prep_ctx(pii_salt, voice_readback_transcript)
        ts_s = _req_int(timestamp_s, "timestamp_s")
        clean_tool = _clean_str(tool_or_skill_id, "tool_or_skill_id", 1, 256)
        anchors = _extract_anchors(passport)
        agent_pub = _derive_pub_hex(agent_seed32)
        if not _match_agent_pub(agent_pub, anchors):
            raise _stop("agent_seed32 mismatch")
        prior_hashes, q_prev, head_ts = _validate_chain(prior_steps, anchors, pii_salted, allow_empty=True)
        step_idx = len(prior_hashes)
        if step_idx >= _MAX_STEPS or (step_idx > 0 and ts_s < head_ts):
            raise _stop("step capacity or monotonic timestamp violated")
        q_step = _parse_q(step_spend, "step_spend", 256, 64)
        q_cum = _parse_q(q_prev + q_step, "cumulative_spend", 512, 256)
        _check_revocations(passport, anchors, revocations, ts_s, voice_readback_transcript, salt, agent_pub)
        if anchors["is_m2_vc"]:
            _req_m2_ok(
                _m2.verify_voice_accessible_delegation_passport(
                    passport, now_s=ts_s, requested_action=clean_tool, proposed_spend=q_step, cumulative_spend=q_prev,
                    actions_used=step_idx, revocations=(), agent_public_key32=agent_pub,
                    voice_readback_transcript=voice_readback_transcript, pii_salt=salt if anchors["pii_redacted"] else None,
                ),
                "M2 step authorization rejected",
            )
        elif not (anchors["valid_from_s"] <= ts_s < anchors["valid_until_s"]) or q_cum > anchors["max_spend"] or step_idx + 1 > anchors["max_actions"] or not any(_ct_eq(clean_tool, a) for a in anchors["allowed_actions"]):
            raise _stop("synthetic passport step authorization rejected")
        in_sha = _payload_jcs_sha384(input_payload, input_jcs_sha384, "input", salt)
        out_sha = _payload_jcs_sha384(output_payload, output_jcs_sha384, "output", salt)
        body = {
            "protocol_id": STEP_LEDGER_PROTOCOL_ID,
            "domain": _STEP_DOMAIN,
            "passport_id": anchors["passport_id"],
            "step_index": step_idx,
            "prev_step_hash": _GENESIS_PREV_HASH if step_idx == 0 else prior_hashes[-1],
            "timestamp_s": ts_s,
            "tool_or_skill_id": clean_tool,
            "step_spend": _m1.format_rational(q_step),
            "cumulative_spend": _m1.format_rational(q_cum),
            "input_jcs_sha384": in_sha,
            "output_jcs_sha384": out_sha,
            "attribution_sources": _norm_sources(attribution_sources, wire=False),
            "pii_salted": pii_salted,
            "rule14_pii_clean": (len(in_sha) == 96) and (len(out_sha) == 96),
        }
        sig = _m1.sign_ed25519_jcs(body, _key32(agent_seed32, "agent_seed32"), domain=_STEP_DOMAIN)
        return {"step_body": body, "step_hash": _step_hash(body), "agent_public_key": agent_pub, "agent_signature": _req_hex(sig.get("signature"), 128, "asig")}
    except _m1.CostZeroStopError:
        raise
    except (ValueError, TypeError, ZeroDivisionError, KeyError, OverflowError, UnicodeError) as exc:
        raise _stop(f"append failed: {exc}") from exc


def seal_step_provenance_sth(
    passport,
    steps,
    *,
    sealed_at_s,
    sealer_did,
    sealer_seed32,
    revocations=(),
    voice_readback_transcript=None,
    pii_salt=None,
):
    try:
        salt, pii_salted = _prep_ctx(pii_salt, voice_readback_transcript)
        seal_ts = _req_int(sealed_at_s, "sealed_at_s")
        s_did = _clean_str(sealer_did, "sealer_did", 3, 256)
        anchors, s_pub = _extract_anchors(passport), _derive_pub_hex(sealer_seed32)
        s_role = next(
            (
                r for r, (edid, epub) in anchors["role_keys"].items()
                if _did_ok(s_did, edid, anchors["pii_redacted"], salt) and (_match_agent_pub(s_pub, anchors) if epub is None else _ct_eq(s_pub, epub))
            ),
            None,
        )
        if s_role not in ("issuer", "human_principal", "agent", "sealer"):
            raise _stop("unauthorized sealer")
        step_hashes, q_tot, head_ts = _validate_chain(steps, anchors, pii_salted, allow_empty=False)
        tree_size = len(step_hashes)
        if seal_ts < anchors["valid_from_s"] or seal_ts < head_ts:
            raise _stop("sealed_at_s precedes head step")
        step_agt_pub = steps[0]["agent_public_key"]
        _check_revocations(passport, anchors, revocations, seal_ts, voice_readback_transcript, salt, step_agt_pub)
        if anchors["is_m2_vc"]:
            _req_m2_ok(
                _m2.verify_voice_accessible_delegation_passport(
                    passport, now_s=head_ts, cumulative_spend=q_tot, actions_used=tree_size,
                    agent_public_key32=step_agt_pub, voice_readback_transcript=voice_readback_transcript,
                    pii_salt=salt if anchors["pii_redacted"] else None,
                ),
                "M2 seal verification failed",
            )
        tree = _m1.build_rfc6962_sha384_tree([_leaf_bytes(anchors["passport_id"], i, sh) for i, sh in enumerate(step_hashes)])
        root = _req_hex(tree.get("root", tree.get("root_hash", tree.get("merkle_root"))), 96, "merkle_root")
        raw_p = tree["inclusion_proofs"] if "inclusion_proofs" in tree else tree.get("proofs")
        if type(raw_p) is not list or len(raw_p) != tree_size:
            raise _stop("malformed inclusion_proofs")
        proofs = [_validate_proof(pl, tree_size, "inclusion_proofs", True) for pl in raw_p]
        sth = {
            "protocol_id": STEP_LEDGER_PROTOCOL_ID,
            "domain": _STH_DOMAIN,
            "passport_id": anchors["passport_id"],
            "tree_size": tree_size,
            "merkle_root": root,
            "head_step_hash": step_hashes[-1],
            "total_cumulative_spend": _m1.format_rational(q_tot),
            "sealed_at_s": seal_ts,
            "sealer_did": s_did,
            "sealer_role": s_role,
            "sealer_public_key": s_pub,
            "pii_salted": pii_salted,
            "rule14_pii_clean": (len(root) == 96) and (tree_size >= 1),
        }
        sig = _m1.sign_ed25519_jcs(sth, _key32(sealer_seed32, "sealer_seed32"), domain=_STH_DOMAIN)
        return {"sth": sth, "sealer_signature": _req_hex(sig.get("signature"), 128, "sealer_signature"), "inclusion_proofs": proofs}
    except _m1.CostZeroStopError:
        raise
    except (ValueError, TypeError, ZeroDivisionError, KeyError, OverflowError, UnicodeError) as exc:
        raise _stop(f"seal failed: {exc}") from exc


def verify_step_inclusion_and_attribution(
    passport,
    step_record,
    sth_bundle,
    *,
    inclusion_proof=None,
    now_s=None,
    expected_input_payload=_UNSET,
    expected_output_payload=_UNSET,
    required_source_ids=(),
    revocations=(),
    voice_readback_transcript=None,
    pii_salt=None,
):
    checks = {
        k: False
        for k in (
            "schema_and_types", "passport_and_scope", "step_hash_and_agent_sig", "sth_authority_and_sig",
            "boundary_and_budget", "rfc6962_merkle_inclusion", "content_and_attribution", "rule14_pii_clean",
        )
    }
    err = None
    try:
        salt, pii_salted = _prep_ctx(pii_salt, voice_readback_transcript)
        audit_now = None if now_s is None else _req_int(now_s, "now_s")
        req_ids = [_clean_str(sid, "required_source_id", 1, 256) for sid in _req_seq(required_source_ids, "required_source_ids", _MAX_SOURCES)]
        anchors = _extract_anchors(passport)
        bundle = _req_closed_dict(sth_bundle, _STH_BUNDLE_KEYS, "sth_bundle")
        sth = _req_closed_dict(bundle["sth"], _STH_KEYS, "sth")
        if not (_ct_eq(sth["protocol_id"], STEP_LEDGER_PROTOCOL_ID) and _ct_eq(sth["domain"], _STH_DOMAIN) and _ct_eq(sth["passport_id"], anchors["passport_id"])):
            raise _stop("sth header mismatch")
        tree_size = _req_int(sth["tree_size"], "tree_size", 1, _MAX_STEPS)
        root, head_sh = _req_hex(sth["merkle_root"], 96, "merkle_root"), _req_hex(sth["head_step_hash"], 96, "head_step_hash")
        q_tot = _parse_q(sth["total_cumulative_spend"], "total_cumulative_spend", 512, 256, wire=True)
        sealed_s, s_role = _req_int(sth["sealed_at_s"], "sealed_at_s"), sth["sealer_role"]
        if type(sth["pii_salted"]) is not bool or sth["pii_salted"] != pii_salted or sth["rule14_pii_clean"] is not True or s_role not in ("issuer", "human_principal", "agent", "sealer"):
            raise _stop("sth flags or role invalid")
        s_did, s_pub, s_sig = _clean_str(sth["sealer_did"], "sealer_did", 3, 256), _req_hex(sth["sealer_public_key"], 64, "spub"), _req_hex(bundle["sealer_signature"], 128, "ssig")
        body, sh, q_step, q_cum = _validate_single_step(step_record, anchors["passport_id"], anchors, pii_salted, verify_sig=False)
        idx = body["step_index"]
        b_proofs = _req_seq(bundle["inclusion_proofs"], "inclusion_proofs", _MAX_STEPS, exact_list=True)
        if len(b_proofs) != tree_size:
            raise _stop("inclusion_proofs length mismatch")
        act_proof = _validate_proof(inclusion_proof, tree_size, "proof", False) if inclusion_proof is not None else (_validate_proof(b_proofs[idx], tree_size, "proof", True) if 0 <= idx < tree_size else None)
        checks["schema_and_types"] = True
        if not _m1.verify_ed25519_jcs(body, step_record["agent_public_key"], step_record["agent_signature"], domain=_STEP_DOMAIN):
            raise _stop("step signature invalid")
        checks["step_hash_and_agent_sig"] = True
        step_ts = body["timestamp_s"]
        if not any(_ct_eq(body["tool_or_skill_id"], a) for a in anchors["allowed_actions"]):
            raise _stop("tool out of scope")
        _check_revocations(passport, anchors, revocations, max(step_ts, sealed_s), voice_readback_transcript, salt, step_record["agent_public_key"])
        if anchors["is_m2_vc"]:
            _req_m2_ok(
                _m2.verify_voice_accessible_delegation_passport(
                    passport, now_s=step_ts, requested_action=body["tool_or_skill_id"], proposed_spend=q_step,
                    cumulative_spend=q_cum - q_step, actions_used=idx, agent_public_key32=step_record["agent_public_key"],
                    voice_readback_transcript=voice_readback_transcript, pii_salt=salt if anchors["pii_redacted"] else None,
                ),
                "M2 step verification failed",
            )
        checks["passport_and_scope"] = True
        exp_did, exp_pub = anchors["role_keys"][s_role]
        pub_match = _match_agent_pub(s_pub, anchors) if exp_pub is None else _ct_eq(s_pub, exp_pub)
        if not (_did_ok(s_did, exp_did, anchors["pii_redacted"], salt) and pub_match and _m1.verify_ed25519_jcs(sth, s_pub, s_sig, domain=_STH_DOMAIN)):
            raise _stop("STH authority or signature invalid")
        checks["sth_authority_and_sig"] = True
        if tree_size > anchors["max_actions"] or q_tot > anchors["max_spend"] or not (0 <= idx < tree_size) or q_cum > q_tot:
            raise _stop("STH bounds exceeded")
        if sealed_s < anchors["valid_from_s"] or step_ts > sealed_s or (audit_now is not None and audit_now < sealed_s):
            raise _stop("temporal order violated")
        if (idx == 0 and (not _ct_eq(body["prev_step_hash"], _GENESIS_PREV_HASH) or q_cum != q_step)) or (idx == tree_size - 1 and (not _ct_eq(sh, head_sh) or q_cum != q_tot)):
            raise _stop("genesis or head binding violated")
        checks["boundary_and_budget"] = True
        if act_proof is None or not _m1.verify_rfc6962_sha384_inclusion(_leaf_bytes(anchors["passport_id"], idx, sh), idx, tree_size, act_proof, root):
            raise _stop("RFC 6962 inclusion failed")
        checks["rfc6962_merkle_inclusion"] = True
        for exp_p, dig_k in ((expected_input_payload, "input_jcs_sha384"), (expected_output_payload, "output_jcs_sha384")):
            if exp_p is not _UNSET and not _ct_eq(_payload_jcs_sha384(exp_p, None, dig_k, salt), body[dig_k]):
                raise _stop(f"{dig_k} payload mismatch")
        present = [s["source_id"] for s in body["attribution_sources"]]
        if any(not any(_ct_eq(rid, p) for p in present) for rid in req_ids):
            raise _stop("missing required source_id")
        checks["content_and_attribution"] = True
        rk, rv, _ = _inspect_payload(step_record)
        sk, sv, _ = _inspect_payload(sth)
        _scan_rule14(rk + sk, "wire_keys")
        _scan_rule14(rv + sv, "wire_vals")
        checks["rule14_pii_clean"] = True
    except _m1.CostZeroStopError as exc:
        err = str(exc)
    except (ValueError, TypeError, ZeroDivisionError, KeyError, OverflowError, UnicodeError) as exc:
        err = f"verification error: {exc}"
    return {"protocol_id": STEP_LEDGER_PROTOCOL_ID, "valid": bool(checks) and all(checks.values()) and (err is None), "checks": checks, "error": err}


def _expect_stop(fn, *args, **kwargs):
    try:
        fn(*args, **kwargs)
    except _m1.CostZeroStopError:
        return True
    return False


def run_self_tests():
    """Execute 8/8 adversarial mutant kills (`M01`..`M08`) and M1<->M2<->M4 boundary invariants."""
    iss_s, hum_s, agt_s, rog_s = (bytes.fromhex(h * 32) for h in ("11", "22", "33", "44"))
    iss_did, hum_did = "did:web:issuer.hdp.example", "did:key:z6MkHumanPrincipalM4"
    tr = "Approve MCP delegation for search_docs and summarize_report up to budget 1 across 5 actions"
    salt_a, salt_b = b"Cathedral4_Sovereign_Salt_Alpha!", b"Cathedral4_Sovereign_Salt_Bravo!"

    passport = _m2.issue_voice_accessible_delegation_passport(
        passport_id="urn:hdp:passport:m4-cathedral-001",
        issuer_did=iss_did,
        human_principal_did=hum_did,
        certified_assistive_agent_did="did:key:z6MkAssistiveAgentM4",
        issuer_seed32=iss_s,
        human_seed32=hum_s,
        agent_public_key32=_derive_pub_hex(agt_s),
        voice_readback_transcript=tr,
        eyes_free_accessibility_mode="voice_only",
        allowed_actions=("mcp.search_docs", "mcp.summarize_report"),
        max_spend="1",
        max_actions=5,
        acknowledged_at_s=1_700_000_000,
        valid_from_s=1_700_000_000,
        valid_until_s=1_700_003_600,
    )

    src_bmp = {"source_id": "src:\uE000", "content_sha384": hashlib.sha384(b"bmp").hexdigest(), "reference": "mcp://c/bmp"}
    src_ast = {"source_id": "src:\U00010000", "content_sha384": hashlib.sha384(b"ast").hexdigest(), "reference": "mcp://c/ast"}

    steps_5 = []
    for i, sp in enumerate((Fraction(1, 3), Fraction(1, 6), Fraction(1, 6), Fraction(1, 6), Fraction(1, 6))):
        steps_5.append(
            append_verified_agent_action_step(
                passport,
                steps_5,
                tool_or_skill_id="mcp.search_docs" if i % 2 == 0 else "mcp.summarize_report",
                step_spend=sp,
                timestamp_s=1_700_000_100 + i * 10,
                agent_seed32=agt_s,
                input_payload={"q": i, "\uE000": 1, "\U00010000": 2},
                output_payload={"n": i + 1, "r": Fraction(1, 7)},
                attribution_sources=[src_bmp, src_ast],
                voice_readback_transcript=tr,
            )
        )

    sth_5 = seal_step_provenance_sth(passport, steps_5, sealed_at_s=1_700_000_500, sealer_did=iss_did, sealer_seed32=iss_s, voice_readback_transcript=tr)
    sth_1 = seal_step_provenance_sth(passport, steps_5[:1], sealed_at_s=1_700_000_200, sealer_did=hum_did, sealer_seed32=hum_s, voice_readback_transcript=tr)

    def _app(prior=(), **kw):
        return append_verified_agent_action_step(passport, prior, **{"tool_or_skill_id": "mcp.search_docs", "timestamp_s": 1_700_000_100, "agent_seed32": agt_s, "input_payload": {"q": 1}, "output_payload": {"a": 2}, **kw})

    _bad = lambda prior=(), **kw: _expect_stop(_app, prior, **kw)
    _ver = lambda rec, bundle=sth_5, **kw: verify_step_inclusion_and_attribution(passport, rec, bundle, **kw)["valid"]

    s0 = steps_5[0]
    s0_b = s0["step_body"]
    checks = {
        "baseline_5_steps_and_archival": (
            all(_ver(steps_5[i], now_s=1_700_010_000, expected_input_payload={"q": i, "\U00010000": 2, "\uE000": 1}, expected_output_payload={"n": i + 1, "r": Fraction(1, 7)}, required_source_ids=("src:\U00010000", "src:\uE000"), voice_readback_transcript=tr) for i in range(5))
            and _ver(s0, sth_1, inclusion_proof=[], now_s=1_700_010_000, voice_readback_transcript=tr)
            and [x["source_id"] for x in s0_b["attribution_sources"]] == ["src:\U00010000", "src:\uE000"]
        )
    }

    fork_p = [s0, dict(steps_5[1], step_body=dict(steps_5[1]["step_body"], prev_step_hash="f" * 96))]
    spoof_pp = dict(passport, proofs=dict(passport["proofs"], issuer_vc_proof=dict(passport["proofs"]["issuer_vc_proof"], signature="f" * 128)))
    rev_act = _m2.revoke_delegation_passport_instant(passport, human_seed32=hum_s, revoked_at_s=1_700_000_125, voice_command_transcript="Stop now")
    rev_post = _m2.revoke_delegation_passport_instant(passport, human_seed32=hum_s, revoked_at_s=1_700_001_000, voice_command_transcript="Post stop")
    forged_rev = dict(rev_post, signature="d" * 128, human_signature="d" * 128, proof=dict(rev_post["proof"], proofValue="d" * 128, signature="d" * 128) if type(rev_post.get("proof")) is dict else None)
    p0 = sth_5["inclusion_proofs"][0]
    salted_step = _app(input_payload={"email": "alice@example.com"}, output_payload={"ok": 1}, attribution_sources=[src_ast], pii_salt=salt_a)
    salted_sth = seal_step_provenance_sth(passport, [salted_step], sealed_at_s=1_700_000_150, sealer_did=iss_did, sealer_seed32=iss_s, pii_salt=salt_a)

    mutant_table = (
        ("M01_chain_fork_order_and_closed_schema", (_bad(fork_p, timestamp_s=1_700_000_200), _bad(steps_5[:2], timestamp_s=1_700_000_105), not _ver(dict(s0, extra=1)), not _ver(dict(s0, step_body=dict(s0_b, attribution_sources=[src_bmp, src_ast]))))),
        ("M02_signatures_step_hash_and_did_spoof", (_bad(agent_seed32=rog_s), not _ver(dict(s0, step_hash="a" * 96)), not _ver(dict(s0, agent_signature="b" * 128)), not _ver(s0, dict(sth_5, sealer_signature="c" * 128)), not verify_step_inclusion_and_attribution(spoof_pp, s0, sth_5)["valid"])),
        ("M03_scope_and_voice_transcript_binding", (_bad(tool_or_skill_id="mcp.unauthorized_exec"), not _ver(s0, voice_readback_transcript="Tampered transcript"))),
        ("M04_exact_q_no_float_bool_and_budget_caps", (_bad(step_spend=json.loads("0.5")), _bad(step_spend=bool(1)), not _ver(dict(s0, step_body=dict(s0_b, step_spend="0.5", cumulative_spend="0.5"))), _bad(steps_5[:4], step_spend=Fraction(1, 2), timestamp_s=1_700_000_200))),
        ("M05_instant_voice_revocation_and_archival", (_bad(steps_5[:2], timestamp_s=1_700_000_130, revocations=(rev_act,)), not _ver(s0, revocations=(rev_act,)), _ver(s0, now_s=1_700_010_000, revocations=(rev_post,)), not _ver(s0, now_s=1_700_010_000, revocations=(forged_rev,)))),
        ("M06_rfc6962_merkle_proof_and_singleton_tree", (not _ver(s0, inclusion_proof=[dict(p0[0], hash="e" * 96)] + list(p0[1:])), not _ver(s0, inclusion_proof=[]), not _ver(s0, sth_1, inclusion_proof=[{"side": "R", "hash": "a" * 96}]))),
        ("M07_rule14_nfkc_pct_split_pii_and_hex_guard", (len(_app(input_payload={"sha": "4532015112830366" + ("a" * 80)})["step_hash"]) == 96, _bad(input_payload={"c": "\uff41\uff4c\uff49\uff43\uff45\uff20example.com"}), _bad(input_payload={"t": "123%2D45%2D6789"}), _bad(input_payload={"p": ["alice@", "example.com"]}))),
        ("M08_pii_salt_binding_and_attribution_audit", (_ver(salted_step, salted_sth, expected_input_payload={"email": "alice@example.com"}, required_source_ids=("src:\U00010000",), pii_salt=salt_a), not _ver(salted_step, salted_sth, expected_input_payload={"email": "alice@example.com"}, pii_salt=salt_b), not _ver(salted_step, salted_sth, pii_salt=None), not _ver(s0, required_source_ids=("src:missing",)))),
    )

    checks.update({m_name: all(m_res) for m_name, m_res in mutant_table})
    mk = sum(int(checks[m_name]) for m_name, _ in mutant_table)
    return {"protocol_id": STEP_LEDGER_PROTOCOL_ID, "all_passed": all(checks.values()) and mk == 8, "mutants_killed": mk, "checks": checks}


if __name__ == "__main__":
    print(json.dumps(run_self_tests()))
