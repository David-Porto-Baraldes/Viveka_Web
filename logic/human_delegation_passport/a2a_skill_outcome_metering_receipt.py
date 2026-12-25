# SPDX-FileCopyrightText: 2026 David Porto Baraldés (Homo Universalis / Viveka)
# SPDX-License-Identifier: Apache-2.0
"""M5 — Verifiable A2A TaskStatus Skill-Outcome & Pacioli Metering Receipt Engine (A2A #2670)."""

from __future__ import annotations

from collections.abc import Sequence
import copy, hashlib, hmac, re, sys, unicodedata
from fractions import Fraction
sys.path.append(__file__.rsplit("/", 1)[0] + "/../..")

from logic.human_delegation_passport import (
    jcs_p256_merkle_delegation_kernel as m1,
    merkle_step_reasoning_blackbox_ledger as m4,
)

SKILL_OUTCOME_PROTOCOL_ID = "hdp.a2a.skill_outcome.v1"
_RECEIPT_DOMAIN = "hdp.a2a.skill_outcome.receipt.v1"
_LEAF_TAG = b"hdp.m5.outcome_leaf.v1\x00"
_SALT_TAG = b"hdp.m5.pii_salt.v1\x00"
_VOICE_TAG = b"hdp.m5.voice_transcript.v1\x00"

_MAX_DENOM = 10**18
_MAX_Q_BITS = 256
_MAX_STR_BYTES = 262_144

_TERMINAL_STATES = frozenset("completed partially_completed failed canceled rejected".split())
_OUTCOME_STATUSES = frozenset("delivered partial failed".split())

_HEX96_RE, _HEX64_RE, _HEX128_RE, _ID_RE = map(re.compile, (r"^[0-9a-f]{96}$", r"^[0-9a-f]{64}$", r"^[0-9a-f]{128}$", r"^[A-Za-z0-9._:/@-]{1,256}$"))
_PII_RE = re.compile(
    r"(?i)(?:[A-Za-z0-9._%+-]++@(?:[A-Za-z0-9-]++\.)++[A-Za-z]{2,}"
    r"|\bsk_(?:live|test)_[A-Za-z0-9_]{4,}\b|\bghp_[A-Za-z0-9]{16,}\b"
    r"|\bAKIA[0-9A-Z]{16}\b|\b\d{3}-\d{2}-\d{4}\b"
    r"|\b(?:\+?\d{1,3}[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}\b"
    r"|\bbearer\s+[A-Za-z0-9._~+/-]{12,}\b)"
)

_OUTCOME_KEYS = frozenset("skill_id status step_indices consumed_cost_q deliverable_jcs_sha384 unmet_criteria".split())
_PACIOLI_KEYS = frozenset("principal_50_q delegate_25_q verifier_25_q".split())
_SIG_KEYS = frozenset("algorithm domain public_key_hex signature_hex".split())
_RECEIPT_BODY_KEYS = frozenset(
    "protocol_id receipt_id task_id issued_at_s issuer_did passport_jcs_sha384 agent_card_jcs_sha384 "
    "task_state_jcs_sha384 sth_root_sha384 outcome_merkle_root_sha384 outcomes total_cost_q "
    "pacioli_split pii_redacted pii_salt_sha384 voice_transcript_sha384".split()
)
_RECEIPT_ALL_KEYS = _RECEIPT_BODY_KEYS | {"signature"}
_CARD_KEYS = frozenset(
    "card_id agent_id agent_did agentDid provider_did issuer_did did name version description url skills "
    "public_key_hex publicKeyHex public_key protocol_id capabilities currency issued_at_s expires_at_s signature".split()
)
_SKILL_KEYS = frozenset(
    "id skill_id name description tags required_source_ids max_cost_q max_cost max_spend max_price "
    "pricing pricing_model unit_price price unit_cost currency output_schema_sha384 "
    "acceptance_criteria input_modes output_modes".split()
)
_TS_KEYS = frozenset(
    "task_id taskId id state status timestamp_s timestamp completed_at_s message metadata "
    "skill_ids completed_skill_ids skill_outcomes total_spend cumulative_spend".split()
)

__all__ = [
    "SKILL_OUTCOME_PROTOCOL_ID",
    "issue_signed_skill_outcome_receipt",
    "verify_skill_outcome_against_advertised_card",
    "run_self_tests",
]


def _stop(code):
    raise m1.CostZeroStopError(f"M5_COST_ZERO_STOP:{code}")


def _req(cond, code):
    if not cond:
        _stop(code)


def _is_int(v):
    return type(v) is int


def _is_seq(v):
    return isinstance(v, Sequence) and not isinstance(v, (str, bytes))


def _ct_hex(a, b, pat=_HEX96_RE):
    return type(a) is str and type(b) is str and bool(pat.match(a)) and bool(pat.match(b)) and hmac.compare_digest(a.encode(), b.encode())


def _check_str(s, *, allow_pii, budget=None):
    _req(type(s) is str and len(s) <= _MAX_STR_BYTES, "STR_TYPE_OR_LEN")
    _req(all(ord(ch) > 0x1F and not (0x7F <= ord(ch) <= 0x9F) and not (0xD800 <= ord(ch) <= 0xDFFF) and unicodedata.category(ch) != "Cf" for ch in s), "STR_BAD_CHAR")
    raw = s.encode()
    _req(len(raw) <= _MAX_STR_BYTES, "STR_BYTES_DOS")
    if budget is not None:
        budget[0] += len(raw)
        _req(budget[0] <= _MAX_STR_BYTES, "TOTAL_BYTES_DOS")
    _req(unicodedata.is_normalized("NFC", s) and (allow_pii or not _PII_RE.search(s)), "RULE14_PII_OR_NFC")
    return s


def _check_id(s, *, budget=None):
    _check_str(s, allow_pii=False, budget=budget)
    _req(_ID_RE.match(s), "INVALID_ID")
    return s


def _scan(obj, *, allow_pii, budget):
    stack, active, nodes = [(obj, 0, False)], set(), 0
    while stack:
        cur, depth, exiting = stack.pop()
        if exiting:
            active.discard(cur)
            continue
        nodes += 1
        _req(depth < 64 and nodes <= 4096, "GRAPH_DOS")
        t = type(cur)
        if cur is None or t is bool:
            continue
        if t is int:
            _req(cur.bit_length() <= 512, "INT_BIT_DOS")
        elif t is Fraction:
            _req(_is_int(cur.numerator) and _is_int(cur.denominator) and cur.denominator <= _MAX_DENOM and cur.numerator.bit_length() <= _MAX_Q_BITS, "FRACTION_BOUND")
        elif t is str:
            _check_str(cur, allow_pii=allow_pii, budget=budget)
        elif t in (dict, list, tuple):
            oid = id(cur)
            _req(oid not in active and len(cur) <= 1024 and nodes + len(stack) + len(cur) <= 4096, "CONTAINER_DOS")
            if cur:
                active.add(oid)
                stack.append((oid, depth, True))
            if t is dict:
                for k, v in cur.items():
                    _check_str(k, allow_pii=allow_pii, budget=budget)
                    stack.append((v, depth + 1, False))
            else:
                stack.extend((item, depth + 1, False) for item in cur)
        else:
            _stop("FORBIDDEN_VALUE_TYPE")


def _validate_pii_and_voice(pii_salt, voice, budget):
    salt_h = voice_h = None
    if pii_salt is not None:
        _req(type(pii_salt) is bytes and 16 <= len(pii_salt) <= 1024, "INVALID_PII_SALT")
        salt_h = hashlib.sha384(_SALT_TAG + pii_salt).hexdigest()
    if voice is not None:
        _check_str(voice, allow_pii=(pii_salt is not None), budget=budget)
        _req(voice.strip(), "EMPTY_VOICE_TRANSCRIPT")
        voice_h = hashlib.sha384(_VOICE_TAG + voice.encode()).hexdigest()
    return salt_h, voice_h


def _jcs_bytes(obj, pii_salt):
    try:
        return m1.canonicalize_jcs(obj, redact_pii=(pii_salt is not None), pii_salt=pii_salt)
    except m1.CostZeroStopError:
        raise
    except Exception:
        return _stop("JCS_CANON_FAIL")


def _jcs_sha384(obj, pii_salt):
    return hashlib.sha384(_jcs_bytes(obj, pii_salt)).hexdigest()


def _check_q(q):
    _req(type(q) is Fraction and _is_int(q.numerator) and _is_int(q.denominator) and q >= 0 and q.denominator <= _MAX_DENOM and q.numerator.bit_length() <= _MAX_Q_BITS, "Q_BOUNDS")
    return q


def _parse_q(raw, *, canonical_str=False):
    t = type(raw)
    _req(t in (int, Fraction, str) and (not canonical_str or t is str) and (t is not str or 1 <= len(raw) <= 64), "Q_BAD_TYPE")
    if t is Fraction:
        _req(_is_int(raw.numerator) and _is_int(raw.denominator), "Q_FRAC_INT")
    try:
        qr = m1.parse_exact_rational(raw)
    except m1.CostZeroStopError:
        raise
    except Exception:
        qr = _stop("Q_PARSE_FAIL")
    q = _check_q(Fraction(qr.numerator, qr.denominator) if type(qr) is Fraction else (Fraction(qr, 1) if _is_int(qr) else _stop("Q_NON_FRAC")))
    _req(not canonical_str or raw == m1.format_rational(q), "Q_NON_CANONICAL_STR")
    return q


def _fmt_q(q):
    return m1.format_rational(_check_q(q))


def _pacioli_50_25_25(tot):
    _req(_check_q(tot).denominator <= (_MAX_DENOM // 4), "PACIOLI_BOUNDS")
    p50, q25 = _fmt_q(tot * Fraction(1, 2)), _fmt_q(tot * Fraction(1, 4))
    return {"principal_50_q": p50, "delegate_25_q": q25, "verifier_25_q": q25}


def _pick_unique(d, aliases, *, required=True):
    present = [k for k in aliases if k in d and d[k] is not None]
    if not present:
        return _stop(f"MISSING_FIELD:{aliases[0]}") if required else None
    v0 = d[present[0]]
    _req(all(d[k] == v0 and type(d[k]) is type(v0) for k in present[1:]), f"ALIAS_COLLISION:{aliases[0]}")
    return v0


def _pick_across(srcs, aliases, *, required=True):
    for src in srcs:
        v = _pick_unique(src, aliases, required=False)
        if v is not None:
            return v
    return _stop(f"MISSING_FIELD:{aliases[0]}") if required else None


def _extract_passport_info(passport, pii_salt):
    _req(type(passport) is dict, "PASSPORT_NOT_DICT")
    srcs = tuple([passport[k] for k in ("hdp_delegation", "payload", "credentialSubject") if type(passport.get(k)) is dict] + [passport])
    pid = next((_check_id(s[k]) for s in srcs for k in ("passport_id", "passportId", "id") if s.get(k) is not None), None)
    p_dids = {_check_id(src[k]) for src in srcs for k in ("principal_did", "principalDid", "human_principal_did", "humanPrincipalDid", "human_did", "granter_did", "delegator_did", "issuer_did") if src.get(k) is not None}
    _req(bool(p_dids), "MISSING_PRINCIPAL_DID")
    d_did = next((_check_id(s[k]) for s in srcs for k in ("delegate_did", "delegateDid", "agent_did", "agentDid", "certified_assistive_agent_did") if s.get(k) is not None), None)
    pub_hex = next((s[k] for s in srcs for k in ("delegate_public_key_hex", "delegatePublicKeyHex", "agent_public_key_hex", "delegate_public_key", "agent_public_key") if s.get(k) is not None), None)
    agt_kh = next((s["agent_key_sha384"] for s in srcs if type(s.get("agent_key_sha384")) is str and _HEX96_RE.match(s["agent_key_sha384"])), None)
    _req(d_did is not None and d_did not in p_dids and ((type(pub_hex) is str and bool(_HEX64_RE.match(pub_hex))) or agt_kh is not None), "BAD_DELEGATE")
    caps = []
    for src in srcs:
        for c in (src, src.get("constraints"), src.get("powerOfRepresentation")):
            if c is not None:
                _req(type(c) is dict, "CONSTRAINTS")
                found = [c[k] for k in ("max_spend_q", "maxSpendQ", "budget_cap_q", "max_cost_q", "max_spend", "max_cumulative_spend", "budget_limit") if c.get(k) is not None]
                _req(len(set(found)) <= 1, "MAX_SPEND_COLLISION")
                caps.extend(_parse_q(x) for x in found)
    iat, exp = _pick_across(srcs, ("issued_at_s", "valid_from_s", "not_before_s"), required=False), _pick_across(srcs, ("expires_at_s", "valid_until_s", "not_after_s"), required=False)
    _req(len(set(caps)) <= 1 and (iat is None or (_is_int(iat) and iat >= 0)) and (exp is None or (_is_int(exp) and exp >= 0)) and (iat is None or exp is None or exp >= iat), "PASSPORT_META")
    _req(all(type(s["pii_redacted"]) is bool and s["pii_redacted"] == (pii_salt is not None) for s in srcs if "pii_redacted" in s), "PASSPORT_PII")
    return {"passport_id": pid, "principal_dids": p_dids, "delegate_did": d_did, "delegate_pub_hex": pub_hex, "agent_key_sha384": agt_kh, "max_spend_q": caps[0] if caps else None, "issued_at_s": iat, "expires_at_s": exp, "passport_jcs_sha384": _jcs_sha384(passport, pii_salt)}


def _extract_agent_card(agent_card, pii_salt):
    _req(type(agent_card) is dict and set(agent_card) <= _CARD_KEYS, "CARD_SCHEMA")
    card_did = _check_id(_pick_unique(agent_card, ("agent_did", "agentDid", "provider_did", "did")))
    card_pub = _pick_unique(agent_card, ("public_key_hex", "publicKeyHex", "public_key"))
    _req(type(card_pub) is str and _HEX64_RE.match(card_pub), "CARD_BAD_PUBKEY")
    skills_raw = agent_card.get("skills")
    _req(type(skills_raw) is list and 1 <= len(skills_raw) <= 256, "CARD_SKILLS_INVALID")
    skills_by_id = {}
    for entry in skills_raw:
        _req(type(entry) is dict and set(entry) <= _SKILL_KEYS, "SKILL_ENTRY_SCHEMA")
        sid = _check_id(_pick_unique(entry, ("skill_id", "id")))
        _req(sid not in skills_by_id, "DUPLICATE_CARD_SKILL_ID")
        rs = entry.get("required_source_ids")
        _req(rs is None or type(rs) is list, "REQ_SOURCES_NOT_LIST")
        mc = entry.get("max_cost_q", entry.get("max_cost", entry.get("max_spend", entry.get("max_price"))))
        if mc is None and type(entry.get("pricing")) is dict:
            mc = entry["pricing"].get("max_price")
        skills_by_id[sid] = {"required_source_ids": tuple(_check_id(x) for x in (rs or ())), "max_cost_q": _parse_q(mc) if mc is not None else None}
    return {"agent_did": card_did, "public_key_hex": card_pub, "skills_by_id": skills_by_id, "agent_card_jcs_sha384": _jcs_sha384(agent_card, pii_salt)}


def _strip_task_status(task_status, *, forbid_existing):
    _req(type(task_status) is dict and set(task_status) <= _TS_KEYS, "TASK_STATUS_SCHEMA")
    task_id = _check_id(_pick_unique(task_status, ("task_id", "taskId", "id")))
    state = task_status.get("state")
    _req(type(state) is str and state in _TERMINAL_STATES, "TASK_STATUS_NON_TERMINAL")
    ts_time = _pick_unique(task_status, ("timestamp_s", "timestamp", "completed_at_s"), required=False)
    _req(ts_time is None or (_is_int(ts_time) and ts_time >= 0), "TASK_STATUS_BAD_TIMESTAMP")
    clean, attached = dict(task_status), None
    if "metadata" in clean:
        _req(type(clean["metadata"]) is dict, "TASK_STATUS_METADATA_NOT_DICT")
        md2 = dict(clean["metadata"])
        if SKILL_OUTCOME_PROTOCOL_ID in md2:
            _req(not forbid_existing, "TASK_STATUS_ALREADY_HAS_RECEIPT")
            attached = md2.pop(SKILL_OUTCOME_PROTOCOL_ID)
            _req(type(attached) is dict, "ATTACHED_RECEIPT_NOT_DICT")
            if md2:
                clean["metadata"] = md2
            else:
                clean.pop("metadata", None)
        else:
            clean["metadata"] = md2
    return clean, task_id, state, ts_time, attached


def _extract_sth_meta(sth_bundle, exp_pass_h, pii_salt, exp_salt_h, exp_voice_h):
    _req(type(sth_bundle) is dict, "STH_BUNDLE_NOT_DICT")
    sth = sth_bundle.get("sth") if type(sth_bundle.get("sth")) is dict else sth_bundle
    srcs = (sth,) if sth is sth_bundle else (sth, sth_bundle)
    root = _pick_across(srcs, ("sth_root_sha384", "root_sha384", "merkle_root_sha384", "merkle_root", "tree_root_sha384", "root_hex"))
    leaf_count = _pick_across(srcs, ("leaf_count", "tree_size", "step_count"))
    sealed_at = _pick_across(srcs, ("sealed_at_s", "timestamp_s"))
    sealer_did = _pick_across(srcs, ("sealer_did",), required=False)
    _req(type(root) is str and _HEX96_RE.match(root) and _is_int(leaf_count) and 1 <= leaf_count <= 1024 and _is_int(sealed_at) and sealed_at >= 0, "STH_META_BAD")
    if sealer_did is not None:
        _check_id(sealer_did)
    for src in srcs:
        if src.get("passport_jcs_sha384") is not None:
            _req(_ct_hex(src["passport_jcs_sha384"], exp_pass_h), "STH_PASSPORT_HASH_DRIFT")
        if "pii_redacted" in src:
            _req(type(src["pii_redacted"]) is bool and src["pii_redacted"] == (pii_salt is not None), "STH_PII_PARITY")
    proofs = _pick_across((sth_bundle, sth) if sth is not sth_bundle else (sth_bundle,), ("inclusion_proofs",), required=False)
    _req(proofs is None or type(proofs) is list, "STH_PROOFS_INVALID")
    return {"sth_root_sha384": root, "leaf_count": leaf_count, "sealed_at_s": sealed_at, "sealer_did": sealer_did, "inclusion_proofs": proofs}


def _check_ts_and_revocations(ts_time, p_info, sth_meta, receipt_id, issuer_did, issued_at_s, eff_now_s, revocations):
    _req(ts_time is None or (sth_meta["sealed_at_s"] <= ts_time <= min(issued_at_s, eff_now_s) and (p_info["issued_at_s"] is None or ts_time >= p_info["issued_at_s"]) and (p_info["expires_at_s"] is None or ts_time <= p_info["expires_at_s"])), "TS_CAUSALITY")
    _req(_is_seq(revocations) and len(revocations) <= 1024, "REVOCATIONS_INVALID")
    active = ({receipt_id, p_info["passport_id"], issuer_did, sth_meta["sealer_did"]} | set(p_info["principal_dids"])) - {None}
    for rev in revocations:
        _req(type(rev) is dict, "REV_NOT_DICT")
        rev_at = _pick_unique(rev, ("revoked_at_s", "revokedAtS", "effective_at_s", "timestamp_s"))
        _req(_is_int(rev_at) and rev_at >= 0, "REV_TIME")
        if rev_at <= eff_now_s:
            for k in ("receipt_id", "passport_id", "target_id", "id", "sth_id", "did", "subject_did", "delegate_did", "issuer_did", "sealer_did"):
                _req(rev.get(k) is None or _check_id(rev[k]) not in active, "REVOKED")
            for k in ("public_key_hex", "publicKeyHex"):
                _req(rev.get(k) is None or (type(rev[k]) is str and _HEX64_RE.match(rev[k]) and not _ct_hex(rev[k], p_info["delegate_pub_hex"], _HEX64_RE)), "REVOKED_PK")


def _extract_tree(tree_res, expected_count):
    _req(type(tree_res) is dict, "M1_TREE_NOT_DICT")
    root = next(((v.hex() if type(v) is bytes else v) for k in ("root_sha384", "root_hex", "merkle_root_sha384", "root") for v in (tree_res.get(k),) if v is not None and type(v.hex() if type(v) is bytes else v) is str and _HEX96_RE.match(v.hex() if type(v) is bytes else v)), None)
    proofs = tree_res.get("inclusion_proofs", tree_res.get("proofs"))
    _req(root is not None and type(proofs) is list and len(proofs) == expected_count, "M1_TREE_MALFORMED")
    return root, proofs


def _verify_steps_and_outcomes(
    passport, p_info, c_info, task_state, steps, sth_bundle, sth_meta, raw_outcomes,
    deliverables_by_skill_id, step_inclusion_proofs, eff_now_s, issued_at_s,
    revocations, voice_readback_transcript, pii_salt, strict_canonical,
):
    n_steps = sth_meta["leaf_count"]
    src_proofs = step_inclusion_proofs if step_inclusion_proofs is not None else sth_meta["inclusion_proofs"]
    _req(_is_seq(steps) and 1 <= len(steps) <= 1024 and len(steps) == n_steps and (src_proofs is None or (_is_seq(src_proofs) and len(src_proofs) == n_steps)) and (deliverables_by_skill_id is None or type(deliverables_by_skill_id) is dict) and _is_seq(raw_outcomes) and 1 <= len(raw_outcomes) <= 256, "ARGS_BAD")
    resolved_proofs, deliv_map = (list(src_proofs) if src_proofs is not None else [None] * n_steps), (dict(deliverables_by_skill_id) if deliverables_by_skill_id is not None else {})
    _req(all(prf is None or (_is_seq(prf) and len(prf) <= 64) for prf in resolved_proofs), "STEP_PROOF_BOUND")
    skills_by_id, seen_sids, step_owner, parsed, prev_u16 = c_info["skills_by_id"], set(), {}, [], None
    allowed_flex = _OUTCOME_KEYS | frozenset("outcome_id passed succeeded verified sla_met spend cost billed_amount amount price currency unit_count quantity step_index step_ids output_jcs_sha384".split())

    for item in raw_outcomes:
        _req(type(item) is dict and (set(item) == _OUTCOME_KEYS if strict_canonical else set(item) <= allowed_flex), "OUTCOME_KEYS")
        if strict_canonical:
            status, raw_cost, unmet = item.get("status"), item.get("consumed_cost_q"), item.get("unmet_criteria")
        else:
            raw_st, pf = item.get("status"), item.get("passed", item.get("succeeded"))
            status = "delivered" if raw_st == "succeeded" else (("delivered" if pf else "failed") if raw_st is None and type(pf) is bool else raw_st)
            raw_cost = item.get("consumed_cost_q", item.get("spend", item.get("cost", item.get("billed_amount", item.get("amount")))))
            unmet = item.get("unmet_criteria") if item.get("unmet_criteria") is not None else ([] if status == "delivered" else ["sla_not_met"])
        sid = _check_id(item.get("skill_id"))
        _req(sid in skills_by_id and sid not in seen_sids, "BAD_OR_DUP_SKILL_ID")
        seen_sids.add(sid)
        u16 = sid.encode("utf-16-be")
        _req(not strict_canonical or prev_u16 is None or prev_u16 < u16, "OUTCOMES_NOT_SORTED")
        prev_u16 = u16
        idxs = item.get("step_indices")
        _req(type(status) is str and status in _OUTCOME_STATUSES and type(idxs) is list and 1 <= len(idxs) <= n_steps, "OUTCOME_STATUS_OR_IDXS")
        prev_idx = -1
        for idx in idxs:
            _req(_is_int(idx) and prev_idx < idx < n_steps and idx not in step_owner, "STEP_INDEX_INVALID")
            step_owner[idx], prev_idx = sid, idx
        _req(type(unmet) is list and len(unmet) <= 64 and all(1 <= len(_check_str(c, allow_pii=False).strip()) <= 512 for c in unmet) and ((not unmet) if status == "delivered" else bool(unmet)), "STATUS_UNMET_PARITY")
        parsed.append((sid, status, list(idxs), raw_cost, item.get("deliverable_jcs_sha384"), list(unmet)))

    _req(len(step_owner) == n_steps and set(deliv_map) <= seen_sids, "PARTITION_OR_DELIV_MISMATCH")
    statuses = {po[1] for po in parsed}
    _req(statuses == {"delivered"} if task_state == "completed" else bool(statuses & {"partial", "failed"}), "TASK_STATE_OUTCOME_CONTRADICTION")
    final_idx, step_spends, step_out_hashes = {po[0]: po[2][-1] for po in parsed}, [], []

    for i, step in enumerate(steps):
        _req(type(step) is dict, "STEP_INDEX_SEQ")
        sv, sid, s_ts = (step["step_body"] if type(step.get("step_body")) is dict else step), step_owner[i], (step["step_body"] if type(step.get("step_body")) is dict else step).get("timestamp_s")
        is_fin, out_h = final_idx[sid] == i, sv.get("output_jcs_sha384")
        _req(sv.get("step_index") == i and _is_int(sv.get("step_index")) and _pick_unique(sv, ("tool_or_skill_id", "skill_id")) == sid and _is_int(s_ts) and 0 <= s_ts <= min(sth_meta["sealed_at_s"], issued_at_s) and (p_info["issued_at_s"] is None or s_ts >= p_info["issued_at_s"]) and (p_info["expires_at_s"] is None or s_ts <= p_info["expires_at_s"]) and ((out_h is None and not is_fin) or (type(out_h) is str and _HEX96_RE.match(out_h))), "STEP_BAD")
        step_spends.append(_parse_q(_pick_unique(sv, ("step_spend_q", "step_spend", "spend_q"))))
        step_out_hashes.append(out_h)
        exp_out = deliv_map[sid] if (sid in deliv_map and is_fin) else None
        _req(exp_out is None or _ct_hex(_jcs_sha384(exp_out, pii_salt), out_h), "DELIV_HASH")
        vr = m4.verify_step_inclusion_and_attribution(passport, step, sth_bundle, inclusion_proof=resolved_proofs[i], now_s=eff_now_s, required_source_ids=skills_by_id[sid]["required_source_ids"], revocations=revocations, voice_readback_transcript=voice_readback_transcript, pii_salt=pii_salt, **({"expected_output_payload": exp_out} if exp_out is not None else {}))
        _req(type(vr) is dict and vr.get("verified", vr.get("valid")) is True, "M4_FAIL")

    if not strict_canonical:
        parsed.sort(key=lambda x: x[0].encode("utf-16-be"))
    canon_outcomes, total_cost = [], Fraction(0, 1)
    for sid, status, idxs, raw_cost, raw_dh, unmet in parsed:
        sum_skill = Fraction(0, 1)
        for idx in idxs:
            sum_skill = _check_q(sum_skill + step_spends[idx])
        if strict_canonical or raw_cost is not None:
            _req(_parse_q(raw_cost, canonical_str=strict_canonical) == sum_skill, "OUTCOME_COST_MISMATCH")
        cap, exp_dh = skills_by_id[sid]["max_cost_q"], step_out_hashes[idxs[-1]]
        _req((cap is None or sum_skill <= cap) and type(exp_dh) is str and (not (strict_canonical or raw_dh is not None) or _ct_hex(raw_dh, exp_dh)), "OUTCOME_CAP_OR_HASH")
        total_cost = _check_q(total_cost + sum_skill)
        canon_outcomes.append({"skill_id": sid, "status": status, "step_indices": idxs, "consumed_cost_q": _fmt_q(sum_skill), "deliverable_jcs_sha384": raw_dh if strict_canonical else exp_dh, "unmet_criteria": unmet})

    _req(p_info["max_spend_q"] is None or total_cost <= p_info["max_spend_q"], "PASSPORT_MAX_SPEND_EXCEEDED")
    return canon_outcomes, total_cost


def _check_authority_and_bounds(p_info, c_info, issuer_did, issued_at_s, eff_now_s, redact_pii=False, pii_salt=None):
    eff_issuer = f"did:redacted:{hmac.new(pii_salt, b'HDP-RULE14-DID-v1:' + issuer_did.encode(), hashlib.sha384).hexdigest()[:32]}" if redact_pii and pii_salt is not None and p_info["delegate_did"].startswith("did:redacted:") else issuer_did
    _req(issuer_did not in p_info["principal_dids"] and eff_issuer not in p_info["principal_dids"] and issuer_did == c_info["agent_did"], "AUTHORITY_MISMATCH")
    if p_info["delegate_pub_hex"] is None:
        p_info["delegate_pub_hex"] = c_info["public_key_hex"]
        if eff_issuer == p_info["delegate_did"] and p_info.get("agent_key_sha384") is not None:
            _req(_ct_hex(hashlib.sha384(bytes.fromhex(c_info["public_key_hex"])).hexdigest(), p_info["agent_key_sha384"]), "AUTHORITY_MISMATCH")
    else:
        _req(eff_issuer == p_info["delegate_did"] and _ct_hex(c_info["public_key_hex"], p_info["delegate_pub_hex"], _HEX64_RE), "AUTHORITY_MISMATCH")
    _req((p_info["issued_at_s"] is None or issued_at_s >= p_info["issued_at_s"]) and (p_info["expires_at_s"] is None or max(issued_at_s, eff_now_s) <= p_info["expires_at_s"]), "PASSPORT_WINDOW")
    return bool(issuer_did == c_info["agent_did"])


def _prep_m5_ctx(passport, agent_card, task_status, sth_bundle, receipt_id, issuer_did, issued_at_s, eff_now_s, revocations, voice, pii_salt, forbid_existing, allow_pii):
    budget = [0]
    salt_h, voice_h = _validate_pii_and_voice(pii_salt, voice, budget)
    p_info, c_info = _extract_passport_info(passport, pii_salt), _extract_agent_card(agent_card, pii_salt)
    auth_ok = _check_authority_and_bounds(p_info, c_info, issuer_did, issued_at_s, eff_now_s, allow_pii, pii_salt)
    clean_ts, task_id, task_state, ts_time, attached = _strip_task_status(task_status, forbid_existing=forbid_existing)
    sth_meta = _extract_sth_meta(sth_bundle, p_info["passport_jcs_sha384"], pii_salt, salt_h, voice_h)
    _req(sth_meta["sealed_at_s"] <= issued_at_s <= eff_now_s, "STH_CLOCK")
    _check_ts_and_revocations(ts_time, p_info, sth_meta, receipt_id, issuer_did, issued_at_s, eff_now_s, revocations)
    return salt_h, voice_h, p_info, c_info, auth_ok, clean_ts, task_id, task_state, attached, sth_meta


def issue_signed_skill_outcome_receipt(
    passport, agent_card, task_status, steps, sth_bundle, outcomes, *, receipt_id, issued_at_s, issuer_did, issuer_seed32,
    deliverables_by_skill_id=None, step_inclusion_proofs=None, revocations=(), voice_readback_transcript=None, pii_salt=None,
):
    allow_pii = pii_salt is not None
    _req(_is_int(issued_at_s) and issued_at_s >= 0, "BAD_ISSUED_AT_S")
    _check_id(receipt_id)
    _check_id(issuer_did)
    _scan((passport, agent_card, task_status, steps, sth_bundle, outcomes, deliverables_by_skill_id, step_inclusion_proofs, revocations), allow_pii=allow_pii, budget=[0])
    salt_hash, voice_hash, p_info, c_info, _, clean_ts, task_id, task_state, _, sth_meta = _prep_m5_ctx(
        passport, agent_card, task_status, sth_bundle, receipt_id, issuer_did, issued_at_s, issued_at_s, revocations, voice_readback_transcript, pii_salt, True, allow_pii
    )
    canon_outcomes, total_cost = _verify_steps_and_outcomes(
        passport, p_info, c_info, task_state, steps, sth_bundle, sth_meta, outcomes,
        deliverables_by_skill_id, step_inclusion_proofs, issued_at_s, issued_at_s, revocations, voice_readback_transcript, pii_salt, False,
    )
    outcome_root, _ = _extract_tree(m1.build_rfc6962_sha384_tree([_LEAF_TAG + _jcs_bytes(o, pii_salt) for o in canon_outcomes]), len(canon_outcomes))
    body = {
        "protocol_id": SKILL_OUTCOME_PROTOCOL_ID, "receipt_id": receipt_id, "task_id": task_id, "issued_at_s": issued_at_s,
        "issuer_did": issuer_did, "passport_jcs_sha384": p_info["passport_jcs_sha384"], "agent_card_jcs_sha384": c_info["agent_card_jcs_sha384"],
        "task_state_jcs_sha384": _jcs_sha384(clean_ts, pii_salt), "sth_root_sha384": sth_meta["sth_root_sha384"],
        "outcome_merkle_root_sha384": outcome_root, "outcomes": canon_outcomes, "total_cost_q": _fmt_q(total_cost),
        "pacioli_split": _pacioli_50_25_25(total_cost), "pii_redacted": allow_pii, "pii_salt_sha384": salt_hash, "voice_transcript_sha384": voice_hash,
    }
    _req((type(issuer_seed32) is str and _HEX64_RE.match(issuer_seed32)) or (type(issuer_seed32) is bytes and len(issuer_seed32) == 32), "BAD_SEED")
    sig_raw = m1.sign_ed25519_jcs(body, issuer_seed32, domain=_RECEIPT_DOMAIN, redact_pii=allow_pii, pii_salt=pii_salt)
    pub_hex, sig_hex = sig_raw.get("public_key_hex", sig_raw.get("public_key")), sig_raw.get("signature_hex", sig_raw.get("signature"))
    _req(_ct_hex(pub_hex, p_info["delegate_pub_hex"], _HEX64_RE) and type(sig_hex) is str and _HEX128_RE.match(sig_hex) and m1.verify_ed25519_jcs(body, p_info["delegate_pub_hex"], sig_hex, domain=_RECEIPT_DOMAIN, redact_pii=allow_pii, pii_salt=pii_salt), "SIGN_FAIL")
    receipt = {**body, "signature": {"algorithm": "Ed25519", "domain": _RECEIPT_DOMAIN, "public_key_hex": pub_hex, "signature_hex": sig_hex}}
    _scan(receipt, allow_pii=False, budget=[0])
    return receipt


def verify_skill_outcome_against_advertised_card(
    passport, agent_card, task_status, steps, sth_bundle, receipt, *, now_s=None, deliverables_by_skill_id=None,
    step_inclusion_proofs=None, outcome_inclusion_proofs=None, revocations=(), voice_readback_transcript=None, pii_salt=None,
):
    allow_pii = pii_salt is not None
    _req(now_s is None or (_is_int(now_s) and now_s >= 0), "BAD_NOW_S")
    _scan((passport, agent_card, task_status, steps, sth_bundle, deliverables_by_skill_id, step_inclusion_proofs, outcome_inclusion_proofs, revocations), allow_pii=allow_pii, budget=[0])
    _scan(receipt, allow_pii=False, budget=[0])
    _req(type(receipt) is dict and set(receipt) == _RECEIPT_ALL_KEYS and receipt["protocol_id"] == SKILL_OUTCOME_PROTOCOL_ID, "RECEIPT_SCHEMA")
    receipt_id, r_task_id, issuer_did, issued_at_s = _check_id(receipt["receipt_id"]), _check_id(receipt["task_id"]), _check_id(receipt["issuer_did"]), receipt["issued_at_s"]
    _req(_is_int(issued_at_s) and issued_at_s >= 0, "RECEIPT_BAD_ISSUED_AT")
    eff_now_s = issued_at_s if now_s is None else now_s
    _req(type(receipt["pii_redacted"]) is bool and receipt["pii_redacted"] == allow_pii, "RECEIPT_PII")

    salt_hash, voice_hash, p_info, c_info, auth_ok, clean_ts, ts_task_id, task_state, attached, sth_meta = _prep_m5_ctx(
        passport, agent_card, task_status, sth_bundle, receipt_id, issuer_did, issued_at_s, eff_now_s, revocations, voice_readback_transcript, pii_salt, False, False
    )
    for r_val, exp_val in ((receipt["pii_salt_sha384"], salt_hash), (receipt["voice_transcript_sha384"], voice_hash)):
        _req(r_val is None if exp_val is None else _ct_hex(r_val, exp_val), "RECEIPT_PII_OR_VOICE_HASH")
    _req(r_task_id == ts_task_id and _ct_hex(receipt["sth_root_sha384"], sth_meta["sth_root_sha384"]), "TASK_OR_STH_DRIFT")
    if attached is not None:
        _scan(attached, allow_pii=False, budget=[0])
        _req(hmac.compare_digest(_jcs_bytes(attached, pii_salt), _jcs_bytes(receipt, pii_salt)), "ATTACHED_RECEIPT_TAMPERED")
    _req(_ct_hex(receipt["passport_jcs_sha384"], p_info["passport_jcs_sha384"]) and _ct_hex(receipt["agent_card_jcs_sha384"], c_info["agent_card_jcs_sha384"]) and _ct_hex(receipt["task_state_jcs_sha384"], _jcs_sha384(clean_ts, pii_salt)), "CONTEXT_HASH_DRIFT")

    sig_b = receipt["signature"]
    _req(type(sig_b) is dict and set(sig_b) == _SIG_KEYS and sig_b["algorithm"] == "Ed25519" and sig_b["domain"] == _RECEIPT_DOMAIN and _ct_hex(sig_b["public_key_hex"], p_info["delegate_pub_hex"], _HEX64_RE) and type(sig_b["signature_hex"]) is str and _HEX128_RE.match(sig_b["signature_hex"]), "SIG_SCHEMA")
    sig_ok = bool(m1.verify_ed25519_jcs({k: receipt[k] for k in _RECEIPT_BODY_KEYS}, p_info["delegate_pub_hex"], sig_b["signature_hex"], domain=_RECEIPT_DOMAIN, redact_pii=allow_pii, pii_salt=pii_salt))
    _req(sig_ok and auth_ok, "SIGNATURE_INVALID")

    canon_outcomes, total_cost = _verify_steps_and_outcomes(
        passport, p_info, c_info, task_state, steps, sth_bundle, sth_meta, receipt["outcomes"],
        deliverables_by_skill_id, step_inclusion_proofs, eff_now_s, issued_at_s, revocations, voice_readback_transcript, pii_salt, True,
    )
    expected_pacioli = _pacioli_50_25_25(total_cost)
    _req(_parse_q(receipt["total_cost_q"], canonical_str=True) == total_cost and receipt["pacioli_split"] == expected_pacioli, "COST_OR_PACIOLI")

    leaves = [_LEAF_TAG + _jcs_bytes(o, pii_salt) for o in canon_outcomes]
    rebuilt_root, rebuilt_proofs = _extract_tree(m1.build_rfc6962_sha384_tree(leaves), len(canon_outcomes))
    _req(_ct_hex(receipt["outcome_merkle_root_sha384"], rebuilt_root) and (outcome_inclusion_proofs is None or (_is_seq(outcome_inclusion_proofs) and len(outcome_inclusion_proofs) == len(canon_outcomes))), "OUTCOME_MERKLE")
    for idx, (leaf, prf) in enumerate(zip(leaves, outcome_inclusion_proofs or rebuilt_proofs)):
        _req(isinstance(prf, list) and len(prf) <= 64 and bool(m1.verify_rfc6962_sha384_inclusion(leaf, idx, len(leaves), prf, rebuilt_root)), "OUTCOME_PROOF_FAIL")

    return {"protocol_id": SKILL_OUTCOME_PROTOCOL_ID, "verified": sig_ok and auth_ok, "receipt_id": receipt_id, "task_id": r_task_id, "task_state": task_state, "issuer_did": issuer_did, "executed_skill_ids": [o["skill_id"] for o in canon_outcomes], "delivered_skill_ids": [o["skill_id"] for o in canon_outcomes if o["status"] == "delivered"], "total_cost_q": _fmt_q(total_cost), "pacioli_split": expected_pacioli, "outcome_merkle_root_sha384": rebuilt_root, "sth_root_sha384": sth_meta["sth_root_sha384"]}


def _build_fixture(*, pii_salt=None, include_md=True):
    p_seed, d_seed = hashlib.sha256(b"m5.p.v1").digest(), hashlib.sha256(b"m5.d.v1").digest()
    p_pub, d_pub = m1.sign_ed25519_jcs({"i": 0}, p_seed)["public_key"], m1.sign_ed25519_jcs({"i": 1}, d_seed)["public_key"]
    p_did, d_did, voice, sk_list, red = "did:hdp:human:alice", "did:hdp:agent:hermes", "Approve flight search and tax calc.", ["skill.alpha", "skill.beta", "skill.unused"], pii_salt is not None
    p_body = {"passport_id": "pass-m5-001", "principal_did": p_did, "principal_public_key_hex": p_pub, "delegate_did": d_did, "delegate_public_key_hex": d_pub, "allowed_tools": sk_list, "max_spend_q": "10", "issued_at_s": 1_000, "expires_at_s": 9_000, "pii_redacted": red}
    passport = {**p_body, "signature": m1.sign_ed25519_jcs(p_body, p_seed, redact_pii=red, pii_salt=pii_salt)}
    deliv_a, deliv_b = {"quote_id": "Q-101", "seats": 2}, {"tax_total_q": "7/4", "jurisdiction": "CAT"}
    steps = []
    for sid, spend, ts_s, inp, outp, sid_src in (("skill.alpha", Fraction(1, 2), 1_100, {"op": "1"}, {"s": 0}, "src:gds:1"), ("skill.alpha", Fraction(3, 4), 1_200, {"op": "2"}, deliv_a, "src:gds:1"), ("skill.beta", Fraction(7, 4), 1_300, {"op": "3"}, deliv_b, "src:tax:1")):
        steps.append(m4.append_verified_agent_action_step(passport, steps, tool_or_skill_id=sid, step_spend=spend, timestamp_s=ts_s, agent_seed32=d_seed, input_payload=inp, output_payload=outp, attribution_sources=[{"source_id": sid_src, "uri": "https://kb.example/x"}], voice_readback_transcript=voice, pii_salt=pii_salt))
    sth_bundle = m4.seal_step_provenance_sth(passport, steps, sealed_at_s=1_400, sealer_did=d_did, sealer_seed32=d_seed, voice_readback_transcript=voice, pii_salt=pii_salt)
    agent_card = {"agent_did": d_did, "name": "Hermes", "public_key_hex": d_pub, "skills": [{"id": "skill.beta", "required_source_ids": ["src:tax:1"], "max_cost_q": "5"}, {"id": "skill.alpha", "required_source_ids": ["src:gds:1"], "max_cost_q": "5"}, {"id": "skill.unused", "max_cost_q": "2"}]}
    task_status = {"task_id": "task-a2a-2670-01", "state": "completed", "timestamp_s": 1_450, **({"metadata": {"trace_tag": "c5"}} if include_md else {})}
    outcomes_spec, deliverables = [{"skill_id": "skill.beta", "status": "delivered", "step_indices": [2]}, {"skill_id": "skill.alpha", "status": "delivered", "step_indices": [0, 1], "consumed_cost_q": "1.25"}], {"skill.alpha": deliv_a, "skill.beta": deliv_b}
    receipt = issue_signed_skill_outcome_receipt(passport, agent_card, task_status, steps, sth_bundle, outcomes_spec, receipt_id="rcpt-m5-001", issued_at_s=1_500, issuer_did=d_did, issuer_seed32=d_seed, deliverables_by_skill_id=deliverables, voice_readback_transcript=voice, pii_salt=pii_salt)
    return {"p_did": p_did, "d_did": d_did, "d_seed": d_seed, "passport": passport, "agent_card": agent_card, "task_status": task_status, "steps": steps, "sth_bundle": sth_bundle, "outcomes_spec": outcomes_spec, "deliverables": deliverables, "receipt": receipt, "voice": voice}


def _expect_stop(fn):
    try:
        fn()
    except m1.CostZeroStopError:
        return True
    return False


def run_self_tests():
    fx, salt = _build_fixture(include_md=True), b"sanctuary_rule14_salt_m5_bytes!!"
    fx_s = _build_fixture(pii_salt=salt, include_md=False)
    base_res = verify_skill_outcome_against_advertised_card(fx["passport"], fx["agent_card"], {**fx["task_status"], "metadata": {**fx["task_status"]["metadata"], SKILL_OUTCOME_PROTOCOL_ID: fx["receipt"]}}, fx["steps"], fx["sth_bundle"], fx["receipt"], now_s=1_600, deliverables_by_skill_id=fx["deliverables"], voice_readback_transcript=fx["voice"])
    salted_res = verify_skill_outcome_against_advertised_card(fx_s["passport"], fx_s["agent_card"], {**fx_s["task_status"], "metadata": {SKILL_OUTCOME_PROTOCOL_ID: fx_s["receipt"]}}, fx_s["steps"], fx_s["sth_bundle"], fx_s["receipt"], now_s=1_600, deliverables_by_skill_id=fx_s["deliverables"], voice_readback_transcript=fx_s["voice"], pii_salt=salt)
    baseline_ok = bool(base_res["verified"] and salted_res["verified"] and base_res["total_cost_q"] == "3" and base_res["pacioli_split"] == {"principal_50_q": "3/2", "delegate_25_q": "3/4", "verifier_25_q": "3/4"})

    _iss = lambda **kw: issue_signed_skill_outcome_receipt(kw.get("passport", fx["passport"]), fx["agent_card"], kw.get("ts", fx["task_status"]), fx["steps"], fx["sth_bundle"], kw.get("outcomes", fx["outcomes_spec"]), receipt_id="rcpt-mut", issued_at_s=1_500, issuer_did=kw.get("issuer_did", fx["d_did"]), issuer_seed32=fx["d_seed"], deliverables_by_skill_id=fx["deliverables"], voice_readback_transcript=fx["voice"])
    _ver = lambda **kw: verify_skill_outcome_against_advertised_card(kw.get("passport", fx["passport"]), kw.get("card", fx["agent_card"]), kw.get("ts", fx["task_status"]), fx["steps"], fx["sth_bundle"], kw.get("rcpt", fx["receipt"]), now_s=kw.get("now_s", 1_600), deliverables_by_skill_id=kw.get("deliv", fx["deliverables"]), outcome_inclusion_proofs=kw.get("o_proofs"), revocations=kw.get("revs", ()), voice_readback_transcript=kw.get("voice", fx["voice"]), pii_salt=kw.get("psalt"))

    os0, os1 = fx["outcomes_spec"]
    bad_sig = {**fx["receipt"], "signature": {**fx["receipt"]["signature"], "signature_hex": "00" * 64}}
    cyc = []
    cyc.append(cyc)

    mutants = (
        ("M01", (lambda: _iss(outcomes=[{**os0, "skill_id": "skill.phantom"}, os1]), lambda: _ver(deliv={**fx["deliverables"], "skill.unused": {"x": 1}}))),
        ("M02", (lambda: _iss(outcomes=[{**os0, "step_indices": [1, 2]}, os1]), lambda: _ver(o_proofs=[[]]))),
        ("M03", (lambda: _ver(rcpt=bad_sig), lambda: _iss(issuer_did=fx["p_did"]))),
        ("M04", (lambda: _ver(rcpt={**fx["receipt"], "sth_root_sha384": "a" * 96}), lambda: _iss(outcomes=[{**os0, "status": "partial", "unmet_criteria": ["miss"]}, os1]))),
        ("M05", (lambda: _ver(now_s=1_490), lambda: _ver(revs=({"did": fx["d_did"], "revoked_at_s": 1_550},)))),
        ("M06", (lambda: _ver(rcpt={**fx["receipt"], "pacioli_split": {**fx["receipt"]["pacioli_split"], "principal_50_q": "1.5"}}), lambda: _parse_q(bool(1)))),
        ("M07", (lambda: _ver(deliv={**fx["deliverables"], "skill.alpha": {"quote_id": "TAMPERED", "seats": 2}}), lambda: _ver(rcpt={**fx["receipt"], "outcome_merkle_root_sha384": "b" * 96}))),
        ("M08", (lambda: _iss(ts={**fx["task_status"], "state": "failed"}, outcomes=[{**os0, "status": "failed", "unmet_criteria": ["alice@example.com"]}, os1]), lambda: _ver(psalt=salt), lambda: _scan(cyc, allow_pii=False, budget=[0]))),
    )
    kills = {mid: all(_expect_stop(c) for c in cases) for mid, cases in mutants}
    mk = sum(kills.values())
    return {"protocol_id": SKILL_OUTCOME_PROTOCOL_ID, "all_passed": bool(baseline_ok and mk == 8), "mutants_killed": mk, "mutant_results": kills}


if __name__ == "__main__":
    print(m1.canonicalize_jcs(run_self_tests()).decode())
