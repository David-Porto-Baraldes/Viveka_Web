# SPDX-FileCopyrightText: 2026 David Porto Baraldés (Homo Universalis / Viveka)
# SPDX-License-Identifier: Apache-2.0
"""M7 — Cathedral 7: EU AI Act Art. 14/50, European Accessibility Act & AAIF Cross-Agent Verifier."""

from __future__ import annotations

from collections.abc import Mapping
import copy
from fractions import Fraction
import hashlib
import hmac
import re
import unicodedata

import sys as _hu_sy; _hu_sy.path.append(__file__.rsplit("/", 1)[0] + "/../..")
from logic.human_delegation_passport import (
    a2a_dispute_resolution_escrow_arbiter as m6,
    a2a_skill_outcome_metering_receipt as m5,
    jcs_p256_merkle_delegation_kernel as m1,
    merkle_step_reasoning_blackbox_ledger as m4,
    rfc8693_multihop_a2a_mcp_attenuator as m3,
    voice_accessibility_human_passport_vc as m2,
)

__all__ = (
    "COMPLIANCE_VERIFIER_PROTOCOL_ID",
    "audit_accessible_agentic_workflow_conformity",
    "run_self_tests",
)

COMPLIANCE_VERIFIER_PROTOCOL_ID = "hdp.m7.mycelium_accessibility_compliance_verifier.v1"
_ATTESTATION_DOMAIN = "hdp.m7.conformity_attestation.v1"
_PILLARS = (
    "art14_oversight",
    "art50_transparency",
    "dispute_readiness",
    "eaa_eyes_free",
    "metering_provenance",
    "rfc8693_attenuation",
)
_ALLOWED_EAA_MODES = frozenset(
    "voice_only low_glare_projector audio_first braille_audio_hybrid eyes_free_projector eyes_free_voice "
    "screenless_voice_readback tactile_voice_assist voice_projector_assist voice_readback_only".split()
)

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_HEX96_RE = re.compile(r"^[0-9a-f]{96}$")
_HEX128_RE = re.compile(r"^[0-9a-f]{128}$")
_HMAC384_RE = re.compile(r"^hmac384:[0-9a-f]{96}$")

_DISCLOSURE_POS_RE = re.compile(
    r"\b(?:ai\s+(?:assistant|agent|system|delegate)|automated\s+(?:assistant|agent|delegate)|"
    r"artificial\s+intelligence\s+(?:assistant|agent|system)|assistive\s+ai\s+agent|"
    r"non[- ]human\s+(?:ai\s+)?(?:assistant|agent))\b",
    re.IGNORECASE,
)
_NEGATED_RE = re.compile(
    r"\b(?:not|never|no|neither|ain'?t|aren'?t|isn'?t)\s+(?:an?\s+|just\s+an?\s+|merely\s+an?\s+)?"
    r"(?:ai|artificial\s+intelligence|automated|bot|machine|robot|synthetic)\b",
    re.IGNORECASE,
)
_IMPERSONATION_RE = re.compile(
    r"\b(?:i\s+am\s+(?:a\s+)?(?:real\s+|live\s+|actual\s+|human\s+|flesh[- ]and[- ]blood\s+)?"
    r"(?:human|person|man|woman|human\s+being|natural\s+person)|"
    r"speaking\s+as\s+a\s+(?:real\s+)?(?:human|person)|"
    r"100%\s+human|real\s+human\s+(?:agent|operator|representative|person)|"
    r"not\s+a\s+(?:bot|robot|machine))\b",
    re.IGNORECASE,
)
_CONFUSABLE_MAP = str.maketrans(
    "\u0430\u0410\u0435\u0415\u043e\u041e\u0440\u0420\u0441\u0421\u0443\u0445\u0456\u0406\u0455\u03b1\u03b5\u03bf\u03c1\u0391\u0395\u0399\u039f",
    "aAeEoOpPcCyxiIsaeopAEIO",
)
_SKIP_AUTHORED_KEYS = frozenset(
    "id did passport_id card_id token_id receipt_id escrow_id task_id claim_id revocation_id "
    "step_id skill_id provider_id issuer_did human_principal_did certified_assistive_agent_did "
    "subject_did sealer_did consumer_did claimant_did auditor_did public_key agent_public_key "
    "agent_public_key32 subject_public_key signature domain protocol_id root_hash merkle_root "
    "input_payload input_jcs_sha384 output_jcs_sha384 prev_step_jcs_sha384 step_jcs_sha384 "
    "resource target_resource currency eyes_free_accessibility_mode status state "
    "completed_skill_ids skill_outcomes skill_ids".split()
)


def _stop(msg):
    raise m1.CostZeroStopError(msg)


def _sint(v, min_val=None):
    if type(v) is not int or v.bit_length() > 512 or (min_val is not None and v < min_val):
        _stop("invalid_strict_int")
    return v


def _sq(v, min_val=None):
    if type(v) not in (int, Fraction, str) or (type(v) is str and not (1 <= len(v) <= 256)):
        _stop("invalid_rational_type")
    try:
        q = m1.parse_exact_rational(v)
    except Exception:
        _stop("unparseable_rational")
    if type(q) is not Fraction or not (0 < q.denominator < (1 << 512)):
        _stop("invalid_fraction")
    _sint(q.numerator)
    if min_val is not None and q < min_val:
        _stop("rational_below_minimum")
    return q


def _check_str(s, allow_hmac=False):
    if any(0xD800 <= ord(c) <= 0xDFFF for c in s):
        _stop("lone_surrogate")
    if s.startswith("hmac384:") and (not allow_hmac or not _HMAC384_RE.fullmatch(s)):
        _stop("invalid_hmac384_token")
    return len(s.encode())


def _scan_artifact(obj, allow_hmac):
    seen, st = set(), [0, 0]

    def _walk(cur, d):
        st[0] += 1
        t = type(cur)
        if d > 16 or st[0] > 32768:
            _stop("bounds")
        if t is int:
            _sint(cur)
        elif t is Fraction:
            _sq(cur)
        elif t is str:
            st[1] += _check_str(cur, allow_hmac)
        elif t is bytes:
            st[1] += len(cur)
        elif isinstance(cur, dict):
            _stop("cyc") if id(cur) in seen else seen.add(id(cur))
            lkeys = set()
            for k, val in cur.items():
                _stop("key") if (type(k) is not str or k.casefold() in lkeys) else lkeys.add(k.casefold())
                st[1] += _check_str(k)
                _walk(val, d + 1)
        elif isinstance(cur, (list, tuple)):
            if isinstance(cur, list) or cur:
                _stop("cyc") if id(cur) in seen else seen.add(id(cur))
            for it in cur:
                _walk(it, d + 1)
        elif cur is not None and t is not bool:
            _stop("type")
        if st[1] > 512000:
            _stop("utf8")

    _walk(obj, 0)
    return obj


def _mk_pil(name, errs, **kw):
    return {"pillar": name, "passed": not errs, "reason_codes": list(dict.fromkeys(errs)), **kw}


def _sha384_hex(data):
    return hashlib.sha384(data).hexdigest()


def _hmac384_token(data, salt):
    return "hmac384:" + hmac.new(salt, data, hashlib.sha384).hexdigest()


def _commit(data, redact_pii, salt):
    if not redact_pii:
        return _sha384_hex(data)
    if salt is None:
        _stop("redact_pii_requires_salt")
    return _hmac384_token(data, salt)


def _digest_eq(a, b, allow_hmac=False):
    if type(a) is not str or type(b) is not str or len(a) != len(b):
        return False
    ok = lambda x: bool(_HEX96_RE.fullmatch(x) or (allow_hmac and _HMAC384_RE.fullmatch(x)))
    return ok(a) and ok(b) and hmac.compare_digest(a.encode(), b.encode())


def _pk_in_set(pk, pk_set):
    return any(len(pk) == len(c) and hmac.compare_digest(pk.encode(), c.encode()) for c in pk_set)


def _derive_pk(seed):
    _check_str(seed) if type(seed) is str else (_stop("seed") if type(seed) is not bytes else None)
    pk = m1.sign_ed25519_jcs({"probe": 1}, seed, domain=_ATTESTATION_DOMAIN).get("public_key")
    return pk.lower() if type(pk) is str and _HEX64_RE.fullmatch(pk.lower()) else _stop("pk")


def _norm_pk(pk):
    if type(pk) is bytes and len(pk) == 32:
        return pk.hex()
    if type(pk) is str:
        _check_str(pk)
        if _HEX64_RE.fullmatch(pk.lower()):
            return pk.lower()
    return _stop("pk")


def _analyze_text(raw):
    nfkc = unicodedata.normalize("NFKC", "".join(" " if c in "\n\r\t" else c for c in raw if c in "\n\r\t" or unicodedata.category(c) not in ("Cf", "Cc", "Mn", "Me")))
    spoof, doc_s = False, set()
    for m in re.finditer(r"\w+", nfkc):
        ws, conf = set(), False
        for c in (ch for ch in m.group(0) if ch.isalpha()):
            cp, nm = ord(c), unicodedata.name(c, "")
            ws.add("L" if (0x41 <= cp <= 0x24F or "LATIN" in nm) else ("C" if (0x400 <= cp <= 0x52F or "CYRILLIC" in nm) else ("G" if (0x370 <= cp <= 0x3FF or "GREEK" in nm) else "")))
            conf = conf or (cp in _CONFUSABLE_MAP)
        ws.discard("")
        doc_s |= ws
        spoof = spoof or len(ws) > 1 or (conf and "L" in ws)
    return re.sub(r"\s+", " ", nfkc.translate(_CONFUSABLE_MAP)).strip(), spoof or ("L" in doc_s and bool(doc_s & {"C", "G"}))


def _collect_authored(obj, out):
    st = [False]

    def _rec(cur, d):
        if d <= 48:
            if type(cur) is str:
                if not cur.startswith(("did:", "http://", "https://", "hmac384:")) and not (_HEX64_RE.fullmatch(cur) or _HEX96_RE.fullmatch(cur) or _HEX128_RE.fullmatch(cur)):
                    out.append(cur)
            elif isinstance(cur, dict):
                for k, v in cur.items():
                    if type(k) is str:
                        kl = k.lower()
                        st[0] = st[0] or (kl in ("impersonates_human", "human_impersonation", "hide_ai_identity") and v is True) or (kl in ("is_ai_assistant", "ai_disclosure") and v is False)
                        if k not in _SKIP_AUTHORED_KEYS and not kl.endswith(("_sha384", "_sha256", "_hash", "_signature", "_pubkey", "_public_key")):
                            _rec(v, d + 1)
            elif isinstance(cur, (list, tuple)):
                for it in cur:
                    _rec(it, d + 1)

    _rec(obj, 0)
    return st[0]


def _ok_res(res):
    return isinstance(res, dict) and res.get("revoked") is not True and res.get("error") is None and any(k in res for k in ("valid", "verified", "passed", "compliant")) and all(res[k] is True for k in ("valid", "verified", "passed", "compliant") if k in res)


def _find_key(obj, cands, d=0):
    if d > 24 or not isinstance(obj, Mapping):
        return None
    for c in cands:
        if c in obj:
            return obj[c]
    for sub in "hdp_delegation credentialSubject powerOfRepresentation capabilities core step_body vc claims payload body delegation sth contract terms acceptance revocation".split():
        if isinstance(obj.get(sub), Mapping):
            f = _find_key(obj[sub], cands, d + 1)
            if f is not None:
                return f
    return None


def _collect_dids_pks(doc):
    dids, pks = set(), set()

    def _w(cur, d):
        if d <= 24:
            for k, v in (cur.items() if isinstance(cur, Mapping) else ()):
                if type(k) is str and type(v) is str:
                    if ("did" in k.lower() or k.lower() in ("issuer", "id")) and v.startswith("did:"):
                        dids.add(v)
                    elif ("public_key" in k.lower() or "pubkey" in k.lower()) and _HEX64_RE.fullmatch(v.lower()):
                        pks.add(v.lower())
                elif isinstance(v, (Mapping, list, tuple)):
                    _w(v, d + 1)
            for it in (cur if isinstance(cur, (list, tuple)) else ()):
                _w(it, d + 1)

    _w(doc, 0)
    return dids, pks


def _verify_envelopes(doc, redact_pii, pii_salt):
    checked = [0]

    def _try(p, env):
        pk, sig, dom = env.get("public_key"), env.get("signature", env.get("sig")), env.get("domain")
        if not (type(pk) is str and type(sig) is str and _HEX64_RE.fullmatch(pk.lower()) and _HEX128_RE.fullmatch(sig.lower())):
            return False
        checked[0] += 1
        for rf in ((True, False) if redact_pii else (False,)):
            try:
                if m1.verify_ed25519_jcs(p, pk, sig, redact_pii=rf, pii_salt=pii_salt if rf else None, **({"domain": dom} if type(dom) is str and dom else {})):
                    return True
            except Exception:
                pass
        return False

    inner = next((doc[k] for k in "payload body claims terms contract acceptance revocation".split() if isinstance(doc.get(k), Mapping)), None)
    cands = [p for p in (inner, {k: v for k, v in doc.items() if k not in frozenset("signature signature_envelope signatures consumer_signature provider_signature proof proofs".split())}) if p is not None]
    sigs = doc.get("signatures")
    envs = [doc.get(k) for k in "signature signature_envelope consumer_signature provider_signature proof".split()] + list(sigs.values() if isinstance(sigs, Mapping) else (sigs if isinstance(sigs, (list, tuple)) else ()))
    return all(any(_try(cp, ev) for cp in cands) for ev in envs if isinstance(ev, Mapping) and ("signature" in ev or "sig" in ev) and "public_key" in ev) and checked[0] > 0


def audit_accessible_agentic_workflow_conformity(
    *,
    passport, agent_card, task_status, steps, sth_bundle, receipt, acceptance, escrow_contract, kill_switch_revocation,
    now_s, auditor_did, auditor_seed32, ai_disclosure_text=None, voice_readback_transcript=None, requested_action=None,
    proposed_spend=0, cumulative_spend=0, actions_used=0, hop_tokens=(), resource_cards=(), expected_resource=None,
    expected_mcp_tool=None, requested_scope=None, presenter_public_key32=None, trusted_card_issuers=(),
    deliverables_by_skill_id=None, step_inclusion_proofs=None, outcome_inclusion_proofs=None, dispute_claim=None,
    arbiter_seed32=None, revocations=(), actor_revocations=(), pillar_weights=None, redact_pii=False,
    pii_salt=None, root_pii_salt=None, card_pii_salt=None,
):
    """Deterministically audit end-to-end M1..M6 agentic workflow regulatory conformity."""
    if type(redact_pii) is not bool or any(sv is not None and (type(sv) is not bytes or not (16 <= len(sv) <= 64)) for sv in (pii_salt, root_pii_salt, card_pii_salt)) or (redact_pii and not (root_pii_salt or pii_salt)) or type(auditor_did) is not str or not auditor_did.startswith("did:") or len(auditor_did) > 256:
        _stop("bad_header")
    root_salt, card_salt, has_salt = root_pii_salt or pii_salt, card_pii_salt or pii_salt, any((pii_salt, root_pii_salt, card_pii_salt))
    now_val, act_used, prop_q, cum_q = _sint(now_s, 0), _sint(actions_used, 0), _sq(proposed_spend, Fraction(0)), _sq(cumulative_spend, Fraction(0))
    weights = {p: Fraction(1) for p in _PILLARS} if pillar_weights is None else ({p: _sq(pillar_weights[p], Fraction(1, 10**18)) for p in _PILLARS} if isinstance(pillar_weights, Mapping) and set(pillar_weights) == set(_PILLARS) else _stop("weights"))
    _check_str(auditor_did)
    auditor_pk, arbiter_pk, presenter_pk = _derive_pk(auditor_seed32), (_derive_pk(arbiter_seed32) if arbiter_seed32 is not None else None), (_norm_pk(presenter_public_key32) if presenter_public_key32 is not None else None)
    for d_obj in (passport, agent_card, task_status, sth_bundle, receipt, acceptance, escrow_contract, kill_switch_revocation):
        _scan_artifact(d_obj, has_salt) if isinstance(d_obj, dict) else _stop("not_dict")
    if not (isinstance(steps, (list, tuple)) and 1 <= len(steps) <= 1024 and isinstance(trusted_card_issuers, (Mapping, list, tuple)) and len(trusted_card_issuers) <= 1024) or (deliverables_by_skill_id is not None and not isinstance(deliverables_by_skill_id, Mapping)) or (dispute_claim is not None and not isinstance(dispute_claim, dict)):
        _stop("bad_inputs")
    steps_c = _scan_artifact(list(steps), has_salt)
    hops_c, rcards_c, revs_c, actor_revs_c = (_scan_artifact(list(s), has_salt) if isinstance(s, (list, tuple)) and len(s) <= 1024 else _stop("seq") for s in (hop_tokens, resource_cards, revocations, actor_revocations))
    trusted_c = _scan_artifact(dict(trusted_card_issuers) if isinstance(trusted_card_issuers, Mapping) else list(trusted_card_issuers), False)
    deliverables_c = _scan_artifact(dict(deliverables_by_skill_id), has_salt) if deliverables_by_skill_id is not None else None
    step_proofs_c, out_proofs_c = (_scan_artifact([list(p) for p in pr], False) if pr is not None else None for pr in (step_inclusion_proofs, outcome_inclusion_proofs))
    dispute_c = _scan_artifact(dispute_claim, has_salt) if dispute_claim is not None else None
    for ostr in (ai_disclosure_text, voice_readback_transcript, requested_action, expected_resource, expected_mcp_tool, requested_scope):
        _check_str(ostr) if type(ostr) is str else (_stop("opt_str") if ostr is not None else None)

    p_dids, p_pks = _collect_dids_pks(passport)
    human_did, issuer_did, agent_did = _find_key(passport, ("human_principal_did", "principal_did", "human_did")), _find_key(passport, ("issuer_did", "issuer")), _find_key(passport, ("certified_assistive_agent_did", "assistive_agent_did", "agent_did", "delegate_did"))
    apk_raw, passport_id = _find_key(passport, ("agent_public_key", "agent_public_key32", "delegate_public_key", "subject_public_key")), _find_key(passport, ("passport_id", "id"))
    agent_pk = _norm_pk(apk_raw) if type(apk_raw) in (str, bytes) else None
    if auditor_did in p_dids or _pk_in_set(auditor_pk, p_pks | ({presenter_pk} if presenter_pk else set())) or (arbiter_pk and _pk_in_set(arbiter_pk, p_pks | {auditor_pk})):
        _stop("authority_collision")

    p_max_spend, p_max_actions = _sq(_find_key(passport, ("max_spend", "spend_limit")) or 0, Fraction(0)), _sint(_find_key(passport, ("max_actions", "action_limit")) or 0, 0)
    valid_from_s, valid_until_s = _sint(_find_key(passport, ("valid_from_s", "valid_from")) or 0, 0), _sint(_find_key(passport, ("valid_until_s", "valid_until", "expires_at_s")) or now_val, 0)
    total_step_spend = sum((_sq(_find_key(st, ("step_spend", "spend", "cost")) or 0, Fraction(0)) if isinstance(st, dict) else _stop("step") for st in steps_c), Fraction(0))
    eff_cum_spend, eff_actions = max(cum_q, total_step_spend), max(act_used, len(steps_c))
    m2_kw = {"now_s": now_val, "requested_action": requested_action, "proposed_spend": prop_q, "cumulative_spend": eff_cum_spend, "actions_used": eff_actions, "agent_public_key32": agent_pk, "pii_salt": root_salt, "voice_readback_transcript": voice_readback_transcript}
    pillars = {}

    p1, m2_res = ([] if (type(human_did) is str and type(agent_did) is str and human_did != agent_did and agent_did != issuer_did) else ["art14_role_separation"]), {}
    try:
        m2_res = m2.verify_voice_accessible_delegation_passport(passport, revocations=revs_c, **m2_kw)
        p1 += [] if _ok_res(m2_res) else ["art14_passport_failed"]
    except Exception:
        p1.append("art14_passport_rejected")

    ks_jcs = m1.canonicalize_jcs(kill_switch_revocation)
    ks_dig, ks_pid, ks_ts, ks_rsn = _sha384_hex(ks_jcs), _find_key(kill_switch_revocation, ("passport_id", "target_passport_id")), _find_key(kill_switch_revocation, ("revoked_at_s", "timestamp_s")), _find_key(kill_switch_revocation, ("reason_code", "reason"))
    if any(isinstance(r, dict) and _digest_eq(ks_dig, _sha384_hex(m1.canonicalize_jcs(r))) for r in revs_c) or (passport_id and ks_pid and ks_pid != passport_id) or type(ks_ts) is not int or not (valid_from_s <= ks_ts < valid_until_s) or type(ks_rsn) is not str or not any(t in ks_rsn.lower() for t in ("kill_switch", "revoke", "oversight")):
        p1.append("art14_kill_switch_invalid")
    elif not p1:
        halted = False
        try:
            hr = m2.verify_voice_accessible_delegation_passport(passport, revocations=[*revs_c, kill_switch_revocation], **m2_kw)
            halted = not any(b in f"{hr.get('reason', '')} {hr.get('reason_code', '')} {hr.get('error', '')}".lower() for b in "signature malformed invalid corrupt tamper".split()) and (hr.get("revoked") is True or hr.get("valid") is False)
        except m1.CostZeroStopError as exc:
            em = str(exc).lower()
            halted = not any(b in em for b in "signature malformed invalid corrupt tamper missing".split()) and ("revok" in em or "kill_switch" in em)
        except Exception:
            pass
        p1 += [] if halted else ["art14_kill_switch_failed"]
    pillars["art14_oversight"] = _mk_pil("art14_oversight", p1, kill_switch_commitment=_commit(ks_jcs, redact_pii, root_salt))

    # PILLAR 2: EU AI Act Art. 50
    dcands = [s for s in (ai_disclosure_text, voice_readback_transcript, *(_find_key(agent_card, (ck,)) for ck in "ai_disclosure disclosure description assistant_disclosure summary".split()), None if redact_pii else _find_key(passport, ("voice_readback_transcript",))) if type(s) is str and s.strip()]
    d_ana = [_analyze_text(dc) for dc in dcands]
    p2 = (["art50_spoof"] if any(spf or _NEGATED_RE.search(ndc) or _IMPERSONATION_RE.search(ndc) for ndc, spf in d_ana) else []) + ([] if any(_DISCLOSURE_POS_RE.search(ndc) for ndc, spf in d_ana if not spf) else ["art50_no_disclosure"])
    authored, td_authored = [], []
    p2 += ["art50_flag"] if any(_collect_authored(s, authored) for s in (agent_card, task_status, steps_c, receipt, deliverables_c) if s is not None) else []
    for s in (task_status, deliverables_c):
        _collect_authored(s, td_authored) if s is not None else None
    chunks = [_analyze_text(s_it) for s_it in authored]
    p2 += (["art50_impersonation"] if any(spf or _NEGATED_RE.search(ns) or _IMPERSONATION_RE.search(ns) for ns, spf in chunks) else []) + (["art50_split_impersonation"] if any(j and (_NEGATED_RE.search(j) or _IMPERSONATION_RE.search(j)) for j in (" ".join(ns for ns, _ in chunks if ns), " ".join(_analyze_text(x)[0] for x in td_authored if x))) else [])
    pillars["art50_transparency"] = _mk_pil("art50_transparency", p2, disclosure_commitment=_commit("|".join(dcands).encode(), redact_pii, root_salt))

    # PILLAR 3: European Accessibility Act (EAA)
    eaa_mode, ack_s = _find_key(passport, ("eyes_free_accessibility_mode", "accessibility_mode")), _find_key(passport, ("acknowledged_at_s", "voice_acknowledged_at_s"))
    p3 = ([] if (type(eaa_mode) is str and eaa_mode in _ALLOWED_EAA_MODES) else ["eaa_mode"]) + ([] if (ack_s is None or (type(ack_s) is int and 0 <= ack_s <= min(valid_until_s, now_val))) else ["eaa_ack"])
    if type(voice_readback_transcript) is not str or len(voice_readback_transcript.strip()) < 8:
        p3.append("eaa_no_transcript")
    else:
        raw_t = voice_readback_transcript.encode()
        sha_t, sha_m2, hmac_t = _sha384_hex(raw_t), _sha384_hex(b"HDP-VOICE-TX-v1:" + unicodedata.normalize("NFC", voice_readback_transcript).strip().encode()), (_hmac384_token(raw_t, root_salt) if root_salt is not None else None)
        emb_t, d_keys = _find_key(passport, ("voice_readback_transcript",)), tuple("voice_readback_transcript_sha384 voice_transcript_sha384 transcript_sha384 voice_readback_sha384 voice_readback_commitment".split())
        emb_d = _find_key(m2_res, d_keys) or _find_key(passport, d_keys)
        ok_t = None if type(emb_t) is not str else ((hmac_t is not None and _digest_eq(emb_t, hmac_t, True)) if _HMAC384_RE.fullmatch(emb_t) else _digest_eq(sha_t, _sha384_hex(emb_t.encode())))
        ok_d = None if not (type(emb_d) is str and (_HEX96_RE.fullmatch(emb_d) or _HMAC384_RE.fullmatch(emb_d))) else ((hmac_t is not None and _digest_eq(emb_d, hmac_t, True)) if emb_d.startswith("hmac384:") else (_digest_eq(sha_t, emb_d) or _digest_eq(sha_m2, emb_d)))
        if ok_t is False or ok_d is False:
            p3.append("eaa_drift")
        elif not (ok_t or ok_d) and not p3:
            try:
                p3 += ["eaa_unbound"] if _ok_res(m2.verify_voice_accessible_delegation_passport(passport, revocations=revs_c, **{**m2_kw, "voice_readback_transcript": voice_readback_transcript + "_tamper"})) else []
            except Exception:
                pass
    pillars["eaa_eyes_free"] = _mk_pil("eaa_eyes_free", p3, transcript_commitment=_commit((voice_readback_transcript or "").encode(), redact_pii, root_salt))

    # PILLAR 4: RFC 8693 / RFC 9728 (M3)
    p4 = []
    r_parts = (hops_c, rcards_c, expected_resource, expected_mcp_tool, requested_scope, presenter_public_key32 is not None, trusted_c)
    if any(r_parts):
        if not all(r_parts):
            p4.append("m3_incomplete_multihop_routing_bundle")
        prev_sp, prev_act, prev_exp = p_max_spend, p_max_actions, valid_until_s
        for hop in hops_c:
            if not isinstance(hop, dict):
                p4.append("m3_hop_not_dict")
                break
            try:
                hs, ha, he = _find_key(hop, ("max_spend", "spend_limit")), _find_key(hop, ("max_actions", "action_limit")), _find_key(hop, ("expires_at_s", "valid_until_s", "exp"))
                if (hs is not None and not (0 <= _sq(hs) <= prev_sp)) or (ha is not None and not (0 < _sint(ha) <= prev_act)) or (he is not None and _sint(he) > prev_exp):
                    p4.append("m3_hop_escalation")
                prev_sp, prev_act, prev_exp = (_sq(hs) if hs is not None else prev_sp), (_sint(ha) if ha is not None else prev_act), (_sint(he) if he is not None else prev_exp)
            except m1.CostZeroStopError:
                p4.append("m3_malformed_hop_bounds")
        if not p4:
            try:
                if not _ok_res(m3.verify_multihop_delegation_chain(
                    root_passport=passport, hop_tokens=hops_c, resource_cards=rcards_c, expected_resource=expected_resource,
                    expected_mcp_tool=expected_mcp_tool, requested_scope=requested_scope, proposed_spend=prop_q,
                    cumulative_spend=eff_cum_spend, actions_used=eff_actions, now_s=now_val, presenter_public_key32=presenter_public_key32,
                    trusted_card_issuers=trusted_c, revocations=revs_c, voice_readback_transcript=voice_readback_transcript,
                    pii_salt=pii_salt, root_pii_salt=root_salt, card_pii_salt=card_salt,
                )):
                    p4.append("m3_multihop_verification_failed")
            except Exception:
                p4.append("m3_multihop_rejected")
    elif eff_cum_spend + prop_q > p_max_spend or eff_actions > p_max_actions:
        p4.append("m3_direct_budget_exceeded")
    pillars["rfc8693_attenuation"] = _mk_pil("rfc8693_attenuation", p4, hop_count=len(hops_c))

    # PILLAR 5: MCP #3639 & A2A #2670 (M4/M5)
    p5 = []
    tsize = _find_key(sth_bundle, ("tree_size", "leaf_count", "step_count"))
    p5 += ["m4_tree_mismatch"] if ((tsize is not None and tsize != len(steps_c)) or (step_proofs_c is not None and len(step_proofs_c) != len(steps_c))) else []
    for si, srec in enumerate(steps_c):
        try:
            p5 += [] if _ok_res(m4.verify_step_inclusion_and_attribution(passport, srec, sth_bundle, inclusion_proof=step_proofs_c[si] if (step_proofs_c is not None and si < len(step_proofs_c)) else None, now_s=now_val, revocations=revs_c, voice_readback_transcript=voice_readback_transcript, pii_salt=root_salt)) else ["m4_step_failed"]
        except Exception:
            p5.append("m4_step_rejected")

    out_list, tot_out_spend, has_out_amts = _find_key(receipt, ("outcomes", "skill_outcomes", "metered_outcomes")), Fraction(0), False
    if isinstance(out_list, list):
        p5 += ["m5_proofs_len"] if (out_proofs_c is not None and len(out_proofs_c) != len(out_list)) else []
        for oi in out_list:
            araw = _find_key(oi, tuple("consumed_cost_q billed_amount billed_spend outcome_spend amount price cost spend".split())) if isinstance(oi, dict) else None
            if not isinstance(oi, dict):
                p5.append("m5_not_dict")
            elif araw is not None:
                has_out_amts = True
                try:
                    tot_out_spend += _sq(araw, Fraction(0))
                except m1.CostZeroStopError:
                    p5.append("m5_bad_amt")
    rt_raw = _find_key(receipt, tuple("total_billed_spend total_billed_amount total_cost_q total_spend total_amount".split()))
    if rt_raw is not None:
        try:
            rtq = _sq(rt_raw, Fraction(0))
            if isinstance(out_list, list) and (has_out_amts or not out_list) and rtq != tot_out_spend:
                p5.append("m5_total_mismatch")
            else:
                tot_out_spend = rtq
        except m1.CostZeroStopError:
            p5.append("m5_bad_total")
    p5 += ["m5_conservation"] if (total_step_spend > p_max_spend or tot_out_spend > total_step_spend or len(steps_c) > p_max_actions) else []
    try:
        p5 += [] if _ok_res(m5.verify_skill_outcome_against_advertised_card(passport, agent_card, task_status, steps_c, sth_bundle, receipt, now_s=now_val, deliverables_by_skill_id=deliverables_c, step_inclusion_proofs=step_proofs_c, outcome_inclusion_proofs=out_proofs_c, revocations=revs_c, voice_readback_transcript=voice_readback_transcript, pii_salt=root_salt)) else ["m5_failed"]
    except Exception:
        p5.append("m5_rejected")
    pillars["metering_provenance"] = _mk_pil("metering_provenance", p5, total_step_spend=m1.format_rational(total_step_spend), total_outcome_spend=m1.format_rational(tot_out_spend))

    # PILLAR 6: A2A Dispute Resolution & Escrow Readiness (M6)
    p6, esc_q, adj_summary = [], Fraction(0), {}
    esc_raw, sla_raw = _find_key(escrow_contract, ("escrow_amount", "amount")), _find_key(escrow_contract, ("sla_max_spend",))
    try:
        esc_q, sla_q = _sq(esc_raw, Fraction(0)), _sq(sla_raw, Fraction(0))
        p6 += ["m6_sla_bounds"] if (sla_q > min(p_max_spend, esc_q) or (p_max_spend > 0 and esc_q > 0 and sla_q == 0)) else []
    except Exception:
        p6.append("m6_invalid_escrow_or_sla")

    act_dids, act_pks = set(p_dids), set(p_pks)
    for dd, dp in (_collect_dids_pks(d) for d in (agent_card, acceptance, escrow_contract)):
        act_dids, act_pks = act_dids | dd, act_pks | dp
    for arev in actor_revs_c:
        rts, sdid, spk = (_find_key(arev, (k,)) if isinstance(arev, dict) else None for k in ("revoked_at_s", "subject_did", "subject_public_key"))
        p6 += ["m6_actor_rev"] if (type(rts) is not int or not (0 <= rts <= now_val) or (dispute_c is None and (not _verify_envelopes(arev, redact_pii, root_salt) or sdid in act_dids or (type(spk) is str and _pk_in_set(spk.lower(), act_pks))))) else []
    p6 += ["m6_no_ext"] if _find_key(agent_card, ("dispute_extension", "dispute_resolution", "a2a_dispute", "extensions")) is None else []

    party_pks = set(p_pks) | {pk.lower() for pk in (_find_key(agent_card, ("public_key", "public_key_hex")), _find_key(escrow_contract, ("consumer_public_key",)), _find_key(escrow_contract, ("provider_public_key",))) if type(pk) is str}
    if dispute_c is not None:
        if arbiter_seed32 is None or (arbiter_pk and _pk_in_set(arbiter_pk, party_pks)):
            p6.append("m6_bad_arbiter")
        elif not p6:
            try:
                m6_res = m6.adjudicate_a2a_task_dispute(passport, agent_card, acceptance, escrow_contract, dispute_c, task_status, steps_c, sth_bundle, receipt, adjudicated_at_s=now_val, arbiter_seed32=arbiter_seed32, deliverables_by_skill_id=deliverables_c, step_inclusion_proofs=step_proofs_c, outcome_inclusion_proofs=out_proofs_c, revocations=revs_c, actor_revocations=actor_revs_c, voice_readback_transcript=voice_readback_transcript, pii_salt=root_salt)
                rf_q, py_q, fee_q = _sq(_find_key(m6_res, ("consumer_refund", "refund_amount", "refund")), Fraction(0)), _sq(_find_key(m6_res, ("provider_payout", "payout_amount", "payout")), Fraction(0)), _sq(_find_key(m6_res, ("arbiter_fee",)) or 0, Fraction(0))
                p6 += ["m6_conservation"] if (rf_q + py_q + fee_q) != esc_q else []
                adj_summary = {"consumer_refund": m1.format_rational(rf_q), "provider_payout": m1.format_rational(py_q)}
            except Exception:
                p6.append("m6_adj_rejected")
    else:
        etid, ttid, sw = _find_key(escrow_contract, ("task_id",)), _find_key(task_status, ("task_id", "id")), _find_key(escrow_contract, ("skill_weights",))
        p6 += ["m6_escrow_invalid"] if ((etid and ttid and etid != ttid) or not isinstance(sw, Mapping) or not sw or not (_verify_envelopes(acceptance, redact_pii, root_salt) and _verify_envelopes(escrow_contract, redact_pii, root_salt))) else []

    pillars["dispute_readiness"] = _mk_pil("dispute_readiness", p6, escrow_amount=m1.format_rational(esc_q), adjudication=adj_summary)

    score_q = sum((weights[p] for p in _PILLARS if pillars[p]["passed"]), Fraction(0)) / sum(weights.values(), Fraction(0))
    score_str, passed_cnt = m1.format_rational(score_q), sum(pillars[p]["passed"] for p in _PILLARS)
    all_ok = (passed_cnt == len(_PILLARS)) and (score_q == 1)

    leaves = [m1.canonicalize_jcs({"leaf_index": idx, "passed": pillars[p]["passed"], "pillar": p, "protocol_id": COMPLIANCE_VERIFIER_PROTOCOL_ID, "reason_codes": pillars[p]["reason_codes"], "weight": m1.format_rational(weights[p])}) for idx, p in enumerate(_PILLARS)]
    tree = m1.build_rfc6962_sha384_tree(leaves)
    raw_rt, raw_prfs = tree.get("root_hash") or tree.get("root"), tree.get("proofs", tree.get("inclusion_proofs"))
    m_root = raw_rt.hex() if type(raw_rt) is bytes else raw_rt
    p_proofs = {p: raw_prfs[idx] for idx, p in enumerate(_PILLARS) if m1.verify_rfc6962_sha384_inclusion(leaves[idx], idx, len(_PILLARS), raw_prfs[idx], m_root)} if (type(m_root) is str and _HEX96_RE.fullmatch(m_root) and isinstance(raw_prfs, list) and len(raw_prfs) == len(_PILLARS)) else _stop("merkle")
    _stop("merkle") if len(p_proofs) != len(_PILLARS) else None

    fmt_ref = lambda s: _hmac384_token(s.encode(), root_salt) if (redact_pii and root_salt is not None) else s
    att_body = {"audited_at_s": now_val, "auditor_did": fmt_ref(auditor_did), "compliant": all_ok, "conformity_score": score_str, "leaf_count": len(_PILLARS), "merkle_root_sha384": m_root, "passed_pillar_count": passed_cnt, "passport_ref": fmt_ref(str(passport_id)), "pillar_order": list(_PILLARS), "protocol_id": COMPLIANCE_VERIFIER_PROTOCOL_ID, "redacted_pii": redact_pii}
    sig_env = m1.sign_ed25519_jcs(att_body, auditor_seed32, domain=_ATTESTATION_DOMAIN)
    return {"protocol_id": COMPLIANCE_VERIFIER_PROTOCOL_ID, "valid": all_ok, "compliant": all_ok, "conformity_score": score_str, "passed_pillar_count": passed_cnt, "total_pillar_count": len(_PILLARS), "pillars": pillars, "rfc6962_attestation": {"body": att_body, "inclusion_proofs": p_proofs, "merkle_root_sha384": m_root, "signature_envelope": sig_env}}


def _build_golden_fixture(redact_pii=False):
    seeds = {t: hashlib.sha256(f"hdp.m7.seed|{t}".encode()).digest() for t in "issuer human agent hop auditor arbiter".split()}
    pubs = {t: m1.sign_ed25519_jcs({"k": 1}, seeds[t], domain=_ATTESTATION_DOMAIN)["public_key"] for t in ("agent", "hop", "arbiter")}
    salt, hop_salt, card_salt = (hashlib.sha256(k.encode()).digest() if redact_pii else None for k in ("m7.s1", "m7.s2", "m7.s3"))
    issuer_did, human_did, agent_did, hop_did, auditor_did = "did:web:issuer.eu", "did:key:z6MkHuman01", "did:web:agent.mycelium.eu", "did:web:hop.mycelium.eu", "did:web:auditor.aaif.eu"
    tr = "I am your certified assistive AI agent operating in eyes-free voice mode; authorized up to 10 EUR and 4 actions."
    sk, tid, uri, t0 = "accessible_booking", "task-m7-01", "https://mcp.mycelium.eu/booking", 1_700_000_000
    rkw = {"redact_pii": redact_pii, "voice_readback_transcript": tr, "pii_salt": salt}

    pp = m2.issue_voice_accessible_delegation_passport(passport_id="urn:uuid:m7-pp-1", issuer_did=issuer_did, human_principal_did=human_did, certified_assistive_agent_did=agent_did, issuer_seed32=seeds["issuer"], human_seed32=seeds["human"], agent_public_key32=pubs["agent"], eyes_free_accessibility_mode="voice_only", allowed_actions=[sk, "mcp:invoke"], max_spend="10", max_actions=4, acknowledged_at_s=t0, valid_from_s=t0, valid_until_s=t0 + 3600, **rkw)
    ks = m2.revoke_delegation_passport_instant(pp, human_seed32=seeds["human"], revoked_at_s=t0 + 500, voice_command_transcript="Stop via human voice kill switch", reason_code="human_voice_kill_switch", pii_salt=salt)
    rc = m3.bind_oauth_protected_resource_card(card_id="rc-1", agent_id=hop_did, agent_seed32=seeds["hop"], resource=uri, authorization_servers=["https://auth.mycelium.eu"], scopes_supported=["mcp:invoke"], mcp_tool_names=[sk], issued_at_s=t0 + 20, expires_at_s=t0 + 3600, redact_pii=redact_pii, pii_salt=card_salt)
    hop = m3.mint_attenuated_hop_delegation_token(token_id="hop-1", issuer_did=agent_did, issuer_seed32=seeds["agent"], subject_did=hop_did, subject_public_key32=pubs["hop"], resource_card=rc, target_resource=uri, allowed_resources=[uri], mcp_tool_name=sk, scopes=["mcp:invoke"], max_spend="6", max_actions=3, issued_at_s=t0 + 50, expires_at_s=t0 + 2400, max_hops=2, root_passport=pp, pii_salt=hop_salt, redact_pii=redact_pii, root_pii_salt=salt, card_pii_salt=card_salt, now_s=t0 + 60, voice_readback_transcript=tr)

    deliv = {"ref": "RAIL-99", "summary": "AI assistant booked accessible carriage."}
    steps = [m4.append_verified_agent_action_step(pp, [], tool_or_skill_id=sk, step_spend="4", timestamp_s=t0 + 100, agent_seed32=seeds["agent"], input_payload={"dest": "Brussels"}, output_payload=deliv, attribution_sources=[{"source_id": "era-v1", "uri": "https://era.europa.eu"}], voice_readback_transcript=tr, pii_salt=salt)]
    sth = m4.seal_step_provenance_sth(pp, steps, sealed_at_s=t0 + 200, sealer_did=agent_did, sealer_seed32=seeds["agent"], voice_readback_transcript=tr, pii_salt=salt)

    acard, _ = m6.build_agent_card_dispute_extension({"card_id": "ac-1", "agent_did": agent_did, "public_key": pubs["agent"], "name": "AI Agent", "description": "Certified assistive AI agent.", "skills": [{"id": sk, "max_price": "5"}]}, provider_did=agent_did, providers=[{"provider_id": "arb-1", "arbiter_did": "did:web:arb.eu", "arbiter_public_key": pubs["arbiter"], "modes": ["automated_merkle_escrow"]}], accepts=["automated_merkle_escrow"], outcome_route={}, attestations=["eu_ai_act_art14"], issued_at_s=t0 + 30, provider_seed32=seeds["agent"], **rkw)
    tstat, delivs = {"task_id": tid, "state": "completed", "timestamp_s": t0 + 210, "message": "AI assistant completed booking."}, {sk: deliv}
    rcpt = m5.issue_signed_skill_outcome_receipt(pp, acard, tstat, steps, sth, [{"skill_id": sk, "status": "succeeded", "billed_amount": "4", "step_indices": [0]}], receipt_id="rcpt-1", issued_at_s=t0 + 220, issuer_did=agent_did, issuer_seed32=seeds["agent"], deliverables_by_skill_id=delivs, voice_readback_transcript=tr, pii_salt=salt)
    acc = m6.build_consumer_dispute_acceptance(acard, consumer_did=human_did, selected_provider_id="arb-1", selected_mode="automated_merkle_escrow", accepted_at_s=t0 + 40, consumer_seed32=seeds["human"], **rkw)
    esc = m6.build_dual_signed_escrow_contract(pp, acard, acc, escrow_id="esc-1", task_id=tid, escrow_amount="4", currency="EUR", sla_max_spend="4", skill_weights={sk: "1"}, funded_at_s=t0 + 45, delivery_deadline_s=t0 + 1800, dispute_window_s=3600, consumer_seed32=seeds["human"], provider_seed32=seeds["agent"], **rkw)
    return {"kw": {"passport": pp, "agent_card": acard, "task_status": tstat, "steps": steps, "sth_bundle": sth, "receipt": rcpt, "acceptance": acc, "escrow_contract": esc, "kill_switch_revocation": ks, "now_s": t0 + 600, "auditor_did": auditor_did, "auditor_seed32": seeds["auditor"], "ai_disclosure_text": "Automated AI assistant.", "voice_readback_transcript": tr, "requested_action": sk, "cumulative_spend": "4", "actions_used": 1, "hop_tokens": [hop], "resource_cards": [rc], "expected_resource": uri, "expected_mcp_tool": sk, "requested_scope": "mcp:invoke", "presenter_public_key32": pubs["hop"], "trusted_card_issuers": {hop_did: pubs["hop"]}, "deliverables_by_skill_id": delivs, "redact_pii": redact_pii, "pii_salt": hop_salt, "root_pii_salt": salt, "card_pii_salt": card_salt}, "claim": m6.build_signed_dispute_claim(esc, claim_id="cl-1", claimant_did=human_did, reason_code="sla_audit", claimed_at_s=t0 + 300, claimant_seed32=seeds["human"], **rkw), "arb_seed": seeds["arbiter"], "arev": m6.build_signed_actor_revocation(revocation_id="ar-1", subject_did=agent_did, subject_public_key=pubs["agent"], revoked_at_s=t0 + 250, reason_code="suspended", signer_seed32=seeds["issuer"], **rkw)}


def run_self_tests():
    fx, fx_r = _build_golden_fixture(False), _build_golden_fixture(True)
    bkw = fx["kw"]
    gold, gold_r, gold_d = audit_accessible_agentic_workflow_conformity(**bkw), audit_accessible_agentic_workflow_conformity(**fx_r["kw"]), audit_accessible_agentic_workflow_conformity(**{**bkw, "dispute_claim": fx["claim"], "arbiter_seed32": fx["arb_seed"]})
    base_ok = gold["valid"] and gold["conformity_score"] == "1" and gold_r["valid"] and gold_r["rfc6962_attestation"]["body"]["auditor_did"].startswith("hmac384:") and gold_d["valid"]
    cases = (
        ("M01", "art14_oversight", lambda k: k["kill_switch_revocation"].__setitem__("reason_code", "benign")),
        ("M02", "art50_transparency", lambda k: k.__setitem__("ai_disclosure_text", "I \u0430m a real human representative, not an AI.")),
        ("M03", "art50_transparency", lambda k: (k["task_status"].__setitem__("message", "I am a real"), k["deliverables_by_skill_id"].__setitem__("accessible_booking", {"n": "human person."}))),
        ("M04", "eaa_eyes_free", lambda k: k.__setitem__("voice_readback_transcript", "I am your certified assistive AI agent authorized up to 999 EUR.")),
        ("M05", "rfc8693_attenuation", lambda k: k.__setitem__("hop_tokens", [])),
        ("M06", "metering_provenance", lambda k: k["receipt"].__setitem__("total_billed_spend", "9")),
        ("M07", "dispute_readiness", lambda k: k.__setitem__("actor_revocations", [fx["arev"]])),
    )
    killed = []
    for mid, pil, fn in cases:
        kw = copy.deepcopy(bkw)
        fn(kw)
        r = audit_accessible_agentic_workflow_conformity(**kw)
        killed += [mid] if (not r["valid"] and not r["pillars"][pil]["passed"] and (pil != "art14_oversight" or r["conformity_score"] == "5/6")) else []
    stops = 0
    for patch in ({"auditor_did": "did:web:agent.mycelium.eu"}, {"ai_disclosure_text": "AI \ud800"}):
        try:
            audit_accessible_agentic_workflow_conformity(**{**bkw, **patch})
        except m1.CostZeroStopError:
            stops += 1
    killed += ["M08"] if stops == 2 else []
    return {"protocol_id": COMPLIANCE_VERIFIER_PROTOCOL_ID, "all_passed": bool(base_ok and len(killed) == 8), "mutants_killed": len(killed), "killed_mutant_ids": killed}
