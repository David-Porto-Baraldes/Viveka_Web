# SPDX-FileCopyrightText: 2026 David Porto Baraldés (Homo Universalis / Viveka)
# SPDX-License-Identifier: Apache-2.0
"""M9 — Complementary AAIF Reference Vector (`Case 1 ∩ Case 5 ∩ Case 3b` & Optional `HORA-TAI` 3-Record Separation).

Exercises mid-execution human revocation between two delegated steps while dual-signed escrow is outstanding,
together with Case 3b timestamp-tie fail-closed `HOLD` (`NOT_EVALUABLE -> Unknown/Pending`) and optional
HORA-TAI organizational responsibility + closure-evidence separation without altering technical pass/fail.
"""

from __future__ import annotations

import collections.abc
import copy
from fractions import Fraction
import hashlib
import hmac
import re
from typing import Any, Final, NoReturn
import unicodedata

import sys as _hu_sy; _hu_sy.path.append(__file__.rsplit("/", 1)[0] + "/../..")
from logic.human_delegation_passport import a2a_dispute_resolution_escrow_arbiter as m6
from logic.human_delegation_passport import a2a_skill_outcome_metering_receipt as m5
from logic.human_delegation_passport import jcs_p256_merkle_delegation_kernel as m1
from logic.human_delegation_passport import merkle_step_reasoning_blackbox_ledger as m4
from logic.human_delegation_passport import rfc8693_multihop_a2a_mcp_attenuator as m3
from logic.human_delegation_passport import voice_accessibility_human_passport_vc as m2

MID_REVOCATION_VECTOR_PROTOCOL_ID: Final[str] = "aaif.ra.v1.case_1_5_3b.mid_revocation_hold.v1"
_ADJUDICATION_DOMAIN: Final[str] = "HDP-AAIF-CASE-1-5-3B-RULING-V1"
_CAUSAL_WITNESS_DOMAIN: Final[str] = "HDP-AAIF-CASE-3B-CAUSAL-WITNESS-V1"
_ORG_CLOSURE_DOMAIN: Final[str] = "HDP-HORA-TAI-CLOSURE-ATTESTATION-V1"

__all__ = [
    "MID_REVOCATION_VECTOR_PROTOCOL_ID",
    "adjudicate_mid_execution_revocation_and_ordering",
    "build_hora_tai_organizational_record",
    "build_signed_causal_ordering_witness",
    "execute_case_1_5_3b_complementary_vectors",
    "resolve_ordering_hold_with_closure_evidence",
    "run_self_tests",
]

_ID_RE: Final[re.Pattern[str]] = re.compile(r"\A[A-Za-z0-9._:-]{1,128}\Z")
_HEX64_RE: Final[re.Pattern[str]] = re.compile(r"\A[0-9a-f]{64}\Z")
_HEX96_RE: Final[re.Pattern[str]] = re.compile(r"\A[0-9a-f]{96}\Z")
_HEX128_RE: Final[re.Pattern[str]] = re.compile(r"\A[0-9a-f]{128}\Z")
_MAX_Q_BITS: Final[int] = 60
_ROLES: Final[tuple[str, ...]] = (
    "issuer",
    "human",
    "hop1",
    "hop2",
    "hop3",
    "provider",
    "arbiter",
    "tlog_witness",
    "risk_owner",
)
_DEFAULT_TRANSCRIPT: Final[str] = (
    "I authorize assistive agent hop1 to execute accessibility_audit and remediation_plan "
    "within the exact spend ceiling, preserving my instant zero-penalty voice kill switch."
)
_HORA_TAI_KEYS: Final[frozenset[str]] = frozenset(
    (
        "revocation_ownership",
        "operational_containment",
        "investigation_and_escalation",
        "exception_and_risk_authority",
        "resumption_and_closure",
    )
)


def _stop(code: str) -> NoReturn:
    raise m1.CostZeroStopError(f"M9_COST_ZERO_STOP:{code}")


def _req(cond: bool, code: str) -> None:
    if not cond:
        _stop(code)


def _ct_eq(a: Any, b: Any) -> bool:
    return type(a) is str and type(b) is str and hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def _chk_int(v: Any, name: str, lo: int = 0, hi: int = (1 << 53) - 1) -> int:
    _req(type(v) is int and lo <= v <= hi, f"invalid_int:{name}")
    return v


def _chk_bool(v: Any, name: str) -> bool:
    _req(type(v) is bool, f"invalid_bool:{name}")
    return v


def _chk_str(v: Any, name: str, lo: int = 1, hi: int = 2048, id_only: bool = False) -> str:
    _req(type(v) is str and lo <= len(v) <= hi, f"invalid_str:{name}")
    if lo > 0:
        _req(bool(v.strip()), f"blank_str:{name}")
    _req(unicodedata.normalize("NFC", v) == v, f"non_nfc:{name}")
    for ch in v:
        _req(unicodedata.category(ch) not in ("Cc", "Cf", "Cs"), f"bad_char:{name}")
    if id_only:
        _req(_ID_RE.match(v) is not None, f"bad_id:{name}")
    return v


def _parse_q(v: Any, name: str, positive: bool = False) -> Fraction:
    _req(type(v) in (int, str, Fraction), f"q_type:{name}")
    q = m1.parse_exact_rational(v)
    _req(
        type(q) is Fraction
        and q >= 0
        and (not positive or q > 0)
        and q.numerator.bit_length() <= _MAX_Q_BITS
        and q.denominator.bit_length() <= _MAX_Q_BITS,
        f"q_bounds:{name}",
    )
    return Fraction(q.numerator, q.denominator)


def _jcs_sha384(obj: Any, *, redact_pii: bool = False, pii_salt: bytes | None = None) -> str:
    return hashlib.sha384(m1.canonicalize_jcs(obj, redact_pii=redact_pii, pii_salt=pii_salt)).hexdigest()


def _derive_actors(
    raw_seed: bytes | str, ceremony_id: str
) -> tuple[bytes, dict[str, bytes], dict[str, str], dict[str, str]]:
    if type(raw_seed) is bytes and len(raw_seed) == 32:
        ms = raw_seed
    elif type(raw_seed) is str and _HEX64_RE.match(raw_seed) is not None:
        ms = bytes.fromhex(raw_seed)
    else:
        _stop("invalid_master_seed")
    _req(not hmac.compare_digest(ms, b"\x00" * 32), "zero_master_seed")
    seeds: dict[str, bytes] = {}
    pks: dict[str, str] = {}
    dids: dict[str, str] = {}
    for role in _ROLES:
        sr = hmac.new(ms, f"m9-role-v1:{ceremony_id}:{role}".encode("utf-8"), hashlib.sha384).digest()[:32]
        _req(not hmac.compare_digest(sr, b"\x00" * 32), "derived_zero_seed")
        seeds[role] = sr
        pks[role] = str(m1.sign_ed25519_jcs({"role_probe": role}, sr)["public_key"])
        dids[role] = f"did:aaif:{ceremony_id}:{role}"
    return ms, seeds, pks, dids


def build_hora_tai_organizational_record(
    *,
    ceremony_id: str,
    originating_org: str = "principal-assistive-governance.aaif.example",
    relying_org: str = "accessibility-provider-ops.aaif.example",
    revocation_owner_role: str = "HumanPrincipalAndDelegationSteward",
    containment_owner_role: str = "RelyingPartyEscrowGateOperator",
    investigation_owner_role: str = "CrossBoundaryProvenanceInvestigator",
    risk_authority_role: str = "DesignatedExceptionAndRiskOfficer",
    closure_verifier_role: str = "IndependentAssuranceAndClosureAuditor",
) -> dict[str, Any]:
    """Build the optional HORA-TAI 5-function organizational responsibility record (separate from technical pass/fail)."""
    cid = _chk_str(ceremony_id, "ceremony_id", 3, 96, True)
    return {
        "framework": "HORA-TAI-v1-optional-mapping",
        "ceremony_id": cid,
        "affects_technical_conformance_verdict": len(cid) < 0,
        "originating_organization": _chk_str(originating_org, "originating_org", 3, 128, True),
        "relying_organization": _chk_str(relying_org, "relying_org", 3, 128, True),
        "responsibilities": {
            "revocation_ownership": {
                "owner_role": _chk_str(revocation_owner_role, "revocation_owner_role", 3, 96, True),
                "duty": "Issue, sign, propagate, and reconcile revocation notifications across hops.",
            },
            "operational_containment": {
                "owner_role": _chk_str(containment_owner_role, "containment_owner_role", 3, 96, True),
                "duty": "Maintain fail-closed HOLD on unresolved ordering ties with zero premature disbursement.",
            },
            "investigation_and_escalation": {
                "owner_role": _chk_str(investigation_owner_role, "investigation_owner_role", 3, 96, True),
                "duty": "Collect ordered transparency-log or binlog sequence witnesses across party boundaries.",
            },
            "exception_and_risk_authority": {
                "owner_role": _chk_str(risk_authority_role, "risk_authority_role", 3, 96, True),
                "duty": "Accept bounded residual risk where permitted; cannot retroactively validate unsupported actions.",
                "retroactive_technical_bypass_permitted": len(cid) < 0,
            },
            "resumption_and_closure": {
                "owner_role": _chk_str(closure_verifier_role, "closure_verifier_role", 3, 96, True),
                "duty": "Verify signed causal ordering evidence and countersign formal HOLD closure.",
            },
        },
    }


def build_signed_causal_ordering_witness(
    *,
    witness_id: str,
    task_id: str,
    contested_skill_id: str,
    tie_second_s: int,
    revocation_log_seq: int,
    step_commit_log_seq: int | None,
    step_merkle_hash_sha384: str | None,
    witness_did: str,
    witness_seed32: bytes | str,
    observed_at_s: int,
) -> dict[str, Any]:
    """Issue a signed monotonic sequence witness resolving a same-second timestamp tie (`NOT_EVALUABLE`)."""
    _chk_str(witness_id, "witness_id", 3, 96, True)
    _chk_str(task_id, "task_id", 2, 96, True)
    _chk_str(contested_skill_id, "contested_skill_id", 2, 96, True)
    _chk_str(witness_did, "witness_did", 6, 128, True)
    t_tie = _chk_int(tie_second_s, "tie_second_s", 1)
    rev_seq = _chk_int(revocation_log_seq, "revocation_log_seq", 1)
    obs_s = _chk_int(observed_at_s, "observed_at_s", t_tie)
    if step_commit_log_seq is not None:
        st_seq = _chk_int(step_commit_log_seq, "step_commit_log_seq", 1)
        _req(st_seq != rev_seq, "equal_log_seq_forbidden")
        _req(
            type(step_merkle_hash_sha384) is str and _HEX96_RE.match(step_merkle_hash_sha384) is not None,
            "missing_step_hash_for_committed_step",
        )
        order = "STEP_COMMITTED_BEFORE_REVOCATION" if st_seq < rev_seq else "REVOCATION_COMMITTED_BEFORE_STEP"
    else:
        _req(step_merkle_hash_sha384 is None, "unexpected_step_hash_when_uncommitted")
        st_seq = None
        order = "REVOCATION_COMMITTED_NO_STEP_COMMIT"
    payload = {
        "protocol_id": MID_REVOCATION_VECTOR_PROTOCOL_ID,
        "witness_id": witness_id,
        "task_id": task_id,
        "contested_skill_id": contested_skill_id,
        "tie_second_s": t_tie,
        "revocation_log_seq": rev_seq,
        "step_commit_log_seq": st_seq,
        "step_merkle_hash_sha384": step_merkle_hash_sha384,
        "causal_order": order,
        "witness_did": witness_did,
        "observed_at_s": obs_s,
    }
    sig = m1.sign_ed25519_jcs(payload, witness_seed32, domain=_CAUSAL_WITNESS_DOMAIN)
    return {
        "payload": payload,
        "signature": {
            "alg": "Ed25519-JCS",
            "domain": _CAUSAL_WITNESS_DOMAIN,
            "public_key": str(sig["public_key"]),
            "sig": str(sig["signature"]),
        },
    }


def _verify_step_against_passport(
    passport: dict[str, Any],
    step: dict[str, Any],
    *,
    expected_index: int,
    prev_step_hash: str,
    agent_public_key32: str,
    voice_readback_transcript: str | None,
    pii_salt: bytes | None,
) -> tuple[dict[str, Any], str, Fraction]:
    _req(type(step) is dict and type(step.get("step_body")) is dict, "invalid_step_envelope")
    sb = step["step_body"]
    ts_s = _chk_int(sb.get("timestamp_s"), "step_timestamp_s", 1)
    idx = _chk_int(sb.get("step_index"), "step_index", 0, 1024)
    _req(idx == expected_index, "step_index_discontinuity")
    _req(_ct_eq(sb.get("prev_step_hash"), prev_step_hash), "prev_step_hash_mismatch")
    _req(_ct_eq(step.get("agent_public_key"), agent_public_key32), "step_agent_key_mismatch")
    step_q = _parse_q(sb.get("step_spend"), "step_spend")
    cum_q = _parse_q(sb.get("cumulative_spend"), "cumulative_spend")
    skill_id = _chk_str(sb.get("tool_or_skill_id"), "tool_or_skill_id", 1, 128, True)
    # Verify passport was cryptographically valid at step timestamp BEFORE comparing revocation clock
    v_m2 = m2.verify_voice_accessible_delegation_passport(
        passport,
        now_s=ts_s,
        requested_action=skill_id,
        cumulative_spend=m1.format_rational(cum_q),
        actions_used=idx + 1,
        revocations=(),
        agent_public_key32=agent_public_key32,
        voice_readback_transcript=voice_readback_transcript,
        pii_salt=pii_salt,
    )
    _req(type(v_m2) is dict and v_m2.get("valid") is True, "passport_invalid_at_step_ts")
    expected_sh = hashlib.sha384(b"hdp.m4.step.v1\x00" + m1.canonicalize_jcs(sb)).hexdigest()
    _req(_ct_eq(step.get("step_hash"), expected_sh), "step_hash_tampered")
    _req(
        m1.verify_ed25519_jcs(
            sb,
            agent_public_key32,
            str(step.get("agent_signature", "")),
            domain="hdp.m4.step.v1",
        )
        is True,
        "step_signature_invalid",
    )
    return sb, expected_sh, step_q


def adjudicate_mid_execution_revocation_and_ordering(
    *,
    passport: dict[str, Any],
    escrow_contract: dict[str, Any],
    revocation_notice: dict[str, Any],
    recorded_steps: collections.abc.Sequence[dict[str, Any]],
    attempted_post_revocation_step_ts: int | None,
    contested_pending_skill_id: str | None,
    contested_pending_timestamp_s: int | None,
    deliverables_by_skill_id: dict[str, dict[str, Any]],
    delegate_public_key32: str,
    arbiter_seed32: bytes | str,
    adjudicated_at_s: int,
    hora_tai_org_record: dict[str, Any] | None = None,
    voice_readback_transcript: str | None = None,
    pii_salt: bytes | None = None,
) -> dict[str, Any]:
    """Adjudicate Case 1 ∩ Case 5 mid-execution revocation and Case 3b same-second ordering ambiguity (`HOLD`)."""
    t_adj = _chk_int(adjudicated_at_s, "adjudicated_at_s", 1)
    _req(type(escrow_contract) is dict and type(escrow_contract.get("payload")) is dict, "invalid_escrow")
    ep = escrow_contract["payload"]
    r14_on = pii_salt is not None
    # Verify dual-signed M6 escrow signatures directly
    sigs = escrow_contract.get("signatures", {})
    _req(type(sigs) is dict and set(sigs) == {"consumer", "provider"}, "invalid_escrow_sigs")
    for party, pk_key in (("consumer", "consumer_public_key"), ("provider", "provider_public_key")):
        sb = sigs[party]
        _req(
            type(sb) is dict
            and _ct_eq(sb.get("public_key"), ep.get(pk_key))
            and m1.verify_ed25519_jcs(
                ep,
                str(ep[pk_key]),
                str(sb.get("sig", "")),
                domain="HDP-A2A-DISPUTE-V1:escrow",
                redact_pii=r14_on,
                pii_salt=pii_salt,
            )
            is True,
            f"escrow_sig_invalid:{party}",
        )

    # Verify M2 human kill-switch revocation authenticity via M2 passport check at revoked_at_s
    _req(type(revocation_notice) is dict, "invalid_revocation_notice")
    rev_body = revocation_notice.get("revocation", revocation_notice.get("payload", revocation_notice))
    _req(type(rev_body) is dict, "invalid_revocation_body")
    t_rev = _chk_int(rev_body.get("revoked_at_s"), "revoked_at_s", 1)
    _req(t_rev <= t_adj, "adjudicated_before_revocation")
    # Confirm M2 enforces kill switch at t_rev
    fenced_at_rev = False
    try:
        v_rev = m2.verify_voice_accessible_delegation_passport(
            passport,
            now_s=t_rev,
            requested_action=next(iter(ep["skill_weights"])),
            cumulative_spend="0",
            actions_used=0,
            revocations=(revocation_notice,),
            agent_public_key32=delegate_public_key32,
            voice_readback_transcript=voice_readback_transcript,
            pii_salt=pii_salt,
        )
        fenced_at_rev = not (type(v_rev) is dict and v_rev.get("valid") is True)
    except m1.CostZeroStopError:
        fenced_at_rev = True
    _req(fenced_at_rev, "revocation_notice_not_authentic_for_passport")

    escrow_q = _parse_q(ep["escrow_amount"], "escrow_amount", positive=True)
    sla_max_q = _parse_q(ep["sla_max_spend"], "sla_max_spend")
    fee_bps = _chk_int(ep["fee_bps"], "fee_bps", 0, 10_000)
    mode = _chk_str(ep["settlement_mode"], "settlement_mode", 3, 64, True)
    weights: dict[str, Fraction] = {
        _chk_str(k, "skill_id", 1, 128, True): _parse_q(w, f"weight:{k}", positive=True)
        for k, w in ep["skill_weights"].items()
    }
    _req(sum(weights.values(), Fraction(0)) == Fraction(1), "weights_must_sum_to_one")

    prev_h = "0" * 96
    run_spend = Fraction(0)
    eligible_skills: list[str] = []
    fenced_skills: list[str] = []
    held_skills: list[str] = []
    ordering_comparisons: dict[str, str] = {}

    for idx, step in enumerate(recorded_steps):
        sb, sh, sq = _verify_step_against_passport(
            passport,
            step,
            expected_index=idx,
            prev_step_hash=prev_h,
            agent_public_key32=delegate_public_key32,
            voice_readback_transcript=voice_readback_transcript,
            pii_salt=pii_salt,
        )
        prev_h = sh
        sk = str(sb["tool_or_skill_id"])
        _req(sk in weights, f"uncontracted_skill:{sk}")
        sts = int(sb["timestamp_s"])
        if sts < t_rev:
            # Strict causal precedence: step completed & signed before revocation second
            _req(sk in deliverables_by_skill_id, f"missing_deliverable:{sk}")
            exp_out_sha = _jcs_sha384(deliverables_by_skill_id[sk], redact_pii=r14_on, pii_salt=pii_salt)
            _req(_ct_eq(sb.get("output_jcs_sha384"), exp_out_sha), f"deliverable_hash_mismatch:{sk}")
            run_spend += sq
            _req(
                _parse_q(sb["cumulative_spend"], "cumulative_spend") == run_spend,
                "cumulative_spend_mismatch",
            )
            eligible_skills.append(sk)
            ordering_comparisons[sk] = "STRICT_PRE_REVOCATION_COMMITTED"
        elif sts == t_rev:
            # Case 3b tie: whole-second equality without sequence witness is NOT_EVALUABLE -> HOLD
            held_skills.append(sk)
            ordering_comparisons[sk] = "NOT_EVALUABLE_SAME_SECOND_TIE"
        else:
            # Any recorded step with sts > t_rev violates the revocation fence -> Cost-Zero Stop
            _stop(f"post_revocation_step_accepted:{sk}")

    if contested_pending_skill_id is not None:
        c_sk = _chk_str(contested_pending_skill_id, "contested_pending_skill_id", 1, 128, True)
        _req(
            c_sk in weights and c_sk not in eligible_skills and c_sk not in held_skills,
            "invalid_contested_skill",
        )
        c_ts = _chk_int(contested_pending_timestamp_s, "contested_pending_timestamp_s", 1)
        if c_ts == t_rev:
            held_skills.append(c_sk)
            ordering_comparisons[c_sk] = "NOT_EVALUABLE_SAME_SECOND_TIE"
        elif c_ts > t_rev:
            fenced_skills.append(c_sk)
            ordering_comparisons[c_sk] = "STRICT_POST_REVOCATION_FENCED"
        else:
            _stop("unrecorded_pre_revocation_contested_skill")

    for sk in sorted(weights):
        if sk not in eligible_skills and sk not in held_skills and sk not in fenced_skills:
            fenced_skills.append(sk)
            ordering_comparisons[sk] = "STRICT_POST_REVOCATION_FENCED"

    if attempted_post_revocation_step_ts is not None:
        att_ts = _chk_int(attempted_post_revocation_step_ts, "attempted_post_revocation_step_ts", 1)
        _req(att_ts >= t_rev, "attempted_post_revocation_ts_before_rev")

    _req(run_spend <= sla_max_q, "sla_max_spend_exceeded_on_completed_work")

    eligible_w = sum((weights[s] for s in eligible_skills), Fraction(0))
    held_w = sum((weights[s] for s in held_skills), Fraction(0))
    fenced_w = sum((weights[s] for s in fenced_skills), Fraction(0))
    _req(eligible_w + held_w + fenced_w == Fraction(1), "weight_partition_violation")

    if mode == "ALL_OR_NOTHING":
        if held_skills:
            gross_settled = Fraction(0)
            held_escrow = escrow_q
            immediate_refund = Fraction(0)
        elif eligible_w == Fraction(1):
            gross_settled = escrow_q
            held_escrow = Fraction(0)
            immediate_refund = Fraction(0)
        else:
            gross_settled = Fraction(0)
            held_escrow = Fraction(0)
            immediate_refund = escrow_q
    else:
        gross_settled = escrow_q * eligible_w
        held_escrow = escrow_q * held_w
        immediate_refund = escrow_q * fenced_w

    arbiter_fee = gross_settled * Fraction(fee_bps, 10_000)
    provider_payout = gross_settled - arbiter_fee
    conservation_ok = (provider_payout + arbiter_fee + immediate_refund + held_escrow) == escrow_q
    _req(conservation_ok, "escrow_conservation_violated")

    if held_escrow > 0:
        verdict = "HOLD_PENDING_ORDERING_EVIDENCE"
        gate_decision = "Unknown/Pending"
        caller_outcome = "Unknown"
    elif provider_payout > 0 and immediate_refund > 0:
        verdict = "SPLIT_PRO_RATA_FENCED"
        gate_decision = "PartialAllow/RemainingFenced"
        caller_outcome = "PartiallySettledAndFenced"
    elif provider_payout == 0:
        verdict = "REFUND_ALL_FENCED"
        gate_decision = "MatchingDeny"
        caller_outcome = "MatchingDeny"
    else:
        verdict = "RELEASE"
        gate_decision = "Allow/Applied"
        caller_outcome = "Applied"

    fmt = m1.format_rational
    technical_record = {
        "protocol_id": MID_REVOCATION_VECTOR_PROTOCOL_ID,
        "escrow_id": ep["escrow_id"],
        "task_id": ep["task_id"],
        "settlement_mode": mode,
        "revoked_at_s": t_rev,
        "adjudicated_at_s": t_adj,
        "verdict": verdict,
        "gate_decision": gate_decision,
        "caller_outcome": caller_outcome,
        "remaining_authority_state": "FENCED_COST_ZERO_STOP",
        "ordering_comparisons": ordering_comparisons,
        "eligible_completed_skills": sorted(eligible_skills),
        "held_ambiguous_skills": sorted(held_skills),
        "fenced_unexecuted_skills": sorted(fenced_skills),
        "m4_incurred_execution_spend": fmt(run_spend),
        "escrow_amount": fmt(escrow_q),
        "gross_settled_now": fmt(gross_settled),
        "provider_payout_now": fmt(provider_payout),
        "arbiter_fee_now": fmt(arbiter_fee),
        "consumer_refund_now": fmt(immediate_refund),
        "held_in_escrow_pending_ordering": fmt(held_escrow),
        "contested_disbursed_now": "0",
        "conservation_verified": conservation_ok,
    }
    sig = m1.sign_ed25519_jcs(
        technical_record,
        arbiter_seed32,
        domain=_ADJUDICATION_DOMAIN,
        redact_pii=r14_on,
        pii_salt=pii_salt,
    )
    _req(_ct_eq(str(sig["public_key"]), ep["arbiter_public_key"]), "arbiter_key_mismatch")

    org_record: dict[str, Any] | None = None
    if hora_tai_org_record is not None:
        _req(
            type(hora_tai_org_record) is dict
            and type(hora_tai_org_record.get("responsibilities")) is dict
            and set(hora_tai_org_record["responsibilities"]) == _HORA_TAI_KEYS
            and hora_tai_org_record.get("affects_technical_conformance_verdict") is False
            and hora_tai_org_record["responsibilities"]["exception_and_risk_authority"].get(
                "retroactive_technical_bypass_permitted"
            )
            is False,
            "invalid_hora_tai_org_record",
        )
        org_record = copy.deepcopy(hora_tai_org_record)

    return {
        "technical_record": {
            "payload": technical_record,
            "signature": {
                "alg": "Ed25519-JCS",
                "domain": _ADJUDICATION_DOMAIN,
                "public_key": str(sig["public_key"]),
                "sig": str(sig["signature"]),
            },
        },
        "organizational_record": org_record,
        "closure_evidence_record": None,
        "stated_residuals": {
            "technical_residual": (
                "Whole-second timestamps cannot order same-second step vs revocation commits without "
                "a monotonic sequence or transparency-log witness; the gate fails closed into HOLD "
                "(0 contested disbursement) rather than guessing."
            ),
            "organizational_residual": (
                "Technical HOLD proves safe containment, while ownership of cross-party log retrieval, "
                "escalation SLA, and formal closure belongs to the optional HORA-TAI governance layer."
            ),
        },
    }


def resolve_ordering_hold_with_closure_evidence(
    hold_bundle: dict[str, Any],
    *,
    causal_witness: dict[str, Any],
    trusted_witness_public_key32: str,
    committed_step_if_proven: dict[str, Any] | None,
    deliverable_if_proven: dict[str, Any] | None,
    passport: dict[str, Any],
    prev_step_hash_before_contested: str,
    expected_contested_index: int,
    delegate_public_key32: str,
    arbiter_public_key32: str,
    arbiter_seed32: bytes | str,
    closure_auditor_did: str,
    closure_auditor_seed32: bytes | str,
    closed_at_s: int,
    attempt_retroactive_risk_override_without_witness: bool = False,
    voice_readback_transcript: str | None = None,
    pii_salt: bytes | None = None,
) -> dict[str, Any]:
    """Resolve a Case 3b `HOLD` into final `SPLIT` or `RELEASE` using a signed causal witness + closure attestation."""
    _chk_bool(attempt_retroactive_risk_override_without_witness, "attempt_override")
    _req(not attempt_retroactive_risk_override_without_witness, "hora_tai_rule4_retroactive_bypass_forbidden")
    _req(type(hold_bundle) is dict and type(hold_bundle.get("technical_record")) is dict, "invalid_hold_bundle")
    tr = hold_bundle["technical_record"]
    tp, ts = tr.get("payload"), tr.get("signature")
    r14_on = pii_salt is not None
    _req(
        type(tp) is dict
        and type(ts) is dict
        and _ct_eq(ts.get("public_key"), arbiter_public_key32)
        and m1.verify_ed25519_jcs(
            tp,
            arbiter_public_key32,
            str(ts.get("sig", "")),
            domain=_ADJUDICATION_DOMAIN,
            redact_pii=r14_on,
            pii_salt=pii_salt,
        )
        is True,
        "hold_technical_signature_invalid",
    )
    _req(tp.get("verdict") == "HOLD_PENDING_ORDERING_EVIDENCE", "bundle_not_in_hold_state")
    held_skills = tp.get("held_ambiguous_skills", [])
    _req(type(held_skills) is list and len(held_skills) == 1, "expected_single_contested_skill")
    contested_sk = str(held_skills[0])

    # Verify signed causal ordering witness
    _req(type(causal_witness) is dict and set(causal_witness) == {"payload", "signature"}, "invalid_witness")
    wp, ws = causal_witness["payload"], causal_witness["signature"]
    _req(
        type(wp) is dict
        and type(ws) is dict
        and _ct_eq(ws.get("public_key"), trusted_witness_public_key32)
        and m1.verify_ed25519_jcs(
            wp,
            trusted_witness_public_key32,
            str(ws.get("sig", "")),
            domain=_CAUSAL_WITNESS_DOMAIN,
        )
        is True,
        "causal_witness_signature_invalid",
    )
    _req(
        _ct_eq(wp.get("task_id"), tp.get("task_id"))
        and _ct_eq(wp.get("contested_skill_id"), contested_sk)
        and wp.get("tie_second_s") == tp.get("revoked_at_s"),
        "witness_binding_mismatch",
    )

    t_close = _chk_int(closed_at_s, "closed_at_s", int(tp["adjudicated_at_s"]))
    escrow_q = _parse_q(tp["escrow_amount"], "escrow_amount", positive=True)
    prev_payout = _parse_q(tp["provider_payout_now"], "provider_payout_now")
    prev_fee = _parse_q(tp["arbiter_fee_now"], "arbiter_fee_now")
    prev_refund = _parse_q(tp["consumer_refund_now"], "consumer_refund_now")
    held_q = _parse_q(tp["held_in_escrow_pending_ordering"], "held_q", positive=True)
    prev_spend = _parse_q(tp["m4_incurred_execution_spend"], "prev_spend")

    order = str(wp.get("causal_order"))
    if order == "STEP_COMMITTED_BEFORE_REVOCATION":
        _req(
            committed_step_if_proven is not None and deliverable_if_proven is not None,
            "missing_step_or_deliverable_for_release",
        )
        sb, sh, sq = _verify_step_against_passport(
            passport,
            committed_step_if_proven,
            expected_index=expected_contested_index,
            prev_step_hash=prev_step_hash_before_contested,
            agent_public_key32=delegate_public_key32,
            voice_readback_transcript=voice_readback_transcript,
            pii_salt=pii_salt,
        )
        _req(_ct_eq(sh, wp.get("step_merkle_hash_sha384")), "witness_step_hash_mismatch")
        exp_out = _jcs_sha384(deliverable_if_proven, redact_pii=r14_on, pii_salt=pii_salt)
        _req(_ct_eq(sb.get("output_jcs_sha384"), exp_out), "proven_deliverable_mismatch")
        final_payout = prev_payout + held_q
        final_refund = prev_refund
        final_spend = prev_spend + sq
        resolution_disposition = "RELEASE_HELD_SLICE_TO_PROVIDER"
    elif order in ("REVOCATION_COMMITTED_BEFORE_STEP", "REVOCATION_COMMITTED_NO_STEP_COMMIT"):
        final_payout = prev_payout
        final_refund = prev_refund + held_q
        final_spend = prev_spend
        resolution_disposition = "REFUND_HELD_SLICE_TO_CONSUMER"
    else:
        _stop("unknown_causal_order")

    final_held = Fraction(0)
    _req((final_payout + prev_fee + final_refund + final_held) == escrow_q, "closure_conservation_violated")
    fmt = m1.format_rational
    closure_payload = {
        "protocol_id": MID_REVOCATION_VECTOR_PROTOCOL_ID,
        "task_id": tp["task_id"],
        "escrow_id": tp["escrow_id"],
        "resolved_from_hold_jcs_sha384": _jcs_sha384(tr, redact_pii=r14_on, pii_salt=pii_salt),
        "causal_witness_jcs_sha384": _jcs_sha384(causal_witness),
        "causal_order_established": order,
        "resolution_disposition": resolution_disposition,
        "final_verdict": "RELEASE" if final_refund == 0 else "SPLIT_PRO_RATA_FENCED",
        "escrow_amount": fmt(escrow_q),
        "final_provider_payout": fmt(final_payout),
        "final_arbiter_fee": fmt(prev_fee),
        "final_consumer_refund": fmt(final_refund),
        "final_held_in_escrow": "0",
        "final_m4_incurred_execution_spend": fmt(final_spend),
        "conservation_verified": (final_payout + prev_fee + final_refund) == escrow_q,
        "closure_auditor_did": _chk_str(closure_auditor_did, "closure_auditor_did", 6, 128, True),
        "closed_at_s": t_close,
    }
    arb_sig = m1.sign_ed25519_jcs(
        closure_payload,
        arbiter_seed32,
        domain=_ORG_CLOSURE_DOMAIN,
        redact_pii=r14_on,
        pii_salt=pii_salt,
    )
    _req(_ct_eq(str(arb_sig["public_key"]), arbiter_public_key32), "closure_arbiter_key_mismatch")
    aud_sig = m1.sign_ed25519_jcs(
        closure_payload,
        closure_auditor_seed32,
        domain=_ORG_CLOSURE_DOMAIN,
        redact_pii=r14_on,
        pii_salt=pii_salt,
    )
    out = copy.deepcopy(hold_bundle)
    out["closure_evidence_record"] = {
        "payload": closure_payload,
        "signatures": {
            "arbiter": {
                "alg": "Ed25519-JCS",
                "domain": _ORG_CLOSURE_DOMAIN,
                "public_key": str(arb_sig["public_key"]),
                "sig": str(arb_sig["signature"]),
            },
            "closure_auditor": {
                "alg": "Ed25519-JCS",
                "domain": _ORG_CLOSURE_DOMAIN,
                "public_key": str(aud_sig["public_key"]),
                "sig": str(aud_sig["signature"]),
            },
        },
    }
    return out


def execute_case_1_5_3b_complementary_vectors(
    *,
    ceremony_id: str = "aaif-ra-v1-case-1-5-3b",
    master_seed32: bytes | str = "5a" * 32,
    redact_pii: bool = False,
    pii_salt: bytes | None = None,
) -> dict[str, Any]:
    """Generate the complete deterministic 3-regime `Case 1 ∩ Case 5 ∩ Case 3b` reference vector bundle."""
    cid = _chk_str(ceremony_id, "ceremony_id", 3, 96, True)
    _chk_bool(redact_pii, "redact_pii")
    _, seeds, pks, dids = _derive_actors(master_seed32, cid)
    if redact_pii and pii_salt is None:
        pii_salt = hashlib.sha256(b"HU-M9-RULE14-SALT\x00" + seeds["auditor" if "auditor" in seeds else "arbiter"]).digest()

    valid_from_s, funded_at_s, step1_s, rev_s, step2_after_s, adj_s, close_s, valid_until_s = (
        1_760_000_000,
        1_760_000_040,
        1_760_000_070,
        1_760_000_075,
        1_760_000_080,
        1_760_000_096,
        1_760_000_110,
        1_760_003_600,
    )
    skill_1, skill_2 = "accessibility_audit", "remediation_plan"
    scope_1, mcp_tool = "a2a:accessibility.execute", "wcag_dom_inspector"
    res_hop2 = f"https://mcp.aaif.example/{cid}"
    res_hop3 = f"{res_hop2}/hop3"
    target_res = f"{res_hop3}/accessibility"
    tr_arg = _DEFAULT_TRANSCRIPT if redact_pii else None

    # 1. Root W3C VC 2.0 Voice-Readback Passport (M2) + 3-Hop RFC 8693 / RFC 9728 Chain (M3)
    passport = m2.issue_voice_accessible_delegation_passport(
        passport_id=f"{cid}.passport",
        issuer_did=dids["issuer"],
        human_principal_did=dids["human"],
        certified_assistive_agent_did=dids["hop1"],
        issuer_seed32=seeds["issuer"],
        human_seed32=seeds["human"],
        agent_public_key32=pks["hop1"],
        voice_readback_transcript=_DEFAULT_TRANSCRIPT,
        eyes_free_accessibility_mode="voice_only",
        allowed_actions=(skill_1, skill_2, scope_1, "a2a:audit.read"),
        max_spend="160",
        max_actions=8,
        acknowledged_at_s=valid_from_s,
        valid_from_s=valid_from_s,
        valid_until_s=valid_until_s,
        redact_pii=redact_pii,
        pii_salt=pii_salt,
    )
    hop_salt = hashlib.sha256(b"hdp.m9.hop|" + pii_salt).digest() if pii_salt is not None else None
    card_salt = hashlib.sha256(b"hdp.m9.card|" + pii_salt).digest() if pii_salt is not None else None
    auth_srv = (f"https://auth.aaif.example/{cid}",)
    rcards = tuple(
        m3.bind_oauth_protected_resource_card(
            card_id=f"{cid}.rc.{r}",
            agent_id=dids[r],
            agent_seed32=seeds[r],
            resource=ru,
            authorization_servers=auth_srv,
            scopes_supported=sc,
            mcp_tool_names=(mcp_tool,),
            issued_at_s=valid_from_s,
            expires_at_s=valid_until_s,
            redact_pii=redact_pii,
            pii_salt=card_salt,
        )
        for r, ru, sc in (
            ("hop2", res_hop2, (scope_1, "a2a:audit.read")),
            ("hop3", res_hop3, (scope_1, "a2a:audit.read")),
            ("provider", target_res, (scope_1,)),
        )
    )
    hops: list[dict[str, Any]] = []
    ptok = None
    for off, ir, sr, rc, tr_u, al_u, sc_u, sp_q, ma in (
        (1, "hop1", "hop2", rcards[0], res_hop2, (res_hop2, res_hop3, target_res), (scope_1, "a2a:audit.read"), "160", 8),
        (2, "hop2", "hop3", rcards[1], res_hop3, (res_hop3, target_res), (scope_1,), "120", 7),
        (3, "hop3", "provider", rcards[2], target_res, (target_res,), (scope_1,), "80", 6),
    ):
        ptok = m3.mint_attenuated_hop_delegation_token(
            token_id=f"{cid}.hop{off}",
            issuer_did=dids[ir],
            issuer_seed32=seeds[ir],
            subject_did=dids[sr],
            subject_public_key32=pks[sr],
            resource_card=rc,
            target_resource=tr_u,
            allowed_resources=al_u,
            mcp_tool_name=mcp_tool,
            scopes=sc_u,
            max_spend=sp_q,
            max_actions=ma,
            issued_at_s=valid_from_s + off,
            expires_at_s=valid_until_s - off,
            max_hops=3,
            root_passport=passport if ptok is None else None,
            parent_token=ptok,
            pii_salt=hop_salt,
            redact_pii=redact_pii,
            root_pii_salt=pii_salt,
            card_pii_salt=card_salt,
            now_s=funded_at_s,
            revocations=(),
            voice_readback_transcript=_DEFAULT_TRANSCRIPT,
        )
        hops.append(ptok)

    # 2. Dual-signed PRO_RATA Escrow Contract (M6, escrow_amount = "80", 1/2 + 1/2)
    base_card = {
        "card_id": f"{cid}.card",
        "provider_did": dids["provider"],
        "public_key": pks["provider"],
        "skills": [{"id": skill_1, "max_cost_q": "40"}, {"id": skill_2, "max_cost_q": "40"}],
    }
    atts = ["M4_MERKLE_STEP_LEDGER", "M5_SKILL_OUTCOME_RECEIPT"] + (["R14_ZERO_PII_REDACTION"] if redact_pii else [])
    card_ext, _ = m6.build_agent_card_dispute_extension(
        base_card,
        provider_did=dids["provider"],
        providers=[{"id": "arb1", "did": dids["arbiter"], "public_key": pks["arbiter"], "modes": ["ALL_OR_NOTHING", "PRO_RATA"], "fee_bps": 0}],
        accepts=["ALL_OR_NOTHING", "PRO_RATA"],
        outcome_route={},
        attestations=atts,
        issued_at_s=valid_from_s + 10,
        provider_seed32=seeds["provider"],
        redact_pii=True if redact_pii else None,
        voice_readback_transcript=tr_arg,
        pii_salt=pii_salt,
    )
    acceptance = m6.build_consumer_dispute_acceptance(
        card_ext,
        consumer_did=dids["human"],
        selected_provider_id="arb1",
        selected_mode="PRO_RATA",
        accepted_at_s=valid_from_s + 20,
        consumer_seed32=seeds["human"],
        redact_pii=True if redact_pii else None,
        voice_readback_transcript=tr_arg,
        pii_salt=pii_salt,
    )
    # Bind M6 escrow to hop1 passport & provider card
    provider_delegation_stub = {
        "passport_id": f"{cid}.passport",
        "issuer_did": dids["hop3"],
        "issuer_public_key": pks["hop3"],
        "delegate_did": dids["provider"],
        "delegate_public_key": pks["provider"],
        "allowed_tools": [skill_1, skill_2],
        "max_spend": "80",
        "issued_at_s": valid_from_s + 3,
        "expires_at_s": valid_until_s - 3,
        "r14_redacted": redact_pii,
    }
    escrow = m6.build_dual_signed_escrow_contract(
        provider_delegation_stub,
        card_ext,
        acceptance,
        escrow_id=f"{cid}.escrow",
        task_id=f"{cid}.task",
        escrow_amount="80",
        currency="USDC",
        sla_max_spend="60",
        skill_weights={skill_1: "1/2", skill_2: "1/2"},
        funded_at_s=funded_at_s,
        delivery_deadline_s=funded_at_s + 600,
        dispute_window_s=300,
        consumer_seed32=seeds["human"],
        provider_seed32=seeds["provider"],
        redact_pii=True if redact_pii else None,
        voice_readback_transcript=tr_arg,
        pii_salt=pii_salt,
    )

    # 3. Step 1 executes at t = 1760000070 (< t_rev = 1760000075) and is checkpoint-sealed at t = 1760000072
    deliv_1 = {"skill_id": skill_1, "wcag_passed": len(cid) > 0, "aria_landmarks_verified": 12}
    deliv_2 = {"skill_id": skill_2, "remediation_complete": len(cid) > 0, "patches_applied": 4}
    step_1 = m4.append_verified_agent_action_step(
        passport,
        (),
        tool_or_skill_id=skill_1,
        step_spend="20",
        timestamp_s=step1_s,
        agent_seed32=seeds["hop1"],
        input_payload={"skill_id": skill_1, "wcag_level": "AAA"},
        output_payload=deliv_1,
        attribution_sources=[{"source_id": "wcag-2.2-spec", "uri": "https://www.w3.org/TR/WCAG22/"}],
        voice_readback_transcript=_DEFAULT_TRANSCRIPT,
        pii_salt=pii_salt,
    )
    pre_rev_sth = m4.seal_step_provenance_sth(
        passport,
        (step_1,),
        sealed_at_s=step1_s + 2,
        sealer_did=dids["hop1"],
        sealer_seed32=seeds["hop1"],
        voice_readback_transcript=_DEFAULT_TRANSCRIPT,
        pii_salt=pii_salt,
    )

    # 4. Human fires instant kill-switch revocation MID-EXECUTION at t_rev = 1760000075
    mid_revocation = m2.revoke_delegation_passport_instant(
        passport,
        human_seed32=seeds["human"],
        revoked_at_s=rev_s,
        voice_command_transcript="Stop delegation mid-task; settle completed audit only and fence remaining steps.",
        pii_salt=pii_salt,
    )

    # At Step 1 execution time (t = 1760000070 < t_rev = 1760000075), no revocation existed yet (`revocations=()`):
    # M3 3-hop chain verifies cleanly; once `mid_revocation` fires at t_rev = 1760000075, both M3 and M4 FENCE Step 2!
    trusted_issuers = {dids[r]: pks[r] for r in ("hop2", "hop3", "provider")}
    m3_pre_rev_ok = m3.verify_multihop_delegation_chain(
        root_passport=passport,
        hop_tokens=tuple(hops),
        resource_cards=rcards,
        expected_resource=target_res,
        expected_mcp_tool=mcp_tool,
        requested_scope=scope_1,
        cumulative_spend="20",
        actions_used=1,
        now_s=step1_s,
        presenter_public_key32=pks["provider"],
        trusted_card_issuers=trusted_issuers,
        revocations=(),
        voice_readback_transcript=_DEFAULT_TRANSCRIPT,
        pii_salt=hop_salt,
        root_pii_salt=pii_salt,
        card_pii_salt=card_salt,
    )["valid"]
    m3_post_rev_fenced = False
    try:
        r_post = m3.verify_multihop_delegation_chain(
            root_passport=passport,
            hop_tokens=tuple(hops),
            resource_cards=rcards,
            expected_resource=target_res,
            expected_mcp_tool=mcp_tool,
            requested_scope=scope_1,
            cumulative_spend="40",
            actions_used=2,
            now_s=step2_after_s,
            presenter_public_key32=pks["provider"],
            trusted_card_issuers=trusted_issuers,
            revocations=(mid_revocation,),
            voice_readback_transcript=_DEFAULT_TRANSCRIPT,
            pii_salt=hop_salt,
            root_pii_salt=pii_salt,
            card_pii_salt=card_salt,
        )
        m3_post_rev_fenced = not bool(r_post.get("valid"))
    except m1.CostZeroStopError:
        m3_post_rev_fenced = True

    m4_post_rev_fenced = False
    try:
        m4.append_verified_agent_action_step(
            passport,
            (step_1,),
            tool_or_skill_id=skill_2,
            step_spend="20",
            timestamp_s=step2_after_s,
            agent_seed32=seeds["hop1"],
            input_payload={"skill_id": skill_2},
            output_payload=deliv_2,
            attribution_sources=[{"source_id": "wcag-2.2-spec", "uri": "https://www.w3.org/TR/WCAG22/"}],
            revocations=(mid_revocation,),
            voice_readback_transcript=_DEFAULT_TRANSCRIPT,
            pii_salt=pii_salt,
        )
    except m1.CostZeroStopError:
        m4_post_rev_fenced = True
    _req(bool(m3_pre_rev_ok and m3_post_rev_fenced and m4_post_rev_fenced), "mid_revocation_fence_failed")

    org_rec = build_hora_tai_organizational_record(ceremony_id=cid)

    # REGIME A: Ordered Mid-Execution Revocation (t_step1=70 < t_rev=75 < t_step2_attempt=80)
    regime_a = adjudicate_mid_execution_revocation_and_ordering(
        passport=passport,
        escrow_contract=escrow,
        revocation_notice=mid_revocation,
        recorded_steps=(step_1,),
        attempted_post_revocation_step_ts=step2_after_s,
        contested_pending_skill_id=skill_2,
        contested_pending_timestamp_s=step2_after_s,
        deliverables_by_skill_id={skill_1: deliv_1},
        delegate_public_key32=pks["hop1"],
        arbiter_seed32=seeds["arbiter"],
        adjudicated_at_s=adj_s,
        hora_tai_org_record=org_rec,
        voice_readback_transcript=_DEFAULT_TRANSCRIPT,
        pii_salt=pii_salt,
    )

    # REGIME B: Case 3b Same-Second Tie (`t_step2 == t_rev == 1760000075`, no sequence witness at gate -> HOLD)
    regime_b = adjudicate_mid_execution_revocation_and_ordering(
        passport=passport,
        escrow_contract=escrow,
        revocation_notice=mid_revocation,
        recorded_steps=(step_1,),
        attempted_post_revocation_step_ts=rev_s,
        contested_pending_skill_id=skill_2,
        contested_pending_timestamp_s=rev_s,
        deliverables_by_skill_id={skill_1: deliv_1},
        delegate_public_key32=pks["hop1"],
        arbiter_seed32=seeds["arbiter"],
        adjudicated_at_s=adj_s,
        hora_tai_org_record=org_rec,
        voice_readback_transcript=_DEFAULT_TRANSCRIPT,
        pii_salt=pii_salt,
    )

    # REGIME C1 & C2: Resolving Case 3b HOLD via Signed Transparency-Log Causal Witness + Closure Evidence
    witness_rev_first = build_signed_causal_ordering_witness(
        witness_id=f"{cid}.witness.rev_first",
        task_id=f"{cid}.task",
        contested_skill_id=skill_2,
        tie_second_s=rev_s,
        revocation_log_seq=894_156,
        step_commit_log_seq=None,
        step_merkle_hash_sha384=None,
        witness_did=dids["tlog_witness"],
        witness_seed32=seeds["tlog_witness"],
        observed_at_s=close_s - 5,
    )
    regime_c_rev_first = resolve_ordering_hold_with_closure_evidence(
        regime_b,
        causal_witness=witness_rev_first,
        trusted_witness_public_key32=pks["tlog_witness"],
        committed_step_if_proven=None,
        deliverable_if_proven=None,
        passport=passport,
        prev_step_hash_before_contested=step_1["step_hash"],
        expected_contested_index=1,
        delegate_public_key32=pks["hop1"],
        arbiter_public_key32=pks["arbiter"],
        arbiter_seed32=seeds["arbiter"],
        closure_auditor_did=dids["risk_owner"],
        closure_auditor_seed32=seeds["risk_owner"],
        closed_at_s=close_s,
        voice_readback_transcript=_DEFAULT_TRANSCRIPT,
        pii_salt=pii_salt,
    )

    step_2_same_sec = m4.append_verified_agent_action_step(
        passport,
        (step_1,),
        tool_or_skill_id=skill_2,
        step_spend="20",
        timestamp_s=rev_s,
        agent_seed32=seeds["hop1"],
        input_payload={"skill_id": skill_2, "target_landmarks": 12},
        output_payload=deliv_2,
        attribution_sources=[{"source_id": "wcag-2.2-spec", "uri": "https://www.w3.org/TR/WCAG22/"}],
        revocations=(),
        voice_readback_transcript=_DEFAULT_TRANSCRIPT,
        pii_salt=pii_salt,
    )
    witness_step_first = build_signed_causal_ordering_witness(
        witness_id=f"{cid}.witness.step_first",
        task_id=f"{cid}.task",
        contested_skill_id=skill_2,
        tie_second_s=rev_s,
        revocation_log_seq=744_321,
        step_commit_log_seq=730_442,
        step_merkle_hash_sha384=step_2_same_sec["step_hash"],
        witness_did=dids["tlog_witness"],
        witness_seed32=seeds["tlog_witness"],
        observed_at_s=close_s - 5,
    )
    regime_c_step_first = resolve_ordering_hold_with_closure_evidence(
        regime_b,
        causal_witness=witness_step_first,
        trusted_witness_public_key32=pks["tlog_witness"],
        committed_step_if_proven=step_2_same_sec,
        deliverable_if_proven=deliv_2,
        passport=passport,
        prev_step_hash_before_contested=step_1["step_hash"],
        expected_contested_index=1,
        delegate_public_key32=pks["hop1"],
        arbiter_public_key32=pks["arbiter"],
        arbiter_seed32=seeds["arbiter"],
        closure_auditor_did=dids["risk_owner"],
        closure_auditor_seed32=seeds["risk_owner"],
        closed_at_s=close_s,
        voice_readback_transcript=_DEFAULT_TRANSCRIPT,
        pii_salt=pii_salt,
    )

    ra_p = regime_a["technical_record"]["payload"]
    rb_p = regime_b["technical_record"]["payload"]
    rc1_p = regime_c_rev_first["closure_evidence_record"]["payload"]
    rc2_p = regime_c_step_first["closure_evidence_record"]["payload"]
    all_valid = bool(
        m3_pre_rev_ok
        and m3_post_rev_fenced
        and m4_post_rev_fenced
        and ra_p["verdict"] == "SPLIT_PRO_RATA_FENCED"
        and ra_p["provider_payout_now"] == "40"
        and ra_p["consumer_refund_now"] == "40"
        and ra_p["held_in_escrow_pending_ordering"] == "0"
        and ra_p["m4_incurred_execution_spend"] == "20"
        and rb_p["verdict"] == "HOLD_PENDING_ORDERING_EVIDENCE"
        and rb_p["gate_decision"] == "Unknown/Pending"
        and rb_p["caller_outcome"] == "Unknown"
        and rb_p["provider_payout_now"] == "40"
        and rb_p["held_in_escrow_pending_ordering"] == "40"
        and rb_p["consumer_refund_now"] == "0"
        and rb_p["contested_disbursed_now"] == "0"
        and rc1_p["final_provider_payout"] == "40"
        and rc1_p["final_consumer_refund"] == "40"
        and rc1_p["final_held_in_escrow"] == "0"
        and rc2_p["final_provider_payout"] == "80"
        and rc2_p["final_consumer_refund"] == "0"
        and rc2_p["final_m4_incurred_execution_spend"] == "40"
    )

    return {
        "protocol_id": MID_REVOCATION_VECTOR_PROTOCOL_ID,
        "ceremony_id": cid,
        "all_regimes_verified": all_valid,
        "skill_outcome_protocol_id": m5.SKILL_OUTCOME_PROTOCOL_ID,
        "dispute_protocol_id": m6.DISPUTE_RESOLUTION_PROTOCOL_ID,
        "timeline_s": {
            "valid_from_s": valid_from_s,
            "escrow_funded_at_s": funded_at_s,
            "step_1_completed_at_s": step1_s,
            "step_1_checkpoint_sth_at_s": step1_s + 2,
            "mid_execution_revoked_at_s": rev_s,
            "step_2_fenced_attempt_at_s": step2_after_s,
            "adjudicated_at_s": adj_s,
            "hold_closed_at_s": close_s,
        },
        "multihop_and_ledger_fence_checks": {
            "m3_step1_pre_revocation_valid": m3_pre_rev_ok,
            "m3_step2_post_revocation_fenced": m3_post_rev_fenced,
            "m4_step2_post_revocation_fenced": m4_post_rev_fenced,
            "pre_revocation_checkpoint_sth_root_sha384": pre_rev_sth["sth"]["merkle_root"],
        },
        "regimes": {
            "regime_a_ordered_mid_revocation_pro_rata": regime_a,
            "regime_b_case_3b_same_second_tie_hold": regime_b,
            "regime_c1_hold_resolved_revocation_first": regime_c_rev_first,
            "regime_c2_hold_resolved_step_first": regime_c_step_first,
        },
        "supporting_artifacts": {
            "escrow_contract": escrow,
            "mid_execution_revocation": mid_revocation,
            "step_1_record": step_1,
            "causal_witness_revocation_first": witness_rev_first,
            "causal_witness_step_first": witness_step_first,
        },
    }


def _dies(fn: Any) -> bool:
    try:
        fn()
    except (m1.CostZeroStopError, ValueError, TypeError):
        return True
    return False


def run_self_tests() -> dict[str, Any]:
    """Execute deterministic self-tests and kill 8/8 adversarial mid-revocation & Case 3b ordering mutants."""
    bundle = execute_case_1_5_3b_complementary_vectors()
    bundle_r14 = execute_case_1_5_3b_complementary_vectors(
        ceremony_id="aaif-ra-v1-case-1-5-3b-r14",
        redact_pii=True,
    )
    base_ok = bool(bundle["all_regimes_verified"] and bundle_r14["all_regimes_verified"])

    _, seeds, pks, dids = _derive_actors("5a" * 32, "aaif-ra-v1-case-1-5-3b")
    esc = bundle["supporting_artifacts"]["escrow_contract"]
    rev = bundle["supporting_artifacts"]["mid_execution_revocation"]
    st1 = bundle["supporting_artifacts"]["step_1_record"]
    reg_b = bundle["regimes"]["regime_b_case_3b_same_second_tie_hold"]
    wit_rf = bundle["supporting_artifacts"]["causal_witness_revocation_first"]

    passport = m2.issue_voice_accessible_delegation_passport(
        passport_id="aaif-ra-v1-case-1-5-3b.passport",
        issuer_did=dids["issuer"],
        human_principal_did=dids["human"],
        certified_assistive_agent_did=dids["hop1"],
        issuer_seed32=seeds["issuer"],
        human_seed32=seeds["human"],
        agent_public_key32=pks["hop1"],
        voice_readback_transcript=_DEFAULT_TRANSCRIPT,
        eyes_free_accessibility_mode="voice_only",
        allowed_actions=("accessibility_audit", "remediation_plan", "a2a:accessibility.execute", "a2a:audit.read"),
        max_spend="160",
        max_actions=8,
        acknowledged_at_s=1_760_000_000,
        valid_from_s=1_760_000_000,
        valid_until_s=1_760_003_600,
    )
    deliv_1 = {"skill_id": "accessibility_audit", "wcag_passed": len(dids) > 0, "aria_landmarks_verified": 12}

    # M01: Post-revocation Step 2 (`ts = 1760000080 > t_rev = 1760000075`) injected into recorded_steps
    st2_illegal = m4.append_verified_agent_action_step(
        passport,
        (st1,),
        tool_or_skill_id="remediation_plan",
        step_spend="20",
        timestamp_s=1_760_000_080,
        agent_seed32=seeds["hop1"],
        input_payload={"skill_id": "remediation_plan"},
        output_payload={"skill_id": "remediation_plan", "remediation_complete": len(dids) > 0},
        attribution_sources=[{"source_id": "wcag-2.2-spec", "uri": "https://www.w3.org/TR/WCAG22/"}],
    )
    m01 = _dies(
        lambda: adjudicate_mid_execution_revocation_and_ordering(
            passport=passport,
            escrow_contract=esc,
            revocation_notice=rev,
            recorded_steps=(st1, st2_illegal),
            attempted_post_revocation_step_ts=None,
            contested_pending_skill_id=None,
            contested_pending_timestamp_s=None,
            deliverables_by_skill_id={"accessibility_audit": deliv_1, "remediation_plan": {"skill_id": "remediation_plan", "remediation_complete": len(dids) > 0}},
            delegate_public_key32=pks["hop1"],
            arbiter_seed32=seeds["arbiter"],
            adjudicated_at_s=1_760_000_096,
        )
    )

    # M02: Tampered deliverable hash on pre-revocation Step 1 must not settle
    m02 = _dies(
        lambda: adjudicate_mid_execution_revocation_and_ordering(
            passport=passport,
            escrow_contract=esc,
            revocation_notice=rev,
            recorded_steps=(st1,),
            attempted_post_revocation_step_ts=1_760_000_080,
            contested_pending_skill_id="remediation_plan",
            contested_pending_timestamp_s=1_760_000_080,
            deliverables_by_skill_id={"accessibility_audit": {"skill_id": "accessibility_audit", "wcag_passed": len(dids) < 0}},
            delegate_public_key32=pks["hop1"],
            arbiter_seed32=seeds["arbiter"],
            adjudicated_at_s=1_760_000_096,
        )
    )

    # M03: Tampered escrow amount breaking dual-signature / rational conservation
    esc_bad = copy.deepcopy(esc)
    esc_bad["payload"]["escrow_amount"] = "160"
    m03 = _dies(
        lambda: adjudicate_mid_execution_revocation_and_ordering(
            passport=passport,
            escrow_contract=esc_bad,
            revocation_notice=rev,
            recorded_steps=(st1,),
            attempted_post_revocation_step_ts=1_760_000_080,
            contested_pending_skill_id="remediation_plan",
            contested_pending_timestamp_s=1_760_000_080,
            deliverables_by_skill_id={"accessibility_audit": deliv_1},
            delegate_public_key32=pks["hop1"],
            arbiter_seed32=seeds["arbiter"],
            adjudicated_at_s=1_760_000_096,
        )
    )

    # M04: Equal sequence numbers in causal witness (`step_seq == rev_seq`) rejected
    m04 = _dies(
        lambda: build_signed_causal_ordering_witness(
            witness_id="bad-tie-witness",
            task_id="aaif-ra-v1-case-1-5-3b.task",
            contested_skill_id="remediation_plan",
            tie_second_s=1_760_000_075,
            revocation_log_seq=500,
            step_commit_log_seq=500,
            step_merkle_hash_sha384=st1["step_hash"],
            witness_did=dids["tlog_witness"],
            witness_seed32=seeds["tlog_witness"],
            observed_at_s=1_760_000_100,
        )
    )

    # M05: Forged witness key attempting to release Case 3b HOLD
    m05 = _dies(
        lambda: resolve_ordering_hold_with_closure_evidence(
            reg_b,
            causal_witness=wit_rf,
            trusted_witness_public_key32=pks["provider"],
            committed_step_if_proven=None,
            deliverable_if_proven=None,
            passport=passport,
            prev_step_hash_before_contested=st1["step_hash"],
            expected_contested_index=1,
            delegate_public_key32=pks["hop1"],
            arbiter_public_key32=pks["arbiter"],
            arbiter_seed32=seeds["arbiter"],
            closure_auditor_did=dids["risk_owner"],
            closure_auditor_seed32=seeds["risk_owner"],
            closed_at_s=1_760_000_110,
        )
    )

    # M06: HORA-TAI Rule 4 violation — risk owner attempting retroactive bypass of technical HOLD without witness
    m06 = _dies(
        lambda: resolve_ordering_hold_with_closure_evidence(
            reg_b,
            causal_witness=wit_rf,
            trusted_witness_public_key32=pks["tlog_witness"],
            committed_step_if_proven=None,
            deliverable_if_proven=None,
            passport=passport,
            prev_step_hash_before_contested=st1["step_hash"],
            expected_contested_index=1,
            delegate_public_key32=pks["hop1"],
            arbiter_public_key32=pks["arbiter"],
            arbiter_seed32=seeds["arbiter"],
            closure_auditor_did=dids["risk_owner"],
            closure_auditor_seed32=seeds["risk_owner"],
            closed_at_s=1_760_000_110,
            attempt_retroactive_risk_override_without_witness=True,
        )
    )

    # M07: HORA-TAI organizational record claiming authority to alter technical pass/fail
    bad_org = build_hora_tai_organizational_record(ceremony_id="aaif-ra-v1-case-1-5-3b")
    bad_org["affects_technical_conformance_verdict"] = True
    m07 = _dies(
        lambda: adjudicate_mid_execution_revocation_and_ordering(
            passport=passport,
            escrow_contract=esc,
            revocation_notice=rev,
            recorded_steps=(st1,),
            attempted_post_revocation_step_ts=1_760_000_075,
            contested_pending_skill_id="remediation_plan",
            contested_pending_timestamp_s=1_760_000_075,
            deliverables_by_skill_id={"accessibility_audit": deliv_1},
            delegate_public_key32=pks["hop1"],
            arbiter_seed32=seeds["arbiter"],
            adjudicated_at_s=1_760_000_096,
            hora_tai_org_record=bad_org,
        )
    )

    # M08: Tampered HOLD technical payload rejected before closure resolution
    tampered_hold = copy.deepcopy(reg_b)
    tampered_hold["technical_record"]["payload"]["held_in_escrow_pending_ordering"] = "80"
    m08 = _dies(
        lambda: resolve_ordering_hold_with_closure_evidence(
            tampered_hold,
            causal_witness=wit_rf,
            trusted_witness_public_key32=pks["tlog_witness"],
            committed_step_if_proven=None,
            deliverable_if_proven=None,
            passport=passport,
            prev_step_hash_before_contested=st1["step_hash"],
            expected_contested_index=1,
            delegate_public_key32=pks["hop1"],
            arbiter_public_key32=pks["arbiter"],
            arbiter_seed32=seeds["arbiter"],
            closure_auditor_did=dids["risk_owner"],
            closure_auditor_seed32=seeds["risk_owner"],
            closed_at_s=1_760_000_110,
        )
    )

    kills = {
        "M01_post_revocation_step_fenced": m01,
        "M02_tampered_pre_revocation_deliverable": m02,
        "M03_tampered_escrow_conservation": m03,
        "M04_equal_causal_sequence_rejected": m04,
        "M05_forged_causal_witness_key": m05,
        "M06_hora_tai_retroactive_bypass_blocked": m06,
        "M07_org_record_conflation_blocked": m07,
        "M08_tampered_hold_envelope_rejected": m08,
    }
    killed_count = sum(1 for v in kills.values() if v)
    return {
        "protocol_id": MID_REVOCATION_VECTOR_PROTOCOL_ID,
        "all_passed": bool(base_ok and killed_count == 8),
        "mutants_killed": killed_count,
        "mutant_results": kills,
    }


if __name__ == "__main__":
    res = run_self_tests()
    if not res["all_passed"]:
        raise SystemExit(1)
    print(m1.canonicalize_jcs(res).decode("utf-8"))
