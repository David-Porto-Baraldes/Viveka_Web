# SPDX-FileCopyrightText: 2026 David Porto Baraldés (Homo Universalis / Viveka)
# SPDX-License-Identifier: Apache-2.0
"""M8 — Cathedral 8: End-to-End 8-Cathedral AAIF Accessible Delegation & Dispute Crown Integrator."""

from __future__ import annotations

import base64
import collections
from fractions import Fraction
import hashlib
import hmac
import json
import re
from typing import Any, Callable, Final, NoReturn
import unicodedata

import sys as _hu_sy; _hu_sy.path.append(__file__.rsplit("/", 1)[0] + "/../..")
from logic.human_delegation_passport import a2a_dispute_resolution_escrow_arbiter as m6
from logic.human_delegation_passport import a2a_skill_outcome_metering_receipt as m5
from logic.human_delegation_passport import jcs_p256_merkle_delegation_kernel as m1
from logic.human_delegation_passport import merkle_step_reasoning_blackbox_ledger as m4
from logic.human_delegation_passport import mycelium_accessibility_compliance_verifier as m7
from logic.human_delegation_passport import rfc8693_multihop_a2a_mcp_attenuator as m3
from logic.human_delegation_passport import voice_accessibility_human_passport_vc as m2

CROWN_DELEGATION_PROTOCOL_ID: Final[str] = "aaif.crown.delegation.v1"

__all__ = [
    "CROWN_DELEGATION_PROTOCOL_ID",
    "execute_end_to_end_accessible_delegated_ceremony",
    "run_self_tests",
]

_MAX_SAFE_INT: Final[int] = (1 << 53) - 1
_MAX_Q_BITS: Final[int] = 56
_MAX_JCS_BYTES: Final[int] = 262_144
_ID_RE: Final[re.Pattern[str]] = re.compile(r"\A[A-Za-z0-9._-]{1,128}\Z")
_HEX64_RE: Final[re.Pattern[str]] = re.compile(r"\A[0-9a-f]{64}\Z")
_HEX96_RE: Final[re.Pattern[str]] = re.compile(r"\A[0-9a-f]{96}\Z")
_ROLES: Final[tuple[str, ...]] = (
    "issuer",
    "human",
    "hop1",
    "hop2",
    "hop3",
    "provider",
    "arbiter",
    "auditor",
)
_PAYOUT_KEYS = ("provider_payout", "payout")
_REFUND_KEYS = ("consumer_refund", "refund")
_SETTLEMENT_SUBKEYS = ("payload", "settlement", "ruling")
_DEFAULT_TRANSCRIPT: Final[str] = (
    "I authorize assistive agent hop1 to execute accessibility_audit and remediation_plan "
    "within the exact spend ceiling, preserving my instant zero-penalty voice kill switch."
)
_DEFAULT_DISCLOSURE: Final[str] = (
    "AI Transparency & Accessibility Notice (EU AI Act Art. 50 & EAA): You are interacting "
    "with an automated assistive AI agent operating under a human-delegated W3C VC 2.0 voice "
    "passport with full eyes-free screen-reader readback and an instant voice kill switch."
)


def _stop(code: str) -> NoReturn:
    raise m1.CostZeroStopError(code)


def _chk_bool(val: Any, name: str) -> bool:
    if type(val) is not bool:
        _stop(f"invalid_bool:{name}")
    return val


def _chk_int(val: Any, name: str, lo: int = 0, hi: int = _MAX_SAFE_INT) -> int:
    if type(val) is not int or not (lo <= val <= hi):
        _stop(f"invalid_int:{name}")
    return val


def _norm_q(q: Any, name: str = "q") -> Fraction:
    if type(q) is not Fraction or type(q.numerator) is not int or type(q.denominator) is not int:
        _stop(f"non_exact_fraction:{name}")
    return Fraction(q.numerator, q.denominator)


def _chk_str(
    val: Any,
    name: str,
    min_len: int = 1,
    max_len: int = 2048,
    ascii_only: bool = False,
    id_only: bool = False,
) -> str:
    if type(val) is not str or not (min_len <= len(val) <= max_len):
        _stop(f"invalid_str:{name}")
    if min_len > 0 and not val.strip():
        _stop(f"blank_str:{name}")
    if unicodedata.normalize("NFC", val) != val:
        _stop(f"non_nfc_str:{name}")
    for ch in val:
        if unicodedata.category(ch) in ("Cc", "Cf", "Cs") or (ascii_only and ord(ch) > 0x7E):
            _stop(f"forbidden_char:{name}")
    if id_only and _ID_RE.match(val) is None:
        _stop(f"invalid_identifier:{name}")
    return val


def _parse_bounded_positive_q(val: Any, name: str) -> Fraction:
    if type(val) is str:
        _chk_str(val, name, 1, 64, True)
    elif type(val) is Fraction:
        val = _norm_q(val, name)
    elif type(val) is not int:
        _stop(f"invalid_rational_type:{name}")
    q = _norm_q(m1.parse_exact_rational(val), name)
    if q <= 0 or q.numerator.bit_length() > _MAX_Q_BITS or q.denominator.bit_length() > _MAX_Q_BITS:
        _stop(f"rational_out_of_bounds:{name}")
    return q


def _walk_dag(obj: Any) -> None:
    seen, active, done = 0, set(), set()
    stack: list[tuple[Any, int, bool]] = [(obj, 0, False)]
    while stack:
        node, depth, exiting = stack.pop()
        if exiting:
            active.discard(id(node))
            done.add(id(node))
            continue
        if depth > 16:
            _stop("dag_depth_exceeded")
        if node is None or type(node) is bool:
            continue
        if type(node) is int:
            if abs(node) > _MAX_SAFE_INT:
                _stop("dag_int_overflow")
        elif type(node) is Fraction:
            qn = _norm_q(node, "dag_q")
            if qn.numerator.bit_length() > 64 or qn.denominator.bit_length() > 64:
                _stop("dag_fraction_overflow")
        elif type(node) is str:
            _chk_str(node, "dag_str", 0, 8192)
        elif isinstance(node, (collections.abc.Mapping, list, tuple)):
            nid = id(node)
            if nid in active:
                _stop("dag_cycle_detected")
            if nid in done:
                continue
            seen += 1
            if seen > 256 or len(node) > 128:
                _stop("dag_container_budget_exceeded")
            active.add(nid)
            stack.append((node, depth, True))
            if isinstance(node, collections.abc.Mapping):
                for k, v in node.items():
                    _chk_str(k, "dag_key", 1, 256)
                    stack.append((v, depth + 1, False))
            else:
                for item in node:
                    stack.append((item, depth + 1, False))
        else:
            _stop("dag_unsupported_type")


def _derive_actors(
    raw_seed: bytes | str, ceremony_id: str
) -> tuple[bytes, dict[str, bytes], dict[str, str], dict[str, str]]:
    if type(raw_seed) is bytes and len(raw_seed) == 32:
        ms = raw_seed
    elif type(raw_seed) is str and _HEX64_RE.match(raw_seed) is not None:
        ms = bytes.fromhex(raw_seed)
    else:
        _stop("invalid_master_seed")
    if hmac.compare_digest(ms, b"\x00" * 32):
        _stop("zero_master_seed_forbidden")
    seeds, pks, dids = {}, {}, {}
    for role in _ROLES:
        sr = hmac.new(ms, f"m8-role-v1:{ceremony_id}:{role}".encode(), hashlib.sha384).digest()[:32]
        if hmac.compare_digest(sr, b"\x00" * 32):
            _stop("derived_zero_seed")
        seeds[role] = sr
        pks[role] = str(m1.sign_ed25519_jcs({"role_probe": role}, sr)["public_key"])
        dids[role] = f"did:aaif:{ceremony_id}:{role}"
    return ms, seeds, pks, dids


def _validate_rule14_salt(
    redact_pii: bool,
    pii_salt: bytes | None,
    master_seed32: bytes,
    role_seeds: collections.abc.Mapping[str, bytes],
) -> bytes | None:
    _chk_bool(redact_pii, "redact_pii")
    if not redact_pii:
        if pii_salt is not None:
            _stop("rule14_salt_unexpected_when_unredacted")
        return None
    if (
        type(pii_salt) is not bytes
        or not (16 <= len(pii_salt) <= 64)
        or hmac.compare_digest(pii_salt, b"\x00" * len(pii_salt))
    ):
        _stop("rule14_salt_invalid")
    salt_d = hashlib.sha384(pii_salt).digest()
    for cand in (master_seed32, *role_seeds.values()):
        if (len(pii_salt) == len(cand) and hmac.compare_digest(pii_salt, cand)) or hmac.compare_digest(
            salt_d, hashlib.sha384(cand).digest()
        ):
            _stop("rule14_salt_collides_with_seed")
    return pii_salt


def _redact_bridge_value(val: Any, redact_pii: bool, pii_salt: bytes | None) -> Any:
    if not redact_pii or pii_salt is None:
        return val
    return {
        "redacted_hmac_sha384": hmac.new(
            pii_salt, b"m8-redact-v1:" + m1.canonicalize_jcs(val), hashlib.sha384
        ).hexdigest()
    }


def _scan_leaks(payload: Any, forbidden_secrets: collections.abc.Sequence[bytes]) -> None:
    jcs_blob = m1.canonicalize_jcs(payload)
    if len(jcs_blob) > _MAX_JCS_BYTES:
        _stop("jcs_size_budget_exceeded")
    nfkc_blob = "".join(
        ch
        for ch in unicodedata.normalize("NFKC", jcs_blob.decode("utf-8"))
        if unicodedata.category(ch) not in ("Cc", "Cf", "Cs")
    ).encode("utf-8")
    blobs = (jcs_blob, jcs_blob.lower(), nfkc_blob, nfkc_blob.lower())
    for raw in forbidden_secrets:
        if len(raw) < 6:
            continue
        b32 = base64.b32encode(raw).rstrip(b"=")
        needles = [
            raw,
            raw.hex().encode("ascii"),
            base64.b64encode(raw).rstrip(b"="),
            base64.urlsafe_b64encode(raw).rstrip(b"="),
            b32,
        ]
        if all(32 <= b <= 126 for b in raw):
            needles.append("".join(f"\\u{b:04x}" for b in raw).encode("ascii"))
        for n in needles:
            if len(n) >= 6 and any(n in b or n.lower() in b for b in blobs):
                _stop("rule14_leak_detected")


def _jcs_sha384(obj: Any, *, redact_pii: bool = False, pii_salt: bytes | None = None) -> str:
    raw = m1.canonicalize_jcs(obj, redact_pii=redact_pii, pii_salt=pii_salt)
    if len(raw) > _MAX_JCS_BYTES:
        _stop("jcs_size_budget_exceeded")
    return hashlib.sha384(raw).hexdigest()


def _manual_rfc6962_sha384_root(leaves: collections.abc.Sequence[bytes]) -> str:
    if not (1 <= len(leaves) <= 65_536):
        _stop("invalid_merkle_leaf_count")
    lvl = [hashlib.sha384(b"\x00" + lb).digest() for lb in leaves]
    while len(lvl) > 1:
        nxt = [
            hashlib.sha384(b"\x01" + lvl[i] + lvl[i + 1]).digest()
            for i in range(0, len(lvl) - 1, 2)
        ]
        if len(lvl) & 1:
            nxt.append(lvl[-1])
        lvl = nxt
    return lvl[0].hex()


def _extract_verdict_bool(res: Any) -> bool:
    if not isinstance(res, collections.abc.Mapping) or res.get("revoked") is True:
        return False
    if any(bool(res.get(ek)) for ek in ("error", "errors", "violations")):
        return False
    st = res.get("status")
    if type(st) is str and st.lower() in (
        "invalid",
        "rejected",
        "failed",
        "non_conformant",
        "revoked",
        "error",
    ):
        return False
    checks = []
    for k in ("valid", "verified", "conformant", "compliant", "ok", "passed", "ceremony_valid"):
        if k in res:
            if type(res[k]) is not bool:
                return False
            checks.append(res[k])
    if not checks and isinstance(res.get("payload"), collections.abc.Mapping) and res["payload"].get("verdict") in ("RELEASE", "SPLIT", "REFUND"):
        return True
    return bool(checks) and all(checks)


def _extract_q_from_mapping(
    mapping: collections.abc.Mapping[str, Any], candidate_keys: collections.abc.Sequence[str]
) -> Fraction | None:
    targets = [mapping] + [
        mapping[sk]
        for sk in _SETTLEMENT_SUBKEYS
        if isinstance(mapping.get(sk), collections.abc.Mapping)
    ]
    for src in targets:
        for k in candidate_keys:
            val = src.get(k)
            if type(val) in (int, str, Fraction):
                q = _norm_q(
                    m1.parse_exact_rational(_norm_q(val, k) if type(val) is Fraction else val), k
                )
                if q < 0 or q.numerator.bit_length() > _MAX_Q_BITS or q.denominator.bit_length() > _MAX_Q_BITS:
                    _stop(f"settlement_q_bounds:{k}")
                return q
    return None


def _verify_escrow_settlement(
    ruling_m6: collections.abc.Mapping[str, Any],
    *,
    q_escrow: Fraction,
    q_skill2_share: Fraction,
    simulate_sla_breach: bool,
) -> tuple[bool, bool, Fraction, Fraction]:
    payout_q = _extract_q_from_mapping(ruling_m6, _PAYOUT_KEYS)
    refund_q = _extract_q_from_mapping(ruling_m6, _REFUND_KEYS)
    if payout_q is None or refund_q is None:
        _stop("m6_ruling_missing_exact_settlement_amounts")
    exp_refund = q_skill2_share if simulate_sla_breach else Fraction(0)
    exp_payout = q_escrow - exp_refund
    fmt = m1.format_rational
    conservation_ok = (payout_q + refund_q == q_escrow) and hmac.compare_digest(
        fmt(payout_q + refund_q), fmt(q_escrow)
    )
    mode_ok = (
        refund_q == exp_refund
        and payout_q == exp_payout
        and hmac.compare_digest(fmt(refund_q), fmt(exp_refund))
        and hmac.compare_digest(fmt(payout_q), fmt(exp_payout))
    )
    return bool(_extract_verdict_bool(ruling_m6) and conservation_ok and mode_ok), conservation_ok, payout_q, refund_q


def _extract_step_proofs(sth_bundle: Any, count: int) -> list[list[dict[str, str]]] | None:
    raw = sth_bundle.get("inclusion_proofs", sth_bundle.get("proofs"))
    if isinstance(raw, (list, tuple)) and len(raw) == count:
        return [[{str(ek): str(ev) for ek, ev in entry.items()} for entry in p_seq] for p_seq in raw]
    return None


def execute_end_to_end_accessible_delegated_ceremony(
    *,
    ceremony_id: str = "aaif-crown-ceremony-v1",
    master_seed32: bytes | str = "5a" * 32,
    now_s: int = 1_760_000_100,
    valid_from_s: int = 1_760_000_000,
    valid_until_s: int = 1_760_003_600,
    max_spend: int | Fraction | str = "160",
    max_actions: int = 8,
    voice_readback_transcript: str = _DEFAULT_TRANSCRIPT,
    eyes_free_accessibility_mode: str = "voice_only",
    ai_disclosure_text: str = _DEFAULT_DISCLOSURE,
    simulate_sla_breach: bool = False,
    redact_pii: bool = False,
    pii_salt: bytes | None = None,
    claimed_offset_s: int = -8,
    adjudicated_offset_s: int = -4,
    kill_switch_offset_s: int = 60,
    revocations: collections.abc.Sequence[dict[str, Any]] = (),
    actor_revocations: collections.abc.Sequence[dict[str, Any]] = (),
    extra_pii_canaries: collections.abc.Sequence[str] = (),
) -> dict[str, Any]:
    """Execute the full 8-Cathedral AAIF accessible delegation, metering, dispute & conformity ceremony."""
    _chk_str(ceremony_id, "ceremony_id", 3, 96, True, True)
    _chk_int(now_s, "now_s", 40)
    _chk_int(valid_from_s, "valid_from_s", 1)
    _chk_int(valid_until_s, "valid_until_s", 1)
    _chk_int(max_actions, "max_actions", 6, 1_000_000)
    _chk_int(claimed_offset_s, "claimed_offset_s", -10, 0)
    _chk_int(adjudicated_offset_s, "adjudicated_offset_s", -10, 0)
    _chk_int(kill_switch_offset_s, "kill_switch_offset_s", 1, 86_400)
    _chk_bool(simulate_sla_breach, "simulate_sla_breach")
    _chk_bool(redact_pii, "redact_pii")
    _chk_str(voice_readback_transcript, "voice_readback_transcript", 16, 2048, True)
    _chk_str(eyes_free_accessibility_mode, "eyes_free_accessibility_mode", 3, 96, True, True)
    _chk_str(ai_disclosure_text, "ai_disclosure_text", 24, 2048, True)

    for seq_val, label in ((revocations, "revocations"), (actor_revocations, "actor_revocations")):
        if isinstance(seq_val, (str, bytes)) or not isinstance(seq_val, collections.abc.Sequence) or len(seq_val) > 8:
            _stop(f"invalid_seq:{label}")
        _walk_dag(list(seq_val))

    if isinstance(extra_pii_canaries, (str, bytes)) or not isinstance(extra_pii_canaries, collections.abc.Sequence) or len(extra_pii_canaries) > 8:
        _stop("invalid_extra_pii_canaries")
    canary_bytes = [_chk_str(c, f"canary_{i}", 6, 128, True).encode("utf-8") for i, c in enumerate(extra_pii_canaries)]

    step1_s, step2_s, sth_s, receipt_s = now_s - 30, now_s - 20, now_s - 15, now_s - 10
    claimed_s, adjudicated_s, kill_switch_s = now_s + claimed_offset_s, now_s + adjudicated_offset_s, now_s + kill_switch_offset_s
    if not (
        0 < valid_from_s <= now_s - 36 < step1_s < step2_s < sth_s <= receipt_s <= claimed_s < adjudicated_s <= now_s < kill_switch_s < kill_switch_s + 1 < valid_until_s - 3
    ):
        _stop("causal_clock_violation")

    q1 = _parse_bounded_positive_q(max_spend, "max_spend")
    q_hop2, q_hop3, q_step = q1 * Fraction(3, 4), q1 * Fraction(1, 2), q1 * Fraction(1, 8)
    q_escrow, q_cum = q_hop3, q_step * 2
    q_skill2_share = q_escrow * Fraction(1, 2)
    if any(q.numerator.bit_length() > 60 or q.denominator.bit_length() > 60 for q in (q_hop2, q_hop3, q_step, q_cum, q_skill2_share)):
        _stop("derived_rational_bit_overflow")

    ms_bytes, seeds, pks, dids = _derive_actors(master_seed32, ceremony_id)
    eff_salt = _validate_rule14_salt(redact_pii, pii_salt, ms_bytes, seeds)
    hop_salt = hashlib.sha256(b"hdp.m8.hop_salt|" + eff_salt).digest() if eff_salt is not None else None
    card_salt = hashlib.sha256(b"hdp.m8.card_salt|" + eff_salt).digest() if eff_salt is not None else None
    fmt = m1.format_rational
    q1_s, q_esc_s, q_step_s, q_cum_s = fmt(q1), fmt(q_escrow), fmt(q_step), fmt(q_cum)

    skill_1, skill_2 = "accessibility_audit", "remediation_plan"
    mcp_tool, scope_1 = "wcag_dom_inspector", "a2a:accessibility.execute"
    res_hop2 = f"https://mcp.aaif.example/{ceremony_id}"
    res_hop3 = f"{res_hop2}/hop3"
    target_resource = f"{res_hop3}/accessibility"

    # M1: Kernel cryptographic & JCS UTF-16BE self-probe
    m1_utf16_ok = hmac.compare_digest(
        m1.canonicalize_jcs({"\uE000": 1, "\U00010000": 2}),
        b'{"\xf0\x90\x80\x80":2,"\xee\x80\x80":1}',
    )
    m1_probe = {"ceremony_id": ceremony_id, "kernel_protocol_id": m1.DELEGATION_KERNEL_PROTOCOL_ID, "q1_canonical": q1_s}
    m1_sig = m1.sign_ed25519_jcs(m1_probe, seeds["auditor"], redact_pii=redact_pii, pii_salt=eff_salt)
    verdict_m1 = bool(
        m1_utf16_ok
        and m1.verify_ed25519_jcs(m1_probe, pks["auditor"], m1_sig["signature"], redact_pii=redact_pii, pii_salt=eff_salt)
    )

    # M2: W3C VC 2.0 Voice-Readback Accessible Delegation Passport
    passport = m2.issue_voice_accessible_delegation_passport(
        passport_id=f"{ceremony_id}.passport",
        issuer_did=dids["issuer"],
        human_principal_did=dids["human"],
        certified_assistive_agent_did=dids["hop1"],
        issuer_seed32=seeds["issuer"],
        human_seed32=seeds["human"],
        agent_public_key32=pks["hop1"],
        voice_readback_transcript=voice_readback_transcript,
        eyes_free_accessibility_mode=eyes_free_accessibility_mode,
        allowed_actions=(skill_1, skill_2, scope_1, "a2a:audit.read"),
        max_spend=q1_s,
        max_actions=max_actions,
        acknowledged_at_s=valid_from_s,
        valid_from_s=valid_from_s,
        valid_until_s=valid_until_s,
        redact_pii=redact_pii,
        pii_salt=eff_salt,
    )
    v_m2_active = m2.verify_voice_accessible_delegation_passport(
        passport,
        now_s=now_s,
        requested_action=skill_1,
        cumulative_spend=q_cum_s,
        actions_used=2,
        revocations=revocations,
        agent_public_key32=pks["hop1"],
        voice_readback_transcript=voice_readback_transcript,
        pii_salt=eff_salt,
    )
    kill_switch_revocation = m2.revoke_delegation_passport_instant(
        passport,
        human_seed32=seeds["human"],
        revoked_at_s=kill_switch_s,
        voice_command_transcript="Stop delegation immediately; revoke assistive passport now.",
        pii_salt=eff_salt,
    )
    try:
        v_m2_post = m2.verify_voice_accessible_delegation_passport(
            passport,
            now_s=kill_switch_s + 1,
            requested_action=skill_1,
            cumulative_spend=q_cum_s,
            actions_used=2,
            revocations=(*revocations, kill_switch_revocation),
            agent_public_key32=pks["hop1"],
            voice_readback_transcript=voice_readback_transcript,
            pii_salt=eff_salt,
        )
        kill_switch_enforced = not _extract_verdict_bool(v_m2_post)
    except (m1.CostZeroStopError, ValueError):
        kill_switch_enforced = True
    verdict_m2 = bool(_extract_verdict_bool(v_m2_active) and kill_switch_enforced)

    # M3: 3-Hop RFC 8693 Attenuated A2A+MCP Chain & RFC 9728 Cards
    auth_servers = (f"https://auth.aaif.example/{ceremony_id}",)
    resource_cards = tuple(
        m3.bind_oauth_protected_resource_card(
            card_id=f"{ceremony_id}.rc.{role}",
            agent_id=dids[role],
            agent_seed32=seeds[role],
            resource=res_uri,
            authorization_servers=auth_servers,
            scopes_supported=sc_sup,
            mcp_tool_names=(mcp_tool,),
            issued_at_s=valid_from_s,
            expires_at_s=valid_until_s,
            redact_pii=redact_pii,
            pii_salt=card_salt,
        )
        for role, res_uri, sc_sup in (
            ("hop2", res_hop2, (scope_1, "a2a:audit.read")),
            ("hop3", res_hop3, (scope_1, "a2a:audit.read")),
            ("provider", target_resource, (scope_1,)),
        )
    )
    hop_list, parent_tok = [], None
    for off, iss_r, sub_r, r_card, t_res, al_res, h_scopes, h_q, h_acts, m_hops in (
        (1, "hop1", "hop2", resource_cards[0], res_hop2, (res_hop2, res_hop3, target_resource), (scope_1, "a2a:audit.read"), q1, max_actions, 3),
        (2, "hop2", "hop3", resource_cards[1], res_hop3, (res_hop3, target_resource), (scope_1,), q_hop2, max_actions - 1, 3),
        (3, "hop3", "provider", resource_cards[2], target_resource, (target_resource,), (scope_1,), q_hop3, max_actions - 2, 3),
    ):
        parent_tok = m3.mint_attenuated_hop_delegation_token(
            token_id=f"{ceremony_id}.hop{off}",
            issuer_did=dids[iss_r],
            issuer_seed32=seeds[iss_r],
            subject_did=dids[sub_r],
            subject_public_key32=pks[sub_r],
            resource_card=r_card,
            target_resource=t_res,
            allowed_resources=al_res,
            mcp_tool_name=mcp_tool,
            scopes=h_scopes,
            max_spend=fmt(h_q),
            max_actions=h_acts,
            issued_at_s=valid_from_s + off,
            expires_at_s=valid_until_s - off,
            max_hops=m_hops,
            root_passport=passport if parent_tok is None else None,
            parent_token=parent_tok,
            pii_salt=hop_salt,
            redact_pii=redact_pii,
            root_pii_salt=eff_salt,
            card_pii_salt=card_salt,
            now_s=now_s,
            revocations=revocations,
            voice_readback_transcript=voice_readback_transcript,
        )
        hop_list.append(parent_tok)
    hop_tokens = tuple(hop_list)
    trusted_card_issuers = {dids[r]: pks[r] for r in ("hop2", "hop3", "provider")}
    verdict_m3 = _extract_verdict_bool(
        m3.verify_multihop_delegation_chain(
            root_passport=passport,
            hop_tokens=hop_tokens,
            resource_cards=resource_cards,
            expected_resource=target_resource,
            expected_mcp_tool=mcp_tool,
            requested_scope=scope_1,
            cumulative_spend=q_cum_s,
            actions_used=2,
            now_s=now_s,
            presenter_public_key32=pks["provider"],
            trusted_card_issuers=trusted_card_issuers,
            revocations=revocations,
            voice_readback_transcript=voice_readback_transcript,
            pii_salt=hop_salt,
            root_pii_salt=eff_salt,
            card_pii_salt=card_salt,
        )
    )

    # Base AgentCard + M6 Dispute Extension
    wcag_audit_passed = bool(verdict_m1 and verdict_m2 and verdict_m3)
    remediation_ok = not simulate_sla_breach
    in_1 = _redact_bridge_value(
        {"skill_id": skill_1, "wcag_level": "AAA", "canary_refs": list(extra_pii_canaries) if extra_pii_canaries else ["doc-public-1"]},
        redact_pii,
        eff_salt,
    )
    out_1 = _redact_bridge_value({"skill_id": skill_1, "wcag_passed": wcag_audit_passed, "aria_landmarks_verified": 12}, redact_pii, eff_salt)
    in_2 = _redact_bridge_value({"skill_id": skill_2, "target_landmarks": 12}, redact_pii, eff_salt)
    out_2 = _redact_bridge_value(
        {"skill_id": skill_2, "remediation_complete": remediation_ok, "patches_applied": 4 if remediation_ok else 0},
        redact_pii,
        eff_salt,
    )

    base_agent_card = {
        "card_id": f"{ceremony_id}.agent_card",
        "agent_id": dids["provider"],
        "agent_did": dids["provider"],
        "provider_did": dids["provider"],
        "issuer_did": dids["provider"],
        "name": "AAIF Accessible Remediation Provider",
        "public_key": pks["provider"],
        "issued_at_s": valid_from_s,
        "expires_at_s": valid_until_s,
        "skills": [
            {
                "id": sk_id,
                "skill_id": sk_id,
                "name": sk_name,
                "max_cost": q_cum_s,
                "max_spend": q_cum_s,
                "price": q_step_s,
                "unit_cost": q_step_s,
                "output_schema_sha384": _jcs_sha384({"skill": sk_id, "version": "1"}),
            }
            for sk_id, sk_name in ((skill_1, "WCAG Accessibility Audit"), (skill_2, "Accessible Remediation Plan"))
        ],
    }
    arbiter_provider_id = f"{ceremony_id}.arbiter.v1"
    agent_card, dispute_ext = m6.build_agent_card_dispute_extension(
        base_agent_card,
        provider_did=dids["provider"],
        providers=(
            {
                "id": arbiter_provider_id,
                "provider_id": arbiter_provider_id,
                "arbiter_did": dids["arbiter"],
                "did": dids["arbiter"],
                "public_key": pks["arbiter"],
                "modes": ["deterministic_merkle_escrow"],
                "accepts": ["deterministic_merkle_escrow"],
                "fee_bps": 0,
            },
        ),
        accepts=("deterministic_merkle_escrow",),
        outcome_route={
            "type": "escrow_smart_settlement",
            "route_id": f"{ceremony_id}.route",
            "currency": "USD",
            "settlement_mode": "exact_rational_escrow",
        },
        attestations=("rfc6962_sth", "a2a_2670_skill_outcome_receipt"),
        issued_at_s=valid_from_s + 4,
        provider_seed32=seeds["provider"],
        redact_pii=redact_pii,
        voice_readback_transcript=voice_readback_transcript,
        pii_salt=eff_salt,
    )

    # M4: Merkle Step-by-Step Reasoning Blackbox Ledger
    step_defs = (
        (skill_1, step1_s, in_1, out_1, "wcag-2.2-aaa-1", "wcag:2.2:1.1.1", "spec-1"),
        (skill_2, step2_s, in_2, out_2, "wcag-2.2-aaa-2", "wcag:2.2:2.4.7", "spec-2"),
    )
    step_list: list[dict[str, Any]] = []
    for sk_id, ts_s, inp, outp, src_id, loc, sp_sfx in step_defs:
        uri_ref = _redact_bridge_value(f"https://wcag.aaif.example/{ceremony_id}/{sp_sfx}", redact_pii, eff_salt)
        step_list.append(
            m4.append_verified_agent_action_step(
                passport,
                tuple(step_list),
                tool_or_skill_id=sk_id,
                step_spend=q_step_s,
                timestamp_s=ts_s,
                agent_seed32=seeds["hop1"],
                input_payload=inp,
                output_payload=outp,
                attribution_sources=({"source_id": src_id, "digest_sha384": _jcs_sha384({"ref": uri_ref}), "locator": loc},),
                revocations=revocations,
                voice_readback_transcript=voice_readback_transcript,
                pii_salt=eff_salt,
            )
        )
    steps = tuple(step_list)
    sth_bundle = m4.seal_step_provenance_sth(
        passport,
        steps,
        sealed_at_s=sth_s,
        sealer_did=dids["hop1"],
        sealer_seed32=seeds["hop1"],
        revocations=revocations,
        voice_readback_transcript=voice_readback_transcript,
        pii_salt=eff_salt,
    )
    step_proofs = _extract_step_proofs(sth_bundle, 2)
    step_oks = [
        _extract_verdict_bool(
            m4.verify_step_inclusion_and_attribution(
                passport,
                steps[idx],
                sth_bundle,
                inclusion_proof=step_proofs[idx] if step_proofs is not None else None,
                now_s=now_s,
                expected_input_payload=step_defs[idx][2],
                expected_output_payload=step_defs[idx][3],
                required_source_ids=(step_defs[idx][4],),
                revocations=revocations,
                voice_readback_transcript=voice_readback_transcript,
                pii_salt=eff_salt,
            )
        )
        for idx in (0, 1)
    ]
    verdict_m4 = all(step_oks)

    # M5: A2A #2670 Signed SkillOutcomeReceipt
    task_id = f"{ceremony_id}.task"
    deliverables_by_skill_id = {skill_1: out_1, skill_2: out_2}
    outcomes = tuple(
        {
            "skill_id": sk_id,
            "step_index": idx,
            "step_indices": [idx],
            "status": "succeeded" if ok_flag else "failed",
            "succeeded": ok_flag,
            "verified": ok_flag,
            "sla_met": ok_flag,
            "spend": q_step_s,
            "cost": q_step_s,
            "deliverable_jcs_sha384": out_sha,
            "output_jcs_sha384": out_sha,
        }
        for idx, sk_id, ok_flag, out_sha in (
            (0, skill_1, bool(step_oks[0] and wcag_audit_passed), _jcs_sha384(out_1)),
            (1, skill_2, bool(step_oks[1] and remediation_ok), _jcs_sha384(out_2)),
        )
    )
    ts_state = "partially_completed" if simulate_sla_breach else "completed"
    task_status = {
        "task_id": task_id,
        "state": ts_state,
        "status": ts_state,
        "completed_at_s": receipt_s,
        "timestamp_s": receipt_s,
        "skill_ids": [skill_1, skill_2],
        "total_spend": q_cum_s,
        "cumulative_spend": q_cum_s,
    }
    receipt = m5.issue_signed_skill_outcome_receipt(
        passport,
        agent_card,
        task_status,
        steps,
        sth_bundle,
        outcomes,
        receipt_id=f"{ceremony_id}.receipt",
        issued_at_s=receipt_s,
        issuer_did=dids["provider"],
        issuer_seed32=seeds["provider"],
        deliverables_by_skill_id=deliverables_by_skill_id,
        step_inclusion_proofs=step_proofs,
        revocations=revocations,
        voice_readback_transcript=voice_readback_transcript,
        pii_salt=eff_salt,
    )
    verdict_m5 = _extract_verdict_bool(
        m5.verify_skill_outcome_against_advertised_card(
            passport,
            agent_card,
            task_status,
            steps,
            sth_bundle,
            receipt,
            now_s=now_s,
            deliverables_by_skill_id=deliverables_by_skill_id,
            step_inclusion_proofs=step_proofs,
            revocations=revocations,
            voice_readback_transcript=voice_readback_transcript,
            pii_salt=eff_salt,
        )
    )

    # M6: A2A #2530 Consumer Acceptance, Dual Escrow & Adjudication
    acceptance = m6.build_consumer_dispute_acceptance(
        agent_card,
        consumer_did=dids["human"],
        selected_provider_id=arbiter_provider_id,
        selected_mode="deterministic_merkle_escrow",
        accepted_at_s=valid_from_s + 5,
        consumer_seed32=seeds["human"],
        redact_pii=redact_pii,
        voice_readback_transcript=voice_readback_transcript,
        pii_salt=eff_salt,
    )
    escrow_contract = m6.build_dual_signed_escrow_contract(
        passport,
        agent_card,
        acceptance,
        escrow_id=f"{ceremony_id}.escrow",
        task_id=task_id,
        escrow_amount=q_esc_s,
        currency="USD",
        sla_max_spend=q_esc_s,
        skill_weights={skill_1: "1/2", skill_2: "1/2"},
        funded_at_s=valid_from_s + 6,
        delivery_deadline_s=now_s,
        dispute_window_s=valid_until_s - now_s,
        consumer_seed32=seeds["human"],
        provider_seed32=seeds["provider"],
        redact_pii=redact_pii,
        voice_readback_transcript=voice_readback_transcript,
        pii_salt=eff_salt,
    )
    dispute_claim = m6.build_signed_dispute_claim(
        escrow_contract,
        claim_id=f"{ceremony_id}.claim",
        claimant_did=dids["human"],
        reason_code="sla_partial_breach_audit" if simulate_sla_breach else "routine_settlement_verification",
        claimed_at_s=claimed_s,
        claimant_seed32=seeds["human"],
        redact_pii=redact_pii,
        voice_readback_transcript=voice_readback_transcript,
        pii_salt=eff_salt,
    )
    ruling_m6 = m6.adjudicate_a2a_task_dispute(
        passport,
        agent_card,
        acceptance,
        escrow_contract,
        dispute_claim,
        task_status,
        steps,
        sth_bundle,
        receipt,
        adjudicated_at_s=adjudicated_s,
        arbiter_seed32=seeds["arbiter"],
        deliverables_by_skill_id=deliverables_by_skill_id,
        step_inclusion_proofs=step_proofs,
        revocations=revocations,
        actor_revocations=actor_revocations,
        voice_readback_transcript=voice_readback_transcript,
        pii_salt=eff_salt,
    )
    verdict_m6, conservation_ok, payout_q, refund_q = _verify_escrow_settlement(
        ruling_m6, q_escrow=q_escrow, q_skill2_share=q_skill2_share, simulate_sla_breach=simulate_sla_breach
    )

    # M7: EU AI Act & Accessibility Regulatory Conformity Verifier
    cert_m7 = m7.audit_accessible_agentic_workflow_conformity(
        passport=passport,
        agent_card=agent_card,
        task_status=task_status,
        steps=steps,
        sth_bundle=sth_bundle,
        receipt=receipt,
        acceptance=acceptance,
        escrow_contract=escrow_contract,
        kill_switch_revocation=kill_switch_revocation,
        now_s=now_s,
        auditor_did=dids["auditor"],
        auditor_seed32=seeds["auditor"],
        ai_disclosure_text=ai_disclosure_text,
        voice_readback_transcript=voice_readback_transcript,
        requested_action=skill_1,
        cumulative_spend=q_cum_s,
        actions_used=2,
        hop_tokens=hop_tokens,
        resource_cards=resource_cards,
        expected_resource=target_resource,
        expected_mcp_tool=mcp_tool,
        requested_scope=scope_1,
        presenter_public_key32=pks["provider"],
        trusted_card_issuers=trusted_card_issuers,
        deliverables_by_skill_id=deliverables_by_skill_id,
        step_inclusion_proofs=step_proofs,
        dispute_claim=dispute_claim,
        arbiter_seed32=seeds["arbiter"],
        revocations=revocations,
        actor_revocations=actor_revocations,
        redact_pii=redact_pii,
        pii_salt=hop_salt,
        root_pii_salt=eff_salt,
        card_pii_salt=card_salt,
    )
    verdict_m7 = _extract_verdict_bool(cert_m7)

    # M8: 8-Leaf RFC 6962 SHA-384 Constellation Merkle Root & Crown Seal
    upstream_all_ok = all((verdict_m1, verdict_m2, verdict_m3, verdict_m4, verdict_m5, verdict_m6, verdict_m7))
    payout_s, refund_s = fmt(payout_q), fmt(refund_q)
    m8_header = {
        "ceremony_id": ceremony_id,
        "protocol_id": CROWN_DELEGATION_PROTOCOL_ID,
        "now_s": now_s,
        "valid_from_s": valid_from_s,
        "valid_until_s": valid_until_s,
        "simulate_sla_breach": simulate_sla_breach,
        "redact_pii": redact_pii,
        "upstream_verdicts_all_ok": upstream_all_ok,
        "escrow_amount": q_esc_s,
        "provider_payout": payout_s,
        "consumer_refund": refund_s,
    }
    cathedral_bundles = (
        (1, m1.DELEGATION_KERNEL_PROTOCOL_ID, {"probe": m1_probe, "sig": m1_sig}),
        (2, m2.VOICE_PASSPORT_PROTOCOL_ID, {"passport": passport, "kill_switch": kill_switch_revocation}),
        (3, m3.MULTIHOP_ATTENUATOR_PROTOCOL_ID, {"cards": list(resource_cards), "hops": list(hop_tokens)}),
        (4, m4.STEP_LEDGER_PROTOCOL_ID, {"steps": list(steps), "sth": sth_bundle}),
        (5, m5.SKILL_OUTCOME_PROTOCOL_ID, {"task_status": task_status, "receipt": receipt}),
        (
            6,
            m6.DISPUTE_RESOLUTION_PROTOCOL_ID,
            {
                "dispute_extension": dispute_ext,
                "acceptance": acceptance,
                "escrow_contract": escrow_contract,
                "dispute_claim": dispute_claim,
                "ruling": ruling_m6,
            },
        ),
        (7, m7.COMPLIANCE_VERIFIER_PROTOCOL_ID, {"conformity_certificate": cert_m7}),
        (8, CROWN_DELEGATION_PROTOCOL_ID, m8_header),
    )

    leaf_descriptors = [
        {
            "cathedral_index": c_idx,
            "protocol_id": proto_id,
            "artifact_jcs_sha384": _jcs_sha384(b_obj, redact_pii=redact_pii, pii_salt=eff_salt),
        }
        for c_idx, proto_id, b_obj in cathedral_bundles
    ]
    leaf_bytes = [m1.canonicalize_jcs(desc) for desc in leaf_descriptors]

    tree_m8 = m1.build_rfc6962_sha384_tree(leaf_bytes)
    raw_root = tree_m8.get("root", tree_m8.get("merkle_root", ""))
    const_root = raw_root.hex() if type(raw_root) is bytes else raw_root
    if type(const_root) is not str or _HEX96_RE.match(const_root) is None:
        _stop("invalid_constellation_root")

    roots_match = hmac.compare_digest(const_root, _manual_rfc6962_sha384_root(leaf_bytes))
    raw_proofs = tree_m8.get("inclusion_proofs", tree_m8.get("proofs"))
    proofs_ok = isinstance(raw_proofs, collections.abc.Sequence) and not isinstance(raw_proofs, (str, bytes)) and len(raw_proofs) == 8
    const_proofs = []
    if proofs_ok:
        for idx, lb in enumerate(leaf_bytes):
            p_i = list(raw_proofs[idx])
            if len(p_i) != 3 or not m1.verify_rfc6962_sha384_inclusion(lb, idx, 8, p_i, const_root):
                proofs_ok = False
                break
            const_proofs.append(p_i)

    crown_seal = {
        "protocol_id": CROWN_DELEGATION_PROTOCOL_ID,
        "ceremony_id": ceremony_id,
        "constellation_merkle_root": const_root,
        "leaf_count": len(leaf_bytes),
        "ceremony_valid": bool(upstream_all_ok and roots_match and proofs_ok),
        "sealed_at_s": now_s,
        "auditor_did": dids["auditor"],
    }
    crown_sig = m1.sign_ed25519_jcs(crown_seal, seeds["auditor"], redact_pii=redact_pii, pii_salt=eff_salt)
    verdict_m8 = bool(
        roots_match
        and proofs_ok
        and m1.verify_ed25519_jcs(crown_seal, pks["auditor"], crown_sig["signature"], redact_pii=redact_pii, pii_salt=eff_salt)
    )

    cathedral_verdicts = {
        "M1_kernel": verdict_m1,
        "M2_voice_passport": verdict_m2,
        "M3_multihop_attenuator": verdict_m3,
        "M4_merkle_step_ledger": verdict_m4,
        "M5_skill_outcome_receipt": verdict_m5,
        "M6_dispute_escrow_arbiter": verdict_m6,
        "M7_accessibility_conformity": verdict_m7,
        "M8_constellation_crown": verdict_m8,
    }
    artifacts_out: dict[str, Any] = {
        "dids": dids,
        "public_keys": pks,
        "passport": passport,
        "kill_switch_revocation": kill_switch_revocation,
        "resource_cards": list(resource_cards),
        "hop_tokens": list(hop_tokens),
        "agent_card": agent_card,
        "dispute_extension": dispute_ext,
        "steps": list(steps),
        "sth_bundle": sth_bundle,
        "task_status": task_status,
        "deliverables_by_skill_id": deliverables_by_skill_id,
        "receipt": receipt,
        "acceptance": acceptance,
        "escrow_contract": escrow_contract,
        "dispute_claim": dispute_claim,
        "dispute_ruling": ruling_m6,
        "conformity_certificate": cert_m7,
    }
    if not redact_pii:
        artifacts_out["voice_readback_transcript"] = voice_readback_transcript
        artifacts_out["ai_disclosure_text"] = ai_disclosure_text

    result = {
        "protocol_id": CROWN_DELEGATION_PROTOCOL_ID,
        "ceremony_id": ceremony_id,
        "ceremony_valid": all(cathedral_verdicts.values()),
        "cathedral_verdicts": cathedral_verdicts,
        "settlement": {
            "escrow_amount": q_esc_s,
            "provider_payout": payout_s,
            "consumer_refund": refund_s,
            "conservation_verified": conservation_ok,
            "simulate_sla_breach": simulate_sla_breach,
        },
        "constellation": {
            "merkle_root": const_root,
            "leaf_count": len(leaf_bytes),
            "leaves": leaf_descriptors,
            "inclusion_proofs": const_proofs,
            "crown_seal": crown_seal,
            "crown_signature": crown_sig,
        },
        "artifacts": artifacts_out,
    }

    forbidden = [ms_bytes, *seeds.values()]
    if eff_salt is not None:
        forbidden.append(eff_salt)
    if redact_pii:
        forbidden.extend(canary_bytes)
    _scan_leaks(result, forbidden)
    return result


def _expect_failure(fn: Callable[[], Any]) -> bool:
    try:
        res = fn()
    except (m1.CostZeroStopError, ValueError):
        return True
    if isinstance(res, collections.abc.Mapping):
        return not res["ceremony_valid"] if type(res.get("ceremony_valid")) is bool else not _extract_verdict_bool(res)
    return not res if type(res) is bool else False


def _skew_ruling_payout(ruling: collections.abc.Mapping[str, Any], delta: Fraction) -> dict[str, Any]:
    def _bump(d: collections.abc.Mapping[str, Any]) -> dict[str, Any]:
        c = dict(d)
        for k in _PAYOUT_KEYS:
            if type(c.get(k)) in (int, str, Fraction):
                c[k] = m1.format_rational(m1.parse_exact_rational(c[k]) + delta)
        return c

    out = _bump(ruling)
    for sk in _SETTLEMENT_SUBKEYS:
        if isinstance(out.get(sk), collections.abc.Mapping):
            out[sk] = _bump(out[sk])
    return out


def run_self_tests() -> dict[str, Any]:
    """Execute 8/8 cross-cathedral adversarial mutant kills (M01..M08) & clean/breach/Rule-14 baselines."""
    canary_tok = "sk_m8_9xK4mQ_pii"
    salt_clean = b"m8-distinct-rule14-salt-2026-xyz"
    run_c = execute_end_to_end_accessible_delegated_ceremony

    clean_res = run_c(ceremony_id="aaif-m8-self-clean")
    baseline_clean_ok = bool(
        clean_res["ceremony_valid"]
        and all(clean_res["cathedral_verdicts"].values())
        and hmac.compare_digest(clean_res["settlement"]["consumer_refund"], "0")
        and hmac.compare_digest(clean_res["settlement"]["provider_payout"], "80")
    )

    breach_res = run_c(ceremony_id="aaif-m8-self-breach", simulate_sla_breach=True)
    baseline_breach_ok = bool(
        breach_res["settlement"]["conservation_verified"]
        and hmac.compare_digest(breach_res["settlement"]["consumer_refund"], "40")
        and hmac.compare_digest(breach_res["settlement"]["provider_payout"], "40")
        and breach_res["cathedral_verdicts"]["M6_dispute_escrow_arbiter"]
        and breach_res["cathedral_verdicts"]["M8_constellation_crown"]
    )

    redacted_res = run_c(
        ceremony_id="aaif-m8-self-rule14",
        redact_pii=True,
        pii_salt=salt_clean,
        extra_pii_canaries=(canary_tok,),
    )
    baseline_rule14_ok = bool(
        redacted_res["ceremony_valid"]
        and canary_tok.encode("utf-8") not in m1.canonicalize_jcs(redacted_res)
        and "voice_readback_transcript" not in redacted_res["artifacts"]
    )

    art = clean_res["artifacts"]
    now_base = 1_760_000_100
    exp_res = "https://mcp.aaif.example/aaif-m8-self-clean/accessibility"
    trusted_map = {art["dids"][r]: art["public_keys"][r] for r in ("hop2", "hop3", "provider")}
    _, seeds_c, pks_c, dids_c = _derive_actors("5a" * 32, "aaif-m8-self-clean")

    tampered_hop3 = dict(art["hop_tokens"][2], max_spend="159")
    for nk in ("payload", "claims"):
        if isinstance(tampered_hop3.get(nk), collections.abc.Mapping):
            tampered_hop3[nk] = dict(tampered_hop3[nk], max_spend="159")

    active_kill = m2.revoke_delegation_passport_instant(
        art["passport"],
        human_seed32=seeds_c["human"],
        revoked_at_s=now_base - 1,
        voice_command_transcript="Emergency voice stop prior to execution.",
    )
    mutated_card = dict(
        art["agent_card"],
        skills=[
            dict(art["agent_card"]["skills"][0], id="unadvertised_shadow_skill", skill_id="unadvertised_shadow_skill"),
            dict(art["agent_card"]["skills"][1]),
        ],
    )
    bad_deliv = dict(art["deliverables_by_skill_id"], remediation_plan={"skill_id": "remediation_plan", "patches_applied": -1})
    skewed_ruling = _skew_ruling_payout(art["dispute_ruling"], -Fraction(1, 1 << 30))
    arbiter_rev = m6.build_signed_actor_revocation(
        revocation_id="rev-arbiter-m04",
        subject_did=dids_c["arbiter"],
        subject_public_key=pks_c["arbiter"],
        revoked_at_s=now_base - 50,
        reason_code="compromised_arbiter_key",
        signer_seed32=seeds_c["arbiter"],
        voice_readback_transcript=_DEFAULT_TRANSCRIPT,
    )

    b64_canary = base64.b64encode(canary_tok.encode("utf-8")).decode("ascii")
    const_leaves = [m1.canonicalize_jcs(d) for d in clean_res["constellation"]["leaves"]]
    const_root = clean_res["constellation"]["merkle_root"]
    untagged = [hashlib.sha384(lb).digest() for lb in const_leaves]
    while len(untagged) > 1:
        untagged = [hashlib.sha384(untagged[i] + untagged[i + 1]).digest() for i in range(0, len(untagged), 2)]

    def _chk_chain(hops: Any, pk: str) -> dict[str, Any]:
        return m3.verify_multihop_delegation_chain(
            root_passport=art["passport"],
            hop_tokens=hops,
            resource_cards=art["resource_cards"],
            expected_resource=exp_res,
            expected_mcp_tool="wcag_dom_inspector",
            requested_scope="a2a:accessibility.execute",
            cumulative_spend="40",
            actions_used=2,
            now_s=now_base,
            presenter_public_key32=pk,
            trusted_card_issuers=trusted_map,
            voice_readback_transcript=_DEFAULT_TRANSCRIPT,
        )

    def _chk_m5(card: dict[str, Any], deliv: dict[str, Any]) -> dict[str, Any]:
        return m5.verify_skill_outcome_against_advertised_card(
            art["passport"],
            card,
            art["task_status"],
            art["steps"],
            art["sth_bundle"],
            art["receipt"],
            now_s=now_base,
            deliverables_by_skill_id=deliv,
            voice_readback_transcript=_DEFAULT_TRANSCRIPT,
        )

    negative_table: tuple[tuple[str, tuple[Callable[[], Any], ...]], ...] = (
        (
            "M01_hop_escalation_and_key_swap",
            (
                lambda: m3.mint_attenuated_hop_delegation_token(
                    token_id="aaif-m8-self-clean.hop3.escalated",
                    issuer_did=dids_c["hop3"],
                    issuer_seed32=seeds_c["hop3"],
                    subject_did=dids_c["provider"],
                    subject_public_key32=pks_c["provider"],
                    resource_card=art["resource_cards"][2],
                    target_resource=exp_res,
                    allowed_resources=(exp_res,),
                    mcp_tool_name="wcag_dom_inspector",
                    scopes=("a2a:accessibility.execute",),
                    max_spend="159",
                    max_actions=6,
                    issued_at_s=1_760_000_003,
                    expires_at_s=1_760_003_597,
                    max_hops=1,
                    root_passport=art["passport"],
                    parent_token=art["hop_tokens"][1],
                    now_s=now_base,
                    voice_readback_transcript=_DEFAULT_TRANSCRIPT,
                ),
                lambda: _chk_chain((art["hop_tokens"][0], art["hop_tokens"][1], tampered_hop3), pks_c["provider"]),
                lambda: _chk_chain(art["hop_tokens"], pks_c["hop2"]),
            ),
        ),
        (
            "M02_kill_switch_and_homoglyph_transcript",
            (
                lambda: run_c(ceremony_id="aaif-m8-self-clean", revocations=(active_kill,)),
                lambda: run_c(voice_readback_transcript=_DEFAULT_TRANSCRIPT.replace("o", "\u043e", 1)),
                lambda: run_c(voice_readback_transcript=_DEFAULT_TRANSCRIPT + "\u200b"),
                lambda: run_c(voice_readback_transcript=" " * 24),
            ),
        ),
        (
            "M03_post_ext_card_and_deliverable_desync",
            (
                lambda: _chk_m5(mutated_card, art["deliverables_by_skill_id"]),
                lambda: _chk_m5(art["agent_card"], bad_deliv),
            ),
        ),
        (
            "M04_exact_q_skew_and_arbiter_revocation",
            (
                lambda: _verify_escrow_settlement(skewed_ruling, q_escrow=Fraction(80), q_skill2_share=Fraction(40), simulate_sla_breach=False)[0],
                lambda: run_c(ceremony_id="aaif-m8-self-clean", actor_revocations=(arbiter_rev,)),
            ),
        ),
        (
            "M05_rule14_salt_and_multi_encoding_leak",
            (
                lambda: run_c(redact_pii=True, pii_salt=bytes.fromhex("5a" * 32)),
                lambda: run_c(redact_pii=True, pii_salt=b"\x00" * 16),
                lambda: run_c(redact_pii=False, pii_salt=salt_clean),
                lambda: _scan_leaks({"nested_leak": b64_canary}, (canary_tok.encode("utf-8"),)),
            ),
        ),
        (
            "M06_rfc6962_tag_strip_and_utf16be_jcs",
            (
                lambda: hmac.compare_digest(const_root, untagged[0].hex()),
                lambda: hmac.compare_digest(const_root, _manual_rfc6962_sha384_root(const_leaves[:7])),
                lambda: m1.verify_rfc6962_sha384_inclusion(
                    const_leaves[0], 0, 8, clean_res["constellation"]["inclusion_proofs"][0][:2], const_root
                ),
                lambda: not hmac.compare_digest(
                    m1.canonicalize_jcs({"\uE000": 1, "\U00010000": 2}),
                    b'{"\xf0\x90\x80\x80":2,"\xee\x80\x80":1}',
                ),
            ),
        ),
        (
            "M07_causal_clock_inversion",
            (
                lambda: run_c(claimed_offset_s=-2, adjudicated_offset_s=-4),
                lambda: run_c(now_s=now_base, valid_from_s=1_760_000_080),
                lambda: run_c(kill_switch_offset_s=0),
                lambda: run_c(now_s=now_base, kill_switch_offset_s=60, valid_until_s=1_760_000_164),
            ),
        ),
        (
            "M08_type_confusion_and_bit_bounds",
            (
                lambda: run_c(now_s=True),  # type: ignore[arg-type]
                lambda: run_c(max_spend=json.loads("1.5")),
                lambda: run_c(max_spend="1/" + str((1 << 57) + 1)),
                lambda: run_c(max_actions=5),
            ),
        ),
    )

    mutant_results = {m_id: bool(cases) and all(_expect_failure(fn) for fn in cases) for m_id, cases in negative_table}
    mutants_killed = sum(1 for killed in mutant_results.values() if killed)
    total_mutants = len(mutant_results)
    all_passed = bool(
        baseline_clean_ok
        and baseline_breach_ok
        and baseline_rule14_ok
        and mutants_killed == total_mutants
        and total_mutants >= 8
    )

    return {
        "protocol_id": CROWN_DELEGATION_PROTOCOL_ID,
        "all_passed": all_passed,
        "mutants_killed": mutants_killed,
        "total_mutants": total_mutants,
        "baselines": {
            "clean_ceremony": baseline_clean_ok,
            "sla_breach_ceremony": baseline_breach_ok,
            "rule14_zero_pii_ceremony": baseline_rule14_ok,
        },
        "mutant_results": mutant_results,
        "constellation_merkle_root": const_root,
    }


if __name__ == "__main__":
    _res = run_self_tests()
    if not _res["all_passed"]:
        raise SystemExit(1)
    print(m1.canonicalize_jcs(_res).decode("utf-8"))
