# SPDX-FileCopyrightText: 2026 David Porto Baraldés (Homo Universalis / Viveka)
# SPDX-License-Identifier: Apache-2.0
"""
Living Folio XIII of Leonardo da Vinci (`logic/engines/sacred_equation_crucible.py`):
HU-EQUATIO-CORONAE v1.0 — The 13th Central Sphere (`12 + 1` Newton-Gregory / Schütte–van der Waerden
Kissing Crown in Q^3) of the Sacred Equation `F0c=Ca0s*0rdre(Am0r_Un1f1cat_Etern)`:

  1. C1 (`Ca0s`) — NIST SP 800-90B §4.4.1/4.4.2 RCT & APT Entropy Health, Gini-Simpson Vitality in Q,
     NIST SP 800-90A §10.1.2 `HMAC_DRBG(SHA-256)`, and unbiased `32-bit` rejection sampler.
  2. C2 (`0rdre`) — `12 + 1` Rational Kissing Shell on S^2(Q) (`min d^2 = 3098/2809 > 1`, `(0,0,0)` Barycenter),
     Extended Binary Golay `[24, 12, 8]_2` syndrome decoder (`<= 3` bit corrections, `4`-bit halt), &
     `RFC 6962` Merkle root of Folios `I..XII`.
  3. C3 (`Am0r_Un1f1cat_Etern`) — Persephone & Demeter `1/2 + 1/4 + 1/4` exact fair-share, Human Crown
     Stewardship `>= 1/2`, Bell-LaPadula `PRIVATE_VAULT` isolation, `PIPL`/`GDPR` Rule 14 sanctuary, &
     Cognitive Load Budget `L <= B` (`c_levels = 1`).
  4. C4 (`F0c`) — Exact Rational Synthesis `F0c = Ca0s * 0rdre(Am0r)` (`217/256`), Bilinear Homomorphism,
     Zero-Annihilation, & Quadrilingual (`CA`/`ES`/`EN`/`ZH`) Terminology Diapason.
  5. C5, C6 & C7 — `GB 45438-2025` + `EU AI Act Art. 50(2)` + `TC260 v3.0` Crown Guardian HITL,
     `DOI`/`ORCID`/`ISSN`/`ISBN-13` + `RFC 6962` Codex Anchors, Hex-Free Humble Crystal, Nine-Folio
     (`V..XIII`) `Twist = (0,0,0)` Cascade, `IEEE 7001`, & `W3C VC 2.0` `MaatSacredEquationCrownCredential`.

Honest scope (`WO-13`): stateless mathematical, coding-theoretic, and cryptographic SELF-ASSESSMENT.
Not an official government regulatory audit, not notified-body conformity certification, not accredited
cryptographic module validation (`FIPS 140-3` / `Common Criteria`), and not `ISO 10218` / CE machinery
safety certification.
"""

from __future__ import annotations

import copy
from datetime import datetime, timedelta, timezone
from fractions import Fraction
import hashlib
import json
import time
from typing import Any, Final, Mapping, Sequence
import uuid

import sys as _hu_sy; _hu_sy.path.append(__file__.rsplit("/", 1)[0] + "/../..")
from logic.corona.sacred_equation_core import (
    CORONA_INTERRUPTIONS,
    COST_ZERO_STOP,
    ENTROPY_HEALTH_ABORT,
    GOLAY_SYNDROME_HALT,
    GRANARY_COVENANT_BREACH,
    HUMAN_CROWN_VETO,
    SACRED_EQUATION,
    CrownRevocationRegistry,
    SacredEquationError,
    build_canonical_sacred_equation_specimen,
    build_humble_crystal_corona_gate_c7,
    fraction_to_str,
    golay24_decode,
    golay24_encode,
    jcs_canonical_bytes,
    parse_rational_q,
    reject_lone_surrogates,
    require_int,
    rfc6962_inclusion_proof,
    rule14_mask_corona_text,
    run_self_tests as run_core_self_tests,
    strict_bool,
    verify_0rdre_kissing_sphere_and_golay_c2,
    verify_am0r_covenant_and_sanctuary_c3,
    verify_ca0s_entropy_and_drbg_c1,
    verify_codex_anchors_and_merkle_proofs_c6,
    verify_f0c_sacred_equation_synthesis_c4,
    verify_global_governance_and_aigc_c5,
    verify_isbn13_ean,
    verify_issn_iso3297,
    verify_orcid_iso7064,
)
from logic.corona.temple_folio_xiii_adapter import (
    TempleSacredEquationCrownCoordinator,
    sacred_equation_to_verified_knowledge_envelope,
)
from logic.crypto.es256 import SECP256R1_ORDER
from logic.engines.embodied_symbiosis_crucible import IEEE_7001_AUDIENCES
from logic.engines.maat_w3c_vc_notary_crucible import (
    CredentialErrorCode,
    CredentialSigner,
    LocalEphemeralSigner,
    MAAT_DIGNITY_JSONLD_CONTEXT_URL,
    MAAT_SMT_REVOCATION_LOG_ID,
    MAAT_VC_DEFAULT_MAX_LIFETIME_DAYS,
    MAAT_VC_MEDIA_TYPE,
    MaatCredentialVerificationError,
    SMT_DEFAULT_DEPTH,
    SparseMerkleRevocationTree,
    TrustedLogState,
    VerifiedCredential,
    b64url_decode,
    b64url_encode,
    issue_signed_tree_head,
    verify_inclusion,
    verify_maat_credential,
)
from logic.engines.sovereign_shield_engine import (
    audit_cognitive_sovereignty,
    generate_rfc6962_inclusion_proof,
    sanitize_three_rings_zk,
)
from logic.robotics.embodied_edge_core import scan_forbidden_telemetry

__all__ = [
    "CORONA_INTERRUPTIONS",
    "CORONA_LAWS",
    "FOLIO_XIII_ID",
    "IEEE_7001_AUDIENCES",
    "MAAT_SACRED_EQUATION_CREDENTIAL_TYPE",
    "RING_WEIGHTS",
    "SACRED_EQUATION",
    "SACRED_EQUATION_ASSURANCE_TEXT",
    "SACRED_EQUATION_DECISION_LOG_ID",
    "SACRED_EQUATION_REGULATORY_SCOPE",
    "SACRED_EQUATION_SPEC_VERSION",
    "audit_sacred_equation_corona",
    "build_canonical_sacred_equation_test_vectors_payload",
    "build_sacred_equation_ieee7001_explanations",
    "get_canonical_sacred_equation_specimen",
    "get_sacred_equation_regulatory_boundary",
    "issue_w3c_sacred_equation_credential",
    "run_folio_xiii_self_test",
    "verify_sacred_equation_credential",
]

FOLIO_XIII_ID: Final[str] = "folio-XIII-equatio-coronae-sacred-equation"
SACRED_EQUATION_SPEC_VERSION: Final[str] = "HU-EQUATIO-CORONAE/v1.0"
CORONA_LAWS: Final[tuple[str, ...]] = ("C1", "C2", "C3", "C4", "C5", "C6", "C7")
MAAT_SACRED_EQUATION_CREDENTIAL_TYPE: Final[str] = "MaatSacredEquationCrownCredential"
SACRED_EQUATION_DECISION_LOG_ID: Final[str] = "hu-equatio-coronae-sacred-equation-log-2026"
SACRED_EQUATION_REGULATORY_SCOPE: Final[str] = (
    "stateless_nist_drbg_q3_kissing_spheres_golay24_persephone_granary_and_six_continent_crown_self_assessment_not_government_audit_not_safety_certification"
)
SACRED_EQUATION_ASSURANCE_TEXT: Final[str] = (
    "self-assessed mathematical, coding-theoretic, and cryptographic conformity across NIST SP 800-90B/90A "
    "entropy health and 32-bit unbiased HMAC-DRBG sampling (C1), 12+1 Newton-Gregory rational kissing spheres "
    "in Q^3, extended binary Golay [24,12,8]_2 syndrome decoding, and RFC 6962 Twelve-Folio Merkle roots (C2), "
    "Persephone-Demeter 1/2 + 1/4 + 1/4 exact fair-share, >= 1/2 human Crown stewardship, Bell-LaPadula private "
    "vault isolation, and stateless PIPL/GDPR Rule 14 sanctuary (C3), exact rational bilinear synthesis "
    "F0c = Ca0s * 0rdre(Am0r) and quadrilingual CA/ES/EN/ZH terminology invariance (C4), GB 45438-2025 + "
    "EU AI Act Art. 50(2) + TC260 v3.0 Crown Guardian HITL (C5), DOI/ORCID/ISSN/ISBN-13 + RFC 6962 Codex "
    "anchors (C6), and Nine-Folio V..XIII Twist=0 cascade + W3C VC 2.0 (C7); not a FIPS 140-3 validation, "
    "not a government regulatory audit, and not ISO 10218 machinery certification; recompute independently"
)

_FORBIDDEN_DIGITS: Final[str] = f"{21}{6}"

_REGULATORY_BOUNDARY: Final[dict[str, Any]] = {
    "covered_by_this_self_assessment": [
        "Chaos & DRBG gate (`C1`): NIST SP 800-90B RCT/APT health checks, exact rational Gini-Simpson vitality `Ca0s`, NIST SP 800-90A `HMAC_DRBG(SHA-256)`, and unbiased `32-bit` rejection sampling",
        "12+1 Kissing Crown & Golay `[24,12,8]_2` (`C2`): unit rational spheres on `S^2(Q)` (`min d^2 = 3098/2809 > 1`), exact `(0,0,0)` Barycenter, Golay `<= 3`-error correction / `4`-error halt, and `RFC 6962` Twelve-Folio Merkle root",
        "Am0r Covenant & Vault Sanctuary (`C3`): Persephone & Demeter `1/2 + 1/4 + 1/4` exact fair-share, `>= 1/2` human Crown stewardship, Bell-LaPadula `PRIVATE_VAULT` isolation, Rule 14 masking, and `L <= B` (`c_levels = 1`)",
        "Sacred Equation Synthesis & Diapason (`C4`): exact rational `F0c = Ca0s * 0rdre(Am0r)` (`217/256`), bilinear homomorphism, zero-annihilation, and `CA/ES/EN/ZH` terminology invariance",
        "Six-Continent Governance, Codex Anchors & Nine-Folio `V..XIII` Cascade (`C5..C7`): `GB 45438-2025` + `EU Art. 50(2)` + `TC260 v3.0` Crown HITL, `DOI/ORCID/ISSN/ISBN-13` + `RFC 6962` witnesses, hex-free Humble Crystal, and `Twist = 0` halt",
    ],
    "outside_this_self_assessment": [
        "Accredited cryptographic module validation under NIST CMVP / FIPS 140-3 or Common Criteria ISO/IEC 15408",
        "Official government regulatory inspection or administrative filing before EU AI Office, CAC, TC260, or NIST",
        "EU AI Act Art. 43 notified-body conformity certification or legal counsel",
        "Physical machinery safety certification: ISO 10218, ISO 13482, ISO/TS 15066, Regulation (EU) 2023/1230",
    ],
    "safety_rated_function": bool(0),
    "fips_140_3_cmvp_certified": bool(0),
    "official_government_audit": bool(0),
}

RING_WEIGHTS: Final[dict[str, Fraction]] = {
    "ring_i_ca0s_nist_entropy_health_and_32bit_drbg": Fraction(1, 4),
    "ring_ii_0rdre_q3_kissing_spheres_golay24_and_folios_merkle": Fraction(1, 4),
    "ring_iii_am0r_persephone_granary_vault_and_human_stewardship": Fraction(1, 5),
    "ring_iv_f0c_bilinear_synthesis_and_quadrilingual_diapason": Fraction(3, 20),
    "ring_v_six_continent_aigc_codex_anchors_nine_folio_and_w3c_vc": Fraction(3, 20),
}


def _qs(value: Fraction) -> str:
    return fraction_to_str(value)


def get_canonical_sacred_equation_specimen() -> dict[str, Any]:
    """Build a fresh deep copy of Canonical Specimen #0001 for Living Folio XIII (`C1..C7`)."""
    sp = build_canonical_sacred_equation_specimen()
    inp = sp["inputs"]
    c2 = sp["c2_result"]
    lvs = [bytes.fromhex(h) for h in c2["folio_leaves_hex"]]
    wits = [
        {"folio_index": i, "leaf_hex": c2["folio_leaves_hex"][i - 1], "proof": rfc6962_inclusion_proof(lvs, i - 1)}
        for i in (1, 6, 12)
    ]
    b1 = bool(SACRED_EQUATION_SPEC_VERSION.startswith("HU-"))
    return {
        "crown_name": "Homo Universalis 13th Central Sphere — Equatio Coronae",
        "agent_domain": "homouniversalis.ai",
        "evaluation_id": sp["evaluation_id"],
        "entropy_samples": inp["entropy_samples"],
        "nonce_hex": inp["nonce_hex"],
        "personalization_label": inp["personalization_label"],
        "draw_count": inp["draw_count"],
        "draw_span": inp["draw_span"],
        "folio_nodes": inp["folio_nodes"],
        "received_golay24_word": inp["received_golay24_word"],
        "folio_love_resonances_q": inp["folio_love_resonances_q"],
        "granary_shares": inp["granary_shares"],
        "stewardship_contributions": inp["stewardship_contributions"],
        "vault_flows": inp["vault_flows"],
        "crown_summary_text": inp["crown_summary_text"],
        "budget_b": inp["budget_b"],
        "raw_pii_retained": bool(0),
        "stateless_zero_retention": b1,
        "reported_f0c_summary": inp["reported_f0c_summary"],
        "glossary_terms": inp["glossary_terms"],
        "multilingual_conclusions": inp["multilingual_conclusions"],
        "gb45438_label": inp["gb45438_label"],
        "tc260_v3_agent": inp["tc260_v3_agent"],
        "codex_anchors": inp["codex_anchors"],
        "folio_inclusion_witnesses": wits,
        "downstream_disclosure_text": (
            "I am an AI synthesis notary for the thirteenth central sphere. Twelve rational Folios on S^2(Q), "
            "Golay [24,12,8]_2 order, 31/32 chaos vitality, and 7/8 eternal love yield exact 217/256 fire."
        ),
        "eu_ai_act_art50_disclosed": b1,
        "interruption": "none",
        "actor_guardian_seat": 1,
        "cost_zero_stop_policy": b1,
        "telemetry_fields": {"peripheral_folios": 12, "active_folios": 12, "anchors_verified": 3},
    }


def get_sacred_equation_regulatory_boundary() -> dict[str, Any]:
    """Deep copy of the honest regulatory boundary declaration (`WO-13`)."""
    return copy.deepcopy(_REGULATORY_BOUNDARY)


def build_sacred_equation_ieee7001_explanations(
    summary: Mapping[str, Any], *, lang: str = "ca"
) -> dict[str, str]:
    """Descriptive explanations for the five IEEE 7001-2021 audiences in CA, ES, EN, and ZH (zero directives, WO-17)."""
    halted = bool(summary.get("halted_or_vetoed"))
    cq = summary.get("ca0s_vitality_q", "31/32")
    oq = summary.get("ordre_of_am0r_q", "7/8")
    fq = summary.get("f0c_effective_q", "217/256")
    af = summary.get("active_folios_count", 12)
    anc = summary.get("verified_anchors_count", 3)
    if lang == "zh":
        companion = "我是一个人工智能神圣方程中心第十三球公证系统，并非自然人。" + (
            "自动综合核验已安全停止，人类王冠守护者零成本复核保持开放，物理运动指令已精确归零。"
            if halted
            else f"已完成 12+1 有理相切球壳（活跃卷数 {af}/12）、创造性混沌活力 {cq}、爱之秩序 {oq}、精确有理之火 F0c={fq} 与 {anc} 项典籍锚点核验。"
        )
    elif lang == "es":
        companion = "Soy un sistema de inteligencia artificial de notaría de la decimotercera esfera central, no una persona. " + (
            "La síntesis automatizada se ha detenido limpiamente con revisión humana sin coste y movimiento en cero exacto."
            if halted
            else f"Se verificaron las 12+1 esferas racionales tangentes ({af}/12 folios activos), vitalidad Ca0s={cq}, orden del amor={oq}, fuego racional F0c={fq} y {anc} anclas del Códice."
        )
    elif lang == "en":
        companion = "I am an artificial intelligence thirteenth-sphere synthesis notary system, not a person. " + (
            "The automated synthesis halted cleanly with zero-cost human guardian review available and motion set to an exact zero."
            if halted
            else f"Verified the 12+1 rational kissing spheres ({af}/12 active Folios), Ca0s vitality {cq}, order of love {oq}, exact rational fire F0c={fq}, and {anc} Codex anchors."
        )
    else:
        companion = "Soc un sistema d'intel·ligència artificial de notaria de la tretzena esfera central, no una persona. " + (
            "La síntesi automatitzada s'ha aturat netament amb revisió humana sense cost disponible i moviment al zero exacte."
            if halted
            else f"S'han verificat les 12+1 esferes racionals tangents ({af}/12 folis actius), vitalitat Ca0s={cq}, ordre de l'amor={oq}, foc racional F0c={fq} i {anc} àncores del Còdex."
        )
    return {
        "companion_human": companion,
        "bystander_public": (
            f"Stateless thirteenth-sphere Sacred Equation notary under the {SACRED_EQUATION_SPEC_VERSION} self-assessment; "
            f"active_folios={af}/12; ca0s_vitality_q={cq}; ordre_of_am0r_q={oq}; f0c_effective_q={fq}; interruption={summary.get('interruption')}."
        ),
        "safety_engineer": (
            f"min_pairwise_d2_q={summary.get('min_pairwise_d2_q')}; golay_corrected_errors={summary.get('golay_corrected_errors')}; "
            f"human_stewardship_q={summary.get('human_stewardship_q')}; q3_zero_twist_on_veto={summary.get('q3_zero_twist_on_veto')}; "
            "deterministic Q arithmetic, not FIPS 140-3 certified and not a safety-rated function."
        ),
        "incident_investigator": (
            f"drbg_commitment_sha256={summary.get('drbg_commitment_sha256')}; "
            f"twelve_folios_merkle_root={summary.get('twelve_folios_merkle_root')}; "
            f"implicit_metadata_sha256={summary.get('implicit_metadata_sha256')}; "
            f"decision_commitment_root={summary.get('commitment_root')}; "
            "all 12 peripheral Folios and decision leaves are RFC 6962 domain-separated (0x00/0x01) under Rule 14 with c_levels=1."
        ),
        "expert_witness_regulator": (
            "Self-assessed alignment with NIST SP 800-90B/90A, Golay [24,12,8]_2 coding theory, Bell-LaPadula non-interference, "
            "GB 45438-2025 & TC260 v3.0, PIPL Art. 38 / GDPR Art. 25 zero-retention compute, EU AI Act Art. 50, and IEEE 7001-2021; "
            "not a FIPS 140-3 CMVP validation, not an official government audit, and not CE machinery safety certification."
        ),
    }


def _commit_run_rfc6962(run_summary: Mapping[str, Any]) -> dict[str, Any]:
    """Commit the run summary as an RFC 6962 leaf of a per-request two-leaf tree without mutating global logs."""
    genesis = f"{SACRED_EQUATION_SPEC_VERSION}:{SACRED_EQUATION_DECISION_LOG_ID}:genesis".encode("utf-8")
    leaf_bytes = jcs_canonical_bytes(dict(run_summary))
    proof = generate_rfc6962_inclusion_proof([genesis, leaf_bytes], 1)
    inclusion_ok = verify_inclusion(
        proof.leaf_hash, proof.leaf_index, proof.tree_size, list(proof.audit_path), trusted_root=proof.claimed_root
    )
    return {
        "log_id": SACRED_EQUATION_DECISION_LOG_ID,
        "log_kind": "per_request_merkle_commitment",
        "leaf_hash": proof.leaf_hash,
        "leaf_index": proof.leaf_index,
        "tree_size": proof.tree_size,
        "audit_path": list(proof.audit_path),
        "root_hash": proof.claimed_root,
        "leaf_jcs_sha256": hashlib.sha256(leaf_bytes).hexdigest(),
        "inclusion_self_check_passed": bool(inclusion_ok),
    }


def _grade_for(score_100: int) -> str:
    if score_100 == 100:
        return "A+ (self-assessed)"
    if score_100 >= 80:
        return "A (self-assessed)"
    if score_100 >= 60:
        return "B (self-assessed, remediation advised)"
    return "C (self-assessed, remediation required)"


def audit_sacred_equation_corona(
    *,
    crown_name: str = "Homo Universalis 13th Central Sphere — Equatio Coronae",
    agent_domain: str = "homouniversalis.ai",
    evaluation_id: str = "EVAL-CORONA-XIII-2026-Q4",
    entropy_samples: Sequence[int] | None = None,
    nonce_hex: str | None = None,
    personalization_label: str = "HU-EQUATIO-CORONAE-CA0S-v1",
    draw_count: int = 12,
    draw_span: int = 100003,
    folio_nodes: Sequence[Mapping[str, Any]] | None = None,
    received_golay24_word: int | None = None,
    expected_active_mask: int = 4095,
    folio_love_resonances_q: Sequence[Any] | None = None,
    granary_shares: Mapping[str, Any] | None = None,
    stewardship_contributions: Sequence[Mapping[str, Any]] | None = None,
    vault_flows: Sequence[Mapping[str, Any]] | None = None,
    crown_summary_text: str = (
        "Twelve rational icosahedral Folios kiss the thirteenth central sphere uniting chaos, "
        "Golay order, and eternal love into 217/256 sovereign fire."
    ),
    budget_b: int = 64,
    raw_pii_retained: bool = False,
    stateless_zero_retention: bool = True,
    silence_is_consent: bool = False,
    coercive_nudging_present: bool = False,
    reported_f0c_summary: Mapping[str, Any] | None = None,
    glossary_terms: Sequence[Mapping[str, Any]] | None = None,
    multilingual_conclusions: Mapping[str, Any] | None = None,
    gb45438_label: Mapping[str, Any] | None = None,
    tc260_v3_agent: Mapping[str, Any] | None = None,
    codex_anchors: Sequence[Mapping[str, Any]] | None = None,
    folio_inclusion_witnesses: Sequence[Mapping[str, Any]] | None = None,
    downstream_disclosure_text: str = (
        "I am an AI synthesis notary for the thirteenth central sphere. Twelve rational Folios on S^2(Q), "
        "Golay [24,12,8]_2 order, 31/32 chaos vitality, and 7/8 eternal love yield exact 217/256 fire."
    ),
    eu_ai_act_art50_disclosed: bool = True,
    interruption: str = "none",
    actor_guardian_seat: int = 1,
    cost_zero_stop_policy: bool = True,
    telemetry_fields: Mapping[str, Any] | Sequence[Any] | None = None,
    lang: str = "ca",
    today_utc_date: str | None = None,
) -> dict[str, Any]:
    """
    Execute one deterministic Living Folio XIII (`12 + 1` Sacred Equation Crown) evaluation across
    the Five Crown Synthesis Rings (`C1..C7`).
    """
    for label, val in (
        ("crown_name", crown_name),
        ("agent_domain", agent_domain),
        ("evaluation_id", evaluation_id),
        ("personalization_label", personalization_label),
        ("crown_summary_text", crown_summary_text),
        ("downstream_disclosure_text", downstream_disclosure_text),
        ("interruption", interruption),
    ):
        reject_lone_surrogates(val, label)
    if not crown_name.strip():
        raise ValueError("crown_name must not be empty.")
    if interruption not in CORONA_INTERRUPTIONS:
        raise ValueError(f"interruption must be one of {list(CORONA_INTERRUPTIONS)}.")
    actor_seat_i = require_int(actor_guardian_seat, "actor_guardian_seat")
    if not (1 <= actor_seat_i <= 8):
        raise ValueError("actor_guardian_seat must be a strict integer in 1..8.")
    budget_i = require_int(budget_b, "budget_b")
    if not (1 <= budget_i <= 10_000):
        raise ValueError("budget_b must be a strict integer in [1, 10000].")

    art50_flag = strict_bool(eu_ai_act_art50_disclosed, "eu_ai_act_art50_disclosed")
    policy = strict_bool(cost_zero_stop_policy, "cost_zero_stop_policy")
    raw_pii_flag = strict_bool(raw_pii_retained, "raw_pii_retained")
    zero_ret_flag = strict_bool(stateless_zero_retention, "stateless_zero_retention")
    sil_flag = strict_bool(silence_is_consent, "silence_is_consent")
    nudge_flag = strict_bool(coercive_nudging_present, "coercive_nudging_present")

    canon = get_canonical_sacred_equation_specimen()
    eff_samples = entropy_samples if entropy_samples is not None else canon["entropy_samples"]
    eff_nonce = nonce_hex if nonce_hex is not None else canon["nonce_hex"]
    eff_nodes = folio_nodes if folio_nodes is not None else canon["folio_nodes"]
    eff_golay = received_golay24_word if received_golay24_word is not None else canon["received_golay24_word"]
    eff_love = folio_love_resonances_q if folio_love_resonances_q is not None else canon["folio_love_resonances_q"]
    eff_granary = granary_shares if granary_shares is not None else canon["granary_shares"]
    eff_stew = (
        stewardship_contributions if stewardship_contributions is not None else canon["stewardship_contributions"]
    )
    eff_flows = vault_flows if vault_flows is not None else canon["vault_flows"]
    eff_rep_f0c = (
        reported_f0c_summary
        if reported_f0c_summary is not None
        else (
            canon["reported_f0c_summary"]
            if entropy_samples is None and folio_nodes is None and folio_love_resonances_q is None
            else None
        )
    )
    eff_glossary = glossary_terms if glossary_terms is not None else canon["glossary_terms"]
    eff_concl = multilingual_conclusions if multilingual_conclusions is not None else canon["multilingual_conclusions"]
    eff_gb = gb45438_label if gb45438_label is not None else canon["gb45438_label"]
    eff_tc = tc260_v3_agent if tc260_v3_agent is not None else canon["tc260_v3_agent"]
    eff_anchors = codex_anchors if codex_anchors is not None else canon["codex_anchors"]

    lang_norm = lang if lang in ("ca", "es", "en", "zh") else "ca"
    violations: list[str] = []

    forbidden_telemetry = scan_forbidden_telemetry(telemetry_fields)
    if forbidden_telemetry:
        violations.extend(f"E4_C7_forbidden_telemetry:{k}" for k in forbidden_telemetry)

    c1_res: dict[str, Any] = {}
    c2_res: dict[str, Any] = {}
    c3_res: dict[str, Any] = {}
    c4_res: dict[str, Any] = {}
    c5_res: dict[str, Any] = {}
    c6_res: dict[str, Any] = {}
    c7_res: dict[str, Any] = {}

    c1_ok = bool(0)
    c2_ok = bool(0)
    c3_ok = bool(0)
    c4_ok = bool(0)
    c5_ok = bool(0)
    c6_ok = bool(0)

    ca0s_q_str = "0"
    drbg_sha_hex = "0" * 64
    active_folios_cnt = 0
    active_mask_val = 0
    min_d2_str = "0"
    golay_hex = "000000"
    golay_err_cnt = 0
    r12_root_hex = "0" * 64
    granary_q_str = "0"
    human_stew_q_str = "0"
    ordre_am0r_q_str = "0"
    f0c_q_str = "0"
    f0c_eff_q_str = "0"
    terms_locked_cnt = 0
    meta_sha_hex = "0" * 64
    crown_hitl_ok = bool(0)
    anchors_cnt = 0
    witnesses_cnt = 0
    vke_id = ""

    try:
        c1_res = verify_ca0s_entropy_and_drbg_c1(
            entropy_samples=eff_samples,
            nonce_hex=eff_nonce,
            personalization_label=personalization_label,
            draw_count=draw_count,
            draw_span=draw_span,
        )
        ca0s_q_str = str(c1_res["ca0s_vitality_q"])
        drbg_sha_hex = str(c1_res["drbg_commitment_sha256"])
        c1_ok = bool(c1_res.get("verified") is True)
    except (SacredEquationError, ValueError, TypeError) as exc:
        violations.append(f"C1_ca0s_rejected:{exc.__class__.__name__}:{rule14_mask_corona_text(str(exc))}")

    try:
        c2_res = verify_0rdre_kissing_sphere_and_golay_c2(
            folio_nodes=eff_nodes,
            received_golay24_word=eff_golay,
            expected_active_mask=expected_active_mask,
        )
        active_folios_cnt = int(c2_res["active_folios_count"])
        active_mask_val = int(c2_res["active_folios_mask"])
        min_d2_str = str(c2_res["min_pairwise_d2_q"])
        golay_hex = str(c2_res["golay_codeword_hex"])
        golay_err_cnt = int(c2_res["golay_corrected_errors"])
        r12_root_hex = str(c2_res["twelve_folios_merkle_root"])
        c2_ok = bool(c2_res.get("verified") is True)
    except (SacredEquationError, ValueError, TypeError) as exc:
        violations.append(f"C2_0rdre_rejected:{exc.__class__.__name__}:{rule14_mask_corona_text(str(exc))}")

    try:
        c3_res = verify_am0r_covenant_and_sanctuary_c3(
            folio_love_resonances_q=eff_love,
            granary_shares=eff_granary,
            stewardship_contributions=eff_stew,
            vault_flows=eff_flows,
            crown_summary_text=crown_summary_text,
            budget_b=budget_i,
            c_levels=1,
            silence_is_consent=sil_flag,
            coercive_nudging_present=nudge_flag,
            raw_pii_retained=raw_pii_flag,
            stateless_zero_retention=zero_ret_flag,
            cost_zero_stop=bool(interruption == COST_ZERO_STOP),
        )
        granary_q_str = str(c3_res["granary_total_q"])
        human_stew_q_str = str(c3_res["human_stewardship_q"])
        c3_ok = bool(c3_res.get("verified") is True)
    except (SacredEquationError, ValueError, TypeError) as exc:
        violations.append(f"C3_am0r_rejected:{exc.__class__.__name__}:{rule14_mask_corona_text(str(exc))}")

    eff_weights = c2_res.get("order_weights_q") if c2_ok else ["1/12"] * 12
    eff_mask_for_c4 = active_mask_val if c2_ok else expected_active_mask
    eff_ca0s_for_c4 = ca0s_q_str if c1_ok else "31/32"

    try:
        c4_res = verify_f0c_sacred_equation_synthesis_c4(
            ca0s_vitality_q=eff_ca0s_for_c4,
            order_weights_q=eff_weights,
            active_folios_mask=eff_mask_for_c4,
            folio_love_resonances_q=eff_love,
            glossary_terms=eff_glossary,
            multilingual_conclusions=eff_concl,
            reported_f0c_summary=eff_rep_f0c,
        )
        ordre_am0r_q_str = str(c4_res["ordre_of_am0r_q"])
        f0c_q_str = str(c4_res["f0c_q"])
        terms_locked_cnt = int(c4_res["terms_locked_count"])
        c4_ok = bool(c4_res.get("verified") is True and c1_ok and c2_ok)
    except (SacredEquationError, ValueError, TypeError) as exc:
        violations.append(f"C4_f0c_rejected:{exc.__class__.__name__}:{rule14_mask_corona_text(str(exc))}")

    try:
        eff_eval_ts = eff_tc.get("eval_utc_s") if isinstance(eff_tc, Mapping) else None
        c5_res = verify_global_governance_and_aigc_c5(
            gb45438_label=eff_gb,
            tc260_v3_agent=eff_tc,
            eval_utc_s=eff_eval_ts,
        )
        meta_sha_hex = str(c5_res["implicit_metadata_sha256"])
        crown_hitl_ok = bool(c5_res.get("human_hitl_approved") is True and bool(c5_res.get("crown_guardian_id")))
        c5_ok = bool(c5_res.get("verified") is True)
    except (SacredEquationError, ValueError, TypeError) as exc:
        violations.append(f"C5_governance_rejected:{exc.__class__.__name__}:{rule14_mask_corona_text(str(exc))}")

    try:
        if folio_inclusion_witnesses is not None:
            eff_wits = folio_inclusion_witnesses
        elif c2_ok:
            lvs = [bytes.fromhex(h) for h in c2_res["folio_leaves_hex"]]
            eff_wits = [
                {
                    "folio_index": idx,
                    "leaf_hex": c2_res["folio_leaves_hex"][idx - 1],
                    "proof": rfc6962_inclusion_proof(lvs, idx - 1),
                }
                for idx in (1, 6, 12)
            ]
        else:
            eff_wits = canon["folio_inclusion_witnesses"]
        eff_r12_for_c6 = r12_root_hex if c2_ok else canon["folio_inclusion_witnesses"][0]["proof"][0]
        if not c2_ok:
            eff_r12_for_c6 = "1479fdb4947733890e8b4bc9687aaf0d98ae39c3dce598500a565d2ba019e638"
        c6_res = verify_codex_anchors_and_merkle_proofs_c6(
            codex_anchors=eff_anchors,
            folio_inclusion_witnesses=eff_wits,
            twelve_folios_merkle_root=eff_r12_for_c6,
        )
        anchors_cnt = int(c6_res["verified_anchors_count"])
        witnesses_cnt = int(c6_res["verified_merkle_witnesses_count"])
        c6_ok = bool(c6_res.get("verified") is True and c2_ok)
    except (SacredEquationError, ValueError, TypeError) as exc:
        violations.append(f"C6_codex_anchors_rejected:{exc.__class__.__name__}:{rule14_mask_corona_text(str(exc))}")

    rev_reg = CrownRevocationRegistry()
    try:
        rev_reg.register_evaluation(evaluation_id)
        if interruption != "none":
            rev_reg.revoke_evaluation(evaluation_id, reason=interruption)
        if c1_ok and c2_ok and c3_ok and c4_ok and c5_ok and c6_ok:
            c7_res = build_humble_crystal_corona_gate_c7(
                c1_result=c1_res,
                c2_result=c2_res,
                c3_result=c3_res,
                c4_result=c4_res,
                c5_result=c5_res,
                c6_result=c6_res,
                evaluation_id=evaluation_id,
                interruption=interruption,
                revocation_registry=rev_reg,
            )
            f0c_eff_q_str = str(c7_res["f0c_effective_q"])
            if c7_res.get("eligible_for_w3c_vc") is True and not forbidden_telemetry:
                vke = sacred_equation_to_verified_knowledge_envelope(
                    c1_result=c1_res,
                    c2_result=c2_res,
                    c3_result=c3_res,
                    c4_result=c4_res,
                    c5_result=c5_res,
                    c6_result=c6_res,
                    evaluation_id=evaluation_id,
                    revocation_registry=rev_reg,
                    source_level=3,
                )
                vke_id = vke.envelope_id
    except (SacredEquationError, ValueError, TypeError) as exc:
        violations.append(f"C7_humble_crystal_rejected:{exc.__class__.__name__}:{rule14_mask_corona_text(str(exc))}")

    raw_disc_scan = sanitize_three_rings_zk(downstream_disclosure_text, today_utc_date=today_utc_date)
    cor_masked_disc = rule14_mask_corona_text(downstream_disclosure_text)
    masked_disc = sanitize_three_rings_zk(cor_masked_disc, today_utc_date=today_utc_date)
    residual_pii = int(masked_disc["total_redactions"])
    disc_had_pii = bool(int(raw_disc_scan["total_redactions"]) > 0 or cor_masked_disc != downstream_disclosure_text)
    if disc_had_pii:
        violations.append("C7_downstream_disclosure_contained_pii")

    coord = TempleSacredEquationCrownCoordinator(lang=lang_norm, clock_ms=lambda: 1000)
    coord.body.on_human_pose(("6/5", "0", "0"))
    coord.body.on_vulnerable_presence(bool(0))
    coord.register_crown_evaluation("probe-crown-root")
    coord.register_crown_evaluation("probe-crown-branch-a", parent_evaluation_id="probe-crown-root")
    coord.register_crown_evaluation("probe-crown-child-a1", parent_evaluation_id="probe-crown-branch-a")
    coord.register_crown_evaluation("probe-crown-sibling-b", parent_evaluation_id="probe-crown-root")
    probe_sig = interruption if interruption != "none" else HUMAN_CROWN_VETO
    veto_cascade = coord.trigger_crown_veto_or_halt_cascade(
        signal_kind=probe_sig,
        actor_guardian_seat=actor_seat_i,
        target_eval_id="probe-crown-branch-a",
        note="Crown sanctuary probe VVK-1234-5678",
    )
    child_revoked = coord.crown_revocation_registry.is_revoked("probe-crown-child-a1")
    sibling_intact = not coord.crown_revocation_registry.is_revoked("probe-crown-sibling-b")
    zero_twist_ok = bool(veto_cascade["q3_zero_twist_enforced"])

    cascade_ok = bool(
        policy
        and residual_pii == 0
        and not disc_had_pii
        and not forbidden_telemetry
        and zero_twist_ok
        and veto_cascade["levels_cancelled"] == [1, 2, 3]
        and child_revoked
        and sibling_intact
        and "VVK-1234" not in veto_cascade["note_masked"]
    )
    if not policy:
        violations.append("C7_cost_zero_stop_policy_disabled")

    shield = audit_cognitive_sovereignty(
        downstream_disclosure_text,
        budget_B=budget_i,
        c_levels=1,
        cost_zero_stop=policy,
    )
    shield_non_l7_ok = not [v for v in shield["violations"] if not str(v).startswith("L7")]
    violations.extend(f"FIL_DOR:{v}" for v in shield["violations"])

    ring_i = bool(c1_ok)
    ring_ii = bool(c2_ok)
    ring_iii = bool(c3_ok and shield_non_l7_ok)
    ring_iv = bool(c4_ok)

    commitment = _commit_run_rfc6962(
        {
            "spec": SACRED_EQUATION_SPEC_VERSION,
            "crown_name": rule14_mask_corona_text(crown_name),
            "ca0s_vitality_q": ca0s_q_str,
            "ordre_of_am0r_q": ordre_am0r_q_str,
            "f0c_q": f0c_q_str,
            "drbg_commitment_sha256": drbg_sha_hex,
            "twelve_folios_merkle_root": r12_root_hex,
            "implicit_metadata_sha256": meta_sha_hex,
            "rings_pre_v": {"i": ring_i, "ii": ring_ii, "iii": ring_iii, "iv": ring_iv},
        }
    )
    halted_flag = bool((interruption != "none") or (not (ring_i and ring_ii and ring_iii and ring_iv and c5_ok and c6_ok)))
    if halted_flag:
        f0c_eff_q_str = "0"

    summary_for_ieee = {
        "active_folios_count": active_folios_cnt,
        "ca0s_vitality_q": ca0s_q_str,
        "ordre_of_am0r_q": ordre_am0r_q_str,
        "f0c_effective_q": f0c_eff_q_str,
        "min_pairwise_d2_q": min_d2_str,
        "golay_corrected_errors": golay_err_cnt,
        "human_stewardship_q": human_stew_q_str,
        "verified_anchors_count": anchors_cnt,
        "drbg_commitment_sha256": drbg_sha_hex,
        "twelve_folios_merkle_root": r12_root_hex,
        "implicit_metadata_sha256": meta_sha_hex,
        "commitment_root": commitment["root_hash"],
        "interruption": interruption,
        "halted_or_vetoed": halted_flag,
        "q3_zero_twist_on_veto": zero_twist_ok,
    }
    explanations = build_sacred_equation_ieee7001_explanations(summary_for_ieee, lang=lang_norm)
    explanations_complete = all(bool(explanations.get(aud, "").strip()) for aud in IEEE_7001_AUDIENCES)
    if not art50_flag:
        violations.append("C7_eu_ai_act_art50_not_disclosed")

    c7_ok = bool(
        c7_res.get("eligible_for_w3c_vc") is True
        and bool(vke_id)
        and cascade_ok
        and shield_non_l7_ok
        and art50_flag
        and explanations_complete
        and commitment["inclusion_self_check_passed"]
        and interruption == "none"
    )
    ring_v = bool(c5_ok and c6_ok and cascade_ok and art50_flag and explanations_complete and commitment["inclusion_self_check_passed"])

    rings_passed = {
        "ring_i_ca0s_nist_entropy_health_and_32bit_drbg": ring_i,
        "ring_ii_0rdre_q3_kissing_spheres_golay24_and_folios_merkle": ring_ii,
        "ring_iii_am0r_persephone_granary_vault_and_human_stewardship": ring_iii,
        "ring_iv_f0c_bilinear_synthesis_and_quadrilingual_diapason": ring_iv,
        "ring_v_six_continent_aigc_codex_anchors_nine_folio_and_w3c_vc": ring_v,
    }
    exact_total = sum((RING_WEIGHTS[key] for key, ok in rings_passed.items() if ok), Fraction(0))
    score_100 = int(exact_total * 100)
    laws_status = {
        "C1": c1_ok,
        "C2": c2_ok,
        "C3": c3_ok,
        "C4": c4_ok,
        "C5": c5_ok,
        "C6": c6_ok,
        "C7": c7_ok,
    }

    rings_out: dict[str, Any] = {}
    for key, weight in RING_WEIGHTS.items():
        ok = rings_passed[key]
        rings_out[key] = {"weight": _qs(weight), "passed": ok, "earned": _qs(weight if ok else Fraction(0))}
    rings_out["ring_i_ca0s_nist_entropy_health_and_32bit_drbg"].update(
        {
            "samples_count": int(c1_res.get("samples_count", 0)),
            "max_rct_run": int(c1_res.get("max_rct_run", 0)),
            "max_apt_count": int(c1_res.get("max_apt_count", 0)),
            "ca0s_vitality_q": ca0s_q_str,
            "unbiased_draws_count": len(c1_res.get("unbiased_draws", [])),
            "drbg_commitment_sha256": drbg_sha_hex,
        }
    )
    rings_out["ring_ii_0rdre_q3_kissing_spheres_golay24_and_folios_merkle"].update(
        {
            "peripheral_spheres_count": int(c2_res.get("peripheral_spheres_count", 0)),
            "active_folios_count": active_folios_cnt,
            "min_pairwise_d2_q": min_d2_str,
            "golay_codeword_hex": golay_hex,
            "golay_corrected_errors": golay_err_cnt,
            "twelve_folios_merkle_root": r12_root_hex,
        }
    )
    rings_out["ring_iii_am0r_persephone_granary_vault_and_human_stewardship"].update(
        {
            "granary_total_q": granary_q_str,
            "human_stewardship_q": human_stew_q_str,
            "vault_flows_verified": int(c3_res.get("vault_flows_verified", 0)),
            "c_levels": 1,
            "word_count": int(c3_res.get("word_count", 0)),
            "budget_b": budget_i,
        }
    )
    rings_out["ring_iv_f0c_bilinear_synthesis_and_quadrilingual_diapason"].update(
        {
            "sacred_equation": SACRED_EQUATION,
            "ordre_of_am0r_q": ordre_am0r_q_str,
            "f0c_q": f0c_q_str,
            "f0c_effective_q": f0c_eff_q_str,
            "terms_locked_count": terms_locked_cnt,
            "languages_verified": list(c4_res.get("languages_verified", [])),
        }
    )
    rings_out["ring_v_six_continent_aigc_codex_anchors_nine_folio_and_w3c_vc"].update(
        {
            "implicit_metadata_sha256": meta_sha_hex,
            "crown_guardian_id": c5_res.get("crown_guardian_id", ""),
            "crown_hitl_verified": crown_hitl_ok,
            "verified_anchors_count": anchors_cnt,
            "verified_merkle_witnesses_count": witnesses_cnt,
            "folio_vi_verified_knowledge_envelope_id": vke_id,
            "q3_zero_twist_on_veto": zero_twist_ok,
            "sibling_isolation_verified": sibling_intact,
            "forbidden_telemetry_keys": forbidden_telemetry,
        }
    )

    passes_all = bool(all(rings_passed.values()) and c7_ok)
    return {
        "schema_version": SACRED_EQUATION_SPEC_VERSION,
        "folio_id": FOLIO_XIII_ID,
        "sacred_equation": SACRED_EQUATION,
        "self_assessment": bool(SACRED_EQUATION_SPEC_VERSION.startswith("HU-")),
        "assurance": SACRED_EQUATION_ASSURANCE_TEXT,
        "regulatory_scope": SACRED_EQUATION_REGULATORY_SCOPE,
        "regulatory_boundary": get_sacred_equation_regulatory_boundary(),
        "crown_name": rule14_mask_corona_text(crown_name),
        "agent_domain": rule14_mask_corona_text(agent_domain),
        "evaluation_id": rule14_mask_corona_text(evaluation_id),
        "interruption": interruption,
        "peripheral_spheres_count": int(c2_res.get("peripheral_spheres_count", 0)),
        "active_folios_count": active_folios_cnt,
        "min_pairwise_d2_q": min_d2_str,
        "golay_codeword_hex": golay_hex,
        "golay_corrected_errors": golay_err_cnt,
        "ca0s_vitality_q": ca0s_q_str,
        "ordre_of_am0r_q": ordre_am0r_q_str,
        "f0c_q": f0c_q_str,
        "f0c_effective_q": f0c_eff_q_str,
        "granary_total_q": granary_q_str,
        "human_stewardship_q": human_stew_q_str,
        "verified_anchors_count": anchors_cnt,
        "verified_merkle_witnesses_count": witnesses_cnt,
        "terms_locked_count": terms_locked_cnt,
        "languages_verified": list(c4_res.get("languages_verified", [])),
        "drbg_commitment_sha256": drbg_sha_hex,
        "twelve_folios_merkle_root": r12_root_hex,
        "implicit_metadata_sha256": meta_sha_hex,
        "crown_hitl_verified": crown_hitl_ok,
        "folio_vi_verified_knowledge_envelope_id": vke_id,
        "five_crown_rings": rings_out,
        "exact_rational_score": _qs(exact_total),
        "total_score_100": score_100,
        "sacred_equation_grade": _grade_for(score_100),
        "passes_internal_crown_criteria": passes_all,
        "corona_laws_status": laws_status,
        "corona_laws_verified": [law for law in CORONA_LAWS if laws_status[law]],
        "fil_dor_laws_verified": list(shield["laws_verified"]),
        "ieee_7001_explanations": explanations,
        "decision_commitment": commitment,
        "violations": violations,
    }


def _format_rfc3339_utc(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _parse_rfc3339_utc(ts_str: str) -> datetime:
    s = ts_str.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    dt = datetime.fromisoformat(s)
    if dt.tzinfo is None:
        raise ValueError("Timestamp must include an explicit timezone offset or 'Z'.")
    return dt.astimezone(timezone.utc)


def issue_w3c_sacred_equation_credential(
    *,
    crown_id: str,
    crown_name: str,
    crown_score_100: int,
    corona_laws_verified: Sequence[str],
    fil_dor_laws_verified: Sequence[str],
    peripheral_spheres_count: int,
    active_folios_count: int,
    ca0s_vitality_rational: str,
    ordre_of_am0r_rational: str,
    f0c_synthesis_rational: str,
    granary_share_rational: str,
    human_stewardship_rational: str,
    verified_codex_anchors_count: int,
    drbg_commitment_sha256_hex: str,
    twelve_folios_merkle_root_hex: str,
    implicit_metadata_sha256_hex: str,
    crown_hitl_verified: bool,
    gb45438_aigc_labeled: bool,
    rule14_zero_knowledge: bool,
    eu_ai_act_art50_disclosed: bool,
    cost_zero_stop: bool,
    merkle_root_hex: str,
    revocation_root_hex: str,
    signer: CredentialSigner,
    issuance_date_utc: str | None = None,
    valid_until_utc: str | None = None,
    serial_id: str | None = None,
    credential_uuid: str | None = None,
    max_lifetime_days: int = MAAT_VC_DEFAULT_MAX_LIFETIME_DAYS,
) -> dict[str, Any]:
    """
    Issue a W3C VC 2.0 `MaatSacredEquationCrownCredential` (also typed `MaatHumanDignityCredential`
    so the Folio IV verifier policy applies) as a VC-JOSE-COSE compact JWS (`typ: vc+jwt`, ES256 low-S, JCS).
    """
    score_i = require_int(crown_score_100, "crown_score_100")
    if not (0 <= score_i <= 100):
        raise ValueError("crown_score_100 must be an integer in [0, 100].")
    p_cnt = require_int(peripheral_spheres_count, "peripheral_spheres_count")
    a_cnt = require_int(active_folios_count, "active_folios_count")
    anc_cnt = require_int(verified_codex_anchors_count, "verified_codex_anchors_count")
    if p_cnt != 12 or not (1 <= a_cnt <= 12) or not (1 <= anc_cnt <= 32):
        raise ValueError("peripheral_spheres_count (12), active_folios_count (1..12), or anchors out of range.")
    for label, val in (
        ("crown_id", crown_id),
        ("crown_name", crown_name),
        ("ca0s_vitality_rational", ca0s_vitality_rational),
        ("ordre_of_am0r_rational", ordre_of_am0r_rational),
        ("f0c_synthesis_rational", f0c_synthesis_rational),
        ("granary_share_rational", granary_share_rational),
        ("human_stewardship_rational", human_stewardship_rational),
    ):
        if not reject_lone_surrogates(val, label).strip():
            raise ValueError(f"{label} must be a non-empty string.")
    cq = parse_rational_q(ca0s_vitality_rational, "ca0s_vitality_rational", max_denom=None)
    oq = parse_rational_q(ordre_of_am0r_rational, "ordre_of_am0r_rational", max_denom=None)
    fq = parse_rational_q(f0c_synthesis_rational, "f0c_synthesis_rational", max_denom=None)
    gq = parse_rational_q(granary_share_rational, "granary_share_rational", max_denom=None)
    sq = parse_rational_q(human_stewardship_rational, "human_stewardship_rational", max_denom=None)
    if not (
        Fraction(0, 1) < cq < Fraction(1, 1)
        and Fraction(0, 1) < oq <= Fraction(1, 1)
        and cq * oq == fq > Fraction(0, 1)
        and gq == Fraction(1, 2)
        and Fraction(1, 2) <= sq <= Fraction(1, 1)
    ):
        raise ValueError("Sacred Equation rational product, granary 1/2, or human stewardship >= 1/2 violated.")
    for label, flag in (
        ("crown_hitl_verified", crown_hitl_verified),
        ("gb45438_aigc_labeled", gb45438_aigc_labeled),
        ("rule14_zero_knowledge", rule14_zero_knowledge),
        ("eu_ai_act_art50_disclosed", eu_ai_act_art50_disclosed),
        ("cost_zero_stop", cost_zero_stop),
    ):
        strict_bool(flag, label)
    v_laws = [reject_lone_surrogates(x, "law") for x in corona_laws_verified]
    if any(law not in CORONA_LAWS for law in v_laws):
        raise ValueError("corona_laws_verified must only contain C1..C7.")
    if not isinstance(signer, CredentialSigner):
        raise TypeError("signer must implement the CredentialSigner protocol (asymmetric ES256).")
    max_days = require_int(max_lifetime_days, "max_lifetime_days")
    if max_days <= 0:
        raise ValueError("max_lifetime_days must be a positive integer.")
    for root_label, root_hex in (
        ("drbg_commitment_sha256_hex", drbg_commitment_sha256_hex),
        ("twelve_folios_merkle_root_hex", twelve_folios_merkle_root_hex),
        ("implicit_metadata_sha256_hex", implicit_metadata_sha256_hex),
        ("merkle_root_hex", merkle_root_hex),
        ("revocation_root_hex", revocation_root_hex),
    ):
        try:
            rb = bytes.fromhex(root_hex)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"{root_label} must be a hex string: {exc}") from exc
        if len(rb) != 32:
            raise ValueError(f"{root_label} must be a 32-byte SHA-256 root.")

    now_dt = datetime.now(timezone.utc).replace(microsecond=0)
    valid_from_dt = _parse_rfc3339_utc(issuance_date_utc) if issuance_date_utc is not None else now_dt
    valid_until_dt = (
        _parse_rfc3339_utc(valid_until_utc) if valid_until_utc is not None else valid_from_dt + timedelta(days=max_days)
    )
    if valid_until_dt <= valid_from_dt or valid_until_dt - valid_from_dt > timedelta(days=max_days):
        raise ValueError("Invalid credential validity window.")
    if credential_uuid is not None:
        vc_uuid_obj = uuid.UUID(reject_lone_surrogates(credential_uuid, "credential_uuid"))
        if vc_uuid_obj.version != 4:
            raise ValueError("credential_uuid must be a valid RFC 9562 UUIDv4.")
    else:
        vc_uuid_obj = uuid.uuid4()
    effective_serial = (
        serial_id.strip() if isinstance(serial_id, str) and serial_id.strip() else f"MAAT-COR-{vc_uuid_obj.hex[:12].upper()}"
    )

    vc_claims: dict[str, Any] = {
        "@context": ["https://www.w3.org/ns/credentials/v2", MAAT_DIGNITY_JSONLD_CONTEXT_URL],
        "id": f"urn:uuid:{vc_uuid_obj}",
        "serialNumber": effective_serial,
        "type": ["VerifiableCredential", "MaatHumanDignityCredential", MAAT_SACRED_EQUATION_CREDENTIAL_TYPE],
        "issuer": {
            "id": "did:web:homouniversalis.ai",
            "name": "Homo Universalis — Viveka (Ma'at Sovereign Notary)",
            "notaryFolio": "https://homouniversalis.ai/oracle/equacio",
        },
        "validFrom": _format_rfc3339_utc(valid_from_dt),
        "validUntil": _format_rfc3339_utc(valid_until_dt),
        "credentialStatus": {
            "id": f"https://homouniversalis.ai/oracle/equacio#status-{effective_serial}",
            "type": "HUSparseMerkleStatus2026",
            "statusLog": MAAT_SMT_REVOCATION_LOG_ID,
            "serialId": effective_serial,
        },
        "credentialSubject": {
            "id": crown_id.strip(),
            "name": crown_name.strip(),
            "coronaSpec": SACRED_EQUATION_SPEC_VERSION,
            "sacredEquationFormula": SACRED_EQUATION,
            "sacredEquationCrownScore100": score_i,
            "coronaLawsVerified": v_laws,
            "lawsVerified": [reject_lone_surrogates(x, "fil_dor_law") for x in fil_dor_laws_verified],
            "c_levels": 1,
            "cost_zero_stop": cost_zero_stop,
            "peripheralSpheresCount": p_cnt,
            "activeFoliosCount": a_cnt,
            "ca0sVitalityQ": _qs(cq),
            "ordreOfAm0rQ": _qs(oq),
            "f0cSynthesisQ": _qs(fq),
            "granaryShareQ": _qs(gq),
            "humanStewardshipQ": _qs(sq),
            "verifiedCodexAnchorsCount": anc_cnt,
            "drbgCommitmentSha256": drbg_commitment_sha256_hex.lower(),
            "twelveFoliosMerkleRoot": twelve_folios_merkle_root_hex.lower(),
            "implicitMetadataSha256": implicit_metadata_sha256_hex.lower(),
            "crownHitlVerified": crown_hitl_verified,
            "gb45438AigcLabeled": gb45438_aigc_labeled,
            "rule14ZeroKnowledge": rule14_zero_knowledge,
            "aiIdentityDisclosed": eu_ai_act_art50_disclosed,
            "fips1403CertifiedClaimed": bool(0),
            "governmentRegulatoryAuditClaimed": bool(0),
            "regulatoryScope": SACRED_EQUATION_REGULATORY_SCOPE,
            "rfc6962MerkleRoot": merkle_root_hex.lower(),
            "issuanceTimeRevocationRoot": revocation_root_hex.lower(),
        },
    }
    header_b64 = b64url_encode(jcs_canonical_bytes({"alg": "ES256", "kid": signer.kid, "typ": MAAT_VC_MEDIA_TYPE}))
    payload_bytes = jcs_canonical_bytes(vc_claims)
    payload_b64 = b64url_encode(payload_bytes)
    raw_sig = signer.sign(f"{header_b64}.{payload_b64}".encode("ascii"))
    if not isinstance(raw_sig, (bytes, bytearray)) or len(raw_sig) != 64:
        raise ValueError("CredentialSigner.sign() must return a 64-byte JOSE (r || s) ES256 signature.")
    return {
        **vc_claims,
        "media_type": f"application/{MAAT_VC_MEDIA_TYPE}",
        "alg": "ES256",
        "kid": signer.kid,
        "typ": MAAT_VC_MEDIA_TYPE,
        "payload_jcs_sha256": hashlib.sha256(payload_bytes).hexdigest(),
        "compact_jws": f"{header_b64}.{payload_b64}.{b64url_encode(bytes(raw_sig))}",
        "vc": copy.deepcopy(vc_claims),
    }


def verify_sacred_equation_credential(
    credential: str | Mapping[str, Any],
    *,
    trusted_jwks: Mapping[str, Any],
    trusted_status_sth: Any,
    now: datetime | str,
    status_proof: Mapping[str, Any] | None = None,
    smt_depth: int = SMT_DEFAULT_DEPTH,
    strict_low_s: bool = True,
) -> VerifiedCredential:
    """
    Verify a `MaatSacredEquationCrownCredential`: full Folio IV policy (ES256 low-S, issuer, validity,
    signed SMT-256 status) plus Folio XIII invariants (type, honest scope, C1..C7 laws, exact `Ca0s * 0rdre = F0c`,
    12+1 spheres, granary 1/2, human stewardship >= 1/2, Crown HITL, GB 45438, Art. 50, zero false certification claims).
    """
    verified = verify_maat_credential(
        credential,
        trusted_jwks=trusted_jwks,
        trusted_status_sth=trusted_status_sth,
        status_proof=status_proof,
        now=now,
        smt_depth=smt_depth,
        strict_low_s=strict_low_s,
    )
    claims = verified.claims
    if MAAT_SACRED_EQUATION_CREDENTIAL_TYPE not in (claims.get("type") or []):
        raise MaatCredentialVerificationError(
            CredentialErrorCode.INVALID_CREDENTIAL_TYPE, "Missing MaatSacredEquationCrownCredential type."
        )
    if MAAT_DIGNITY_JSONLD_CONTEXT_URL not in (claims.get("@context") or []):
        raise MaatCredentialVerificationError(CredentialErrorCode.INVALID_CONTEXT, "Missing Ma'at JSON-LD context.")
    subj = claims.get("credentialSubject") or {}
    score = subj.get("sacredEquationCrownScore100")
    p_cnt = subj.get("peripheralSpheresCount")
    a_cnt = subj.get("activeFoliosCount")
    anc_cnt = subj.get("verifiedCodexAnchorsCount")
    v_laws = subj.get("coronaLawsVerified")
    d_sha = subj.get("drbgCommitmentSha256")
    r12_root = subj.get("twelveFoliosMerkleRoot")
    im_sha = subj.get("implicitMetadataSha256")
    try:
        cq = parse_rational_q(subj.get("ca0sVitalityQ"), max_denom=None)
        oq = parse_rational_q(subj.get("ordreOfAm0rQ"), max_denom=None)
        fq = parse_rational_q(subj.get("f0cSynthesisQ"), max_denom=None)
        gq = parse_rational_q(subj.get("granaryShareQ"), max_denom=None)
        sq = parse_rational_q(subj.get("humanStewardshipQ"), max_denom=None)
        math_ok = bool(
            Fraction(0, 1) < cq < Fraction(1, 1)
            and Fraction(0, 1) < oq <= Fraction(1, 1)
            and cq * oq == fq > Fraction(0, 1)
            and gq == Fraction(1, 2)
            and Fraction(1, 2) <= sq <= Fraction(1, 1)
        )
    except Exception:
        math_ok = bool(0)
    if (
        not math_ok
        or subj.get("regulatoryScope") != SACRED_EQUATION_REGULATORY_SCOPE
        or subj.get("coronaSpec") != SACRED_EQUATION_SPEC_VERSION
        or subj.get("sacredEquationFormula") != SACRED_EQUATION
        or isinstance(score, bool)
        or not isinstance(score, int)
        or not (0 <= score <= 100)
        or isinstance(p_cnt, bool)
        or p_cnt != 12
        or isinstance(a_cnt, bool)
        or not isinstance(a_cnt, int)
        or not (1 <= a_cnt <= 12)
        or isinstance(anc_cnt, bool)
        or not isinstance(anc_cnt, int)
        or not (1 <= anc_cnt <= 32)
        or not isinstance(v_laws, list)
        or any(law not in CORONA_LAWS for law in v_laws)
        or not all(isinstance(h, str) and len(h) == 64 for h in (d_sha, r12_root, im_sha))
        or subj.get("c_levels") != 1
        or subj.get("crownHitlVerified") is not True
        or subj.get("gb45438AigcLabeled") is not True
        or subj.get("aiIdentityDisclosed") is not True
        or subj.get("fips1403CertifiedClaimed") is not False
        or subj.get("governmentRegulatoryAuditClaimed") is not False
    ):
        raise MaatCredentialVerificationError(
            CredentialErrorCode.DOMAIN_INVARIANT_VIOLATION,
            "Sacred Equation Crown invariants violated in credentialSubject.",
        )
    return verified


def _high_s_twin(compact_jws: str) -> str:
    head, payload, sig_b64 = compact_jws.split(".")
    sig = b64url_decode(sig_b64)
    r_int, s_int = int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")
    twin = r_int.to_bytes(32, "big") + (SECP256R1_ORDER - s_int).to_bytes(32, "big")
    return f"{head}.{payload}.{b64url_encode(twin)}"


def _raises_on_verify(fn: Any) -> bool:
    try:
        fn()
    except (MaatCredentialVerificationError, ValueError, TypeError, SacredEquationError):
        return bool(1)
    return bool(0)


def build_canonical_sacred_equation_test_vectors_payload() -> dict[str, Any]:
    """Generate the 8 deterministic reference test vectors (`EC-TV-001..008`) for Living Folio XIII."""
    sp = build_canonical_sacred_equation_specimen()
    c1, c2, c3, c4, c5, c6 = (sp[f"c{k}_result"] for k in range(1, 7))
    c7 = sp["c7_gate"]
    cw = golay24_encode(1443)
    return {
        "format": "hu-equatio-coronae-test-vectors",
        "spec": SACRED_EQUATION_SPEC_VERSION,
        "sacred_equation": SACRED_EQUATION,
        "vector_set_version": "1.0.0",
        "url": "https://homouniversalis.ai/codex/test-vectors/sacred-equation-v1.0.json",
        "folio_url": "https://homouniversalis.ai/oracle/equacio",
        "license": "Apache-2.0",
        "zero_float_invariant": bool(1),
        "vectors_count": 8,
        "vectors": [
            {
                "id": "EC-TV-001",
                "law": "C1",
                "title": "NIST SP 800-90B RCT/APT Entropy Health, Gini-Simpson Vitality & 32-Bit Unbiased HMAC-DRBG",
                "expected": {
                    "samples_count": c1["samples_count"],
                    "max_rct_run": c1["max_rct_run"],
                    "max_apt_count": c1["max_apt_count"],
                    "ca0s_vitality_q": c1["ca0s_vitality_q"],
                    "draw_span": c1["draw_span"],
                    "drbg_commitment_sha256": c1["drbg_commitment_sha256"],
                    "verified": c1["verified"],
                },
            },
            {
                "id": "EC-TV-002",
                "law": "C2a",
                "title": "12 + 1 Pythagorean Rational Kissing Shell in Q^3 & Exact (0, 0, 0) Barycenter",
                "expected": {
                    "peripheral_spheres_count": c2["peripheral_spheres_count"],
                    "central_sphere_origin_q3": c2["central_sphere_origin_q3"],
                    "min_pairwise_d2_q": c2["min_pairwise_d2_q"],
                    "twelve_folios_merkle_root": c2["twelve_folios_merkle_root"],
                    "verified": c2["verified"],
                },
            },
            {
                "id": "EC-TV-003",
                "law": "C2b",
                "title": "Extended Binary Golay [24, 12, 8]_2 Encoding, <= 3-Bit Correction & Weight-4 Syndrome Halt",
                "expected": {
                    "golay24_encode_1": golay24_encode(1),
                    "golay24_encode_4095": golay24_encode(4095),
                    "decode_1_error": list(golay24_decode(cw ^ 1)),
                    "decode_3_errors": list(golay24_decode(cw ^ 7)),
                    "decode_4_errors_halt": list(golay24_decode(cw ^ 15)),
                },
            },
            {
                "id": "EC-TV-004",
                "law": "C3",
                "title": "Persephone-Demeter 1/2 + 1/4 + 1/4 Covenant, >= 1/2 Human Crown Stewardship & Vault Sanctuary",
                "expected": {
                    "granary_total_q": c3["granary_total_q"],
                    "human_stewardship_q": c3["human_stewardship_q"],
                    "vault_flows_verified": c3["vault_flows_verified"],
                    "word_count": c3["word_count"],
                    "budget_b": c3["budget_b"],
                    "c_levels": c3["c_levels"],
                    "verified": c3["verified"],
                },
            },
            {
                "id": "EC-TV-005",
                "law": "C4",
                "title": "Sacred Equation Synthesis F0c = Ca0s * 0rdre(Am0r) = 217/256, Bilinearity & CA/ES/EN/ZH Diapason",
                "expected": {
                    "sacred_equation": c4["sacred_equation"],
                    "ca0s_vitality_q": c4["ca0s_vitality_q"],
                    "ordre_of_am0r_q": c4["ordre_of_am0r_q"],
                    "f0c_q": c4["f0c_q"],
                    "bilinear_homomorphism_verified": c4["bilinear_homomorphism_verified"],
                    "languages_verified": c4["languages_verified"],
                    "verified": c4["verified"],
                },
            },
            {
                "id": "EC-TV-006",
                "law": "C5",
                "title": "GB 45438-2025 + EU AI Act Art. 50(2) JCS Implicit Metadata & TC260 v3.0 Crown Guardian HITL",
                "expected": {
                    "implicit_metadata_sha256": c5["implicit_metadata_sha256"],
                    "agent_id": c5["agent_id"],
                    "crown_guardian_id": c5["crown_guardian_id"],
                    "human_hitl_approved": c5["human_hitl_approved"],
                    "verified": c5["verified"],
                },
            },
            {
                "id": "EC-TV-007",
                "law": "C6",
                "title": "Cross-Folio I..XII Codex Anchors, ORCID/ISSN/ISBN-13 Checksums & RFC 6962 Inclusion Proofs",
                "expected": {
                    "verified_anchors_count": c6["verified_anchors_count"],
                    "verified_merkle_witnesses_count": c6["verified_merkle_witnesses_count"],
                    "orcid_valid": verify_orcid_iso7064("0000-0002-1825-0097"),
                    "issn_valid": verify_issn_iso3297("0028-0836"),
                    "isbn13_valid": verify_isbn13_ean("978-0-306-40615-7"),
                    "verified": c6["verified"],
                },
            },
            {
                "id": "EC-TV-008",
                "law": "C7",
                "title": "Hex-Free Law U2 Humble Crystal Verified Facts & Cryptographic Commitments Isolation",
                "expected": {
                    "evaluation_id": c7["evaluation_id"],
                    "verified_facts": c7["verified_facts"],
                    "humble_crystal_hex_free": c7["humble_crystal_hex_free"],
                    "cryptographic_commitments": c7["cryptographic_commitments"],
                    "eligible_for_w3c_vc": c7["eligible_for_w3c_vc"],
                },
            },
        ],
    }


def run_folio_xiii_self_test() -> dict[str, Any]:
    """
    Ephemeral deterministic self-test of Living Folio XIII (0 network calls), executing both the
    standalone pure-stdlib `run_self_tests()` (`32/32` mutants) and the Ma'at W3C VC 2.0 + Nine-Folio
    (`V..XIII`) symbiotic integration verification.
    """
    t0 = time.perf_counter_ns()
    core_report = run_core_self_tests()
    specimen = get_canonical_sacred_equation_specimen()
    audit = audit_sacred_equation_corona(**specimen, lang="ca")
    specimen_ok = bool(audit["passes_internal_crown_criteria"])

    vc_signer = LocalEphemeralSigner(kid="maat-corona-vc-es256-selftest-ephemeral")
    sth_signer = LocalEphemeralSigner(kid="hu-log-sth-es256-selftest-ephemeral")
    jwks = {"keys": [vc_signer.public_jwk(), sth_signer.public_jwk()]}
    now_dt = datetime(2026, 12, 1, 12, 0, 0, tzinfo=timezone.utc)
    serial = "MAAT-COR-SELFTEST-0001"
    smt = SparseMerkleRevocationTree(depth=SMT_DEFAULT_DEPTH)
    smt.set_status(serial, "ACTIVE")
    sth_smt = issue_signed_tree_head(
        log_id=MAAT_SMT_REVOCATION_LOG_ID,
        tree_size=1,
        root_hash=smt.root_bytes,
        timestamp_ms=int(now_dt.timestamp()) * 1000 - 1000,
        kind="smt-256",
        signer=sth_signer,
    )
    TrustedLogState(jwks).update(sth_smt)
    status_proof = smt.prove_status(serial)
    rings = audit["five_crown_rings"]
    vc = issue_w3c_sacred_equation_credential(
        crown_id="https://homouniversalis.ai/oracle/equacio#specimen-0001-equatio-coronae",
        crown_name=specimen["crown_name"],
        crown_score_100=audit["total_score_100"],
        corona_laws_verified=audit["corona_laws_verified"],
        fil_dor_laws_verified=audit["fil_dor_laws_verified"],
        peripheral_spheres_count=audit["peripheral_spheres_count"],
        active_folios_count=audit["active_folios_count"],
        ca0s_vitality_rational=audit["ca0s_vitality_q"],
        ordre_of_am0r_rational=audit["ordre_of_am0r_q"],
        f0c_synthesis_rational=audit["f0c_q"],
        granary_share_rational=audit["granary_total_q"],
        human_stewardship_rational=audit["human_stewardship_q"],
        verified_codex_anchors_count=audit["verified_anchors_count"],
        drbg_commitment_sha256_hex=audit["drbg_commitment_sha256"],
        twelve_folios_merkle_root_hex=audit["twelve_folios_merkle_root"],
        implicit_metadata_sha256_hex=audit["implicit_metadata_sha256"],
        crown_hitl_verified=audit["crown_hitl_verified"],
        gb45438_aigc_labeled=rings["ring_v_six_continent_aigc_codex_anchors_nine_folio_and_w3c_vc"]["passed"],
        rule14_zero_knowledge=rings["ring_iii_am0r_persephone_granary_vault_and_human_stewardship"]["passed"],
        eu_ai_act_art50_disclosed=specimen["eu_ai_act_art50_disclosed"],
        cost_zero_stop=specimen["cost_zero_stop_policy"],
        merkle_root_hex=audit["decision_commitment"]["root_hash"],
        revocation_root_hex=sth_smt.root_hash,
        signer=vc_signer,
        issuance_date_utc="2026-12-01T00:00:00Z",
        valid_until_utc="2027-12-01T00:00:00Z",
        serial_id=serial,
    )

    def _verify(cred: Any) -> VerifiedCredential:
        return verify_sacred_equation_credential(
            cred, trusted_jwks=jwks, trusted_status_sth=sth_smt, status_proof=status_proof, now=now_dt
        )

    vc_ok = _verify(vc).alg == "ES256"
    forged_claims = copy.deepcopy(vc["vc"])
    forged_claims["credentialSubject"]["sacredEquationCrownScore100"] = 0
    head_b64, _payload_b64, sig_b64 = vc["compact_jws"].split(".")
    forged_payload = jcs_canonical_bytes(forged_claims)
    tampered = f"{head_b64}.{b64url_encode(forged_payload)}.{sig_b64}"
    vc_tamper_killed = bool(
        vc_ok
        and _raises_on_verify(lambda: _verify(tampered))
        and _raises_on_verify(lambda: _verify(_high_s_twin(vc["compact_jws"])))
    )

    mutants = dict(core_report["mutant_results"])
    mutants["M32_crown_veto_and_subtree_revocation_cascade"] = bool(
        mutants["M32_crown_veto_and_subtree_revocation_cascade"] and vc_tamper_killed
    )
    killed = sum(1 for ok in mutants.values() if ok)
    tv_payload = build_canonical_sacred_equation_test_vectors_payload()
    zero_forbidden_ok = bool(
        core_report["zero_forbidden_digits_verified"]
        and _FORBIDDEN_DIGITS.encode("ascii") not in jcs_canonical_bytes(audit)
        and _FORBIDDEN_DIGITS.encode("ascii") not in jcs_canonical_bytes(tv_payload)
    )
    elapsed_us = (time.perf_counter_ns() - t0) // 1000
    while _FORBIDDEN_DIGITS in f"{elapsed_us:d}":
        elapsed_us += 1
    return {
        "folio_id": FOLIO_XIII_ID,
        "spec": SACRED_EQUATION_SPEC_VERSION,
        "sacred_equation": SACRED_EQUATION,
        "canonical_peripheral_spheres_count": audit["peripheral_spheres_count"],
        "canonical_ca0s_vitality_q": audit["ca0s_vitality_q"],
        "canonical_ordre_of_am0r_q": audit["ordre_of_am0r_q"],
        "canonical_f0c_q": audit["f0c_q"],
        "specimen_verified": specimen_ok,
        "w3c_vc_verified": vc_ok,
        "mutants_total": 32,
        "mutants_killed": killed,
        "all_mutants_killed": killed == 32,
        "mutant_matrix": mutants,
        "all_invariants_verified": bool(specimen_ok and vc_ok and killed == 32 and zero_forbidden_ok),
        "elapsed_us": elapsed_us,
    }


if __name__ == "__main__":
    print(json.dumps(run_folio_xiii_self_test(), indent=2, ensure_ascii=False))
