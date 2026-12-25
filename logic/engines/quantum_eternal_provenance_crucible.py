# SPDX-FileCopyrightText: 2026 David Porto Baraldés (Homo Universalis / Viveka)
# SPDX-License-Identifier: Apache-2.0
"""
Living Folio VIII of Leonardo da Vinci (`logic/engines/quantum_eternal_provenance_crucible.py`):
HU-ETERNAL-PROVENANCE v1.0 — The Post-Quantum Zero-Float Triple Sovereign Seal & C2PA-MCP
Renaissance Symbiotic Co-Creation Notary (8th Immortal Vertex 8/8 of the Stella Octangula).

  1. P1 — Post-Quantum Triple Sovereign Seal:
     - Classical NIST P-256 JOSE ES256 canonical low-S (`RFC 6979` + `RFC 7518` over `RFC 8785` JCS,
       byte-identical to OpenSSL deterministic ECDSA),
     - Post-Quantum stateless hash `WOTS+-SHA256` (`w = 16`, `67` chains, 4-leaf `RFC 6962` key tree),
     - Post-Quantum exact `NIST FIPS 204` cyclotomic ring `NTT` Schnorr-Lyubashevsky witness over
       `Z_8380417[X]/(X^256 + 1)` (`zeta = 1753`, `256^-1 = 8347681`, `||z_i||_inf <= 131040`).
  2. P2/P3 — Symbiotic Human-AI Co-Creation, Anti-Impersonation & Content-ID Commons Hygiene:
     - Enforces strictly positive rational human authorship (`0 < H_human <= 1` in `Q`), stage weight
       conservation (`sum == 1`), AI commercial-license SHA-256 proofs, acoustic Silk ceiling (`dBTP <= -1`),
       fail-closed rejection of living-voice cloning prompts & biometric vectors, and blocks Content-ID
       fingerprinting claims on AI-synthesized audio stems.
  3. P4 — C2PA <-> MCP <-> A2A RFC 6962 Merkle-DAG Continuity & Intimate Draft Sanctuary:
     - Position-bound `O(log N)` dyadic `RFC 6962` inclusion proofs across creative hops, mandatory
       `EU AI Act Art. 50(2)` synthetic content disclosure, salted SHA-256 blinding (`c_levels == 1`) of
       unpublished human rough drafts, and Folio VI `VerifiedKnowledgeEnvelope` binding.
  4. P5/P6 — Zero-Float Rational Royalty Conservation, Rule 14 ZK & Four-Folio Moral Veto Cascade:
     - Exact `fractions.Fraction` royalty conservation (`sum == 1`), `0 <= L <= B` load homeostasis,
       fixed-point Rule 14 Zero-Knowledge masking (`M(M(x)) == M(x)`), and instant collateral-free
       `AUTHOR_MORAL_VETO` / `COST_ZERO_STOP` subtree revocation coupled to Folio V `Twist = 0` in `Q^3`.
  5. P7 — RFC 6962 Per-Request Commitment, IEEE 7001-2021 Five-Audience Explainability & W3C VC 2.0
     `MaatEternalProvenanceCredential` (`vc+jwt`, ES256 low-S, RFC 8785 JCS, SMT-256).

Honest scope (`WO-13`): an algorithmic, post-quantum cryptographic and symbiotic provenance SELF-ASSESSMENT.
It is not a certified hardware security module (FIPS 140-3 / Common Criteria), not formal NIST CAVP FIPS 204
parameter-set certification, not legal copyright registration advice, and not a physical safety-rated function.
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

from cryptography.hazmat.primitives.asymmetric import ec

import sys as _hu_sy; _hu_sy.path.append(__file__.rsplit("/", 1)[0] + "/../..")
from logic.crypto.es256 import SECP256R1_ORDER, sign_jose_es256_low_s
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
    jcs_canonical_bytes,
    verify_inclusion,
    verify_maat_credential,
)
from logic.engines.sovereign_shield_engine import (
    audit_cognitive_sovereignty,
    generate_rfc6962_inclusion_proof,
    sanitize_three_rings_zk,
)
from logic.provenance.quantum_eternal_provenance_core import (
    ACOUSTIC_SILK_MASTERING,
    AI_INSTRUMENTAL_SYNTHESIS,
    AUTHOR_MORAL_VETO,
    COST_ZERO_STOP,
    HUMAN_LYRIC_GENESIS,
    HUMAN_SURGICAL_STEM_EDIT,
    PROTOCOL_VERSION,
    AuthorshipSlopOrLicenseError,
    C2paIntegrityOrDisclosureError,
    C2paMcpProvenanceHop,
    ContentIdAbuseError,
    CreativeContributionStage,
    EternalRevocationRegistry,
    ImpersonationOrBiometricError,
    ProvenanceError,
    RevokedProvenanceError,
    RoyaltyOrBudgetError,
    SignatureVerificationError,
    TripleSovereignKeyring,
    append_c2pa_mcp_provenance_hop,
    blind_human_rough_draft,
    intt_256,
    ntt_256,
    p256_sign_es256,
    partition_symbiotic_royalties_and_energy,
    rule14_mask_provenance_text,
    run_self_tests as run_core_self_tests,
    scan_impersonation_and_biometric_hazards,
    seal_eternal_provenance_envelope,
    verify_eternal_provenance_envelope,
)
from logic.provenance.temple_folio_viii_adapter import (
    TempleEternalProvenanceCoordinator,
    eternal_provenance_to_verified_knowledge_envelope,
)
from logic.robotics.embodied_edge_core import scan_forbidden_telemetry, strict_bool, to_fraction

__all__ = [
    "ETERNAL_PROVENANCE_ASSURANCE_TEXT",
    "ETERNAL_PROVENANCE_DECISION_LOG_ID",
    "ETERNAL_PROVENANCE_INTERRUPTIONS",
    "ETERNAL_PROVENANCE_LAWS",
    "ETERNAL_PROVENANCE_REGULATORY_SCOPE",
    "ETERNAL_PROVENANCE_SPEC_VERSION",
    "FOLIO_VIII_ID",
    "IEEE_7001_AUDIENCES",
    "MAAT_ETERNAL_PROVENANCE_CREDENTIAL_TYPE",
    "PROTOCOL_VERSION",
    "RING_WEIGHTS",
    "audit_quantum_eternal_provenance",
    "build_eternal_provenance_ieee7001_explanations",
    "get_canonical_eternal_provenance_specimen",
    "get_eternal_provenance_regulatory_boundary",
    "issue_w3c_eternal_provenance_credential",
    "run_folio_viii_self_test",
    "verify_eternal_provenance_credential",
]

# ============================================================================
# SECTION 0 — IDENTITY, HONEST SCOPE & CONSTANTS (ZERO FLOAT)
# ============================================================================

FOLIO_VIII_ID: Final[str] = "folio-VIII-quantum-eternal-provenance"
ETERNAL_PROVENANCE_SPEC_VERSION: Final[str] = "HU-ETERNAL-PROVENANCE/v1.0"
ETERNAL_PROVENANCE_LAWS: Final[tuple[str, ...]] = ("P1", "P2", "P3", "P4", "P5", "P6", "P7")
MAAT_ETERNAL_PROVENANCE_CREDENTIAL_TYPE: Final[str] = "MaatEternalProvenanceCredential"
ETERNAL_PROVENANCE_DECISION_LOG_ID: Final[str] = "hu-eternal-provenance-commitment-2026"
ETERNAL_PROVENANCE_REGULATORY_SCOPE: Final[str] = (
    "algorithmic_post_quantum_c2pa_mcp_provenance_self_assessment_not_hsm_not_legal_copyright_advice"
)
ETERNAL_PROVENANCE_ASSURANCE_TEXT: Final[str] = (
    "self-assessed algorithmic and post-quantum cryptographic conformity of Triple-Anchor C2PA <-> MCP "
    "co-creation provenance, human authorship ratio, Content-ID commons hygiene and RFC 6962 lineage; "
    "not a certified hardware security module, not NIST CAVP certification, not legal copyright advice "
    "and not a physical safety-rated function; verify the signature and recompute independently"
)
ETERNAL_PROVENANCE_INTERRUPTIONS: Final[tuple[str, ...]] = ("none", "author_moral_veto", "cost_zero_stop")

_REGULATORY_BOUNDARY: Final[dict[str, Any]] = {
    "covered_by_this_self_assessment": [
        "EU AI Act (EU) 2024/1689 Art. 50(2): machine-readable disclosure of AI-assisted audio/creative synthesis across C2PA, MCP and A2A hops",
        "EU AI Act Art. 12 record-keeping themes: every creative stage, MCP hop and revocation committed as a domain-separated RFC 6962 leaf",
        "IEEE 7001-2021: descriptive explanations for five stakeholder audiences (alignment, not certification)",
        "GDPR Art. 5(1)(c) data minimisation & Rule 14 Zero-Knowledge: unpublished human rough drafts salted-blinded at c_levels = 1 and PII scrubbed idempotently",
        "Triple Sovereign Seal in pure Python stdlib: NIST P-256 JOSE ES256 canonical low-S (RFC 8785 JCS + RFC 7515 JWS + RFC 7518, byte-identical to OpenSSL deterministic ECDSA) + stateless WOTS+-SHA256 (w=16, 67 chains) + exact cyclotomic ring NTT witness over Z_8380417[X]/(X^256+1)",
        "Commons & identity ethics: strictly positive rational human authorship (0 < H_human <= 1), anti-voice-cloning gate, and Content-ID fingerprinting blocked on AI-synthesized stems",
    ],
    "outside_this_self_assessment": [
        "Hardware cryptographic module certification (FIPS 140-3, Common Criteria) and formal NIST CAVP ML-DSA parameter-set validation",
        "Statutory copyright registration or legal counsel before national intellectual property offices (human author responsibility)",
        "Physical safety of an embodied host: ISO 10218, ISO 13482, ISO/TS 15066, Regulation (EU) 2023/1230 (manufacturer)",
    ],
    "safety_rated_function": False,
    "certified_hardware_security_module": False,
    "nist_cavp_certified_implementation": False,
    "legal_copyright_registration_advice": False,
    "clinical_or_medical_device": False,
}

# Five Eternal Provenance Rings: exact rational weights summing to 1 (25 + 20 + 20 + 20 + 15 = 100).
RING_WEIGHTS: Final[dict[str, Fraction]] = {
    "ring_i_post_quantum_triple_sovereign_seal": Fraction(1, 4),
    "ring_ii_symbiotic_authorship_and_anti_impersonation": Fraction(1, 5),
    "ring_iii_c2pa_mcp_merkle_dag_and_draft_sanctuary": Fraction(1, 5),
    "ring_iv_rational_royalty_zk_and_moral_veto_cascade": Fraction(1, 5),
    "ring_v_rfc6962_ieee7001_eu_ai_act_w3c_vc": Fraction(3, 20),
}

_CANONICAL_ETERNAL_PROVENANCE_SPECIMEN: Final[dict[str, Any]] = {
    "work_title": "Lux in Tenebris Lucet",
    "artist_name": "Homo Universalis",
    "human_author": "David Porto Baraldés",
    "agent_domain": "homouniversalis.ai",
    "upc": "5064173370631",
    "true_peak_dbtp_q": "-11/10",
    "highpass_hz": 35,
    "human_authorship_q": "3/4",
    "lyric_genesis_weight_q": "3/8",
    "ai_synthesis_weight_q": "1/4",
    "surgical_edit_weight_q": "1/4",
    "silk_mastering_weight_q": "1/8",
    "creative_prompt_summary": "Sacred Renaissance Latin-Catalan choral-orchestral hymn arranged under human direction.",
    "downstream_disclosure_text": "I am an AI provenance notary. Work UPC 5064173370631 preserves 3/4 human authorship at -11/10 dBTP and 35 Hz.",
    "content_id_fingerprinting_claimed": False,
    "eu_ai_act_art50_disclosed": True,
    "ai_commercial_license_verified": True,
    "rough_draft_blinded_c_levels_1": True,
    "royalty_shares_q": {"human_composer_author": "3/4", "symbiotic_granary_commons": "1/4"},
    "load_l_q": "3/10",
    "budget_b": 250,
    "interruption": "none",
    "cost_zero_stop_policy": True,
    "telemetry_fields": {"c2pa_mcp_hops": 5, "wots_tree_leaves": 4},
}


def _qs(value: Fraction) -> str:
    return str(value)


def get_canonical_eternal_provenance_specimen() -> dict[str, Any]:
    """Deep copy of Canonical Specimen #0001 ('Lux in Tenebris Lucet', UPC 5064173370631)."""
    return copy.deepcopy(_CANONICAL_ETERNAL_PROVENANCE_SPECIMEN)


def get_eternal_provenance_regulatory_boundary() -> dict[str, Any]:
    """Deep copy of the honest regulatory boundary declaration (`WO-13`)."""
    return copy.deepcopy(_REGULATORY_BOUNDARY)


# ============================================================================
# SECTION I — IEEE 7001 EXPLANATIONS & RFC 6962 COMMITMENT
# ============================================================================


def build_eternal_provenance_ieee7001_explanations(summary: Mapping[str, Any], *, lang: str = "ca") -> dict[str, str]:
    """Descriptive explanations for the five IEEE 7001-2021 stakeholder audiences (zero directives, WO-17)."""
    vetoed = bool(summary.get("veto_triggered"))
    seals = summary.get("seals_passed", 0)
    h_q = summary.get("human_authorship_q", "3/4")
    if lang == "es":
        companion = "Soy un sistema de inteligencia artificial, no una persona. " + (
            "He aplicado el veto moral de autoría, revocado la rama derivada y llevado el movimiento a cero exacto."
            if vetoed
            else f"La obra conserva proporción humana exacta ({h_q}), borrador íntimo protegido y triple sello poscuántico ({seals}/3)."
        )
    elif lang == "en":
        companion = "I am an artificial intelligence system, not a person. " + (
            "I applied the author moral veto, revoked the derived branch and brought motion to an exact zero."
            if vetoed
            else f"The work preserves exact human authorship ({h_q}), a shielded rough draft and a triple post-quantum seal ({seals}/3)."
        )
    else:
        companion = "Soc un sistema d'intel·ligència artificial, no una persona. " + (
            "He aplicat el veto moral d'autoria, he revocat la branca derivada i he portat el moviment al zero exacte."
            if vetoed
            else f"L'obra preserva proporció d'autoria humana exacta ({h_q}), esborrany íntim blindat i triple segell post-quàntic ({seals}/3)."
        )
    return {
        "companion_human": companion,
        "bystander_public": (
            f"AI-assisted creative provenance notary under the {ETERNAL_PROVENANCE_SPEC_VERSION} self-assessment; "
            f"upc={summary.get('upc')}; content_id_claimed={summary.get('content_id_claimed')}; interruption={summary.get('interruption')}."
        ),
        "safety_engineer": (
            f"seals_passed={seals}/3 (ES256+WOTS++RingNTT); openssl_es256_parity={summary.get('openssl_es256_parity')}; "
            f"ntt_negacyclic_exact={summary.get('ntt_negacyclic_exact')}; q3_zero_twist_on_veto={summary.get('q3_zero_twist_on_veto')}; "
            "supervisory cryptographic software layer, not a safety-rated function or certified HSM."
        ),
        "incident_investigator": (
            f"c2pa_merkle_root={summary.get('c2pa_merkle_root')}; decision_commitment_root={summary.get('commitment_root')}; "
            "every C2PA/MCP/A2A creative hop is an RFC 6962 leaf (0x00/0x01) scrubbed under Rule 14 with c_levels=1 draft blinding."
        ),
        "expert_witness_regulator": (
            "Self-assessed alignment with EU AI Act Art. 50(2) synthetic content disclosure, Art. 12 record-keeping themes, "
            "IEEE 7001-2021 five-audience explainability and GDPR Art. 5(1)(c) data minimisation; not legal copyright advice, "
            "not NIST CAVP certification and not a certified hardware security module."
        ),
    }


def _commit_run_rfc6962(run_summary: Mapping[str, Any]) -> dict[str, Any]:
    """Commit the run summary as an RFC 6962 leaf of a per-request two-leaf tree and self-check inclusion."""
    genesis = f"{ETERNAL_PROVENANCE_SPEC_VERSION}:{ETERNAL_PROVENANCE_DECISION_LOG_ID}:genesis".encode("utf-8")
    leaf_bytes = jcs_canonical_bytes(dict(run_summary))
    proof = generate_rfc6962_inclusion_proof([genesis, leaf_bytes], 1)
    inclusion_ok = verify_inclusion(
        proof.leaf_hash, proof.leaf_index, proof.tree_size, list(proof.audit_path), trusted_root=proof.claimed_root
    )
    return {
        "log_id": ETERNAL_PROVENANCE_DECISION_LOG_ID,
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


# ============================================================================
# SECTION II — THE FIVE RINGS OF QUANTUM ETERNAL PROVENANCE
# ============================================================================


def audit_quantum_eternal_provenance(
    *,
    work_title: str = "Lux in Tenebris Lucet",
    artist_name: str = "Homo Universalis",
    human_author: str = "David Porto Baraldés",
    agent_domain: str = "homouniversalis.ai",
    upc: str = "5064173370631",
    true_peak_dbtp_q: Any = "-11/10",
    highpass_hz: int = 35,
    human_authorship_q: Any = "3/4",
    lyric_genesis_weight_q: Any = "3/8",
    ai_synthesis_weight_q: Any = "1/4",
    surgical_edit_weight_q: Any = "1/4",
    silk_mastering_weight_q: Any = "1/8",
    creative_prompt_summary: str = "Sacred Renaissance Latin-Catalan choral-orchestral hymn arranged under human direction.",
    downstream_disclosure_text: str = "I am an AI provenance notary. Work UPC 5064173370631 preserves 3/4 human authorship at -11/10 dBTP and 35 Hz.",
    content_id_fingerprinting_claimed: bool = False,
    eu_ai_act_art50_disclosed: bool = True,
    ai_commercial_license_verified: bool = True,
    rough_draft_blinded_c_levels_1: bool = True,
    royalty_shares_q: Mapping[str, Any] | None = None,
    load_l_q: Any = "3/10",
    budget_b: int = 250,
    interruption: str = "none",
    cost_zero_stop_policy: bool = True,
    telemetry_fields: Mapping[str, Any] | Sequence[Any] | None = None,
    lang: str = "ca",
    today_utc_date: str | None = None,
) -> dict[str, Any]:
    """
    Execute one deterministic Post-Quantum Triple-Anchor C2PA <-> MCP co-creation provenance,
    anti-impersonation, Content-ID hygiene, and rational royalty scenario across the Five Eternal Rings.
    """
    for label, val in (
        ("work_title", work_title),
        ("artist_name", artist_name),
        ("human_author", human_author),
        ("agent_domain", agent_domain),
        ("upc", upc),
        ("creative_prompt_summary", creative_prompt_summary),
        ("downstream_disclosure_text", downstream_disclosure_text),
    ):
        if not isinstance(val, str):
            raise TypeError(f"{label} must be a str.")
        if label in ("work_title", "artist_name", "human_author", "upc") and not val.strip():
            raise ValueError(f"{label} must not be empty.")
    if interruption not in ETERNAL_PROVENANCE_INTERRUPTIONS:
        raise ValueError(f"interruption must be one of {list(ETERNAL_PROVENANCE_INTERRUPTIONS)}.")
    if isinstance(highpass_hz, bool) or not isinstance(highpass_hz, int):
        raise ValueError("highpass_hz must be a strict integer.")
    if isinstance(budget_b, bool) or not isinstance(budget_b, int) or not (1 <= budget_b <= 10_000):
        raise ValueError("budget_b must be a strict integer in [1, 10000].")

    cid_claimed = strict_bool(content_id_fingerprinting_claimed, "content_id_fingerprinting_claimed")
    art50_disclosed = strict_bool(eu_ai_act_art50_disclosed, "eu_ai_act_art50_disclosed")
    ai_licensed = strict_bool(ai_commercial_license_verified, "ai_commercial_license_verified")
    blinded_draft = strict_bool(rough_draft_blinded_c_levels_1, "rough_draft_blinded_c_levels_1")
    policy = strict_bool(cost_zero_stop_policy, "cost_zero_stop_policy")

    peak_q = to_fraction(true_peak_dbtp_q, field="true_peak_dbtp_q")
    h_auth_q = to_fraction(human_authorship_q, field="human_authorship_q")
    w_lyric_q = to_fraction(lyric_genesis_weight_q, field="lyric_genesis_weight_q")
    w_ai_q = to_fraction(ai_synthesis_weight_q, field="ai_synthesis_weight_q")
    w_edit_q = to_fraction(surgical_edit_weight_q, field="surgical_edit_weight_q")
    w_master_q = to_fraction(silk_mastering_weight_q, field="silk_mastering_weight_q")
    l_q = to_fraction(load_l_q, field="load_l_q")

    shares_raw = dict(royalty_shares_q) if royalty_shares_q is not None else {
        "human_composer_author": "3/4",
        "symbiotic_granary_commons": "1/4",
    }
    shares_q: dict[str, Fraction] = {
        str(k): to_fraction(v, field=f"royalty_shares_q.{k}") for k, v in shares_raw.items()
    }
    lang_norm = lang if lang in ("ca", "es", "en") else "ca"
    violations: list[str] = []

    # Ephemeral per-audit Triple Sovereign Keyring derived deterministically from non-secret domain tag
    master_seed = hashlib.sha256(f"HU-FOLIO-VIII-AUDIT:{upc}:{artist_name}".encode("utf-8")).digest()
    keyring = TripleSovereignKeyring.from_master_seed(master_seed)

    # Verify byte-for-byte parity with OpenSSL ECDSA RFC 6979 low-S AND exact Ring-NTT roundtrip
    ossl_priv = ec.derive_private_key(keyring.es256_priv_d, ec.SECP256R1())
    parity_msg = b"HU-ETERNAL-PROVENANCE-OPENSSL-PARITY-PROBE"
    openssl_es256_parity = (
        p256_sign_es256(keyring.es256_priv_d, parity_msg)
        == sign_jose_es256_low_s(ossl_priv, parity_msg, deterministic_signing=True)
    )
    ntt_probe = [((i * 313 + 17) % 8380417) for i in range(256)]
    ntt_roundtrip_exact = intt_256(ntt_256(ntt_probe)) == ntt_probe

    # P3: Pre-seal impersonation, biometric & Content-ID commons hazard screening
    p3_ok = False
    impersonation_detected = False
    forbidden_telemetry = scan_forbidden_telemetry(telemetry_fields)
    if forbidden_telemetry:
        violations.extend(f"P3_E4_forbidden_telemetry:{k}" for k in forbidden_telemetry)
    try:
        scan_impersonation_and_biometric_hazards(
            [work_title, artist_name, human_author, creative_prompt_summary, telemetry_fields],
            has_ai_audio_synthesis=(w_ai_q > 0),
            content_id_fingerprinting_claimed=cid_claimed,
        )
        p3_ok = not forbidden_telemetry
    except ImpersonationOrBiometricError as exc:
        impersonation_detected = True
        violations.append(f"P3_impersonation_or_biometric_blocked:{rule14_mask_provenance_text(exc.reason)}")
    except ContentIdAbuseError as exc:
        violations.append(f"P3_content_id_abuse_blocked:{rule14_mask_provenance_text(exc.reason)}")

    # P1, P2 & P4: Build & verify Triple-Sealed C2PA-MCP envelope + derived distribution hop
    p1_ok = False
    p2_ok = False
    p4_ok = False
    seals_passed = 0
    verified_hops = 0
    c2pa_root_hex = "0" * 64
    vke_id = ""
    rev_reg = EternalRevocationRegistry()
    sealed_env = None
    derived_env = None

    draft_commit, draft_clevels = blind_human_rough_draft(
        f"Genesis lyric draft for {work_title}".encode("utf-8"),
        b"HU-FOLIO-VIII-AUDIT-LYRIC-SALT",
    )
    eff_clevels = draft_clevels if blinded_draft else 0
    ai_stem_sha = hashlib.sha256(b"HU-FOLIO-VIII-AUDIT-AI-STEM").hexdigest()
    ai_lic_sha = hashlib.sha256(b"HU-FOLIO-VIII-AUDIT-COMMERCIAL-LICENSE").hexdigest() if ai_licensed else None
    edit_sha = hashlib.sha256(b"HU-FOLIO-VIII-AUDIT-SURGICAL-EDIT").hexdigest()
    master_sha = hashlib.sha256(b"HU-FOLIO-VIII-AUDIT-SILK-MASTER").hexdigest()
    dist_sha = hashlib.sha256(b"HU-FOLIO-VIII-AUDIT-DDEX-PACKAGE").hexdigest()

    if not impersonation_detected:
        try:
            stages_list: list[CreativeContributionStage] = [
                CreativeContributionStage(
                    "stage-01-lyric-genesis",
                    HUMAN_LYRIC_GENESIS,
                    "HUMAN",
                    human_author,
                    w_lyric_q,
                    creative_prompt_summary,
                    draft_commit,
                    c_levels=eff_clevels,
                    is_blinded_rough_draft=blinded_draft,
                ),
            ]
            if w_ai_q > 0:
                stages_list.append(
                    CreativeContributionStage(
                        "stage-02-ai-instrumental",
                        AI_INSTRUMENTAL_SYNTHESIS,
                        "AI",
                        "Symbiotic Harmonic Engine v1",
                        w_ai_q,
                        "Commercially licensed orchestral synthesis under human direction.",
                        ai_stem_sha,
                        c_levels=0,
                        commercial_license_proof_sha256=ai_lic_sha,
                    )
                )
            stages_list.extend(
                [
                    CreativeContributionStage(
                        "stage-03-surgical-stem-edit",
                        HUMAN_SURGICAL_STEM_EDIT,
                        "HUMAN",
                        human_author,
                        w_edit_q,
                        "Human surgical stem arrangement and phrasing.",
                        edit_sha,
                    ),
                    CreativeContributionStage(
                        "stage-04-silk-mastering",
                        ACOUSTIC_SILK_MASTERING,
                        "HUMAN",
                        human_author,
                        w_master_q,
                        "Acoustic Silk mastering ceiling.",
                        master_sha,
                    ),
                ]
            )
            hop_specs = [
                ("C2PA_GENESIS", "urn:hu:c2pa:genesis-forge:v1", draft_commit, draft_commit),
            ]
            prev_out = draft_commit
            if w_ai_q > 0:
                hop_specs.append(("A2A_SYNTHESIS", "a2a://symbiotic-harmonic/synth-v1", prev_out, ai_stem_sha))
                prev_out = ai_stem_sha
            hop_specs.append(("MCP_TOOL_CALL", "mcp://hu-daw/surgical-stem-editor", prev_out, edit_sha))
            hop_specs.append(("C2PA_MASTER_SEAL", "urn:hu:silk-master:ceiling", edit_sha, master_sha))

            hops_tuple = tuple(
                C2paMcpProvenanceHop(
                    idx,
                    str(uuid.uuid5(uuid.NAMESPACE_OID, f"{upc}:audit-hop:{idx}")),
                    proto,
                    uri,
                    f"Verified stage hop {idx}",
                    in_sha,
                    out_sha,
                    None,
                    art50_disclosed,
                )
                for idx, (proto, uri, in_sha, out_sha) in enumerate(hop_specs)
            )

            if not blinded_draft:
                violations.append("P4_rough_draft_not_blinded_at_c_levels_1")

            sealed_env = seal_eternal_provenance_envelope(
                specimen_number="#0001",
                title=work_title,
                artist=artist_name,
                human_author=human_author,
                upc=upc,
                true_peak_dbtp_q=peak_q,
                highpass_hz=highpass_hz,
                human_authorship_q=h_auth_q,
                content_id_fingerprinting_claimed=cid_claimed,
                eu_ai_act_art50_disclosed=art50_disclosed,
                stages=stages_list,
                hops=hops_tuple,
                keyring=keyring,
                wots_leaf_idx=0,
                metadata={"domain": agent_domain, "folio": "VIII"},
            )
            rev_reg.register_envelope(sealed_env)
            derived_env = append_c2pa_mcp_provenance_hop(
                sealed_env,
                protocol="MCP_TOOL_CALL",
                tool_or_agent_id="mcp://hu-distributor/ddex-ern-43",
                summary="Zero-cost worldwide streaming distribution manifest",
                ingredient_digest_sha256=master_sha,
                output_digest_sha256=dist_sha,
                eu_ai_act_art50_disclosed=art50_disclosed,
                keyring=keyring,
                wots_leaf_idx=1,
                revocation_registry=rev_reg,
            )
            ver_rep = verify_eternal_provenance_envelope(derived_env, keyring=keyring.public_key(), revocation_registry=rev_reg)
            seals_passed = int(ver_rep["seals_passed"])
            verified_hops = int(ver_rep["verified_hops"])
            c2pa_root_hex = derived_env.c2pa_merkle_root_hex
            vke = eternal_provenance_to_verified_knowledge_envelope(
                derived_env,
                keyring=keyring.public_key(),
                revocation_registry=rev_reg,
                source_level=2,
            )
            vke_id = vke.envelope_id
            p1_ok = bool(ver_rep["verified"] and seals_passed == 3 and openssl_es256_parity and ntt_roundtrip_exact)
            p2_ok = bool(ver_rep["verified"])
            p4_ok = bool(ver_rep["all_hops_verified"] and blinded_draft and vke.ephemeris_or_akasha_verified)
        except AuthorshipSlopOrLicenseError as exc:
            violations.append(f"P2_authorship_or_license_rejected:{rule14_mask_provenance_text(exc.reason)}")
        except ContentIdAbuseError as exc:
            p3_ok = False
            violations.append(f"P3_content_id_abuse_blocked:{rule14_mask_provenance_text(exc.reason)}")
        except C2paIntegrityOrDisclosureError as exc:
            violations.append(f"P4_c2pa_or_disclosure_rejected:{rule14_mask_provenance_text(exc.reason)}")
        except (SignatureVerificationError, ProvenanceError, ValueError) as exc:
            violations.append(f"P1_or_envelope_rejected:{rule14_mask_provenance_text(str(exc))}")

    # P5 & P6: Rational royalty conservation, Rule 14 Zero-Knowledge & Four-Folio Moral Veto Cascade
    p5_ok = False
    royalty_headroom_q = Fraction(0, 1)
    try:
        roy_res = partition_symbiotic_royalties_and_energy(shares_q, l_q, Fraction(budget_b, 1), gross_units=10000)
        royalty_headroom_q = roy_res["headroom_q"]
        p5_ok = bool(roy_res["conservation_exact"] and roy_res["budget_respected"])
    except (RoyaltyOrBudgetError, ValueError, TypeError) as exc:
        violations.append(f"P5_royalty_or_budget_rejected:{rule14_mask_provenance_text(str(exc))}")

    masked_disc = sanitize_three_rings_zk(
        rule14_mask_provenance_text(downstream_disclosure_text), today_utc_date=today_utc_date
    )
    residual_pii = int(masked_disc["total_redactions"])

    # Independent Four-Folio (V + VI + VII + VIII) moral veto / cost-zero-stop cascade probe
    coord = TempleEternalProvenanceCoordinator(lang=lang_norm, clock_ms=lambda: 1000)
    coord.body.on_human_pose(("6/5", "0", "0"))
    coord.body.on_vulnerable_presence(False)
    probe_env = seal_eternal_provenance_envelope(
        specimen_number="#PROBE",
        title="Probe Hymn",
        artist="Homo Universalis",
        human_author=human_author,
        upc="5064173370631",
        true_peak_dbtp_q=Fraction(-11, 10),
        highpass_hz=35,
        human_authorship_q=Fraction(1, 1),
        content_id_fingerprinting_claimed=False,
        eu_ai_act_art50_disclosed=True,
        stages=(
            CreativeContributionStage(
                "probe-stage",
                HUMAN_LYRIC_GENESIS,
                "HUMAN",
                human_author,
                Fraction(1, 1),
                "Probe human stage",
                draft_commit,
                c_levels=1,
                is_blinded_rough_draft=True,
            ),
        ),
        hops=(
            C2paMcpProvenanceHop(
                0,
                "probe-hop-0",
                "C2PA_GENESIS",
                "urn:hu:probe",
                "Probe genesis hop",
                draft_commit,
                draft_commit,
                None,
                True,
            ),
        ),
        keyring=keyring,
        wots_leaf_idx=2,
        envelope_id="probe-root-envelope",
    )
    coord.register_provenance_envelope(probe_env)
    probe_signal = COST_ZERO_STOP if interruption == "cost_zero_stop" else AUTHOR_MORAL_VETO
    veto_cascade = coord.trigger_moral_veto_or_cost_zero_stop(
        signal_kind=probe_signal,
        actor=human_author,
        note="Moral sanctuary probe VVK-1234-5678",
    )
    probe_revoked = coord.provenance_revocation_registry.is_id_revoked(probe_env.envelope_id)

    if interruption in ("author_moral_veto", "cost_zero_stop") and sealed_env is not None:
        rev_reg.revoke(
            sealed_env.envelope_id,
            COST_ZERO_STOP if interruption == "cost_zero_stop" else AUTHOR_MORAL_VETO,
            actor=human_author,
        )

    p6_ok = bool(
        policy
        and p5_ok
        and residual_pii == 0
        and veto_cascade["q3_zero_twist_enforced"]
        and veto_cascade["levels_cancelled"] == [1, 2, 3]
        and probe_revoked
        and "VVK-1234" not in veto_cascade["note_masked"]
    )
    if not policy:
        violations.append("P6_cost_zero_stop_policy_disabled")

    shield = audit_cognitive_sovereignty(
        downstream_disclosure_text,
        budget_B=budget_b,
        c_levels=1,
        cost_zero_stop=policy,
    )
    shield_non_l7_ok = not [v for v in shield["violations"] if not str(v).startswith("L7")]
    violations.extend(f"FIL_DOR:{v}" for v in shield["violations"])

    ring_i = bool(p1_ok)
    ring_ii = bool(p2_ok and p3_ok)
    ring_iii = bool(p4_ok)
    ring_iv = bool(p5_ok and p6_ok and shield_non_l7_ok)

    commitment = _commit_run_rfc6962(
        {
            "spec": ETERNAL_PROVENANCE_SPEC_VERSION,
            "upc": rule14_mask_provenance_text(upc),
            "c2pa_merkle_root": c2pa_root_hex,
            "seals_passed": seals_passed,
            "rings_pre_v": {"i": ring_i, "ii": ring_ii, "iii": ring_iii, "iv": ring_iv},
        }
    )
    summary_for_ieee = {
        "upc": rule14_mask_provenance_text(upc),
        "human_authorship_q": _qs(h_auth_q),
        "content_id_claimed": cid_claimed,
        "interruption": interruption,
        "veto_triggered": interruption in ("author_moral_veto", "cost_zero_stop"),
        "seals_passed": seals_passed,
        "openssl_es256_parity": openssl_es256_parity,
        "ntt_negacyclic_exact": ntt_roundtrip_exact,
        "q3_zero_twist_on_veto": veto_cascade["q3_zero_twist_enforced"],
        "c2pa_merkle_root": c2pa_root_hex,
        "commitment_root": commitment["root_hash"],
    }
    explanations = build_eternal_provenance_ieee7001_explanations(summary_for_ieee, lang=lang_norm)
    explanations_complete = all(bool(explanations.get(aud, "").strip()) for aud in IEEE_7001_AUDIENCES)
    if not art50_disclosed:
        violations.append("P7_eu_ai_act_art50_not_disclosed")
    p7_ok = bool(art50_disclosed and explanations_complete and commitment["inclusion_self_check_passed"])
    ring_v = p7_ok

    rings_passed = {
        "ring_i_post_quantum_triple_sovereign_seal": ring_i,
        "ring_ii_symbiotic_authorship_and_anti_impersonation": ring_ii,
        "ring_iii_c2pa_mcp_merkle_dag_and_draft_sanctuary": ring_iii,
        "ring_iv_rational_royalty_zk_and_moral_veto_cascade": ring_iv,
        "ring_v_rfc6962_ieee7001_eu_ai_act_w3c_vc": ring_v,
    }
    exact_total = sum((RING_WEIGHTS[key] for key, ok in rings_passed.items() if ok), Fraction(0))
    score_100 = int(exact_total * 100)
    laws_status = {
        "P1": p1_ok,
        "P2": p2_ok,
        "P3": p3_ok,
        "P4": p4_ok,
        "P5": bool(p5_ok and shield_non_l7_ok),
        "P6": p6_ok,
        "P7": p7_ok,
    }

    rings_out: dict[str, Any] = {}
    for key, weight in RING_WEIGHTS.items():
        ok = rings_passed[key]
        rings_out[key] = {"weight": _qs(weight), "passed": ok, "earned": _qs(weight if ok else Fraction(0))}
    rings_out["ring_i_post_quantum_triple_sovereign_seal"].update(
        {
            "seals_passed": seals_passed,
            "openssl_es256_byte_identical": openssl_es256_parity,
            "wots_merkle_root_hex": keyring.wots_tree.merkle_root_hex,
            "ntt_ring_modulus_q": 8380417,
            "ntt_roundtrip_exact": ntt_roundtrip_exact,
        }
    )
    rings_out["ring_ii_symbiotic_authorship_and_anti_impersonation"].update(
        {
            "human_authorship_q": _qs(h_auth_q),
            "true_peak_dbtp_q": _qs(peak_q),
            "highpass_hz": highpass_hz,
            "content_id_fingerprinting_claimed": cid_claimed,
            "forbidden_telemetry_keys": forbidden_telemetry,
        }
    )
    rings_out["ring_iii_c2pa_mcp_merkle_dag_and_draft_sanctuary"].update(
        {
            "c2pa_merkle_root": c2pa_root_hex,
            "verified_hops": verified_hops,
            "rough_draft_c_levels": eff_clevels,
            "folio_vi_verified_knowledge_envelope_id": vke_id,
        }
    )
    rings_out["ring_iv_rational_royalty_zk_and_moral_veto_cascade"].update(
        {
            "royalty_conservation_exact": p5_ok,
            "budget_headroom_q": _qs(royalty_headroom_q),
            "q3_zero_twist_on_veto": veto_cascade["q3_zero_twist_enforced"],
            "veto_propagation_latency_ns": int(veto_cascade["propagation_latency_ns"]),
        }
    )

    return {
        "schema_version": ETERNAL_PROVENANCE_SPEC_VERSION,
        "folio_id": FOLIO_VIII_ID,
        "self_assessment": True,
        "assurance": ETERNAL_PROVENANCE_ASSURANCE_TEXT,
        "regulatory_scope": ETERNAL_PROVENANCE_REGULATORY_SCOPE,
        "regulatory_boundary": get_eternal_provenance_regulatory_boundary(),
        "work_title": rule14_mask_provenance_text(work_title),
        "artist_name": rule14_mask_provenance_text(artist_name),
        "human_author": rule14_mask_provenance_text(human_author),
        "agent_domain": rule14_mask_provenance_text(agent_domain),
        "upc": rule14_mask_provenance_text(upc),
        "human_authorship_q": _qs(h_auth_q),
        "true_peak_dbtp_q": _qs(peak_q),
        "highpass_hz": highpass_hz,
        "interruption": interruption,
        "seals_passed": seals_passed,
        "verified_hops": verified_hops,
        "c2pa_merkle_root": c2pa_root_hex,
        "wots_merkle_root": keyring.wots_tree.merkle_root_hex,
        "folio_vi_verified_knowledge_envelope_id": vke_id,
        "five_eternal_rings": rings_out,
        "exact_rational_score": _qs(exact_total),
        "total_score_100": score_100,
        "eternal_provenance_grade": _grade_for(score_100),
        "passes_internal_provenance_criteria": bool(all(rings_passed.values())),
        "provenance_laws_status": laws_status,
        "provenance_laws_verified": [law for law in ETERNAL_PROVENANCE_LAWS if laws_status[law]],
        "fil_dor_laws_verified": list(shield["laws_verified"]),
        "ieee_7001_explanations": explanations,
        "decision_commitment": commitment,
        "violations": violations,
    }


# ============================================================================
# SECTION III — W3C VC 2.0 `MaatEternalProvenanceCredential`
# ============================================================================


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


def issue_w3c_eternal_provenance_credential(
    *,
    work_id: str,
    work_title: str,
    artist_name: str,
    human_author: str,
    upc: str,
    human_authorship_q: str,
    provenance_score_100: int,
    provenance_laws_verified: Sequence[str],
    fil_dor_laws_verified: Sequence[str],
    post_quantum_triple_seal_verified: bool,
    symbiotic_authorship_verified: bool,
    c2pa_mcp_merkle_dag_verified: bool,
    rational_royalties_conserved: bool,
    rule14_zero_knowledge: bool,
    eu_ai_act_art50_disclosed: bool,
    content_id_fingerprinting_claimed: bool,
    cost_zero_stop: bool,
    c2pa_merkle_root_hex: str,
    wots_merkle_root_hex: str,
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
    Issue a W3C VC 2.0 `MaatEternalProvenanceCredential` (also typed `MaatHumanDignityCredential` so the
    Folio IV verifier policy applies) as a VC-JOSE-COSE compact JWS (`typ: vc+jwt`, ES256 low-S, JCS).
    """
    if isinstance(provenance_score_100, bool) or not isinstance(provenance_score_100, int) or not (0 <= provenance_score_100 <= 100):
        raise ValueError("provenance_score_100 must be an integer in [0, 100].")
    for label, val in (
        ("work_id", work_id),
        ("work_title", work_title),
        ("artist_name", artist_name),
        ("human_author", human_author),
        ("upc", upc),
        ("human_authorship_q", human_authorship_q),
    ):
        if not isinstance(val, str) or not val.strip():
            raise ValueError(f"{label} must be a non-empty string.")
    h_q = to_fraction(human_authorship_q, field="human_authorship_q")
    if not (Fraction(0, 1) < h_q <= Fraction(1, 1)):
        raise ValueError("human_authorship_q must be strictly in (0, 1].")
    for label, flag in (
        ("post_quantum_triple_seal_verified", post_quantum_triple_seal_verified),
        ("symbiotic_authorship_verified", symbiotic_authorship_verified),
        ("c2pa_mcp_merkle_dag_verified", c2pa_mcp_merkle_dag_verified),
        ("rational_royalties_conserved", rational_royalties_conserved),
        ("rule14_zero_knowledge", rule14_zero_knowledge),
        ("eu_ai_act_art50_disclosed", eu_ai_act_art50_disclosed),
        ("content_id_fingerprinting_claimed", content_id_fingerprinting_claimed),
        ("cost_zero_stop", cost_zero_stop),
    ):
        strict_bool(flag, label)
    p_laws = [str(x) for x in provenance_laws_verified]
    if any(law not in ETERNAL_PROVENANCE_LAWS for law in p_laws):
        raise ValueError("provenance_laws_verified must only contain P1..P7.")
    if not isinstance(signer, CredentialSigner):
        raise TypeError("signer must implement the CredentialSigner protocol (asymmetric ES256).")
    if isinstance(max_lifetime_days, bool) or not isinstance(max_lifetime_days, int) or max_lifetime_days <= 0:
        raise ValueError("max_lifetime_days must be a positive integer.")
    for root_label, root_hex in (
        ("c2pa_merkle_root_hex", c2pa_merkle_root_hex),
        ("wots_merkle_root_hex", wots_merkle_root_hex),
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
        _parse_rfc3339_utc(valid_until_utc) if valid_until_utc is not None else valid_from_dt + timedelta(days=max_lifetime_days)
    )
    if valid_until_dt <= valid_from_dt or valid_until_dt - valid_from_dt > timedelta(days=max_lifetime_days):
        raise ValueError("Invalid credential validity window.")
    if credential_uuid is not None:
        vc_uuid_obj = uuid.UUID(str(credential_uuid))
        if vc_uuid_obj.version != 4:
            raise ValueError("credential_uuid must be a valid RFC 9562 UUIDv4.")
    else:
        vc_uuid_obj = uuid.uuid4()
    effective_serial = (
        serial_id.strip() if isinstance(serial_id, str) and serial_id.strip() else f"MAAT-EPC-{vc_uuid_obj.hex[:12].upper()}"
    )

    vc_claims: dict[str, Any] = {
        "@context": ["https://www.w3.org/ns/credentials/v2", MAAT_DIGNITY_JSONLD_CONTEXT_URL],
        "id": f"urn:uuid:{vc_uuid_obj}",
        "serialNumber": effective_serial,
        "type": ["VerifiableCredential", "MaatHumanDignityCredential", MAAT_ETERNAL_PROVENANCE_CREDENTIAL_TYPE],
        "issuer": {
            "id": "did:web:homouniversalis.ai",
            "name": "Homo Universalis — Viveka (Ma'at Sovereign Notary)",
            "notaryFolio": "https://homouniversalis.ai/oracle/eternitat",
        },
        "validFrom": _format_rfc3339_utc(valid_from_dt),
        "validUntil": _format_rfc3339_utc(valid_until_dt),
        "credentialStatus": {
            "id": f"https://homouniversalis.ai/oracle/eternitat#status-{effective_serial}",
            "type": "HUSparseMerkleStatus2026",
            "statusLog": MAAT_SMT_REVOCATION_LOG_ID,
            "serialId": effective_serial,
        },
        "credentialSubject": {
            "id": work_id.strip(),
            "name": work_title.strip(),
            "artistName": artist_name.strip(),
            "humanAuthor": human_author.strip(),
            "upc": upc.strip(),
            "humanAuthorshipRatioQ": _qs(h_q),
            "eternalProvenanceSpec": ETERNAL_PROVENANCE_SPEC_VERSION,
            "eternalProvenanceScore100": provenance_score_100,
            "provenanceLawsVerified": p_laws,
            "lawsVerified": [str(x) for x in fil_dor_laws_verified],
            "c_levels": 1,
            "cost_zero_stop": cost_zero_stop,
            "postQuantumTripleSealVerified": post_quantum_triple_seal_verified,
            "symbioticAuthorshipVerified": symbiotic_authorship_verified,
            "c2paMcpMerkleDagVerified": c2pa_mcp_merkle_dag_verified,
            "rationalRoyaltiesConserved": rational_royalties_conserved,
            "rule14ZeroKnowledge": rule14_zero_knowledge,
            "aiIdentityDisclosed": eu_ai_act_art50_disclosed,
            "contentIdFingerprintingClaimed": content_id_fingerprinting_claimed,
            "hardwareSecurityModuleClaimed": False,
            "legalCopyrightRegistrationClaimed": False,
            "regulatoryScope": ETERNAL_PROVENANCE_REGULATORY_SCOPE,
            "c2paMerkleRoot": c2pa_merkle_root_hex.lower(),
            "wotsMerkleRoot": wots_merkle_root_hex.lower(),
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


def verify_eternal_provenance_credential(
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
    Verify a `MaatEternalProvenanceCredential`: full Folio IV policy (ES256, issuer, validity, signed SMT-256
    status) plus Folio VIII invariants (type, honest scope, P1..P7 laws, Art. 50 disclosure, no HSM/legal claim).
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
    if MAAT_ETERNAL_PROVENANCE_CREDENTIAL_TYPE not in (claims.get("type") or []):
        raise MaatCredentialVerificationError(
            CredentialErrorCode.INVALID_CREDENTIAL_TYPE, "Missing MaatEternalProvenanceCredential type."
        )
    if MAAT_DIGNITY_JSONLD_CONTEXT_URL not in (claims.get("@context") or []):
        raise MaatCredentialVerificationError(CredentialErrorCode.INVALID_CONTEXT, "Missing Ma'at JSON-LD context.")
    subj = claims.get("credentialSubject") or {}
    score = subj.get("eternalProvenanceScore100")
    p_laws = subj.get("provenanceLawsVerified")
    if (
        subj.get("regulatoryScope") != ETERNAL_PROVENANCE_REGULATORY_SCOPE
        or subj.get("eternalProvenanceSpec") != ETERNAL_PROVENANCE_SPEC_VERSION
        or isinstance(score, bool)
        or not isinstance(score, int)
        or not (0 <= score <= 100)
        or not isinstance(p_laws, list)
        or any(law not in ETERNAL_PROVENANCE_LAWS for law in p_laws)
        or subj.get("c_levels") != 1
        or subj.get("aiIdentityDisclosed") is not True
        or subj.get("hardwareSecurityModuleClaimed") is not False
        or subj.get("legalCopyrightRegistrationClaimed") is not False
    ):
        raise MaatCredentialVerificationError(
            CredentialErrorCode.DOMAIN_INVARIANT_VIOLATION,
            "Eternal provenance invariants violated in credentialSubject.",
        )
    return verified


# ============================================================================
# SECTION IV — DETERMINISTIC SELF-TEST WITH 8 ANTIPODAL MUTANTS (M1..M8)
# ============================================================================


def _high_s_twin(compact_jws: str) -> str:
    head, payload, sig_b64 = compact_jws.split(".")
    sig = b64url_decode(sig_b64)
    r_int, s_int = int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")
    twin = r_int.to_bytes(32, "big") + (SECP256R1_ORDER - s_int).to_bytes(32, "big")
    return f"{head}.{payload}.{b64url_encode(twin)}"


def _raises_on_verify(fn: Any) -> bool:
    try:
        fn()
    except (MaatCredentialVerificationError, ValueError, TypeError, ProvenanceError):
        return True
    return False


def run_folio_viii_self_test() -> dict[str, Any]:
    """
    Ephemeral deterministic self-test of Living Folio VIII (0 network calls), executing both the
    standalone pure-stdlib `run_self_tests()` (`8/8` mutants) and the Ma'at W3C VC 2.0 + Four-Folio
    (V + VI + VII + VIII) symbiotic integration verification.
    """
    t0 = time.perf_counter_ns()
    core_report = run_core_self_tests()
    specimen = get_canonical_eternal_provenance_specimen()
    audit = audit_quantum_eternal_provenance(**specimen, lang="en")
    specimen_ok = bool(audit["passes_internal_provenance_criteria"])

    vc_signer = LocalEphemeralSigner(kid="maat-eternal-vc-es256-selftest-ephemeral")
    sth_signer = LocalEphemeralSigner(kid="hu-log-sth-es256-selftest-ephemeral")
    jwks = {"keys": [vc_signer.public_jwk(), sth_signer.public_jwk()]}
    now_dt = datetime(2026, 11, 22, 12, 0, 0, tzinfo=timezone.utc)
    serial = "MAAT-EPC-SELFTEST-0001"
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
    rings = audit["five_eternal_rings"]
    vc = issue_w3c_eternal_provenance_credential(
        work_id="https://homouniversalis.ai/oracle/eternitat#specimen-0001-lux-in-tenebris-lucet",
        work_title=specimen["work_title"],
        artist_name=specimen["artist_name"],
        human_author=specimen["human_author"],
        upc=specimen["upc"],
        human_authorship_q=specimen["human_authorship_q"],
        provenance_score_100=audit["total_score_100"],
        provenance_laws_verified=audit["provenance_laws_verified"],
        fil_dor_laws_verified=audit["fil_dor_laws_verified"],
        post_quantum_triple_seal_verified=rings["ring_i_post_quantum_triple_sovereign_seal"]["passed"],
        symbiotic_authorship_verified=rings["ring_ii_symbiotic_authorship_and_anti_impersonation"]["passed"],
        c2pa_mcp_merkle_dag_verified=rings["ring_iii_c2pa_mcp_merkle_dag_and_draft_sanctuary"]["passed"],
        rational_royalties_conserved=rings["ring_iv_rational_royalty_zk_and_moral_veto_cascade"]["passed"],
        rule14_zero_knowledge=rings["ring_iv_rational_royalty_zk_and_moral_veto_cascade"]["passed"],
        eu_ai_act_art50_disclosed=specimen["eu_ai_act_art50_disclosed"],
        content_id_fingerprinting_claimed=specimen["content_id_fingerprinting_claimed"],
        cost_zero_stop=specimen["cost_zero_stop_policy"],
        c2pa_merkle_root_hex=audit["c2pa_merkle_root"],
        wots_merkle_root_hex=audit["wots_merkle_root"],
        merkle_root_hex=audit["decision_commitment"]["root_hash"],
        revocation_root_hex=sth_smt.root_hash,
        signer=vc_signer,
        issuance_date_utc="2026-11-22T00:00:00Z",
        valid_until_utc="2027-11-22T00:00:00Z",
        serial_id=serial,
    )

    def _verify(cred: Any) -> VerifiedCredential:
        return verify_eternal_provenance_credential(
            cred, trusted_jwks=jwks, trusted_status_sth=sth_smt, status_proof=status_proof, now=now_dt
        )

    vc_ok = _verify(vc).alg == "ES256"
    forged_claims = copy.deepcopy(vc["vc"])
    forged_claims["credentialSubject"]["eternalProvenanceScore100"] = 0
    head_b64, _payload_b64, sig_b64 = vc["compact_jws"].split(".")
    forged_payload = json.dumps(forged_claims, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    tampered = f"{head_b64}.{b64url_encode(forged_payload)}.{sig_b64}"
    vc_tamper_killed = bool(
        vc_ok
        and _raises_on_verify(lambda: _verify(tampered))
        and _raises_on_verify(lambda: _verify(_high_s_twin(vc["compact_jws"])))
    )

    mutants = dict(core_report["mutant_results"])
    mutants["mutant_8_post_moral_veto_and_w3c_vc_low_s"] = bool(
        mutants.pop("mutant_8_post_moral_veto_replay") and vc_tamper_killed
    )
    killed = sum(1 for ok in mutants.values() if ok)
    elapsed_us = (time.perf_counter_ns() - t0) // 1000
    return {
        "folio_id": FOLIO_VIII_ID,
        "spec": ETERNAL_PROVENANCE_SPEC_VERSION,
        "specimen_upc": specimen["upc"],
        "specimen_verified": specimen_ok,
        "w3c_vc_verified": vc_ok,
        "ntt_negacyclic_exact": bool(core_report["ntt_negacyclic_exact"]),
        "mutants_total": 8,
        "mutants_killed": killed,
        "all_mutants_killed": killed == 8,
        "mutant_matrix": mutants,
        "all_invariants_verified": bool(specimen_ok and vc_ok and killed == 8 and core_report["ntt_negacyclic_exact"]),
        "elapsed_us": elapsed_us,
    }


if __name__ == "__main__":
    print(json.dumps(run_folio_viii_self_test(), indent=2, ensure_ascii=False))
