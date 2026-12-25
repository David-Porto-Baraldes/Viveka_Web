# SPDX-FileCopyrightText: 2026 David Porto Baraldés (Homo Universalis / Viveka)
# SPDX-License-Identifier: Apache-2.0
"""
HU-EQUATIO-CORONAE v1.0 — Temple Nine-Folio Symbiotic Adapter
(`logic/corona/temple_folio_xiii_adapter.py`).

Couples the zero-dependency standalone `sacred_equation_core.py` (Living Folio XIII —
The 13th Central Sphere `12 + 1` of the Sacred Equation `F0c=Ca0s*0rdre(Am0r_Un1f1cat_Etern)`)
with all Eight Operational Living Folios `V..XII` (`HU-EMBODIED-SYMBIOSIS`,
`HU-UNIFIED-CONSCIOUSNESS`, `HU-SYMBIOTIC-BRIDGE`, `HU-ETERNAL-PROVENANCE`,
`HU-SOVEREIGN-BARYCENTER`, `HU-UNIVERSAL-JUSTICE-LIFECYCLE`, `HU-VERITAS-PACIOLI-OFFICE`,
and `HU-CANGZHOU-LEONARDO-SCHOLAR`) WITHOUT importing `logic.engines`:

  1. Verified Crown Synthesis Crystal (`C1..C7`, Folio XIII) -> `VerifiedKnowledgeEnvelope` (Folio VI):
     Re-verifies `C1..C7` NIST SP 800-90B/90A entropy & DRBG, 12+1 Q^3 kissing spheres & Golay [24,12,8]_2,
     Persephone-Demeter 1/2 + 1/4 + 1/4 covenant & Bell-LaPadula sanctuary, bilinear F0c synthesis &
     quadrilingual diapason, GB 45438-2025 + EU Art. 50 + TC260 v3.0 Crown Guardian HITL, Codex PIDs &
     RFC 6962 Folio inclusion witnesses, and hex-free `Law U2` Humble Crystal `verified_facts`.
  2. Human Crown Veto / Golay Syndrome Halt / Entropy Health Abort / Granary Covenant Breach / Cost-Zero Stop
     -> Nine-Folio Cascade (`V..XIII`), enforcing exact zero `Twist = (0, 0, 0)` in Q^3 while isolating
     sibling evaluations with zero collateral damage.
"""

from __future__ import annotations

from pathlib import Path
import sys
import threading
import time
from typing import Any, Callable, Final, Mapping, Sequence

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from logic.barycenter.sovereign_barycenter_core import BarycenterRevocationRegistry, HUMAN_GUARDIAN_SEATS
from logic.consciousness.unified_consciousness_core import (
    DEFAULT_ENVELOPE_TTL_MS,
    EVENT_DEPOSIT_SILENT_ENVELOPE,
    EVENT_L2_DELIVER_ENVELOPE_AND_SPEECH,
    ConsciousnessEvent,
    VerifiedKnowledgeEnvelope,
    WordCircleArbiter,
    issue_verified_knowledge_envelope,
)
from logic.corona.sacred_equation_core import (
    COST_ZERO_STOP,
    ENTROPY_HEALTH_ABORT,
    GOLAY_SYNDROME_HALT,
    GRANARY_COVENANT_BREACH,
    HUMAN_CROWN_VETO,
    REVOCATION_REASONS,
    CrownRevocationRegistry,
    SacredEquationError,
    build_canonical_sacred_equation_specimen,
    build_humble_crystal_corona_gate_c7,
    fraction_to_str,
    jcs_canonical_bytes,
    rule14_mask_corona_text,
)
from logic.justice.universal_justice_core import JusticeRevocationRegistry
from logic.provenance.quantum_eternal_provenance_core import EternalRevocationRegistry
from logic.robotics.embodied_edge_core import ZERO_TWIST, strict_bool
from logic.robotics.ros2_embodied_symbiosis_bridge import EmbodiedSymbiosisGate
from logic.scholar.scholar_veritas_core import (
    COST_ZERO_STOP as FOLIO_XII_COST_ZERO_STOP,
    HUMAN_PI_VETO,
    META_CONTRADICTION_ABORT,
    RETRACTED_CITATION_HALT,
    ScholarRevocationRegistry,
)
from logic.scholar.temple_folio_xii_adapter import TempleScholarlyVeritasCoordinator
from logic.symbiosis.a2a_mcp_symbiotic_core import RevocationRegistry
from logic.veritas.pacioli_veritas_core import VeritasRevocationRegistry

MCP_DIAMOND_ENDPOINT: Final[str] = "https://homouniversalis.ai/mcp/diamond"
MCP_SACRED_EQUATION_TOOL_NAME: Final[str] = "verify_sacred_equation_crown_synthesis"
MCP_PROTOCOL_VERSION: Final[str] = "2026-07-28"


def _format_corona_facts_string(facts: Mapping[str, Any]) -> str:
    return (
        f"[HU-EQUATIO-CORONAE-1.0] spheres={facts.get('peripheral_spheres_count')}+1 "
        f"active_folios={facts.get('active_folios_count')} ca0s_q={facts.get('ca0s_vitality_q')} "
        f"ordre_am0r_q={facts.get('ordre_of_am0r_q')} f0c_q={facts.get('f0c_q')} "
        f"granary_q={facts.get('granary_total_q')} human_stewardship_q={facts.get('human_stewardship_q')} "
        f"anchors={facts.get('verified_anchors_count')}"
    )


def sacred_equation_to_verified_knowledge_envelope(
    *,
    c1_result: Mapping[str, Any],
    c2_result: Mapping[str, Any],
    c3_result: Mapping[str, Any],
    c4_result: Mapping[str, Any],
    c5_result: Mapping[str, Any],
    c6_result: Mapping[str, Any],
    evaluation_id: str = "EVAL-CORONA-ROOT",
    revocation_registry: CrownRevocationRegistry | None = None,
    source_level: int = 3,
    claim_kinds: Sequence[str] | None = None,
) -> VerifiedKnowledgeEnvelope:
    """
    Convert verified Folio XIII `C1..C6` results into a Folio VI `VerifiedKnowledgeEnvelope`.

    Law U2 (Humble Crystal): hex SHA-256 digests (`drbg_commitment_sha256`, `twelve_folios_merkle_root`,
    and `implicit_metadata_sha256`) remain strictly isolated inside `cryptographic_commitments` and never
    enter `verified_facts`.
    """
    if isinstance(source_level, bool) or source_level not in (2, 3):
        raise ValueError("source_level must be 2 (MCP/Pantheon) or 3 (Crown/Cathedral synthesis).")
    c7 = build_humble_crystal_corona_gate_c7(
        c1_result,
        c2_result,
        c3_result,
        c4_result,
        c5_result,
        c6_result,
        evaluation_id=evaluation_id,
        interruption="none",
        revocation_registry=revocation_registry,
    )
    if c7.get("eligible_for_w3c_vc") is not True:
        raise SacredEquationError("Sacred Equation Crown crystal gate did not pass C1..C7 verification.")
    facts_str = _format_corona_facts_string(c7["verified_facts"])
    commits = c7["cryptographic_commitments"]
    return issue_verified_knowledge_envelope(
        source_level=source_level,
        verified_facts=facts_str,
        claim_kinds=claim_kinds,
        ephemeris_or_akasha_verified=bool(
            c7["eligible_for_w3c_vc"]
            and c7["humble_crystal_hex_free"]
            and len(commits.get("drbg_commitment_sha256", "")) == 64
            and len(commits.get("twelve_folios_merkle_root", "")) == 64
            and len(commits.get("implicit_metadata_sha256", "")) == 64
        ),
    )


class TempleSacredEquationCrownCoordinator:
    """
    Unified Nine-Folio coordinator (`V..XIII`) joining:
      - Living Folio V (`EmbodiedSymbiosisGate`: Q^3 proxemics & exact zero `Twist`),
      - Living Folio VI (`WordCircleArbiter`: single floor & Humble Crystal),
      - Living Folio VII (`RevocationRegistry`: A2A <-> MCP capability delegation),
      - Living Folio VIII (`EternalRevocationRegistry`: Post-Quantum C2PA-MCP provenance),
      - Living Folio IX (`BarycenterRevocationRegistry`: Multiparty Barycenter MPC quorum),
      - Living Folio X (`JusticeRevocationRegistry`: Universal Justice & Lifecycle evaluations),
      - Living Folio XI (`VeritasRevocationRegistry`: Pacioli Financial & Document Veritas),
      - Living Folio XII (`ScholarRevocationRegistry`: Cangzhou & Leonardo Scholarly Veritas),
      - Living Folio XIII (`CrownRevocationRegistry`: 13th Central Sphere Sacred Equation Synthesis).
    """

    def __init__(
        self,
        *,
        robot_name: str = "Homo Universalis Symbiotic Companion",
        lang: str = "ca",
        clock_ms: Callable[[], int] | None = None,
        scholar_coordinator: TempleScholarlyVeritasCoordinator | None = None,
        crown_revocation_registry: CrownRevocationRegistry | None = None,
    ) -> None:
        self.lang = lang if lang in ("ca", "es", "en", "zh") else "ca"
        self.scholar = scholar_coordinator or TempleScholarlyVeritasCoordinator(
            robot_name=robot_name,
            lang=self.lang,
            clock_ms=clock_ms,
        )
        self.crown_revocation_registry = crown_revocation_registry or CrownRevocationRegistry()
        self._lock = threading.Lock()
        self._active_eval_ids: set[str] = set()

    @property
    def body(self) -> EmbodiedSymbiosisGate:
        return self.scholar.body

    @property
    def mind(self) -> WordCircleArbiter:
        return self.scholar.mind

    @property
    def capability_revocation_registry(self) -> RevocationRegistry:
        return self.scholar.capability_revocation_registry

    @property
    def provenance_revocation_registry(self) -> EternalRevocationRegistry:
        return self.scholar.provenance_revocation_registry

    @property
    def barycenter_revocation_registry(self) -> BarycenterRevocationRegistry:
        return self.scholar.barycenter_revocation_registry

    @property
    def justice_revocation_registry(self) -> JusticeRevocationRegistry:
        return self.scholar.justice_revocation_registry

    @property
    def veritas_revocation_registry(self) -> VeritasRevocationRegistry:
        return self.scholar.veritas_revocation_registry

    @property
    def scholar_revocation_registry(self) -> ScholarRevocationRegistry:
        return self.scholar.scholar_revocation_registry

    def register_crown_evaluation(
        self,
        evaluation_id: str,
        *,
        parent_evaluation_id: str | None = None,
    ) -> str:
        """Register a Folio XIII Crown evaluation node in the hierarchical revocation forest."""
        self.crown_revocation_registry.register_evaluation(evaluation_id, parent_evaluation_id)
        clean_id = str(evaluation_id).strip()
        with self._lock:
            self._active_eval_ids.add(clean_id)
        return clean_id

    def deliver_crown_crystal_to_word_circle(
        self,
        *,
        c1_result: Mapping[str, Any],
        c2_result: Mapping[str, Any],
        c3_result: Mapping[str, Any],
        c4_result: Mapping[str, Any],
        c5_result: Mapping[str, Any],
        c6_result: Mapping[str, Any],
        evaluation_id: str = "EVAL-CORONA-ROOT",
        utterance_text: str = "",
        silent_vault_deposit: bool = False,
        topic_hint: str = "",
        ttl_ms: int = DEFAULT_ENVELOPE_TTL_MS,
    ) -> dict[str, Any]:
        """Verify Folio XIII `C1..C7` results and deliver the hex-free crystal envelope to Folio VI's `WordCircleArbiter`."""
        silent_flag = strict_bool(silent_vault_deposit, "silent_vault_deposit")
        vke = sacred_equation_to_verified_knowledge_envelope(
            c1_result=c1_result,
            c2_result=c2_result,
            c3_result=c3_result,
            c4_result=c4_result,
            c5_result=c5_result,
            c6_result=c6_result,
            evaluation_id=evaluation_id,
            revocation_registry=self.crown_revocation_registry,
            source_level=2,
        )
        event_kind = EVENT_DEPOSIT_SILENT_ENVELOPE if silent_flag else EVENT_L2_DELIVER_ENVELOPE_AND_SPEECH
        res = self.mind.process(
            ConsciousnessEvent(
                kind=event_kind,
                text="" if silent_flag else utterance_text,
                envelope=vke,
                cycle_id=evaluation_id,
                topic_hint=topic_hint,
                ttl_ms=ttl_ms,
            )
        )
        return {
            "verified_knowledge_envelope": vke.to_public_dict(),
            "word_circle_result": res,
            "twelve_folios_merkle_root": c2_result.get("twelve_folios_merkle_root", ""),
            "drbg_commitment_sha256": c1_result.get("drbg_commitment_sha256", ""),
        }

    def trigger_crown_veto_or_halt_cascade(
        self,
        *,
        signal_kind: str = HUMAN_CROWN_VETO,
        actor_guardian_seat: int = 1,
        target_eval_id: str | None = None,
        target_scholar_eval_id: str | None = None,
        target_veritas_eval_id: str | None = None,
        target_justice_eval_id: str | None = None,
        target_session_id: str | None = None,
        target_envelope_id: str | None = None,
        target_mandate_node_id: str | None = None,
        note: str = "",
    ) -> dict[str, Any]:
        """
        Propagate `HUMAN_CROWN_VETO`, `GOLAY_SYNDROME_HALT`, `ENTROPY_HEALTH_ABORT`,
        `GRANARY_COVENANT_BREACH`, or `COST_ZERO_STOP` simultaneously across all Nine Living Folios (`V..XIII`).
        """
        if signal_kind not in REVOCATION_REASONS:
            raise ValueError(f"signal_kind must be one of {sorted(REVOCATION_REASONS)}.")
        t0_ns = time.perf_counter_ns()
        raw_note = note.strip() if isinstance(note, str) and note.strip() else f"Crown statutory halt ({signal_kind})."
        masked_note = rule14_mask_corona_text(raw_note)

        seat = actor_guardian_seat if actor_guardian_seat in HUMAN_GUARDIAN_SEATS else 1
        if signal_kind == COST_ZERO_STOP:
            folio_xii_signal = FOLIO_XII_COST_ZERO_STOP
        elif signal_kind == HUMAN_CROWN_VETO:
            folio_xii_signal = HUMAN_PI_VETO
        elif signal_kind in (ENTROPY_HEALTH_ABORT, GRANARY_COVENANT_BREACH):
            folio_xii_signal = META_CONTRADICTION_ABORT
        else:
            folio_xii_signal = RETRACTED_CITATION_HALT

        eight_res = self.scholar.trigger_scholar_veto_or_halt_cascade(
            signal_kind=folio_xii_signal,
            actor_guardian_seat=seat,
            target_eval_id=target_scholar_eval_id,
            target_veritas_eval_id=target_veritas_eval_id,
            target_justice_eval_id=target_justice_eval_id,
            target_session_id=target_session_id,
            target_envelope_id=target_envelope_id,
            target_mandate_node_id=target_mandate_node_id,
            note=masked_note,
        )

        if target_eval_id is not None:
            eval_targets = [target_eval_id]
        else:
            with self._lock:
                eval_targets = sorted(self._active_eval_ids)

        revoked_crown: list[str] = []
        for eid in eval_targets:
            affected = self.crown_revocation_registry.revoke_evaluation(eid, signal_kind)
            revoked_crown.extend(affected)

        cmd_vel_safe = self.body.filter_cmd_vel(ZERO_TWIST)["cmd_vel_safe"]
        elapsed_ns = time.perf_counter_ns() - t0_ns
        out_doc = {
            "signal_kind": signal_kind,
            "q3_zero_twist_enforced": bool(eight_res["q3_zero_twist_enforced"] and cmd_vel_safe.is_zero()),
            "levels_cancelled": list(eight_res["levels_cancelled"]),
            "revoked_capability_nodes": tuple(eight_res["revoked_capability_nodes"]),
            "revoked_provenance_nodes": tuple(eight_res["revoked_provenance_nodes"]),
            "revoked_barycenter_sessions": tuple(eight_res["revoked_barycenter_sessions"]),
            "revoked_justice_evaluations": tuple(eight_res["revoked_justice_evaluations"]),
            "revoked_veritas_evaluations": tuple(eight_res["revoked_veritas_evaluations"]),
            "revoked_scholar_evaluations": tuple(eight_res["revoked_scholar_evaluations"]),
            "revoked_crown_evaluations": tuple(dict.fromkeys(revoked_crown)),
            "note_masked": masked_note,
            "propagation_latency_ns": elapsed_ns,
        }
        jcs_canonical_bytes(
            {k: (list(v) if isinstance(v, tuple) else v) for k, v in out_doc.items()}
        )
        return out_doc


def build_mcp_sacred_equation_call_request(
    arguments: Mapping[str, Any] | None = None,
    *,
    request_id: str = "req-folio-xiii-corona-1",
) -> dict[str, Any]:
    """Build a normative MCP `2026-07-28` JSON-RPC 2.0 `tools/call` payload for `verify_sacred_equation_crown_synthesis`."""
    return {
        "jsonrpc": "2.0",
        "id": str(request_id),
        "method": "tools/call",
        "params": {
            "name": MCP_SACRED_EQUATION_TOOL_NAME,
            "arguments": dict(arguments or {}),
            "_meta": {
                "io.modelcontextprotocol/protocolVersion": MCP_PROTOCOL_VERSION,
                "io.modelcontextprotocol/clientCapabilities": {},
                "io.modelcontextprotocol/clientInfo": {
                    "name": "hu-temple-equatio-coronae-adapter",
                    "version": "1.0.0",
                },
            },
        },
    }


def build_mcp_sacred_equation_http_headers() -> dict[str, str]:
    """Standard Streamable HTTP headers for invoking `/mcp/diamond` without opening any socket."""
    return {
        "Accept": "application/json, text/event-stream",
        "Content-Type": "application/json",
        "MCP-Protocol-Version": MCP_PROTOCOL_VERSION,
        "Mcp-Method": "tools/call",
        "Mcp-Name": MCP_SACRED_EQUATION_TOOL_NAME,
    }


__all__ = [
    "COST_ZERO_STOP",
    "ENTROPY_HEALTH_ABORT",
    "GOLAY_SYNDROME_HALT",
    "GRANARY_COVENANT_BREACH",
    "HUMAN_CROWN_VETO",
    "MCP_DIAMOND_ENDPOINT",
    "MCP_PROTOCOL_VERSION",
    "MCP_SACRED_EQUATION_TOOL_NAME",
    "TempleSacredEquationCrownCoordinator",
    "build_mcp_sacred_equation_call_request",
    "build_mcp_sacred_equation_http_headers",
    "fraction_to_str",
    "sacred_equation_to_verified_knowledge_envelope",
]

if __name__ == "__main__":
    _sp = build_canonical_sacred_equation_specimen()
    _coord = TempleSacredEquationCrownCoordinator(lang="ca", clock_ms=lambda: 1000)
    _coord.body.on_human_pose(("6/5", "0", "0"))
    _coord.register_crown_evaluation("EVAL-CROWN-ROOT")
    _coord.register_crown_evaluation("EVAL-CROWN-A", parent_evaluation_id="EVAL-CROWN-ROOT")
    _coord.register_crown_evaluation("EVAL-CROWN-B", parent_evaluation_id="EVAL-CROWN-ROOT")
    _deliv = _coord.deliver_crown_crystal_to_word_circle(
        c1_result=_sp["c1_result"],
        c2_result=_sp["c2_result"],
        c3_result=_sp["c3_result"],
        c4_result=_sp["c4_result"],
        c5_result=_sp["c5_result"],
        c6_result=_sp["c6_result"],
        evaluation_id="EVAL-CROWN-ROOT",
        silent_vault_deposit=bool(1),
    )
    assert _deliv["verified_knowledge_envelope"]["envelope_id"]
    _casc = _coord.trigger_crown_veto_or_halt_cascade(
        signal_kind=GOLAY_SYNDROME_HALT,
        target_eval_id="EVAL-CROWN-A",
        note="Crown isolation check VVK-1234-5678",
    )
    assert _casc["q3_zero_twist_enforced"] is True
    assert _coord.crown_revocation_registry.is_revoked("EVAL-CROWN-A") is True
    assert _coord.crown_revocation_registry.is_revoked("EVAL-CROWN-B") is False
