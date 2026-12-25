# SPDX-FileCopyrightText: 2026 David Porto Baraldés (Homo Universalis / Viveka)
# SPDX-License-Identifier: Apache-2.0
"""
HU-CANGZHOU-LEONARDO-SCHOLAR v1.0 — Temple Eight-Folio Symbiotic Adapter
(`logic/scholar/temple_folio_xii_adapter.py`).

Couples the zero-dependency standalone `scholar_veritas_core.py` (Living Folio XII —
Leonardo da Vinci & Thot's Scholarly Citation, Multi-Study Rational Meta-Analysis,
Acyclic Knowledge-Graph & Vault-Commons Non-Interference Notary, 12/12 of the Cosmic Dodecahedron)
with Living Folios V (`HU-EMBODIED-SYMBIOSIS`), VI (`HU-UNIFIED-CONSCIOUSNESS`),
VII (`HU-SYMBIOTIC-BRIDGE`), VIII (`HU-ETERNAL-PROVENANCE`), IX (`HU-SOVEREIGN-BARYCENTER`),
X (`HU-UNIVERSAL-JUSTICE-LIFECYCLE`), and XI (`HU-VERITAS-PACIOLI-OFFICE`),
WITHOUT importing `logic.engines`:

  1. Verified Scholarly Crystal (`S1..S7`, Folio XII) -> `VerifiedKnowledgeEnvelope` (Folio VI):
     Re-verifies `S1..S7` GB/T 7714-2025 citations, inverse-variance Q meta-analysis, Kahn knowledge DAG,
     Bell-LaPadula Vault-Commons non-interference, quadrilingual terminology invariance, MOST/NSFC/TC260
     PI HITL, and hex-free `Law U2` Humble Crystal `verified_facts` before issuing a `VerifiedKnowledgeEnvelope`.
  2. Human PI Veto / Retracted Citation Halt / Meta-Contradiction Abort / Cost-Zero Stop
     -> Eight-Folio Cascade (`V..XII`), isolating sibling evaluations with zero collateral damage.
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
from logic.justice.universal_justice_core import JusticeRevocationRegistry
from logic.provenance.quantum_eternal_provenance_core import EternalRevocationRegistry
from logic.robotics.embodied_edge_core import ZERO_TWIST, strict_bool
from logic.robotics.ros2_embodied_symbiosis_bridge import EmbodiedSymbiosisGate
from logic.scholar.scholar_veritas_core import (
    COST_ZERO_STOP,
    HUMAN_PI_VETO,
    META_CONTRADICTION_ABORT,
    RETRACTED_CITATION_HALT,
    REVOCATION_REASONS,
    ScholarRevocationRegistry,
    ScholarVeritasError,
    build_canonical_scholar_specimen,
    build_humble_crystal_scholar_gate_s7,
    fraction_to_str,
    jcs_canonical_bytes,
    rule14_mask_veritas_text,
)
from logic.symbiosis.a2a_mcp_symbiotic_core import RevocationRegistry
from logic.veritas.pacioli_veritas_core import (
    COST_ZERO_STOP as FOLIO_XI_COST_ZERO_STOP,
    HALLUCINATION_GROUNDING_HALT,
    HUMAN_CFO_VETO,
    UNBALANCED_LEDGER_ABORT,
    VeritasRevocationRegistry,
)
from logic.veritas.temple_folio_xi_adapter import TemplePacioliVeritasCoordinator

MCP_DIAMOND_ENDPOINT: Final[str] = "https://homouniversalis.ai/mcp/diamond"
MCP_SCHOLAR_TOOL_NAME: Final[str] = "verify_scholarly_citations_and_knowledge_graph"
MCP_PROTOCOL_VERSION: Final[str] = "2026-07-28"


def _format_scholar_facts_string(facts: Mapping[str, Any]) -> str:
    return (
        f"[HU-CANGZHOU-LEONARDO-SCHOLAR-1.0] citations={facts.get('verified_citations_count')} "
        f"studies={facts.get('studies_count')} total_n={facts.get('total_sample_n')} "
        f"pooled_effect_q={facts.get('pooled_effect_q')} cochran_q={facts.get('cochran_q')} "
        f"higgins_i2_q={facts.get('higgins_i2_q')} grounded_nodes={facts.get('grounded_nodes_count')} "
        f"human_credit_q={facts.get('human_credit_share_q')}"
    )


def scholar_veritas_to_verified_knowledge_envelope(
    *,
    s1_result: Mapping[str, Any],
    s2_result: Mapping[str, Any],
    s3_result: Mapping[str, Any],
    s4_result: Mapping[str, Any],
    s5_result: Mapping[str, Any],
    s6_result: Mapping[str, Any],
    evaluation_id: str = "EVAL-SCHOLAR-ROOT",
    revocation_registry: ScholarRevocationRegistry | None = None,
    source_level: int = 2,
    claim_kinds: Sequence[str] | None = None,
) -> VerifiedKnowledgeEnvelope:
    """
    Convert verified Folio XII `S1..S6` results into a Folio VI `VerifiedKnowledgeEnvelope`.

    Law U2 (Humble Crystal): hex SHA-256 digests (`corpus_merkle_root`, `bibliography_merkle_root`,
    and `implicit_metadata_sha256`) are strictly isolated inside `cryptographic_commitments` and never
    present in `verified_facts`.
    """
    if isinstance(source_level, bool) or source_level not in (2, 3):
        raise ValueError("source_level must be 2 (MCP/Pantheon) or 3 (Cathedral synthesis).")
    s7 = build_humble_crystal_scholar_gate_s7(
        s1_result,
        s2_result,
        s3_result,
        s4_result,
        s5_result,
        s6_result,
        evaluation_id=evaluation_id,
        interruption="none",
        revocation_registry=revocation_registry,
    )
    if s7.get("eligible_for_w3c_vc") is not True:
        raise ScholarVeritasError("Scholarly Veritas crystal gate did not pass S1..S7 verification.")
    facts_str = _format_scholar_facts_string(s7["verified_facts"])
    commits = s7["cryptographic_commitments"]
    return issue_verified_knowledge_envelope(
        source_level=source_level,
        verified_facts=facts_str,
        claim_kinds=claim_kinds,
        ephemeris_or_akasha_verified=bool(
            s7["eligible_for_w3c_vc"]
            and s7["humble_crystal_hex_free"]
            and len(commits.get("corpus_merkle_root", "")) == 64
            and len(commits.get("bibliography_merkle_root", "")) == 64
        ),
    )


class TempleScholarlyVeritasCoordinator:
    """
    Unified Eight-Folio coordinator (`V..XII`) joining:
      - Living Folio V (`EmbodiedSymbiosisGate`: Q^3 proxemics & exact zero `Twist`),
      - Living Folio VI (`WordCircleArbiter`: single floor & Humble Crystal),
      - Living Folio VII (`RevocationRegistry`: A2A <-> MCP capability delegation),
      - Living Folio VIII (`EternalRevocationRegistry`: Post-Quantum C2PA-MCP provenance),
      - Living Folio IX (`BarycenterRevocationRegistry`: Multiparty Barycenter MPC quorum),
      - Living Folio X (`JusticeRevocationRegistry`: Universal Justice & Lifecycle evaluations),
      - Living Folio XI (`VeritasRevocationRegistry`: Pacioli Financial & Document Veritas),
      - Living Folio XII (`ScholarRevocationRegistry`: Cangzhou & Leonardo Scholarly Veritas).
    """

    def __init__(
        self,
        *,
        robot_name: str = "Homo Universalis Symbiotic Companion",
        lang: str = "ca",
        clock_ms: Callable[[], int] | None = None,
        pacioli_coordinator: TemplePacioliVeritasCoordinator | None = None,
        scholar_revocation_registry: ScholarRevocationRegistry | None = None,
    ) -> None:
        self.lang = lang if lang in ("ca", "es", "en", "zh") else "ca"
        self.pacioli = pacioli_coordinator or TemplePacioliVeritasCoordinator(
            robot_name=robot_name,
            lang=self.lang,
            clock_ms=clock_ms,
        )
        self.scholar_revocation_registry = scholar_revocation_registry or ScholarRevocationRegistry()
        self._lock = threading.Lock()
        self._active_eval_ids: set[str] = set()

    @property
    def body(self) -> EmbodiedSymbiosisGate:
        return self.pacioli.body

    @property
    def mind(self) -> WordCircleArbiter:
        return self.pacioli.mind

    @property
    def capability_revocation_registry(self) -> RevocationRegistry:
        return self.pacioli.capability_revocation_registry

    @property
    def provenance_revocation_registry(self) -> EternalRevocationRegistry:
        return self.pacioli.provenance_revocation_registry

    @property
    def barycenter_revocation_registry(self) -> BarycenterRevocationRegistry:
        return self.pacioli.barycenter_revocation_registry

    @property
    def justice_revocation_registry(self) -> JusticeRevocationRegistry:
        return self.pacioli.justice_revocation_registry

    @property
    def veritas_revocation_registry(self) -> VeritasRevocationRegistry:
        return self.pacioli.veritas_revocation_registry

    def register_scholar_evaluation(
        self,
        evaluation_id: str,
        *,
        parent_evaluation_id: str | None = None,
    ) -> str:
        """Register a Folio XII Scholarly evaluation node in the hierarchical revocation forest."""
        clean_id = self.scholar_revocation_registry.register_evaluation(
            evaluation_id, parent_evaluation_id
        )
        with self._lock:
            self._active_eval_ids.add(clean_id)
        return clean_id

    def deliver_scholar_crystal_to_word_circle(
        self,
        *,
        s1_result: Mapping[str, Any],
        s2_result: Mapping[str, Any],
        s3_result: Mapping[str, Any],
        s4_result: Mapping[str, Any],
        s5_result: Mapping[str, Any],
        s6_result: Mapping[str, Any],
        evaluation_id: str = "EVAL-SCHOLAR-ROOT",
        utterance_text: str = "",
        silent_vault_deposit: bool = False,
        topic_hint: str = "",
        ttl_ms: int = DEFAULT_ENVELOPE_TTL_MS,
    ) -> dict[str, Any]:
        """Verify Folio XII `S1..S7` results and deliver the hex-free crystal envelope to Folio VI's `WordCircleArbiter`."""
        silent_flag = strict_bool(silent_vault_deposit, "silent_vault_deposit")
        vke = scholar_veritas_to_verified_knowledge_envelope(
            s1_result=s1_result,
            s2_result=s2_result,
            s3_result=s3_result,
            s4_result=s4_result,
            s5_result=s5_result,
            s6_result=s6_result,
            evaluation_id=evaluation_id,
            revocation_registry=self.scholar_revocation_registry,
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
            "corpus_merkle_root": s2_result.get("corpus_merkle_root", ""),
            "bibliography_merkle_root": s1_result.get("bibliography_merkle_root", ""),
        }

    def trigger_scholar_veto_or_halt_cascade(
        self,
        *,
        signal_kind: str = HUMAN_PI_VETO,
        actor_guardian_seat: int = 2,
        target_eval_id: str | None = None,
        target_veritas_eval_id: str | None = None,
        target_justice_eval_id: str | None = None,
        target_session_id: str | None = None,
        target_envelope_id: str | None = None,
        target_mandate_node_id: str | None = None,
        note: str = "",
    ) -> dict[str, Any]:
        """
        Propagate `HUMAN_PI_VETO`, `RETRACTED_CITATION_HALT`, `META_CONTRADICTION_ABORT`,
        or `COST_ZERO_STOP` simultaneously across all Eight Living Folios (`V..XII`).
        """
        if signal_kind not in REVOCATION_REASONS:
            raise ValueError(f"signal_kind must be one of {sorted(REVOCATION_REASONS)}.")
        t0_ns = time.perf_counter_ns()
        raw_note = note.strip() if isinstance(note, str) and note.strip() else f"Scholarly statutory halt ({signal_kind})."
        masked_note = rule14_mask_veritas_text(raw_note)

        seat = actor_guardian_seat if actor_guardian_seat in HUMAN_GUARDIAN_SEATS else 2
        if signal_kind == COST_ZERO_STOP:
            folio_xi_signal = FOLIO_XI_COST_ZERO_STOP
        elif signal_kind == HUMAN_PI_VETO:
            folio_xi_signal = HUMAN_CFO_VETO
        elif signal_kind == META_CONTRADICTION_ABORT:
            folio_xi_signal = UNBALANCED_LEDGER_ABORT
        else:
            folio_xi_signal = HALLUCINATION_GROUNDING_HALT

        seven_res = self.pacioli.trigger_pacioli_veto_or_halt_cascade(
            signal_kind=folio_xi_signal,
            actor_guardian_seat=seat,
            target_eval_id=target_veritas_eval_id,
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

        revoked_scholar: list[str] = []
        for eid in eval_targets:
            affected = self.scholar_revocation_registry.revoke_evaluation(eid, signal_kind)
            revoked_scholar.extend(affected)

        cmd_vel_safe = self.body.filter_cmd_vel(ZERO_TWIST)["cmd_vel_safe"]
        elapsed_ns = time.perf_counter_ns() - t0_ns
        out_doc = {
            "signal_kind": signal_kind,
            "q3_zero_twist_enforced": bool(seven_res["q3_zero_twist_enforced"] and cmd_vel_safe.is_zero()),
            "levels_cancelled": list(seven_res["levels_cancelled"]),
            "revoked_capability_nodes": tuple(seven_res["revoked_capability_nodes"]),
            "revoked_provenance_nodes": tuple(seven_res["revoked_provenance_nodes"]),
            "revoked_barycenter_sessions": tuple(seven_res["revoked_barycenter_sessions"]),
            "revoked_justice_evaluations": tuple(seven_res["revoked_justice_evaluations"]),
            "revoked_veritas_evaluations": tuple(seven_res["revoked_veritas_evaluations"]),
            "revoked_scholar_evaluations": tuple(dict.fromkeys(revoked_scholar)),
            "note_masked": masked_note,
            "propagation_latency_ns": elapsed_ns,
        }
        jcs_canonical_bytes(
            {k: (list(v) if isinstance(v, tuple) else v) for k, v in out_doc.items()}
        )
        return out_doc


def build_mcp_scholar_call_request(
    arguments: Mapping[str, Any] | None = None,
    *,
    request_id: str = "req-folio-xii-scholar-1",
) -> dict[str, Any]:
    """Build a normative MCP `2026-07-28` JSON-RPC 2.0 `tools/call` payload for `verify_scholarly_citations_and_knowledge_graph`."""
    return {
        "jsonrpc": "2.0",
        "id": str(request_id),
        "method": "tools/call",
        "params": {
            "name": MCP_SCHOLAR_TOOL_NAME,
            "arguments": dict(arguments or {}),
            "_meta": {
                "io.modelcontextprotocol/protocolVersion": MCP_PROTOCOL_VERSION,
                "io.modelcontextprotocol/clientCapabilities": {},
                "io.modelcontextprotocol/clientInfo": {
                    "name": "hu-temple-cangzhou-scholar-adapter",
                    "version": "1.0.0",
                },
            },
        },
    }


def build_mcp_scholar_http_headers() -> dict[str, str]:
    """Standard Streamable HTTP headers for invoking `/mcp/diamond` without opening any socket."""
    return {
        "Accept": "application/json, text/event-stream",
        "Content-Type": "application/json",
        "MCP-Protocol-Version": MCP_PROTOCOL_VERSION,
        "Mcp-Method": "tools/call",
        "Mcp-Name": MCP_SCHOLAR_TOOL_NAME,
    }


__all__ = [
    "COST_ZERO_STOP",
    "HUMAN_PI_VETO",
    "MCP_DIAMOND_ENDPOINT",
    "MCP_PROTOCOL_VERSION",
    "MCP_SCHOLAR_TOOL_NAME",
    "META_CONTRADICTION_ABORT",
    "RETRACTED_CITATION_HALT",
    "TempleScholarlyVeritasCoordinator",
    "build_mcp_scholar_call_request",
    "build_mcp_scholar_http_headers",
    "fraction_to_str",
    "scholar_veritas_to_verified_knowledge_envelope",
]

if __name__ == "__main__":
    _sp = build_canonical_scholar_specimen()
    _coord = TempleScholarlyVeritasCoordinator(lang="zh", clock_ms=lambda: 1000)
    _coord.body.on_human_pose(("6/5", "0", "0"))
    _coord.register_scholar_evaluation("EVAL-ADAPTER-ROOT")
    _coord.register_scholar_evaluation("EVAL-ADAPTER-A", parent_evaluation_id="EVAL-ADAPTER-ROOT")
    _coord.register_scholar_evaluation("EVAL-ADAPTER-B", parent_evaluation_id="EVAL-ADAPTER-ROOT")
    _deliv = _coord.deliver_scholar_crystal_to_word_circle(
        s1_result=_sp["s1_result"],
        s2_result=_sp["s2_result"],
        s3_result=_sp["s3_result"],
        s4_result=_sp["s4_result"],
        s5_result=_sp["s5_result"],
        s6_result=_sp["s6_result"],
        evaluation_id="EVAL-ADAPTER-ROOT",
        silent_vault_deposit=bool(1),
    )
    assert _deliv["verified_knowledge_envelope"]["envelope_id"]
    _casc = _coord.trigger_scholar_veto_or_halt_cascade(
        signal_kind=RETRACTED_CITATION_HALT,
        target_eval_id="EVAL-ADAPTER-A",
        note="Adapter isolation check VVK-1234-5678",
    )
    assert _casc["q3_zero_twist_enforced"] is True
    assert _coord.scholar_revocation_registry.is_revoked("EVAL-ADAPTER-A") is True
    assert _coord.scholar_revocation_registry.is_revoked("EVAL-ADAPTER-B") is False
