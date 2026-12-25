# SPDX-FileCopyrightText: 2026 David Porto Baraldés (Homo Universalis / Viveka)
# SPDX-License-Identifier: Apache-2.0
"""
HU-UNIVERSAL-JUSTICE-LIFECYCLE v1.0 — Temple Six-Folio Symbiotic Adapter (`logic/justice/temple_folio_x_adapter.py`).

Couples the zero-dependency standalone `universal_justice_core.py` (Living Folio X — The Pythagorean
Tetraktys `1 + 2 + 3 + 4 = 10` & Circumscribed Sphere of Universal Justice) with Living Folios V
(`HU-EMBODIED-SYMBIOSIS`), VI (`HU-UNIFIED-CONSCIOUSNESS`), VII (`HU-SYMBIOTIC-BRIDGE`),
VIII (`HU-ETERNAL-PROVENANCE`), and IX (`HU-SOVEREIGN-BARYCENTER`), WITHOUT importing `logic.engines`:

  1. Verified Justice Crystal (`J1..J7`, Folio X) -> `VerifiedKnowledgeEnvelope` (Folio VI):
     Re-verifies `J1..J7` rational bounds, dyadic Ville denominator `<= 2^64`, `RFC 6962` training
     lineage Merkle root, and hex-free `Law U2` Humble Crystal `verified_facts` before issuing a
     `VerifiedKnowledgeEnvelope` for Level 2 / Level 3 speech or silent Knowledge Vault deposit.
  2. Human Appeal Veto / Disparate Impact Abort / Ville Drift Halt / Cost-Zero Stop -> Six-Folio Cascade (`V..X`):
     Propagates `HUMAN_APPEAL_VETO`, `DISPARATE_IMPACT_ABORT`, `VILLE_DRIFT_HALT`, or `COST_ZERO_STOP`
     simultaneously to:
       - Folio V physical body (`Twist` = exact zero in `Q^3`),
       - Folio VI conversational levels 1, 2, and 3 (`WordCircleArbiter`),
       - Folio VII A2A <-> MCP capability delegation subtree (`RevocationRegistry`),
       - Folio VIII Post-Quantum C2PA-MCP provenance subtree (`EternalRevocationRegistry`),
       - Folio IX Multiparty Barycenter session hierarchy (`BarycenterRevocationRegistry`),
       - Folio X Universal Justice evaluation hierarchy (`JusticeRevocationRegistry`),
     isolating sibling evaluations and upstream ancestors with zero collateral damage.

Honest scope (`WO-13`): stateless algorithmic fairness, recourse, drift, incident-clock, and lineage
software self-assessment only; never an accredited ISO/IEC 42001 or NYC Local Law 144 external audit,
never EU AI Act Art. 43 notified-body certification, never legal bias counsel, and never CE machinery safety.
"""

from __future__ import annotations

import threading
import time
from typing import Any, Callable, Final, Mapping, Sequence

import sys as _hu_sy; _hu_sy.path.append(__file__.rsplit("/", 1)[0] + "/../..")
from logic.barycenter.sovereign_barycenter_core import (
    BYZANTINE_SYNDROME_ABORT,
    COST_ZERO_STOP as FOLIO_IX_COST_ZERO_STOP,
    HUMAN_GUARDIAN_SEATS,
    HUMAN_QUORUM_VETO,
    BarycenterRevocationRegistry,
)
from logic.barycenter.temple_folio_ix_adapter import TempleSovereignBarycenterCoordinator
from logic.consciousness.unified_consciousness_core import (
    DEFAULT_ENVELOPE_TTL_MS,
    EVENT_DEPOSIT_SILENT_ENVELOPE,
    EVENT_L2_DELIVER_ENVELOPE_AND_SPEECH,
    ConsciousnessEvent,
    VerifiedKnowledgeEnvelope,
    WordCircleArbiter,
    issue_verified_knowledge_envelope,
)
from logic.justice.universal_justice_core import (
    COST_ZERO_STOP,
    DISPARATE_IMPACT_ABORT,
    HUMAN_APPEAL_VETO,
    REVOCATION_REASONS,
    VILLE_DRIFT_HALT,
    JusticeRevocationRegistry,
    UniversalJusticeError,
    build_humble_crystal_facts_and_gate_j7,
    rule14_mask_justice_text,
)
from logic.provenance.quantum_eternal_provenance_core import EternalRevocationRegistry
from logic.robotics.embodied_edge_core import ZERO_TWIST, strict_bool
from logic.robotics.ros2_embodied_symbiosis_bridge import EmbodiedSymbiosisGate
from logic.symbiosis.a2a_mcp_symbiotic_core import RevocationRegistry

MCP_DIAMOND_ENDPOINT: Final[str] = "https://homouniversalis.ai/mcp/diamond"
MCP_JUSTICE_TOOL_NAME: Final[str] = "verify_universal_justice_and_lifecycle"
MCP_PROTOCOL_VERSION: Final[str] = "2026-07-28"


def justice_lifecycle_to_verified_knowledge_envelope(
    *,
    j1_result: Mapping[str, Any],
    j2_result: Mapping[str, Any],
    j3_result: Mapping[str, Any],
    j4_result: Mapping[str, Any],
    j5_result: Mapping[str, Any],
    j6_result: Mapping[str, Any],
    evaluation_id: str = "eval-folio-x-root",
    revocation_registry: JusticeRevocationRegistry | None = None,
    source_level: int = 2,
    claim_kinds: Sequence[str] | None = None,
) -> VerifiedKnowledgeEnvelope:
    """
    Convert verified Folio X `J1..J6` results into a Folio VI `VerifiedKnowledgeEnvelope`.

    Law U2 (Humble Crystal): hex SHA-256 digests (`rfc6962_lineage_merkle_root`, leaf hashes,
    and audit paths) are strictly excluded from `verified_facts` so accidental decimal substrings
    inside hex strings can never license unverified numbers in Level 1 utterances.
    """
    if isinstance(source_level, bool) or source_level not in (2, 3):
        raise ValueError("source_level must be 2 (MCP/Pantheon) or 3 (Cathedral synthesis).")
    j7 = build_humble_crystal_facts_and_gate_j7(
        j1_result=j1_result,
        j2_result=j2_result,
        j3_result=j3_result,
        j4_result=j4_result,
        j5_result=j5_result,
        j6_result=j6_result,
        interruption="none",
        evaluation_id=evaluation_id,
        revocation_registry=revocation_registry,
    )
    if j7.get("eligible_for_w3c_vc") is not True:
        raise UniversalJusticeError("Universal Justice crystal gate did not pass J1..J7 verification.")
    return issue_verified_knowledge_envelope(
        source_level=source_level,
        verified_facts=j7["verified_facts"],
        claim_kinds=claim_kinds,
        ephemeris_or_akasha_verified=bool(
            j7["eligible_for_w3c_vc"] and j7["humble_crystal_hex_free"] and len(j7["rfc6962_lineage_merkle_root"]) == 64
        ),
    )


class TempleUniversalJusticeCoordinator:
    """
    Unified Six-Folio coordinator joining:
      - Living Folio V (`EmbodiedSymbiosisGate`: Q^3 proxemics & exact zero `Twist`),
      - Living Folio VI (`WordCircleArbiter`: single floor & Humble Crystal),
      - Living Folio VII (`RevocationRegistry`: A2A <-> MCP capability delegation),
      - Living Folio VIII (`EternalRevocationRegistry`: Post-Quantum C2PA-MCP provenance),
      - Living Folio IX (`BarycenterRevocationRegistry`: Multiparty Barycenter MPC quorum),
      - Living Folio X (`JusticeRevocationRegistry`: Universal Justice & Lifecycle evaluations).
    """

    def __init__(
        self,
        *,
        robot_name: str = "Homo Universalis Symbiotic Companion",
        lang: str = "ca",
        clock_ms: Callable[[], int] | None = None,
        barycenter_coordinator: TempleSovereignBarycenterCoordinator | None = None,
        justice_revocation_registry: JusticeRevocationRegistry | None = None,
    ) -> None:
        self.lang = lang if lang in ("ca", "es", "en") else "ca"
        self.barycenter = barycenter_coordinator or TempleSovereignBarycenterCoordinator(
            robot_name=robot_name,
            lang=self.lang,
            clock_ms=clock_ms,
        )
        self.justice_revocation_registry = justice_revocation_registry or JusticeRevocationRegistry()
        self._lock = threading.Lock()
        self._active_eval_ids: set[str] = set()

    @property
    def body(self) -> EmbodiedSymbiosisGate:
        return self.barycenter.body

    @property
    def mind(self) -> WordCircleArbiter:
        return self.barycenter.mind

    @property
    def capability_revocation_registry(self) -> RevocationRegistry:
        return self.barycenter.capability_revocation_registry

    @property
    def provenance_revocation_registry(self) -> EternalRevocationRegistry:
        return self.barycenter.provenance_revocation_registry

    @property
    def barycenter_revocation_registry(self) -> BarycenterRevocationRegistry:
        return self.barycenter.barycenter_revocation_registry

    def register_justice_evaluation(
        self,
        eval_id: str,
        *,
        parent_eval_id: str | None = None,
    ) -> str:
        """Register a Folio X justice evaluation node in the hierarchical revocation forest."""
        clean_id = self.justice_revocation_registry.register_evaluation(eval_id, parent_eval_id=parent_eval_id)
        with self._lock:
            self._active_eval_ids.add(clean_id)
        return clean_id

    def deliver_justice_crystal_to_word_circle(
        self,
        *,
        j1_result: Mapping[str, Any],
        j2_result: Mapping[str, Any],
        j3_result: Mapping[str, Any],
        j4_result: Mapping[str, Any],
        j5_result: Mapping[str, Any],
        j6_result: Mapping[str, Any],
        evaluation_id: str = "eval-folio-x-root",
        utterance_text: str = "",
        silent_vault_deposit: bool = False,
        topic_hint: str = "",
        ttl_ms: int = DEFAULT_ENVELOPE_TTL_MS,
    ) -> dict[str, Any]:
        """Verify Folio X `J1..J7` results and deliver the hex-free crystal envelope to Folio VI's `WordCircleArbiter`."""
        silent_flag = strict_bool(silent_vault_deposit, "silent_vault_deposit")
        vke = justice_lifecycle_to_verified_knowledge_envelope(
            j1_result=j1_result,
            j2_result=j2_result,
            j3_result=j3_result,
            j4_result=j4_result,
            j5_result=j5_result,
            j6_result=j6_result,
            evaluation_id=evaluation_id,
            revocation_registry=self.justice_revocation_registry,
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
            "rfc6962_lineage_merkle_root": j5_result.get("rfc6962_lineage_merkle_root", ""),
            "min_impact_ratio_q": j1_result.get("min_impact_ratio_q", ""),
        }

    def trigger_justice_veto_or_halt_cascade(
        self,
        *,
        signal_kind: str = HUMAN_APPEAL_VETO,
        actor_guardian_seat: int = 2,
        target_eval_id: str | None = None,
        target_session_id: str | None = None,
        target_envelope_id: str | None = None,
        target_mandate_node_id: str | None = None,
        note: str = "",
    ) -> dict[str, Any]:
        """
        Propagate `HUMAN_APPEAL_VETO`, `DISPARATE_IMPACT_ABORT`, `VILLE_DRIFT_HALT`, or `COST_ZERO_STOP`
        simultaneously across all Six Living Folios (`V, VI, VII, VIII, IX, and X`).
        """
        if signal_kind not in REVOCATION_REASONS:
            raise ValueError(f"signal_kind must be one of {sorted(REVOCATION_REASONS)}.")
        t0_ns = time.perf_counter_ns()
        masked_note = rule14_mask_justice_text(note)

        seat = actor_guardian_seat if actor_guardian_seat in HUMAN_GUARDIAN_SEATS else 2
        if signal_kind == COST_ZERO_STOP:
            folio_ix_signal = FOLIO_IX_COST_ZERO_STOP
        elif signal_kind == HUMAN_APPEAL_VETO:
            folio_ix_signal = HUMAN_QUORUM_VETO
        else:
            folio_ix_signal = BYZANTINE_SYNDROME_ABORT

        five_res = self.barycenter.trigger_barycenter_veto_or_abort_cascade(
            signal_kind=folio_ix_signal,
            actor_seat=seat if folio_ix_signal == HUMAN_QUORUM_VETO else None,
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

        revoked_evals: list[str] = []
        for eid in eval_targets:
            affected = self.justice_revocation_registry.revoke_evaluation(
                eid,
                signal_kind,
                detail=masked_note,
            )
            revoked_evals.extend(affected)

        cmd_vel_safe = self.body.filter_cmd_vel(ZERO_TWIST)["cmd_vel_safe"]
        elapsed_ns = time.perf_counter_ns() - t0_ns
        return {
            "signal_kind": signal_kind,
            "q3_zero_twist_enforced": bool(five_res["q3_zero_twist_enforced"] and cmd_vel_safe.is_zero()),
            "levels_cancelled": list(five_res["levels_cancelled"]),
            "revoked_capability_nodes": tuple(five_res["revoked_capability_nodes"]),
            "revoked_provenance_nodes": tuple(five_res["revoked_provenance_nodes"]),
            "revoked_barycenter_sessions": tuple(five_res["revoked_barycenter_sessions"]),
            "revoked_justice_evaluations": tuple(dict.fromkeys(revoked_evals)),
            "note_masked": masked_note,
            "propagation_latency_ns": elapsed_ns,
        }


def build_mcp_justice_call_request(
    arguments: Mapping[str, Any] | None = None,
    *,
    request_id: str = "req-folio-x-justice-1",
) -> dict[str, Any]:
    """Build a normative MCP `2026-07-28` JSON-RPC 2.0 `tools/call` payload for `verify_universal_justice_and_lifecycle`."""
    return {
        "jsonrpc": "2.0",
        "id": str(request_id),
        "method": "tools/call",
        "params": {
            "name": MCP_JUSTICE_TOOL_NAME,
            "arguments": dict(arguments or {}),
            "_meta": {
                "io.modelcontextprotocol/protocolVersion": MCP_PROTOCOL_VERSION,
                "io.modelcontextprotocol/clientCapabilities": {},
                "io.modelcontextprotocol/clientInfo": {
                    "name": "hu-temple-universal-justice-adapter",
                    "version": "1.0.0",
                },
            },
        },
    }


def build_mcp_justice_http_headers() -> dict[str, str]:
    """Standard Streamable HTTP headers for invoking `/mcp/diamond` without opening any socket."""
    return {
        "Accept": "application/json, text/event-stream",
        "Content-Type": "application/json",
        "MCP-Protocol-Version": MCP_PROTOCOL_VERSION,
        "Mcp-Method": "tools/call",
        "Mcp-Name": MCP_JUSTICE_TOOL_NAME,
    }


__all__ = [
    "COST_ZERO_STOP",
    "DISPARATE_IMPACT_ABORT",
    "HUMAN_APPEAL_VETO",
    "MCP_DIAMOND_ENDPOINT",
    "MCP_JUSTICE_TOOL_NAME",
    "MCP_PROTOCOL_VERSION",
    "TempleUniversalJusticeCoordinator",
    "VILLE_DRIFT_HALT",
    "build_mcp_justice_call_request",
    "build_mcp_justice_http_headers",
    "justice_lifecycle_to_verified_knowledge_envelope",
]
