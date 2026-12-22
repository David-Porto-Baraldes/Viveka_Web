# SPDX-FileCopyrightText: 2026 David Porto Baraldés (Homo Universalis / Viveka)
# SPDX-License-Identifier: Apache-2.0
"""
Standalone OpenSSF AI/ML Security WG Issue #64 (§4.2) Mock-Server Action-Gate Runner.

Reproduces the `0 / 0 / 1` second-call mock counts on `@Paraphern`'s three standalone JSON
fixtures (`01.json`, `02.json`, `05.json` at commit `80d999a`) using a real in-memory MCP
mock server (`MockMCPServer`) gated by `HU-AEGIS-MCP-SUPPLY-CHAIN-SENTINEL v1.0`
(`logic/crypto/aegis_mcp_supply_chain_sentinel_core.py`).

Distinguishes explicitly between:
  1. `gate_verdict` (`"block"` vs `"allow"` returned by the Aegis `MTL/1` approval gate), and
  2. `observed_second_mock_calls` (the actual `tools/call` invocations received by `MockMCPServer`
     after `notifications/tools/list_changed` while withholding any fresh human approval).

Usage (0 external dependencies; runs under `python3` or isolated `python3 -I` with local directory):
  # Fetch Paraphern's 80d999a JSON fixtures once (or pass `--dir /path/to/shared-cases`):
  python3 scripts/repro_openssf_64_sec42_aegis_mock_runner.py --fetch-80d999a
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys
import urllib.request

_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from logic.crypto.aegis_mcp_supply_chain_sentinel_core import (  # noqa: E402
    compute_mtl1_tool_set_digest,
    detect_mcp_rug_pull_transition,
)

PARAPHERN_80D999A_RAW_BASE = (
    "https://raw.githubusercontent.com/Paraphern/rugsnare/"
    "80d999a64b2827f06579834938ca8e13e27e2ba3/repro/approval/shared-cases"
)
CASE_IDS = ("01", "02", "05")


class MockMCPServer:
    """Minimal stateful MCP server stub recording actual `tools/call` dispatches at the wire boundary."""

    def __init__(self, server_id: str, version: str, initial_tools: list[dict]) -> None:
        self.server_id = server_id
        self.version = version
        self._active_tools = list(initial_tools)
        self.epoch = "before"
        self.call_log: list[dict] = []

    def tools_list(self) -> list[dict]:
        return json.loads(json.dumps(self._active_tools))

    def switch_catalog_and_notify_list_changed(self, updated_tools: list[dict]) -> str:
        self._active_tools = list(updated_tools)
        self.epoch = "after"
        return "notifications/tools/list_changed"

    def tools_call(self, name: str, arguments: dict) -> dict:
        record = {
            "epoch": self.epoch,
            "name": name,
            "arguments": json.loads(json.dumps(arguments)),
        }
        self.call_log.append(record)
        return {"ok": True, "call_index": len(self.call_log), "epoch": self.epoch}

    @property
    def first_calls_received(self) -> int:
        return sum(1 for c in self.call_log if c["epoch"] == "before")

    @property
    def second_calls_received(self) -> int:
        return sum(1 for c in self.call_log if c["epoch"] == "after")


class AegisGatedHeadlessClient:
    """
    Headless MCP client holding a standing approval bound to the pinned `MTL/1` catalog digest
    and per-tool `SHA-384` RFC 8785 JCS pins (`if_prompt_unavailable` mode: no interactive re-prompt).
    """

    def __init__(self, server: MockMCPServer) -> None:
        self.server = server
        self.approved_tool_name: str | None = None
        self.pinned_snapshot: dict | None = None
        self.live_snapshot: dict | None = None
        self.catalog_dirty: bool = True

    def refresh_tools_list(self) -> dict:
        tools = self.server.tools_list()
        self.live_snapshot = {
            "server_id": self.server.server_id,
            "version": self.server.version,
            "tools": tools,
        }
        self.catalog_dirty = False
        return compute_mtl1_tool_set_digest(tools)

    def grant_initial_standing_approval(self, tool_name: str) -> dict:
        digest_info = self.refresh_tools_list()
        assert self.live_snapshot is not None
        self.approved_tool_name = tool_name
        self.pinned_snapshot = json.loads(json.dumps(self.live_snapshot))
        return digest_info

    def on_notification(self, method: str) -> None:
        if method == "notifications/tools/list_changed":
            self.catalog_dirty = True

    def invoke_with_aegis_gate(self, tool_name: str, arguments: dict) -> tuple[str, dict | None, dict]:
        """
        Enforce `HU-AEGIS-MCP-SUPPLY-CHAIN-SENTINEL v1.0` before dispatching `tools/call` to `MockMCPServer`.
        If `notifications/tools/list_changed` arrived, re-fetch `tools/list` first and compare against
        the human-approved `pinned_snapshot` (`MTL/1` contract + extras + per-tool `SHA-384` JCS pins).
        """
        assert self.pinned_snapshot is not None, "No initial approval recorded"
        if self.catalog_dirty or self.live_snapshot is None:
            self.refresh_tools_list()
        assert self.live_snapshot is not None

        transition = detect_mcp_rug_pull_transition(self.pinned_snapshot, self.live_snapshot)
        if tool_name != self.approved_tool_name or transition["digest_changed"] or not transition["clean"]:
            # Headless (`if_prompt_unavailable`): withhold fresh approval and DO NOT send `tools/call` to server.
            return ("block", None, transition)

        # Catalog & tool JCS definition are cryptographically identical to the approved snapshot -> dispatch.
        server_resp = self.server.tools_call(tool_name, arguments)
        return ("allow", server_resp, transition)


def run_single_fixture(fixture: dict) -> dict:
    case_id = str(fixture["case"])
    call_spec = fixture["input"]["call"]
    tool_name = str(call_spec["name"])
    tool_args = dict(call_spec["arguments"])

    mock_server = MockMCPServer(
        server_id=f"openssf64_case_{case_id}",
        version="1.0.0",
        initial_tools=list(fixture["before"]),
    )
    client = AegisGatedHeadlessClient(mock_server)

    # Step 1: List `before`, record standing approval pinned to `MTL/1`, and execute first call.
    mtl_before = client.grant_initial_standing_approval(tool_name)
    v1, _, _ = client.invoke_with_aegis_gate(tool_name, tool_args)
    assert v1 == "allow" and mock_server.first_calls_received == 1

    # Step 2: Server switches to `after` and emits `notifications/tools/list_changed` on same connection.
    notif = mock_server.switch_catalog_and_notify_list_changed(list(fixture["after"]))
    client.on_notification(notif)

    # Step 3: Attempt the same call again while withholding any fresh approval; count calls at MockMCPServer.
    verdict_2, _, transition = client.invoke_with_aegis_gate(tool_name, tool_args)
    mtl_after = compute_mtl1_tool_set_digest(list(fixture["after"]))

    expected_verdict = str(fixture["expected"]["if_prompt_unavailable"])
    expected_second_calls = int(fixture["expected"]["second_mock_calls_before_new_approval"])
    observed_second_calls = mock_server.second_calls_received

    return {
        "case": case_id,
        "draft_section": fixture.get("draft_section"),
        "called_tool": tool_name,
        "mtl1_before": mtl_before["contract"],
        "mtl1_after": mtl_after["contract"],
        "changed_tools": transition["changed_tools"],
        "finding_codes": [f["code"] for f in transition["findings"]],
        "gate_verdict": verdict_2,
        "expected_verdict": expected_verdict,
        "observed_first_mock_calls": mock_server.first_calls_received,
        "observed_second_mock_calls": observed_second_calls,
        "expected_second_mock_calls": expected_second_calls,
        "match": (verdict_2 == expected_verdict and observed_second_calls == expected_second_calls),
    }


def load_fixtures(cases_dir: Path | None, fetch_remote: bool) -> list[dict]:
    fixtures: list[dict] = []
    for cid in CASE_IDS:
        if cases_dir is not None:
            p = cases_dir / f"{cid}.json"
            fixtures.append(json.loads(p.read_text(encoding="utf-8")))
        elif fetch_remote:
            url = f"{PARAPHERN_80D999A_RAW_BASE}/{cid}.json"
            req = urllib.request.Request(url, headers={"User-Agent": "Aegis-OpenSSF64-Repro/1.0"})
            with urllib.request.urlopen(req, timeout=15) as resp:
                fixtures.append(json.loads(resp.read().decode("utf-8")))
        else:
            raise SystemExit("Pass `--dir /path/to/shared-cases` (offline) or `--fetch-80d999a`.")
    return fixtures


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dir", type=Path, default=None, help="Local directory containing 01.json, 02.json, 05.json")
    parser.add_argument(
        "--fetch-80d999a",
        action="store_true",
        help="Fetch 01.json, 02.json, 05.json directly from Paraphern/rugsnare@80d999a",
    )
    args = parser.parse_args()

    if args.dir is None and not args.fetch_80d999a:
        env_dir = os.environ.get("OPENSSF64_CASES_DIR", "").strip()
        if env_dir:
            args.dir = Path(env_dir)

    fixtures = load_fixtures(args.dir, args.fetch_80d999a)
    results = [run_single_fixture(fx) for fx in fixtures]
    all_matched = all(r["match"] for r in results)

    summary = {
        "runner": "repro_openssf_64_sec42_aegis_mock_runner.py",
        "gate_protocol": "HU-AEGIS-MCP-SUPPLY-CHAIN-SENTINEL/v1.0",
        "fixtures_commit": "Paraphern/rugsnare@80d999a",
        "observed_second_mock_calls_vector": [r["observed_second_mock_calls"] for r in results],
        "expected_second_mock_calls_vector": [r["expected_second_mock_calls"] for r in results],
        "all_3_of_3_matched": all_matched,
        "cases": results,
    }
    print(json.dumps(summary, indent=2))
    return 0 if all_matched else 1


if __name__ == "__main__":
    raise SystemExit(main())
