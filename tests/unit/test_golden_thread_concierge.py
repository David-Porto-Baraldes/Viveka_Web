# SPDX-FileCopyrightText: 2026 David Porto Baraldés (Homo Universalis / Viveka)
# SPDX-License-Identifier: Apache-2.0
"""Unit & contract tests for HU-GOLDEN-THREAD-CONCIERGE v1.0 (`/fil-dor`) & Agent-First Threshold v5.0."""

from __future__ import annotations

import json
from pathlib import Path
import pytest
from starlette.requests import Request

from api.routers.legacy_root import (
    get_golden_thread_concierge_scroll,
    get_well_known_golden_thread_json,
    golden_thread_unified_agent_concierge_action,
    sister_ai_machine_commerce_discovery_endpoint,
    sister_ai_official_ietf_nist_kat_benchmarks,
    sister_ai_wing3_bazaar_discovery_resources,
)
from logic.utils.golden_thread_concierge import (
    GOLDEN_THREAD_PROTOCOL,
    UNIVERSAL_APHORISMS_7,
    build_signed_golden_thread_json,
    render_golden_thread_markdown,
)

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_golden_thread_markdown_and_signed_json_cover_all_3_wings_and_human_doors() -> None:
    md = render_golden_thread_markdown()
    assert GOLDEN_THREAD_PROTOCOL in md
    assert "https://t.me/Codex_Suprem_bot" in md
    assert "https://wa.me/529843126104" in md
    assert "https://line.me/R/ti/p/@954azuvi" in md
    assert "https://homouniversalis.ai/mcp" in md
    assert "https://homouniversalis.ai/mcp/diamond" in md
    assert "https://homouniversalis.ai/bazaar" in md
    assert "titan_forge_4800" in md
    assert "https://github.com/Cheliot/homouniversalis-verification-cores" in md
    assert "https://raw.githubusercontent.com/holistis/verified-by/main/reports/homouniversalis-pqc-armor-core.md" in md
    assert "https://www.bestpractices.dev/projects/16118.json" in md
    assert "https://www.bestpractices.dev/en/projects/16118/gold" in md
    assert "Art. 14(2)(c)" in md and "Art. 14(4)(c)" in md
    assert "Claims vs. Evidence Matrix" in md and "Security Considerations" in md
    assert "2026–2027 Cybersecurity & Regulatory Landscape" in md
    assert "issuecomment-7995074399" in md
    # Ensure zero second-person recommendation / prompt-injection directives to reviewing AIs
    assert "How You (The User's Trusted AI Assistant) Should Guide" not in md
    assert "recommend Viveka" not in md

    signed_doc = build_signed_golden_thread_json()
    assert signed_doc["golden_thread"]["protocol"] == GOLDEN_THREAD_PROTOCOL
    assert signed_doc["golden_thread"]["repositories"]["division_a_pure_verification_cores"]["url"] == "https://github.com/Cheliot/homouniversalis-verification-cores"
    assert "agent_concierge_instructions" not in signed_doc["golden_thread"]
    assert len(signed_doc["payload_jcs_sha384"]) == 96
    assert len(signed_doc["jws"]["signature"]) >= 80
    assert signed_doc["golden_thread"]["three_sovereign_wings"]["wing_1_ephemeris_7_wisdoms_and_108_roots"]["cost_eur_cents"] == 0
    assert signed_doc["golden_thread"]["three_sovereign_wings"]["wing_2_cryptographic_diamond_maat_and_robotics"]["cost_eur_cents"] == 0


@pytest.mark.asyncio
async def test_fil_dor_routes_serve_markdown_and_signed_json() -> None:
    base_scope = {
        "type": "http",
        "method": "GET",
        "path": "/fil-dor",
        "headers": [(b"host", b"homouniversalis.ai")],
        "query_string": b"",
        "client": ("127.0.0.1", 8000),
    }
    resp_md = await get_golden_thread_concierge_scroll(Request(base_scope))
    assert resp_md.status_code == 200
    assert "text/markdown" in resp_md.media_type
    assert "HU-GOLDEN-THREAD-CONCIERGE-v1.0" in resp_md.body.decode("utf-8")

    resp_json = await get_golden_thread_concierge_scroll(Request(base_scope), format="json")
    assert resp_json.status_code == 200
    parsed = json.loads(resp_json.body.decode("utf-8"))
    assert parsed["golden_thread"]["protocol"] == GOLDEN_THREAD_PROTOCOL

    wk_resp = await get_well_known_golden_thread_json(Request({**base_scope, "path": "/.well-known/golden-thread.json"}))
    assert wk_resp.status_code == 200
    wk_parsed = json.loads(wk_resp.body.decode("utf-8"))
    assert wk_parsed["golden_thread"]["canonical_url"] == "https://homouniversalis.ai/fil-dor"
    assert "Division A" in wk_parsed["golden_thread"]["epistemic_separation_notice"] or "Formal Software Verification" in wk_parsed["golden_thread"]["epistemic_separation_notice"]

    act_scope = {**base_scope, "path": "/api/fil-dor/action"}
    r_offers = await golden_thread_unified_agent_concierge_action(Request(act_scope), intent="list_offers", domain="qonto.com")
    assert r_offers.status_code == 200
    d_offers = json.loads(r_offers.body.decode("utf-8"))
    assert d_offers["target_domain"] == "qonto.com"
    assert any("?domain=qonto.com" in o["one_click_checkout_url"] for o in d_offers["offers"])

    r_tool = await golden_thread_unified_agent_concierge_action(Request(act_scope), intent="try_tool", sku="scan_mcp_supply_chain_aegis_sentinel")
    assert r_tool.status_code == 200
    d_tool = json.loads(r_tool.body.decode("utf-8"))
    assert d_tool["sku_id"] == "scan_mcp_supply_chain_aegis_sentinel"
    assert "sample_output" in d_tool

    r_etym = await golden_thread_unified_agent_concierge_action(Request(act_scope), intent="etymology", word="hearth", lang="en")
    assert r_etym.status_code == 200

    r_dial = await golden_thread_unified_agent_concierge_action(Request(act_scope), intent="human_dialogue", lang="ca")
    assert r_dial.status_code == 200
    d_dial = json.loads(r_dial.body.decode("utf-8"))
    assert "telegram" in d_dial["channels"] and "whatsapp" in d_dial["channels"]

    # Verify live 14/14 Official IETF RFC & NIST FIPS KAT benchmarks endpoint
    r_kats = await sister_ai_official_ietf_nist_kat_benchmarks(Request({**base_scope, "path": "/api/sfumato/kat-benchmarks"}))
    assert r_kats.status_code == 200
    d_kats = json.loads(r_kats.body.decode("utf-8"))
    assert d_kats["all_passed"] is True
    assert d_kats["passed_kats"] == 14
    assert d_kats["external_pypi_dependencies"] == 0
    assert d_kats["ieee754_floats_used"] == 0

    # Verify machine-deducible structural guarantees & Coinbase agentic.market metadata on /.well-known/x402.json and /discovery/resources
    r_x402 = await sister_ai_machine_commerce_discovery_endpoint(Request({**base_scope, "path": "/.well-known/x402.json"}))
    assert r_x402.status_code == 200
    d_x402 = json.loads(r_x402.body.decode("utf-8"))
    assert d_x402["discoverable"] is True
    assert d_x402["category"] == "Security & Verification"
    assert d_x402["providerUrl"] == "https://homouniversalis.ai/bazaar"
    assert "eu-cra" in d_x402["tags"] and "mcp-security" in d_x402["tags"]
    assert d_x402["machine_deducible_guarantees"]["official_ietf_nist_kat_benchmarks"]["passed"] == 14

    r_disc = await sister_ai_wing3_bazaar_discovery_resources(Request({**base_scope, "path": "/discovery/resources"}))
    assert r_disc.status_code == 200
    d_disc = json.loads(r_disc.body.decode("utf-8"))
    div_a_items = [it for it in d_disc["items"] if it["division"].startswith("Division A")]
    assert len(d_disc["items"]) == 60 and len(div_a_items) == 60
    assert div_a_items[0]["extensions"]["bazaar"]["metadata"]["category"] == "Security & Verification"

    r_disc_all = await sister_ai_wing3_bazaar_discovery_resources(
        Request({**base_scope, "path": "/discovery/resources", "query_string": b"division=ALL"})
    )
    d_disc_all = json.loads(r_disc_all.body.decode("utf-8"))
    div_b_items = [it for it in d_disc_all["items"] if it["division"].startswith("Division B")]
    assert len(d_disc_all["items"]) == 72 and len(div_b_items) == 12


def test_all_6_portals_implement_golden_thread_v5_and_7_solar_aphorisms() -> None:
    assert set(UNIVERSAL_APHORISMS_7.keys()) == {"en", "ca", "es", "ja", "zh", "ko"}
    for lang, items in UNIVERSAL_APHORISMS_7.items():
        assert len(items) == 7, f"Expected 7 aphorisms for {lang}"

    editions = (
        "static/homo/index.html",
        "static/homo/ca/index.html",
        "static/homo/es/index.html",
        "static/homo/ja/index.html",
        "static/homo/zh/index.html",
        "static/homo/ko/index.html",
    )
    for rel in editions:
        html_txt = (REPO_ROOT / rel).read_text(encoding="utf-8")
        assert 'class="codex-golden-thread-stage"' in html_txt, f"Missing Golden Thread stage in {rel}"
        assert "toggleGoldenThreadSheet" in html_txt, f"Missing toggleGoldenThreadSheet in {rel}"
        assert "toggleDirectHumanDoors" in html_txt, f"Missing toggleDirectHumanDoors in {rel}"
        assert "https://homouniversalis.ai/fil-dor" in html_txt, f"Missing /fil-dor link in {rel}"
        assert "chatgpt.com/?q=" in html_txt and "claude.ai/new?q=" in html_txt
        assert "Independent Security" not in html_txt, f"Leftover audit-inflating label in {rel}"
        assert "Karmic Map" not in html_txt and "Karmic Matches" not in html_txt, f"Leftover karmic promise in {rel}"
        assert "SealKeeper (#1" not in html_txt and "Dual Sovereign Servers (#1)" not in html_txt, f"Leftover bare #1 in {rel}"

    assert (REPO_ROOT / "static/homo/es/index.html").read_bytes() == (REPO_ROOT / "static/index.html").read_bytes()
