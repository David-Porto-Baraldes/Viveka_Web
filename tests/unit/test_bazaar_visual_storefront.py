# SPDX-FileCopyrightText: 2026 David Porto Baraldés (Homo Universalis / Viveka)
# SPDX-License-Identifier: Apache-2.0
"""Unit tests for Wing III Bazaar Visual Storefront, SSRF-safe Domain Scanner & Stripe Checkout Catalog."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import io
import json
import socket
import zipfile
import pytest
from fastapi import HTTPException

from logic.sovereign_commerce import bazaar_visual_storefront as bvs
from logic.sovereign_commerce.bazaar_turnkey_deliverable import (
    TURNKEY_BUNDLE_PROTOCOL,
    build_turnkey_bazaar_package_zip,
)
import api.routers.payments as payments_router
from api.routers.payments import (
    _deterministic_web_orbit_voucher_code,
    _extract_stripe_buyer_and_domain,
    wing3_bazaar_direct_stripe_checkout,
    wing3_bazaar_verified_turnkey_zip_download,
)
from logic.core.payments import extract_gift_orbit_code


def test_normalize_and_validate_public_domain_accepts_clean_hosts() -> None:
    assert bvs.normalize_and_validate_public_domain("https://www.Arburg.com/en/de/?q=1") == "www.arburg.com"
    assert bvs.normalize_and_validate_public_domain("homouniversalis.ai") == "homouniversalis.ai"
    assert bvs.normalize_and_validate_public_domain("murrelektronik.com:443/path") == "murrelektronik.com"


@pytest.mark.parametrize(
    "bad_input",
    [
        "",
        "localhost",
        "127.0.0.1",
        "169.254.169.254",
        "10.0.0.5",
        "[::1]",
        "metadata.google.internal",
        "printer.local",
        "vault.internal",
        "secret.onion",
        "bad_domain_name.com",
    ],
)
def test_normalize_and_validate_public_domain_blocks_ssrf_hosts(bad_input: str) -> None:
    with pytest.raises(ValueError):
        bvs.normalize_and_validate_public_domain(bad_input)


def test_resolve_and_assert_global_ips_blocks_private_dns_rebinding(monkeypatch: pytest.MonkeyPatch) -> None:
    def _fake_getaddrinfo(host, port, proto=0):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 443))]

    monkeypatch.setattr(socket, "getaddrinfo", _fake_getaddrinfo)
    with pytest.raises(ValueError, match="non-public address"):
        bvs.resolve_and_assert_global_ips("rebinding-attacker.com")


def test_parse_rfc9116_security_txt_detects_expiring_soon_and_csaf() -> None:
    sample_txt = (
        "Contact: mailto:psirt@example.org\n"
        "Expires: 2099-01-07T00:00:00.000Z\n"
        "CSAF: https://example.org/.well-known/csaf/provider-metadata.json\n"
    )
    parsed = bvs._parse_rfc9116_security_txt(sample_txt, "text/plain")
    assert parsed["valid"] is True
    assert parsed["primary_contact"] == "mailto:psirt@example.org"
    assert parsed["expiry_status"] == "healthy"
    assert parsed["csaf_directives"] == ["https://example.org/.well-known/csaf/provider-metadata.json"]


def test_render_bazaar_storefront_html_includes_72_catalog_and_checkout_offers() -> None:
    fake_items = [
        {
            "sku_id": f"sku_test_{i:02d}",
            "title": f"Deterministic Test Engine #{i:02d}",
            "department": "dept_1_agent_security_mcp_firewall",
            "price_eur_q": "1/100",
            "price_usdc_atomic": "10800",
            "seeds": 10,
            "description": "Zero-hallucination pure-Python cryptographic verification.",
        }
        for i in range(1, 73)
    ]
    html_out = bvs.render_bazaar_storefront_html(
        catalog_items=fake_items,
        departments=[
            {
                "dept_id": "dept_1_agent_security_mcp_firewall",
                "title": "Agent Security & MCP Firewall",
            }
        ],
        evm_wallet="0x6E2382A2Eb36FFac1E7D830A02e8e6Fd1E6C3a6F",
        solana_wallet="9eW7oT4KepzP18Fvszpm6XLjpJB78n9WkdBeusiDpYSZ",
        ton_wallet="UQBt_hDsX63v6-His11zecaf6QJIwCT_VzLtUtHugst5lxCv",
        paid_flag=True,
        paid_offer="eucra_quickstart_149",
        verified_receipt={
            "verified": True,
            "session_id": "cs_live_turnkey_verify_1234567890",
            "offer_slug": "eucra_quickstart_149",
            "amount_cents": 14900,
            "receipt_ref": "cs_...fy_1234567890",
            "amount_display": "149.00 EUR",
            "target_domain": "emiratesnbd.com",
        },
    )
    assert "Payment Confirmed" in html_out
    assert "Download Turnkey Package (.zip)" in html_out
    assert "/bazaar/deliverable/cs_live_turnkey_verify_1234567890.zip" in html_out
    assert "/bazaar/checkout/eucra_quickstart_149" in html_out
    assert "/bazaar/checkout/aegis_sentinel_190" in html_out
    assert "/bazaar/checkout/titan_forge_4800" in html_out
    assert "€4,800" in html_out
    assert "/api/sfumato/diamond-pact" in html_out
    assert "72/72 Live-Verified Endpoints" in html_out
    assert "115 Verified Base USDC Settlements" in html_out
    assert "Division A · Formal Verification &amp; EU CRA" in html_out
    assert "11 September 2026" in html_out
    assert "Art. 14(2)(c)" in html_out and "Art. 14(4)(c)" in html_out
    assert "Directive 2011/83/EU" in html_out
    assert "14-Day Refund Policy" in html_out
    assert "Open Scoring Rubric (100 pts max" in html_out
    assert "MOST POPULAR" not in html_out and "FORMAL HIGH-ASSURANCE" not in html_out
    assert "verified-with-caveats" in html_out
    assert "issuecomment-7995074399" in html_out
    assert "2026–2027 Cybersecurity &amp; Regulatory Landscape" in html_out
    assert "0x6E2382A2Eb36FFac1E7D830A02e8e6Fd1E6C3a6F" in html_out
    assert "9eW7oT4KepzP18Fvszpm6XLjpJB78n9WkdBeusiDpYSZ" in html_out
    assert "/api/x402/sku_test_72" in html_out
    assert "Notified Body statutory CE certification" in html_out
    assert "autoScanFromUrl" in html_out
    assert "EXECUTIVE READINESS CERTIFICATE" in html_out


def test_deterministic_web_orbit_voucher_matches_official_gift_regex_without_fake_vvk() -> None:
    kind_s, code_s = _deterministic_web_orbit_voucher_code("cs_live_test_session_123456", "abundant")
    assert kind_s == "SOLAR"
    assert code_s.startswith("ORBITA-SOLAR-")
    assert not code_s.startswith("VVK-")
    assert extract_gift_orbit_code(f"Hola Viveka, tinc el meu codi {code_s}") == code_s

    kind_l, code_l = _deterministic_web_orbit_voucher_code("cs_live_test_session_123456", "grower")
    assert kind_l == "LUNAR"
    assert extract_gift_orbit_code(code_l) == code_l


def test_extract_stripe_buyer_and_domain_reads_custom_fields_and_metadata() -> None:
    fake_session = {
        "customer_details": {"name": "Dr. Hans Weber", "email": "psirt@industrial-example.de"},
        "metadata": {"target_domain": "fallback.de"},
        "custom_fields": [
            {"key": "target_domain_or_org", "text": {"value": "industrial-example.de"}}
        ],
    }
    b_name, b_email, t_dom = _extract_stripe_buyer_and_domain(fake_session)
    assert b_name == "Dr. Hans Weber"
    assert b_email == "psirt@industrial-example.de"
    assert t_dom == "industrial-example.de"


def test_build_turnkey_bazaar_package_zip_generates_8_signed_valid_artifacts() -> None:
    assert bvs.BAZAAR_STRIPE_OFFERS["titan_forge_4800"]["amount_eur_cents"] == 480000
    fixed_dt = datetime(2026, 12, 23, 8, 30, 0, tzinfo=timezone.utc)
    zip_raw = build_turnkey_bazaar_package_zip(
        target_domain="https://www.EmiratesNBD.com/security",
        offer_slug="eucra_quickstart_149",
        receipt_ref="cs_...1234567890abcd",
        amount_eur_cents=14900,
        issued_at_utc=fixed_dt,
    )
    with zipfile.ZipFile(io.BytesIO(zip_raw), "r") as zf:
        names = set(zf.namelist())
        prefix = "homouniversalis-turnkey-www.emiratesnbd.com/"
        expected_rel = {
            "well-known/security.txt",
            "well-known/csaf/provider-metadata.json",
            "well-known/agent-card.json",
            "scripts/sign_a2a_agent_card_es256.py",
            "llms.txt",
            "sbom/cyclonedx-1.6-baseline.cdx.json",
            "ENISA_EU_CRA_24H_72H_14D_RUNBOOK.md",
            "HOMO_UNIVERSALIS_SIGNED_ATTESTATION.json",
        }
        assert names == {prefix + r for r in expected_rel}

        sec_txt = zf.read(prefix + "well-known/security.txt").decode("utf-8")
        assert "Contact: mailto:security@www.emiratesnbd.com" in sec_txt
        assert "Expires: 2027-12-23T00:00:00.000Z" in sec_txt
        assert "CSAF: https://www.emiratesnbd.com/.well-known/csaf/provider-metadata.json" in sec_txt

        csaf_doc = json.loads(zf.read(prefix + "well-known/csaf/provider-metadata.json").decode("utf-8"))
        assert csaf_doc["metadata_version"] == "2.0"
        assert csaf_doc["role"] == "csaf_provider"

        att_doc = json.loads(zf.read(prefix + "HOMO_UNIVERSALIS_SIGNED_ATTESTATION.json").decode("utf-8"))
        att = att_doc["attestation"]
        assert att["protocol"] == TURNKEY_BUNDLE_PROTOCOL
        assert att["pacioli_covenant_eur_cents"] == {
            "demeter_ecological_commons_25pct": 3725,
            "persephone_humanitarian_commons_25pct": 3725,
            "sovereign_forge_rd_50pct": 7450,
            "total_settled_eur_cents": 14900,
        }
        for entry in att["bundle_files"]:
            actual_bytes = zf.read(prefix + entry["path"])
            assert hashlib.sha384(actual_bytes).hexdigest() == entry["sha384"]
        assert len(att_doc["jws"]["signature"]) >= 80


@pytest.mark.asyncio
async def test_bazaar_turnkey_zip_endpoint_enforces_paid_stripe_verification(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with pytest.raises(HTTPException) as exc_bad:
        await wing3_bazaar_verified_turnkey_zip_download("invalid_id")
    assert exc_bad.value.status_code == 403

    async def _mock_unpaid(_sid: str):
        return None

    monkeypatch.setattr(payments_router, "retrieve_verified_bazaar_stripe_receipt", _mock_unpaid)
    with pytest.raises(HTTPException) as exc_unpaid:
        await wing3_bazaar_verified_turnkey_zip_download("cs_test_unpaid_session_12345")
    assert exc_unpaid.value.status_code == 403

    async def _mock_paid(sid: str):
        return {
            "verified": True,
            "session_id": sid,
            "offer_slug": "eucra_quickstart_149",
            "amount_cents": 14900,
            "receipt_ref": "cs_...paid_123456",
            "amount_display": "149.00 EUR",
            "target_domain": "qonto.com",
        }

    monkeypatch.setattr(payments_router, "retrieve_verified_bazaar_stripe_receipt", _mock_paid)
    resp = await wing3_bazaar_verified_turnkey_zip_download("cs_live_paid_session_123456789")
    assert resp.status_code == 200
    assert resp.media_type == "application/zip"
    assert 'filename="homouniversalis-turnkey-qonto.com.zip"' in resp.headers.get("content-disposition", "")
    with zipfile.ZipFile(io.BytesIO(resp.body), "r") as zf:
        assert "homouniversalis-turnkey-qonto.com/well-known/security.txt" in zf.namelist()


@pytest.mark.asyncio
async def test_bazaar_direct_stripe_checkout_enables_b2b_tax_id_and_pdf_invoice_with_fallback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from starlette.requests import Request
    import logic.core.payments as core_payments
    import stripe

    monkeypatch.setattr(payments_router, "PAYMENTS_ACTIU", True)
    monkeypatch.setattr(core_payments, "STRIPE_DISPONIBLE", True)

    captured_calls: list[dict] = []

    class _FakeSession:
        url = "https://checkout.stripe.com/c/pay/cs_live_b2b_invoice_ok"

    def _mock_create_ok(**kwargs):
        captured_calls.append(kwargs)
        return _FakeSession()

    monkeypatch.setattr(stripe.checkout.Session, "create", _mock_create_ok)
    req = Request({"type": "http", "method": "GET", "path": "/bazaar/checkout/eucra_quickstart_149", "headers": []})
    resp = await wing3_bazaar_direct_stripe_checkout(req, "eucra_quickstart_149", domain="arburg.com")
    assert resp.status_code == 303
    assert resp.headers["location"] == "https://checkout.stripe.com/c/pay/cs_live_b2b_invoice_ok"
    assert len(captured_calls) == 1
    first_kw = captured_calls[0]
    assert first_kw["billing_address_collection"] == "required"
    assert first_kw["tax_id_collection"] == {"enabled": True}
    assert first_kw["invoice_creation"]["enabled"] is True
    assert "arburg.com" in first_kw["invoice_creation"]["invoice_data"]["description"]
    assert "/legal#devoluciones" in first_kw["invoice_creation"]["invoice_data"]["footer"]

    # Also verify graceful fallback if Stripe rejects invoice_creation on a restricted payment method
    fallback_calls: list[dict] = []

    def _mock_create_fallback(**kwargs):
        fallback_calls.append(kwargs)
        if "invoice_creation" in kwargs:
            raise RuntimeError("invoice_creation temporarily unsupported")
        return _FakeSession()

    monkeypatch.setattr(stripe.checkout.Session, "create", _mock_create_fallback)
    resp2 = await wing3_bazaar_direct_stripe_checkout(req, "aegis_sentinel_190", domain="siemens.com")
    assert resp2.status_code == 303
    assert len(fallback_calls) == 2
    assert "invoice_creation" in fallback_calls[0]
    assert "invoice_creation" not in fallback_calls[1]



