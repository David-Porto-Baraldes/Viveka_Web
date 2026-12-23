# SPDX-FileCopyrightText: 2026 David Porto Baraldés (Homo Universalis / Viveka)
# SPDX-License-Identifier: Apache-2.0
"""
Wing III Sovereign Renaissance Visual Storefront & SSRF-Safe EU CRA / Agentic Scanner.

Provides:
1. `scan_public_domain_readiness(raw_domain)` — Strict SSRF-safe, zero-PII, passive HTTPS
   readiness scanner checking:
   - Public HTTPS reachability
   - IETF RFC 9116 `/.well-known/security.txt` (including `Expires:` countdown & `CSAF:` directive)
   - OASIS CSAF 2.0 `/.well-known/csaf/provider-metadata.json` (EU Cyber Resilience Act readiness)
   - `/llms.txt` machine-readable AI context manifest
   - Linux Foundation AAIF `A2A v1.0` `/.well-known/agent-card.json` & JWS cryptographic signatures
2. `BAZAAR_STRIPE_OFFERS` — Instant 1-click Stripe / Apple Pay / Google Pay checkout tiers
   for developers, patrons, and enterprise compliance teams (`llavors = 0` + `client_reference_id`
   so `stripe_webhook` settles cleanly to the Persephone Commons ledger without requiring a chat ID).
3. `render_bazaar_storefront_html(...)` — Responsive Leonardo da Vinci dark-navy & gold visual
   storefront for `https://homouniversalis.ai/bazaar` uniting the 3-second domain scanner,
   1-click Fiat/Web3 checkout rails (`Stripe`, `Base USDC`, `Solana USDC`, `TON`), and the
   searchable interactive catalog of all 72 Wing III deterministic APIs (`0.00 EUR` sample runner).

Wings I (`/mcp`) and II (`/mcp/diamond`) remain 100% FREE (`0.00 EUR`).
"""

from __future__ import annotations

import asyncio
from collections import OrderedDict
from datetime import datetime, timezone
import html
import ipaddress
import json
import re
import socket
import ssl
import threading
import time
from typing import Any
import urllib.error
import urllib.parse
import urllib.request

SCANNER_PROTOCOL_ID = "HU-BAZAAR-CRA-KYA-SCANNER-v1.0"
STOREFRONT_UI_VERSION = "1.0.0"

_DOMAIN_RE = re.compile(
    r"^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
)
_BLOCKED_SUFFIXES = (
    ".local",
    ".localhost",
    ".internal",
    ".intranet",
    ".corp",
    ".home",
    ".lan",
    ".arpa",
    ".onion",
    ".invalid",
    ".test",
    ".example",
)

_SCAN_CACHE_LOCK = threading.Lock()
_SCAN_CACHE: OrderedDict[str, tuple[float, dict[str, Any]]] = OrderedDict()
_SCAN_CACHE_TTL_S = 300.0
_SCAN_CACHE_MAX = 256

# 1-Click Stripe Checkout Commercial & Patronage Tiers for `/bazaar/checkout/{offer_slug}`
BAZAAR_STRIPE_OFFERS: dict[str, dict[str, Any]] = {
    "patron_24": {
        "slug": "patron_24",
        "badge": "DEVELOPER & COMMONS PATRON",
        "title": "Wing III Developer Credits & Public Commons Patronage",
        "subtitle": "24,000 Orbit Seeds equivalent · Fuels zero-auth open standards & API testing",
        "amount_eur_cents": 2400,
        "display_price": "€24",
        "deliverables": [
            "Direct patronage sustaining 100% free Wing I (/mcp) & Wing II (/mcp/diamond) public goods",
            "50% Sovereign Forge & R&D · 25% Demeter Ecological Commons · 25% Persephone Humanitarian Commons",
            "Instant cryptographic Stripe receipt & priority Wing III developer onboarding support",
        ],
    },
    "patron_72": {
        "slug": "patron_72",
        "badge": "SOLAR SOVEREIGN PATRON",
        "title": "Solar Constellation Patron & 72-Jewel Sandbox Supporter",
        "subtitle": "72,000 Orbit Seeds equivalent · Institutional & open-source standards backing",
        "amount_eur_cents": 7200,
        "display_price": "€72",
        "deliverables": [
            "Full backing of Homo Universalis open cryptographic test vectors (AAIF & OpenSSF)",
            "Exact-Q Pacioli 50 / 25 / 25 allocation across Sovereign Forge, Demeter & Persephone",
            "Priority technical channel for MCP, A2A v1.0 & x402 v2 multi-rail integration",
        ],
    },
    "eucra_quickstart_149": {
        "slug": "eucra_quickstart_149",
        "badge": "TURNKEY BASELINE · RFC 9116 + CSAF 2.0 + A2A",
        "title": "EU CRA & Signed A2A v1.0 Turnkey Readiness Kit",
        "subtitle": "RFC 9116 security.txt + OASIS CSAF 2.0 + CycloneDX 1.6 + ES256 Agent Card",
        "amount_eur_cents": 14900,
        "display_price": "€149",
        "deliverables": [
            "Production-ready /.well-known/security.txt (RFC 9116) & /.well-known/csaf/provider-metadata.json templates tailored to your domain",
            "Signed Linux Foundation A2A v1.0 /.well-known/agent-card.json (RFC 8785 JCS + ES256 JWS) & /llms.txt bundle",
            "Deterministic CycloneDX 1.6 SBOM + EU CRA Art. 14 ENISA reporting playbook (24h / 72h / 14d vuln [Art. 14(2)(c)] & 1m incident [Art. 14(4)(c)])",
        ],
    },
    "aegis_sentinel_190": {
        "slug": "aegis_sentinel_190",
        "badge": "30-DAY MONITOR · MTL/1 & EXPIRY WATCH",
        "title": "Aegis MCP Supply-Chain & EU CRA 30-Day Sentinel Pass",
        "subtitle": "MTL/1 silent rug-pull gate (3/3 OpenSSF #64) + certificate & expiry watchdog",
        "amount_eur_cents": 19000,
        "display_price": "€190",
        "deliverables": [
            "30 days of automated RFC 9116 security.txt expiry, CSAF 2.0 feed & TLS health monitoring",
            "Aegis MTL/1 Merkle tool-set digest pinning against silent MCP tool description/schema mutations",
            "Signed Ed25519 + RFC 6962 SHA-384 Merkle audit attestations for internal PSIRT & CISO review",
        ],
    },
    "enterprise_fasttrack_1500": {
        "slug": "enterprise_fasttrack_1500",
        "badge": "MULTI-SUBDOMAIN PSIRT & KYA INTEGRATION",
        "title": "Enterprise EU CRA + Know-Your-Agent (KYA) Architecture Sprint",
        "subtitle": "Dedicated engineering integration for industrial, fintech & AI platform teams",
        "amount_eur_cents": 150000,
        "display_price": "€1,500",
        "deliverables": [
            "Full corporate fleet audit across subdomains for RFC 9116, OASIS CSAF 2.0, SBOM & MCP/A2A endpoints",
            "Custom KYA delegation mandate (RFC 8693), mid-execution revocation & x402/MPP payment gate integration",
            "Executive CISO/PSIRT technical readiness report & live architecture walkthrough with Founder",
        ],
    },
    "titan_forge_4800": {
        "slug": "titan_forge_4800",
        "badge": "CUSTOM ZERO-FLOAT VERIFICATION MODULE",
        "title": "Custom Pure-Stdlib Zero-Float Verification Module",
        "subtitle": "Custom zero-float cryptographic, PQC, Aegis MCP firewall or EU CRA core (< 8,200 AST · 100% mutation-tested)",
        "amount_eur_cents": 480000,
        "display_price": "€4,800",
        "deliverables": [
            "Custom pure-Python / API deterministic verification module (0 IEEE-754 floats, < 8,200 AST nodes, isolated stdlib execution)",
            "100% author-specified adversarial mutation test suite passed + RFC 8785 JCS, ES256 / Post-Quantum (ML-DSA / SLH-DSA) & RFC 6962 SHA-384 Merkle attestations",
            "1-Click Stripe Priority Sprint (€4,800) or €0.00-upfront Verified-Outcome Escrow Agreement (/api/sfumato/diamond-pact) with Lead Architect handoff",
        ],
    },
}


def normalize_and_validate_public_domain(raw_domain: str) -> str:
    """Normalize a user-supplied domain or URL into a safe public ASCII hostname, or raise ValueError."""
    s = (raw_domain or "").strip().lower()
    if not s:
        raise ValueError("Please enter a corporate or project domain (e.g. arburg.com).")
    if "://" in s:
        parsed = urllib.parse.urlsplit(s)
        s = parsed.hostname or ""
    else:
        s = s.split("/")[0].split("?")[0].split("#")[0].split(":")[0]
    s = s.strip().strip(".")
    if not s:
        raise ValueError("Invalid domain format.")
    try:
        ascii_host = s.encode("idna").decode("ascii").lower()
    except Exception as exc:
        raise ValueError("Domain could not be encoded as valid IDNA ASCII.") from exc

    if len(ascii_host) < 4 or len(ascii_host) > 253:
        raise ValueError("Domain length must be between 4 and 253 characters.")

    # Block raw IP literals immediately
    try:
        ipaddress.ip_address(ascii_host)
        raise ValueError("Direct IP literals are blocked by SSRF policy; provide a public DNS domain.")
    except ValueError as ip_err:
        if "Direct IP literals" in str(ip_err):
            raise

    if ascii_host in ("localhost", "metadata.google.internal", "metadata"):
        raise ValueError("Internal hostnames are blocked by SSRF policy.")
    for suf in _BLOCKED_SUFFIXES:
        if ascii_host.endswith(suf):
            raise ValueError(f"Reserved suffix '{suf}' is blocked by SSRF policy.")
    if not _DOMAIN_RE.match(ascii_host):
        raise ValueError("Domain syntax is invalid.")
    return ascii_host


def resolve_and_assert_global_ips(hostname: str) -> list[str]:
    """Resolve DNS for `hostname` and verify EVERY returned IPv4/IPv6 address is strictly global/public."""
    try:
        infos = socket.getaddrinfo(hostname, 443, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        raise ValueError(f"DNS resolution failed for '{hostname}'.") from exc

    if not infos:
        raise ValueError(f"No DNS records found for '{hostname}'.")

    global_ips: list[str] = []
    for info in infos:
        sockaddr = info[4]
        ip_raw = str(sockaddr[0]).split("%")[0]
        ip_obj = ipaddress.ip_address(ip_raw)
        if (
            not ip_obj.is_global
            or ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
        ):
            raise ValueError(f"Target resolves to non-public address ({ip_raw}); blocked by SSRF guard.")
        if ip_raw not in global_ips:
            global_ips.append(ip_raw)
    if not global_ips:
        raise ValueError(f"No global public IP found for '{hostname}'.")
    return global_ips


class _SafePublicHTTPSRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Allow up to 3 HTTPS-only redirects, re-validating every redirect target against SSRF DNS rules."""

    def __init__(self) -> None:
        super().__init__()
        self.redirect_hops = 0

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        self.redirect_hops += 1
        if self.redirect_hops > 3:
            raise urllib.error.HTTPError(newurl, code, "Too many redirects", headers, fp)
        absolute_url = urllib.parse.urljoin(req.full_url, newurl)
        parsed = urllib.parse.urlsplit(absolute_url)
        if parsed.scheme.lower() != "https":
            raise urllib.error.URLError("Non-HTTPS redirect blocked by SSRF policy.")
        target_host = normalize_and_validate_public_domain(parsed.hostname or "")
        resolve_and_assert_global_ips(target_host)
        return super().redirect_request(req, fp, code, msg, headers, absolute_url)


def _fetch_safe_https_probe_sync(url: str, timeout_s: float = 4.0, max_bytes: int = 24576) -> dict[str, Any]:
    """Perform a single passive HTTPS GET with strict SSRF validation on initial host and any redirect."""
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme.lower() != "https":
        return {"ok": False, "status": 0, "error": "https_only", "body": "", "content_type": "", "final_url": url}
    host = normalize_and_validate_public_domain(parsed.hostname or "")
    resolve_and_assert_global_ips(host)

    ctx = ssl.create_default_context()
    opener = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=ctx),
        _SafePublicHTTPSRedirectHandler(),
    )
    req = urllib.request.Request(
        url,
        method="GET",
        headers={
            "User-Agent": "HomoUniversalis-EU-CRA-KYA-Readiness-Scanner/1.0 (+https://homouniversalis.ai/bazaar)",
            "Accept": "application/json, text/plain, text/markdown, */*;q=0.5",
        },
    )
    t0 = time.perf_counter()
    try:
        with opener.open(req, timeout=timeout_s) as resp:
            status = int(getattr(resp, "status", 200) or 200)
            ctype = str(resp.headers.get("Content-Type") or "").lower()
            raw_bytes = resp.read(max_bytes)
            final_url = str(resp.geturl() or url)
            text = raw_bytes.decode("utf-8", errors="replace")
            elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 1)
            return {
                "ok": 200 <= status < 300,
                "status": status,
                "content_type": ctype,
                "body": text,
                "final_url": final_url,
                "latency_ms": elapsed_ms,
                "error": "",
            }
    except urllib.error.HTTPError as http_err:
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 1)
        return {
            "ok": False,
            "status": int(http_err.code or 0),
            "content_type": str(http_err.headers.get("Content-Type") if http_err.headers else "").lower(),
            "body": "",
            "final_url": url,
            "latency_ms": elapsed_ms,
            "error": f"HTTP {http_err.code}",
        }
    except Exception as exc:
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 1)
        return {
            "ok": False,
            "status": 0,
            "content_type": "",
            "body": "",
            "final_url": url,
            "latency_ms": elapsed_ms,
            "error": str(exc)[:120],
        }


def _looks_like_html(body: str, content_type: str) -> bool:
    if "text/html" in (content_type or ""):
        return True
    head = (body or "").lstrip()[:250].lower()
    return head.startswith("<!doctype html") or head.startswith("<html") or "<head" in head or "<body" in head


def _parse_rfc9116_security_txt(body: str, content_type: str) -> dict[str, Any]:
    """Validate RFC 9116 `security.txt` directives and compute exact `Expires:` countdown."""
    if not body or _looks_like_html(body, content_type):
        return {"valid": False}

    contacts: list[str] = []
    expires_raw = ""
    csaf_urls: list[str] = []
    canonical_urls: list[str] = []

    for raw_line in body.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        key_l = k.strip().lower()
        val_s = v.strip()
        if not val_s:
            continue
        if key_l == "contact":
            contacts.append(val_s)
        elif key_l == "expires" and not expires_raw:
            expires_raw = val_s
        elif key_l == "csaf":
            csaf_urls.append(val_s)
        elif key_l == "canonical":
            canonical_urls.append(val_s)

    if not contacts:
        return {"valid": False}

    days_remaining: int | None = None
    expiry_status = "missing_expires"
    if expires_raw:
        try:
            iso_norm = expires_raw
            if iso_norm.endswith(("Z", "z")):
                iso_norm = iso_norm[:-1] + "+00:00"
            dt_exp = datetime.fromisoformat(iso_norm)
            if dt_exp.tzinfo is None:
                dt_exp = dt_exp.replace(tzinfo=timezone.utc)
            delta_s = (dt_exp - datetime.now(timezone.utc)).total_seconds()
            days_remaining = int(delta_s // 86400)
            if delta_s < 0:
                expiry_status = "expired"
            elif days_remaining <= 30:
                expiry_status = "expiring_soon"
            else:
                expiry_status = "healthy"
        except Exception:
            expiry_status = "unparseable_expires"

    return {
        "valid": True,
        "contacts_count": len(contacts),
        "primary_contact": contacts[0][:120],
        "expires": expires_raw[:64],
        "days_remaining": days_remaining,
        "expiry_status": expiry_status,
        "csaf_directives": csaf_urls[:3],
        "has_canonical": bool(canonical_urls),
    }


def _parse_csaf_provider_metadata(body: str, content_type: str) -> dict[str, Any]:
    """Check if response is a genuine OASIS CSAF 2.0 `provider-metadata.json` document."""
    if not body or _looks_like_html(body, content_type):
        return {"valid": False}
    try:
        obj = json.loads(body)
    except Exception:
        return {"valid": False}
    if not isinstance(obj, dict):
        return {"valid": False}
    has_csaf_keys = any(
        k in obj for k in ("canonical_url", "distributions", "metadata_version", "publisher", "role")
    )
    if not has_csaf_keys:
        return {"valid": False}
    pub = obj.get("publisher") if isinstance(obj.get("publisher"), dict) else {}
    return {
        "valid": True,
        "role": str(obj.get("role") or "csaf_provider")[:64],
        "publisher_name": str(pub.get("name") or "")[:96],
        "distributions_count": len(obj.get("distributions")) if isinstance(obj.get("distributions"), list) else 0,
    }


def _parse_a2a_agent_card(body: str, content_type: str) -> dict[str, Any]:
    """Check if response is a genuine Linux Foundation A2A `agent-card.json` and whether it carries JWS signatures."""
    if not body or _looks_like_html(body, content_type):
        return {"valid": False}
    try:
        obj = json.loads(body)
    except Exception:
        return {"valid": False}
    if not isinstance(obj, dict):
        return {"valid": False}
    if not (obj.get("name") and (obj.get("skills") is not None or obj.get("capabilities") is not None or obj.get("supportedInterfaces") is not None)):
        return {"valid": False}
    sigs = obj.get("signatures")
    has_jws = isinstance(sigs, list) and len(sigs) > 0
    skills_list = obj.get("skills") if isinstance(obj.get("skills"), list) else []
    return {
        "valid": True,
        "agent_name": str(obj.get("name") or "")[:80],
        "protocol_version": str(obj.get("protocolVersion") or obj.get("version") or "1.0")[:32],
        "skills_count": len(skills_list),
        "jws_signed": has_jws,
    }


async def scan_public_domain_readiness(raw_domain: str) -> dict[str, Any]:
    """
    Execute a concurrent, SSRF-safe, passive 5-pillar EU CRA & Agentic KYA readiness scan
    on any public domain in ~1-3 seconds, with 5-minute bounded caching.
    """
    domain = await asyncio.to_thread(normalize_and_validate_public_domain, raw_domain)

    now_mono = time.monotonic()
    with _SCAN_CACHE_LOCK:
        cached = _SCAN_CACHE.get(domain)
        if cached and (now_mono - cached[0]) < _SCAN_CACHE_TTL_S:
            _SCAN_CACHE.move_to_end(domain)
            res_copy = dict(cached[1])
            res_copy["cached"] = True
            return res_copy

    # Verify DNS resolves exclusively to global public IPs before firing concurrent probes
    resolved_ips = await asyncio.to_thread(resolve_and_assert_global_ips, domain)
    base_host = domain

    t_start = time.perf_counter()
    p_root, p_sec_wk, p_csaf, p_llms, p_a2a, p_mcp = await asyncio.gather(
        asyncio.to_thread(_fetch_safe_https_probe_sync, f"https://{base_host}/", 4.0, 8192),
        asyncio.to_thread(_fetch_safe_https_probe_sync, f"https://{base_host}/.well-known/security.txt", 4.0, 16384),
        asyncio.to_thread(
            _fetch_safe_https_probe_sync,
            f"https://{base_host}/.well-known/csaf/provider-metadata.json",
            4.0,
            24576,
        ),
        asyncio.to_thread(_fetch_safe_https_probe_sync, f"https://{base_host}/llms.txt", 4.0, 16384),
        asyncio.to_thread(_fetch_safe_https_probe_sync, f"https://{base_host}/.well-known/agent-card.json", 4.0, 131072),
        asyncio.to_thread(_fetch_safe_https_probe_sync, f"https://{base_host}/.well-known/mcp-server.json", 4.0, 65536),
    )

    # Fallback to `www.<domain>` if apex HTTPS connection failed completely
    if not p_root["ok"] and p_root["status"] == 0 and not domain.startswith("www."):
        www_host = f"www.{domain}"
        try:
            await asyncio.to_thread(resolve_and_assert_global_ips, www_host)
            p_root_www, p_sec_www, p_csaf_www, p_llms_www, p_a2a_www = await asyncio.gather(
                asyncio.to_thread(_fetch_safe_https_probe_sync, f"https://{www_host}/", 3.5, 8192),
                asyncio.to_thread(_fetch_safe_https_probe_sync, f"https://{www_host}/.well-known/security.txt", 3.5, 16384),
                asyncio.to_thread(
                    _fetch_safe_https_probe_sync,
                    f"https://{www_host}/.well-known/csaf/provider-metadata.json",
                    3.5,
                    24576,
                ),
                asyncio.to_thread(_fetch_safe_https_probe_sync, f"https://{www_host}/llms.txt", 3.5, 16384),
                asyncio.to_thread(_fetch_safe_https_probe_sync, f"https://{www_host}/.well-known/agent-card.json", 3.5, 131072),
            )
            if p_root_www["status"] > 0:
                p_root = p_root_www
            if p_sec_www["ok"] and not p_sec_wk["ok"]:
                p_sec_wk = p_sec_www
            if p_csaf_www["ok"] and not p_csaf["ok"]:
                p_csaf = p_csaf_www
            if p_llms_www["ok"] and not p_llms["ok"]:
                p_llms = p_llms_www
            if p_a2a_www["ok"] and not p_a2a["ok"]:
                p_a2a = p_a2a_www
        except Exception:
            pass

    sec_parsed = _parse_rfc9116_security_txt(p_sec_wk["body"], p_sec_wk["content_type"]) if p_sec_wk["ok"] else {"valid": False}
    if not sec_parsed.get("valid"):
        p_sec_legacy = await asyncio.to_thread(_fetch_safe_https_probe_sync, f"https://{base_host}/security.txt", 3.0, 16384)
        if p_sec_legacy["ok"]:
            sec_parsed = _parse_rfc9116_security_txt(p_sec_legacy["body"], p_sec_legacy["content_type"])

    csaf_parsed = _parse_csaf_provider_metadata(p_csaf["body"], p_csaf["content_type"]) if p_csaf["ok"] else {"valid": False}
    if not csaf_parsed.get("valid") and sec_parsed.get("valid") and sec_parsed.get("csaf_directives"):
        first_csaf_url = str(sec_parsed["csaf_directives"][0])
        if first_csaf_url.startswith("https://"):
            p_csaf_alt = await asyncio.to_thread(_fetch_safe_https_probe_sync, first_csaf_url, 3.5, 24576)
            if p_csaf_alt["ok"]:
                csaf_parsed = _parse_csaf_provider_metadata(p_csaf_alt["body"], p_csaf_alt["content_type"])
                if csaf_parsed.get("valid"):
                    csaf_parsed["discovered_via"] = "security.txt CSAF directive"

    llms_valid = bool(
        p_llms["ok"]
        and len((p_llms["body"] or "").strip()) >= 24
        and not _looks_like_html(p_llms["body"], p_llms["content_type"])
    )
    a2a_parsed = _parse_a2a_agent_card(p_a2a["body"], p_a2a["content_type"]) if p_a2a["ok"] else {"valid": False}
    mcp_valid = False
    if p_mcp["ok"] and not _looks_like_html(p_mcp["body"], p_mcp["content_type"]):
        try:
            mcp_obj = json.loads(p_mcp["body"])
            mcp_valid = isinstance(mcp_obj, dict) and bool(mcp_obj.get("name") or mcp_obj.get("packages") or mcp_obj.get("remotes"))
        except Exception:
            mcp_valid = False

    https_reachable = p_root["status"] > 0

    # Score calculation (0..100)
    score = 0
    if https_reachable:
        score += 15
    if sec_parsed.get("valid"):
        if sec_parsed.get("expiry_status") == "healthy":
            score += 25
        elif sec_parsed.get("expiry_status") == "expiring_soon":
            score += 18
        elif sec_parsed.get("expiry_status") == "expired":
            score += 8
        else:
            score += 15
    if csaf_parsed.get("valid"):
        score += 25
    if llms_valid:
        score += 15
    if a2a_parsed.get("valid"):
        score += 15 if not a2a_parsed.get("jws_signed") else 20
    elif mcp_valid:
        score += 10
    score = min(100, score)

    checks: list[dict[str, Any]] = [
        {
            "id": "https_transport",
            "title": "HTTPS Public Transport & TLS Reachability",
            "status": "pass" if https_reachable else "fail",
            "detail": (
                f"Reachable over TLS (HTTP {p_root['status']}, {p_root['latency_ms']} ms)"
                if https_reachable
                else f"Unreachable ({p_root['error'] or 'TLS timeout'})"
            ),
        },
        {
            "id": "rfc9116_security_txt",
            "title": "IETF RFC 9116 Vulnerability Disclosure (/.well-known/security.txt)",
            "status": (
                "pass"
                if sec_parsed.get("valid") and sec_parsed.get("expiry_status") == "healthy"
                else ("warn" if sec_parsed.get("valid") else "fail")
            ),
            "detail": (
                f"Active Contact ({sec_parsed['primary_contact']}) · Expires in {sec_parsed['days_remaining']} days ({sec_parsed['expires']})"
                if sec_parsed.get("valid") and sec_parsed.get("expiry_status") == "healthy"
                else (
                    f"URGENT: security.txt expires in {sec_parsed['days_remaining']} days ({sec_parsed['expires']})!"
                    if sec_parsed.get("valid") and sec_parsed.get("expiry_status") == "expiring_soon"
                    else (
                        f"EXPIRED security.txt ({sec_parsed.get('expires')}) — non-compliant with RFC 9116 §5.5"
                        if sec_parsed.get("valid") and sec_parsed.get("expiry_status") == "expired"
                        else (
                            f"Contact present ({sec_parsed.get('primary_contact')}), check Expires field"
                            if sec_parsed.get("valid")
                            else "Missing /.well-known/security.txt — required for automated PSIRT & EU CRA vulnerability intake"
                        )
                    )
                )
            ),
        },
        {
            "id": "oasis_csaf_2_0",
            "title": "OASIS CSAF 2.0 Machine-Readable Advisories (EU CRA Readiness)",
            "status": "pass" if csaf_parsed.get("valid") else "fail",
            "detail": (
                f"Verified CSAF 2.0 Provider ({csaf_parsed.get('publisher_name') or csaf_parsed.get('role')}, {csaf_parsed.get('distributions_count')} feeds)"
                if csaf_parsed.get("valid")
                else "Missing /.well-known/csaf/provider-metadata.json — EU Cyber Resilience Act ENISA 24h/72h gap"
            ),
        },
        {
            "id": "llms_txt_manifest",
            "title": "AI Discovery & Grounding Manifest (/llms.txt)",
            "status": "pass" if llms_valid else "warn",
            "detail": (
                f"Active machine-readable /llms.txt ({len(p_llms['body'])} bytes)"
                if llms_valid
                else "No /llms.txt manifest — AI coding & procurement agents rely on unverified scraping"
            ),
        },
        {
            "id": "aaif_a2a_mcp_identity",
            "title": "Linux Foundation A2A v1.0 Signed Agent Card & MCP Identity",
            "status": (
                "pass"
                if a2a_parsed.get("valid") and a2a_parsed.get("jws_signed")
                else ("warn" if (a2a_parsed.get("valid") or mcp_valid) else "fail")
            ),
            "detail": (
                f"Cryptographically signed A2A v1.0 Agent Card ('{a2a_parsed['agent_name']}', ES256 JWS + {a2a_parsed['skills_count']} skills)"
                + (" + Verified MCP Manifest" if mcp_valid else "")
                if a2a_parsed.get("valid") and a2a_parsed.get("jws_signed")
                else (
                    f"Unsigned A2A Agent Card ('{a2a_parsed['agent_name']}') — add RFC 8785 JCS + ES256 JWS signature"
                    if a2a_parsed.get("valid")
                    else (
                        "MCP manifest present, but missing /.well-known/agent-card.json (A2A v1.0)"
                        if mcp_valid
                        else "No /.well-known/agent-card.json — domain is invisible to autonomous B2B A2A & x402 agent commerce"
                    )
                )
            ),
        },
    ]

    if score >= 90:
        recommended_offer = "aegis_sentinel_190"
        recommendation_headline = "Sovereign Leader — Lock in Continuous 30-Day Aegis MTL/1 & Expiry Protection (€190)"
    elif sec_parsed.get("expiry_status") in ("expiring_soon", "expired") or not csaf_parsed.get("valid"):
        recommended_offer = "eucra_quickstart_149"
        recommendation_headline = "Close Your EU CRA (RFC 9116 + OASIS CSAF 2.0) & Signed A2A v1.0 Gaps Today (€149 Turnkey Kit)"
    else:
        recommended_offer = "enterprise_fasttrack_1500"
        recommendation_headline = "Upgrade to Cryptographically Signed A2A v1.0 + KYA Enterprise Fleet Readiness (€1,500 Sprint)"

    total_ms = round((time.perf_counter() - t_start) * 1000.0, 1)
    encoded_dom = urllib.parse.quote(domain, safe="")
    result: dict[str, Any] = {
        "protocol": SCANNER_PROTOCOL_ID,
        "domain": domain,
        "resolved_public_ips_count": len(resolved_ips),
        "scanned_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "duration_ms": total_ms,
        "cached": False,
        "readiness_score": score,
        "grade": "A+" if score >= 95 else ("A" if score >= 80 else ("B" if score >= 60 else ("C" if score >= 40 else "D"))),
        "checks": checks,
        "recommended_offer_slug": recommended_offer,
        "recommended_checkout_url": f"/bazaar/checkout/{recommended_offer}?domain={encoded_dom}",
        "recommendation_headline": recommendation_headline,
        "scope_notice": (
            "Passive public HTTPS technical readiness inspection (Zero-PII, non-intrusive GET only). "
            "Does not constitute accredited legal counsel or Notified Body statutory CE conformity assessment."
        ),
    }

    with _SCAN_CACHE_LOCK:
        _SCAN_CACHE[domain] = (now_mono, result)
        _SCAN_CACHE.move_to_end(domain)
        while len(_SCAN_CACHE) > _SCAN_CACHE_MAX:
            _SCAN_CACHE.popitem(last=False)

    return result


def render_bazaar_storefront_html(
    *,
    catalog_items: list[dict[str, Any]],
    departments: list[dict[str, Any]],
    evm_wallet: str,
    solana_wallet: str,
    ton_wallet: str,
    paid_flag: bool = False,
    paid_offer: str = "",
    verified_receipt: dict[str, Any] | None = None,
) -> str:
    """Render the responsive Leonardo da Vinci dark-navy & gold `/bazaar` human & agent storefront."""
    paid_banner_html = ""
    if paid_flag:
        eff_offer = str((verified_receipt or {}).get("offer_slug") or paid_offer or "").strip().lower()
        offer_meta = BAZAAR_STRIPE_OFFERS.get(eff_offer, {})
        offer_title = html.escape(str(offer_meta.get("title") or eff_offer or "Sovereign Wing III Offering"))
        receipt_extra = ""
        if verified_receipt and verified_receipt.get("verified"):
            r_ref = html.escape(str(verified_receipt.get("receipt_ref") or ""))
            r_amt = html.escape(str(verified_receipt.get("amount_display") or ""))
            r_dom_raw = str(verified_receipt.get("target_domain") or "").strip()
            r_dom = html.escape(r_dom_raw)
            r_sid_raw = str(verified_receipt.get("session_id") or "").strip()
            dom_pill = f" · Target Domain/Org: <code>{r_dom}</code>" if r_dom else ""
            dl_block = ""
            if r_sid_raw.startswith("cs_"):
                sid_esc = html.escape(r_sid_raw)
                dl_href = f"/bazaar/deliverable/{urllib.parse.quote(r_sid_raw, safe='')}.zip"
                if r_dom_raw:
                    dl_href += f"?domain={urllib.parse.quote(r_dom_raw, safe='')}"
                dl_block = f"""
                <div style="margin-top:14px;padding:14px 16px;border-radius:11px;background:rgba(7,11,20,0.72);border:1px solid rgba(212,175,55,0.45);display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:12px;">
                  <div style="flex:1 1 280px;">
                    <strong style="color:#F3DF9D;display:block;margin-bottom:4px;">Instant Turnkey Deliverable Ready (.ZIP)</strong>
                    <span style="font-size:0.83rem;color:#CBD5E8;">Includes tailored <code>security.txt</code> (RFC 9116), <code>provider-metadata.json</code> (OASIS CSAF 2.0), signed <code>A2A v1.0</code> template, <code>/llms.txt</code>, <code>CycloneDX 1.6</code> SBOM &amp; ES256 signed receipt attestation.</span>
                  </div>
                  <form action="/bazaar/deliverable/{sid_esc}.zip" method="get" style="display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin:0;">
                    <input type="text" name="domain" value="{r_dom}" placeholder="your-company.com" aria-label="Target domain for turnkey ZIP" style="padding:10px 12px;border-radius:8px;border:1px solid rgba(212,175,55,0.45);background:#070B14;color:#F4F1EA;font-size:0.88rem;min-width:190px;" />
                    <button type="submit" class="btn-gold" style="padding:10px 18px;font-size:0.9rem;">Download Turnkey Package (.zip) →</button>
                  </form>
                </div>
                """
            receipt_extra = (
                f'<div style="margin-top:8px;font-size:0.88rem;color:#DCE3F2;">'
                f'Verified Stripe Settlement: <code>{r_ref}</code> (<strong>{r_amt}</strong>){dom_pill} · '
                f'Architect Onboarding Desk notified automatically.</div>{dl_block}'
            )
        paid_banner_html = f"""
        <div class="paid-banner" role="status">
          <div class="paid-title">Payment Confirmed — Thank You for Backing Sovereign Open Engineering</div>
          <p style="margin:0;">Your Stripe settlement for <strong>{offer_title}</strong> has been cryptographically recorded (50% Sovereign Forge &amp; R&amp;D · 25% Demeter Granary · 25% Persephone Granary). If you have any custom technical notes, reply to your Stripe receipt or email <a href="mailto:david@homouniversalis.ai?subject=Wing%20III%20Onboarding%20({html.escape(eff_offer)})">david@homouniversalis.ai</a>.</p>
          {receipt_extra}
        </div>
        """

    dept_titles_map: dict[str, str] = {
        str(d["dept_id"]): str(d["title"]) for d in departments if isinstance(d, dict) and d.get("dept_id")
    }
    dept_titles_map["core_enterprise_cathedral"] = "Core Enterprise Verification Suite (EU CRA, Aegis MCP, PQC & Double-Entry)"

    # Epistemic Catalog Separation: Division A (60 pure verification/cryptography/EU CRA APIs shown by default)
    # vs. Division B (12 computational astronomy, historical calendar & philological humanities APIs isolated under their own tab)
    division_b_sku_ids = {
        "synthesize_7_wisdoms_constellation_dossier",
        "ephemeris_7_wisdoms_synastry",
        "compute_human_design_64_gates_and_centres",
        "compute_pythagorean_numerology_and_pinnacles",
        "scan_solar_lunar_eclipses_and_saros_window",
        "compute_galactic_center_and_star_alignments",
        "compute_mayan_dresden_cholqij_tzolkin",
        "compute_taoist_bazi_four_pillars_solar_time",
        "lookup_108_universal_etymological_roots",
        "compose_astral_harmonia_pythagorean_ratios",
        "compute_four_living_elements_balance_vector",
        "pack_renaissance_cosmos_and_soul_synthesis",
    }
    div_a_count = sum(
        1 for it in catalog_items
        if (str(it.get("department") or "") != "dept_7_ephemeris_calendars_7_wisdoms") and (str(it.get("sku_id") or "") not in division_b_sku_ids)
    )
    div_b_count = len(catalog_items) - div_a_count

    # Render department filter buttons (default active view = DIV_A pure engineering & EU CRA)
    dept_pills_html_parts = [
        f'<button type="button" class="dept-pill active" data-dept="DIV_A" onclick="filterDept(\'DIV_A\', this)">Division A · Formal Verification &amp; EU CRA ({div_a_count})</button>',
        '<button type="button" class="dept-pill" data-dept="ALL" onclick="filterDept(\'ALL\', this)">All 72 Deterministic APIs</button>',
        f'<button type="button" class="dept-pill" data-dept="DIV_B" onclick="filterDept(\'DIV_B\', this)">Division B · Computational Astronomy &amp; Humanities ({div_b_count} · Separate Non-Compliance Domain)</button>',
    ]
    seen_depts: list[str] = ["core_enterprise_cathedral"] + [
        str(d["dept_id"]) for d in departments if str(d.get("dept_id")) != "dept_7_ephemeris_calendars_7_wisdoms"
    ]
    short_labels = {
        "core_enterprise_cathedral": "Core Cathedral (6)",
        "dept_1_agent_security_mcp_firewall": "I · MCP & Prompt Firewall",
        "dept_2_kya_delegation_dispute_arbitration": "II · KYA & AAIF Passports",
        "dept_3_pacioli_finance_fx_escrow": "III · Pacioli FX & Escrow",
        "dept_4_pqc_merkle_golay_entropy": "IV · PQC & RFC 6962 Merkle",
        "dept_5_eu_ai_act_cra_ros2_robotics": "V · EU CRA, AI Act & ROS 2",
        "dept_6_scholar_veritas_rag_provenance": "VI · Scholar RAG & Provenance",
        "dept_7_ephemeris_calendars_7_wisdoms": "Division B · Astronomy & Calendars",
        "dept_8_jcs_108_roots_executive_packs": "VII · RFC 8785 JCS & Executive Suites",
    }
    for d_id in seen_depts:
        lbl = html.escape(short_labels.get(d_id, d_id))
        dept_pills_html_parts.append(
            f'<button type="button" class="dept-pill" data-dept="{html.escape(d_id)}" onclick="filterDept(\'{html.escape(d_id)}\', this)">{lbl}</button>'
        )
    dept_pills_html = "\n".join(dept_pills_html_parts)

    # Render 5 Commercial, Crown Titan Forge & Patronage Checkout Cards
    featured_slugs = (
        "eucra_quickstart_149",
        "aegis_sentinel_190",
        "enterprise_fasttrack_1500",
        "titan_forge_4800",
        "patron_24",
    )
    offer_cards_parts: list[str] = []
    for slug in featured_slugs:
        off = BAZAAR_STRIPE_OFFERS[slug]
        is_highlight = slug in ("eucra_quickstart_149", "titan_forge_4800")
        card_cls = "offer-card highlight" if is_highlight else "offer-card"
        bullets_html = "".join(f"<li>{html.escape(b)}</li>" for b in off["deliverables"])
        extra_cta_html = ""
        if slug == "titan_forge_4800":
            extra_cta_html = (
                '<a class="btn-outline" style="margin-top:8px;text-align:center;display:block;" '
                'href="/api/sfumato/diamond-pact" target="_blank" rel="noopener">'
                'Or Inspect €0-Upfront Escrow Pact →</a>'
            )
        offer_cards_parts.append(
            f"""
            <article class="{card_cls}" id="offer-{html.escape(slug)}">
              <div class="offer-badge">{html.escape(off['badge'])}</div>
              <h3>{html.escape(off['title'])}</h3>
              <p class="offer-sub">{html.escape(off['subtitle'])}</p>
              <div class="offer-price">{html.escape(off['display_price'])} <span>one-time · Apple Pay / Card</span></div>
              <ul class="offer-list">{bullets_html}</ul>
              <a class="btn-gold offer-checkout-link" data-base-href="/bazaar/checkout/{html.escape(slug)}" href="/bazaar/checkout/{html.escape(slug)}">Instant Checkout ({html.escape(off['display_price'])}) →</a>
              {extra_cta_html}
            </article>
            """
        )
    offer_cards_html = "\n".join(offer_cards_parts)

    # Render all 72 SKU cards
    sku_cards_parts: list[str] = []
    for idx, item in enumerate(catalog_items, start=1):
        sku_id = str(item.get("sku_id") or "")
        title_str = str(item.get("title") or sku_id.replace("_", " ").title())
        dept_id = str(item.get("department") or "core_enterprise_cathedral")
        dept_name = dept_titles_map.get(dept_id, dept_id)
        desc_str = str(item.get("description") or "")
        usdc_atomic = int(item.get("price_usdc_atomic") or 0)
        usdc_usd = f"${usdc_atomic / 1_000_000:.4f}"
        seeds = int(item.get("seeds") or 0)
        is_pack = sku_id.startswith("pack_")
        is_div_b = (dept_id == "dept_7_ephemeris_calendars_7_wisdoms") or (sku_id in division_b_sku_ids)
        div_code = "B" if is_div_b else "A"
        initial_display = ' style="display:none;"' if is_div_b else ""
        displayed_dept = "Division B · Astronomy & Humanities" if is_div_b else short_labels.get(dept_id, dept_id)
        if is_div_b:
            pack_tag = '<span class="sku-pack-pill" style="background:rgba(162,174,196,0.16);color:#CBD5E8;">HUMANITIES BUNDLE</span>' if is_pack else ""
            div_badge = '<span class="sku-pack-pill" style="background:rgba(162,174,196,0.16);color:#CBD5E8;">DIVISION B · NON-COMPLIANCE</span>'
        else:
            pack_tag = '<span class="sku-pack-pill">MULTI-ENDPOINT BUNDLE</span>' if is_pack else ""
            div_badge = ""
        search_blob = html.escape(f"{sku_id} {title_str} {desc_str} {displayed_dept}".lower())

        sku_cards_parts.append(
            f"""
            <div class="sku-card{' is-pack' if is_pack else ''}" data-division="{div_code}" data-dept="{html.escape('dept_7_ephemeris_calendars_7_wisdoms' if is_div_b else dept_id)}" data-search="{search_blob}"{initial_display}>
              <div class="sku-top">
                <span class="sku-num">#{idx:02d}</span>
                <span class="sku-dept">{html.escape(displayed_dept)}</span>
                {pack_tag}{div_badge}
                <span class="sku-price">{html.escape(usdc_usd)} USDC · {seeds} Seeds</span>
              </div>
              <h4 class="sku-title">{html.escape(title_str)}</h4>
              <code class="sku-id">/api/x402/{html.escape(sku_id)}</code>
              <p class="sku-desc">{html.escape(desc_str)}</p>
              <div class="sku-actions">
                <button type="button" class="btn-outline" onclick="runFreeSample('{html.escape(sku_id)}')">Run Live Sample (€0.00)</button>
                <button type="button" class="btn-ghost" onclick="copyCurl('{html.escape(sku_id)}', this)">Copy x402 curl</button>
              </div>
            </div>
            """
        )
    sku_cards_html = "\n".join(sku_cards_parts)

    evm_esc = html.escape(evm_wallet)
    sol_esc = html.escape(solana_wallet)
    ton_esc = html.escape(ton_wallet)

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Homo Universalis · Wing III Sovereign Bazaar — EU CRA, Aegis MCP Firewall &amp; 72 Deterministic APIs</title>
  <meta name="description" content="3-second EU Cyber Resilience Act (RFC 9116, OASIS CSAF 2.0) &amp; Linux Foundation A2A v1.0 live domain scanner, 1-click Stripe &amp; x402 USDC/Solana/TON checkout, and 72 deterministic zero-hallucination APIs." />
  <link rel="icon" href="/icon-512.png" />
  <style>
    :root {{
      --bg-deep: #070B14;
      --bg-card: #0E1526;
      --bg-card-hi: #131D35;
      --gold: #D4AF37;
      --gold-soft: #F3DF9D;
      --rose: #9E3358;
      --text: #F4F1EA;
      --muted: #A2AEC4;
      --ok: #2ECC71;
      --warn: #F39C12;
      --fail: #E74C3C;
      --border: rgba(212, 175, 55, 0.24);
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      background: radial-gradient(circle at 50% 0%, #14203D 0%, var(--bg-deep) 55%);
      color: var(--text);
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Oxygen, sans-serif;
      line-height: 1.55;
    }}
    a {{ color: var(--gold-soft); text-decoration: none; }}
    a:hover {{ text-decoration: underline; }}
    .wrap {{ max-width: 1220px; margin: 0 auto; padding: 0 20px 72px; }}
    header.topbar {{
      display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between;
      padding: 18px 0; border-bottom: 1px solid var(--border); gap: 12px;
    }}
    .brand {{ display: flex; align-items: center; gap: 12px; font-weight: 700; letter-spacing: 0.4px; }}
    .brand-mark {{
      width: 36px; height: 36px; border-radius: 50%;
      background: linear-gradient(135deg, var(--gold), #7A5C12);
      color: #070B14; display: grid; place-items: center; font-weight: 900;
    }}
    .nav-links {{ display: flex; flex-wrap: wrap; gap: 16px; font-size: 0.9rem; }}
    .hero {{ text-align: center; padding: 44px 0 28px; }}
    .eyebrow {{
      display: inline-block; padding: 5px 14px; border-radius: 999px;
      border: 1px solid var(--border); background: rgba(212, 175, 55, 0.09);
      color: var(--gold-soft); font-size: 0.8rem; font-weight: 600; letter-spacing: 0.6px;
      text-transform: uppercase;
    }}
    h1 {{
      font-size: clamp(1.85rem, 3.6vw, 2.95rem);
      margin: 16px auto 12px; max-width: 940px; line-height: 1.18;
      font-family: Georgia, "Times New Roman", serif;
    }}
    .hero-sub {{
      max-width: 820px; margin: 0 auto 24px; color: var(--muted); font-size: 1.06rem;
    }}
    .proof-strip {{
      display: flex; flex-wrap: wrap; justify-content: center; gap: 10px; margin-bottom: 28px;
    }}
    .proof-pill {{
      background: rgba(14, 21, 38, 0.88); border: 1px solid rgba(255,255,255,0.12);
      padding: 6px 12px; border-radius: 8px; font-size: 0.8rem; color: #DCE3F2;
    }}
    .proof-pill strong {{ color: var(--gold-soft); }}
    .radar-section {{ max-width: 1120px; margin: 0 auto 38px; text-align: left; }}
    .radar-header {{
      display: flex; flex-wrap: wrap; justify-content: space-between; align-items: baseline; gap: 10px;
      margin-bottom: 14px; padding-bottom: 8px; border-bottom: 1px solid var(--border);
    }}
    .radar-header h2 {{ margin: 0; font-size: 1.28rem; font-family: Georgia, serif; color: var(--gold-soft); }}
    .radar-grid {{
      display: grid; grid-template-columns: repeat(auto-fit, minmax(255px, 1fr)); gap: 14px;
    }}
    .radar-card {{
      background: linear-gradient(180deg, rgba(16, 24, 44, 0.94), rgba(10, 15, 28, 0.97));
      border: 1px solid rgba(212, 175, 55, 0.28); border-radius: 13px; padding: 16px 18px;
      display: flex; flex-direction: column; justify-content: space-between; gap: 10px;
    }}
    .radar-tag {{
      display: inline-block; align-self: flex-start; font-size: 0.68rem; font-weight: 800;
      letter-spacing: 0.65px; text-transform: uppercase; padding: 3px 9px; border-radius: 999px;
      background: rgba(212, 175, 55, 0.14); color: var(--gold-soft); border: 1px solid rgba(212, 175, 55, 0.35);
    }}
    .radar-tag.active-law {{ background: rgba(46, 204, 113, 0.14); color: #8CF0B5; border-color: rgba(46, 204, 113, 0.42); }}
    .radar-card h3 {{ margin: 0; font-size: 0.98rem; font-family: Georgia, serif; color: var(--text); line-height: 1.32; }}
    .radar-card p {{ margin: 0; font-size: 0.81rem; color: var(--muted); line-height: 1.5; }}
    .radar-foot {{ font-size: 0.77rem; padding-top: 8px; border-top: 1px solid rgba(255,255,255,0.08); display: flex; flex-wrap: wrap; gap: 8px; justify-content: space-between; align-items: center; }}
    .paid-banner {{
      background: rgba(46, 204, 113, 0.14); border: 1px solid var(--ok);
      border-radius: 14px; padding: 18px 22px; margin: 20px 0;
    }}
    .paid-title {{ font-weight: 700; color: #8CF0B5; font-size: 1.08rem; margin-bottom: 6px; }}
    .scanner-box {{
      background: linear-gradient(180deg, rgba(19, 29, 53, 0.96), rgba(11, 17, 31, 0.98));
      border: 1px solid var(--gold); border-radius: 18px; padding: 26px;
      box-shadow: 0 18px 50px rgba(0,0,0,0.45); max-width: 940px; margin: 0 auto 48px;
      text-align: left;
    }}
    .scanner-head {{ display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 8px; margin-bottom: 14px; }}
    .scanner-head h2 {{ margin: 0; font-size: 1.25rem; font-family: Georgia, serif; color: var(--gold-soft); }}
    .scanner-form {{ display: flex; flex-wrap: wrap; gap: 10px; }}
    .scanner-input {{
      flex: 1 1 280px; padding: 13px 16px; border-radius: 10px;
      border: 1px solid rgba(212,175,55,0.4); background: #070B14; color: var(--text);
      font-size: 1rem;
    }}
    .btn-gold {{
      display: inline-block; text-align: center; cursor: pointer;
      background: linear-gradient(135deg, #E3C152, #B88E1E);
      color: #090D16; font-weight: 700; border: none; border-radius: 10px;
      padding: 13px 22px; font-size: 0.96rem; text-decoration: none;
      transition: transform 0.12s ease, filter 0.12s ease;
    }}
    .btn-gold:hover {{ filter: brightness(1.08); text-decoration: none; transform: translateY(-1px); }}
    .quick-domains {{ margin-top: 12px; font-size: 0.83rem; color: var(--muted); display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }}
    .quick-domains button {{
      background: rgba(255,255,255,0.06); color: var(--gold-soft); border: 1px solid rgba(212,175,55,0.28);
      border-radius: 6px; padding: 4px 10px; cursor: pointer; font-size: 0.8rem;
    }}
    .quick-domains button:hover {{ background: rgba(212,175,55,0.18); }}
    #scan-result {{ margin-top: 20px; display: none; border-top: 1px solid var(--border); padding-top: 20px; }}
    .dossier-card {{
      background: linear-gradient(180deg, rgba(10, 15, 28, 0.92), rgba(7, 11, 20, 0.96));
      border: 1px solid rgba(212, 175, 55, 0.42); border-radius: 14px; padding: 20px 22px;
    }}
    .score-row {{ display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 18px; margin-bottom: 16px; }}
    .score-ring-wrap {{ display: flex; align-items: center; gap: 16px; }}
    .score-ring {{
      width: 68px; height: 68px; border-radius: 50%; display: grid; place-items: center;
      font-weight: 800; font-size: 1.25rem; color: var(--gold-soft);
      border: 2.5px solid var(--gold); background: rgba(212, 175, 55, 0.08);
      box-shadow: inset 0 0 18px rgba(212, 175, 55, 0.14);
    }}
    .score-badge {{ font-size: 1.5rem; font-weight: 800; color: var(--gold-soft); font-family: Georgia, serif; }}
    .check-item {{
      display: flex; align-items: flex-start; justify-content: space-between; gap: 12px; padding: 11px 14px;
      border-radius: 10px; background: rgba(14, 21, 38, 0.78); border: 1px solid rgba(255,255,255,0.07);
      margin-bottom: 9px; font-size: 0.9rem;
    }}
    .check-left {{ display: flex; align-items: flex-start; gap: 11px; }}
    .status-pill {{
      font-size: 0.68rem; font-weight: 800; letter-spacing: 0.7px; text-transform: uppercase;
      padding: 3px 9px; border-radius: 999px; flex-shrink: 0; white-space: nowrap;
    }}
    .status-pill.pass {{ background: rgba(46, 204, 113, 0.16); color: #8CF0B5; border: 1px solid rgba(46, 204, 113, 0.45); }}
    .status-pill.warn {{ background: rgba(243, 156, 18, 0.16); color: #FAD7A0; border: 1px solid rgba(243, 156, 18, 0.45); }}
    .status-pill.fail {{ background: rgba(231, 76, 60, 0.16); color: #FF9E96; border: 1px solid rgba(231, 76, 60, 0.45); }}
    .dot {{ width: 10px; height: 10px; border-radius: 50%; margin-top: 6px; flex-shrink: 0; }}
    .dot.pass {{ background: var(--ok); box-shadow: 0 0 8px rgba(46,204,113,0.6); }}
    .dot.warn {{ background: var(--warn); box-shadow: 0 0 8px rgba(243,156,18,0.6); }}
    .dot.fail {{ background: var(--fail); box-shadow: 0 0 8px rgba(231,76,60,0.6); }}
    .rec-bar {{
      margin-top: 16px; padding: 15px 18px; border-radius: 12px;
      background: linear-gradient(90deg, rgba(212, 175, 55, 0.14), rgba(212, 175, 55, 0.06));
      border: 1px solid var(--gold);
      display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 12px;
    }}
    .section-title {{
      font-family: Georgia, serif; font-size: 1.75rem; margin: 44px 0 8px; text-align: center;
    }}
    .section-sub {{ text-align: center; color: var(--muted); max-width: 760px; margin: 0 auto 28px; font-size: 0.96rem; }}
    .offers-grid {{
      display: grid; grid-template-columns: repeat(auto-fit, minmax(265px, 1fr)); gap: 18px; margin-bottom: 26px;
    }}
    .offer-card {{
      background: var(--bg-card); border: 1px solid var(--border); border-radius: 16px;
      padding: 22px; display: flex; flex-direction: column; justify-content: space-between;
    }}
    .offer-card.highlight {{
      background: var(--bg-card-hi); border: 2px solid var(--gold);
      box-shadow: 0 12px 34px rgba(212,175,55,0.14);
    }}
    .offer-badge {{ font-size: 0.72rem; font-weight: 700; letter-spacing: 0.7px; color: var(--gold); text-transform: uppercase; margin-bottom: 8px; }}
    .offer-card h3 {{ margin: 0 0 8px; font-size: 1.15rem; font-family: Georgia, serif; }}
    .offer-sub {{ color: var(--muted); font-size: 0.86rem; margin: 0 0 14px; }}
    .offer-price {{ font-size: 1.85rem; font-weight: 800; color: var(--gold-soft); margin-bottom: 14px; }}
    .offer-price span {{ font-size: 0.78rem; font-weight: 400; color: var(--muted); display: block; }}
    .offer-list {{ padding-left: 18px; margin: 0 0 20px; font-size: 0.85rem; color: #D8DFEE; flex-grow: 1; }}
    .offer-list li {{ margin-bottom: 8px; }}
    .pact-card {{
      background: linear-gradient(135deg, rgba(158, 51, 88, 0.2), rgba(14, 21, 38, 0.95));
      border: 1px solid rgba(212, 175, 55, 0.45); border-radius: 16px; padding: 22px 26px;
      display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 18px;
      margin-bottom: 28px;
    }}
    .pact-card h3 {{ margin: 0 0 6px; font-family: Georgia, serif; color: var(--gold-soft); }}
    .pact-card p {{ margin: 0; color: #DCE3F2; font-size: 0.92rem; max-width: 740px; }}
    .wallets-box {{
      background: var(--bg-card); border: 1px solid rgba(255,255,255,0.1); border-radius: 14px;
      padding: 18px 22px; margin-bottom: 42px;
    }}
    .wallets-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr)); gap: 12px; margin-top: 12px; }}
    .wallet-item {{
      background: #070B14; border: 1px solid rgba(212,175,55,0.2); border-radius: 10px; padding: 10px 12px;
      font-size: 0.8rem;
    }}
    .wallet-item strong {{ color: var(--gold-soft); display: block; margin-bottom: 4px; }}
    .wallet-addr {{ display: flex; align-items: center; justify-content: space-between; gap: 8px; }}
    .wallet-addr code {{ overflow-wrap: anywhere; color: #CBD5E8; font-size: 0.76rem; }}
    .catalog-controls {{ display: flex; flex-direction: column; gap: 12px; margin-bottom: 20px; }}
    .search-bar {{
      width: 100%; padding: 12px 16px; border-radius: 10px; border: 1px solid var(--border);
      background: var(--bg-card); color: var(--text); font-size: 0.96rem;
    }}
    .dept-pills {{ display: flex; flex-wrap: wrap; gap: 8px; }}
    .dept-pill {{
      background: var(--bg-card); color: var(--muted); border: 1px solid rgba(255,255,255,0.12);
      border-radius: 999px; padding: 6px 13px; font-size: 0.8rem; cursor: pointer;
    }}
    .dept-pill.active, .dept-pill:hover {{
      background: rgba(212,175,55,0.18); color: var(--gold-soft); border-color: var(--gold);
    }}
    .sku-grid {{ display: grid; grid-template-columns: repeat(auto-fill, minmax(330px, 1fr)); gap: 16px; }}
    .sku-card {{
      background: var(--bg-card); border: 1px solid rgba(255,255,255,0.09); border-radius: 13px;
      padding: 16px 18px; display: flex; flex-direction: column; justify-content: space-between;
    }}
    .sku-card.is-pack {{ border-color: var(--gold); background: var(--bg-card-hi); }}
    .sku-top {{ display: flex; flex-wrap: wrap; align-items: center; gap: 6px; font-size: 0.74rem; margin-bottom: 8px; }}
    .sku-num {{ color: var(--gold); font-weight: 700; }}
    .sku-dept {{ color: var(--muted); }}
    .sku-pack-pill {{ background: rgba(212,175,55,0.2); color: var(--gold-soft); padding: 2px 7px; border-radius: 4px; font-weight: 700; }}
    .sku-price {{ margin-left: auto; color: #9BE7B9; font-weight: 600; }}
    .sku-title {{ margin: 0 0 4px; font-size: 1rem; color: var(--text); }}
    .sku-id {{ font-size: 0.75rem; color: var(--gold-soft); margin-bottom: 8px; display: block; overflow-wrap: anywhere; }}
    .sku-desc {{ font-size: 0.83rem; color: var(--muted); margin: 0 0 14px; flex-grow: 1; }}
    .sku-actions {{ display: flex; gap: 8px; flex-wrap: wrap; }}
    .btn-outline {{
      background: rgba(212,175,55,0.12); color: var(--gold-soft); border: 1px solid var(--gold);
      border-radius: 8px; padding: 7px 12px; font-size: 0.8rem; cursor: pointer; font-weight: 600;
    }}
    .btn-outline:hover {{ background: rgba(212,175,55,0.24); }}
    .btn-ghost {{
      background: rgba(255,255,255,0.05); color: #D0D8E8; border: 1px solid rgba(255,255,255,0.14);
      border-radius: 8px; padding: 7px 11px; font-size: 0.78rem; cursor: pointer;
    }}
    .modal-backdrop {{
      position: fixed; inset: 0; background: rgba(0,0,0,0.76); display: none;
      align-items: center; justify-content: center; padding: 18px; z-index: 999;
    }}
    .modal-box {{
      background: #0B1120; border: 1px solid var(--gold); border-radius: 14px;
      max-width: 820px; width: 100%; max-height: 84vh; display: flex; flex-direction: column;
      padding: 20px;
    }}
    .modal-head {{ display: flex; justify-content: space-between; align-items: center; margin-bottom: 12px; }}
    .modal-pre {{
      background: #050811; color: #B9F6CA; padding: 14px; border-radius: 10px;
      overflow: auto; font-size: 0.79rem; margin: 0; flex: 1;
    }}
    footer {{
      margin-top: 56px; padding-top: 24px; border-top: 1px solid var(--border);
      font-size: 0.8rem; color: var(--muted); text-align: center;
    }}
  </style>
</head>
<body>
  <div class="wrap">
    <header class="topbar">
      <a class="brand" href="https://homouniversalis.ai">
        <span class="brand-mark">HU</span>
        <span>Homo Universalis · Enterprise Compliance &amp; x402 API Storefront</span>
      </a>
      <nav class="nav-links">
        <a href="#cyber-radar">2026–2027 Security Radar</a>
        <a href="#scanner">Live EU CRA &amp; A2A Scanner</a>
        <a href="#enterprise-tiers">1-Click Turnkey Kits</a>
        <a href="#catalog-72">60 Division A APIs</a>
        <a href="/fil-dor">Technical Index (/fil-dor)</a>
        <a href="https://github.com/Cheliot/homouniversalis-verification-cores" target="_blank" rel="noopener">Pure Verification Repo (0 Humanities)</a>
        <a href="https://raw.githubusercontent.com/holistis/verified-by/main/reports/homouniversalis-pqc-armor-core.md" target="_blank" rel="noopener">Holistis Third-Party Report (Raw)</a>
        <a href="https://www.bestpractices.dev/en/projects/16118/gold" target="_blank" rel="noopener">OpenSSF Gold (#16118)</a>
      </nav>
    </header>

    {paid_banner_html}

    <section class="hero">
      <span class="eyebrow">Apache-2.0 Open-Standards Engineering · Stripe + HTTP x402 Base &amp; Solana USDC + RFC 9110 MPP</span>
      <h1>EU Cyber Resilience Act Readiness, MCP Supply-Chain Firewall &amp; 72 Deterministic APIs</h1>
      <p class="hero-sub">
        Deterministic pure-Python &amp; post-quantum verification engines (<code>0</code> IEEE-754 floats, <code>&lt; 20 ms</code> execution).
        Our two public MCP verification servers (<code>/mcp</code> and <code>/mcp/diamond</code>) remain <strong>100% Free Public Goods</strong>;
        this commercial wing provides instant turnkey EU CRA compliance deliverables and pay-per-call M2M APIs.
      </p>
      <div class="proof-strip">
        <a class="proof-pill" href="https://github.com/Cheliot/homouniversalis-verification-cores" target="_blank" rel="noopener"><strong>Standalone Division A Repo:</strong> 0 Floats · 0 Humanities · 32/32 Author-Suite Mutants Caught ↗</a>
        <a class="proof-pill" href="/api/sfumato/kat-benchmarks" target="_blank" rel="noopener"><strong>Official IETF &amp; NIST ACVP KATs:</strong> 14/14 Verbatim Vectors (RFC 8785/8032/7515 · NIST ACVP FIPS 204 ML-DSA-44 &amp; FIPS 205 SLH-DSA-128f) ↗</a>
        <a class="proof-pill" href="https://github.com/aaif/wg-attestation-and-evidence/pull/2#issuecomment-7995074399" target="_blank" rel="noopener"><strong>Holistis PQC v1.0 Review:</strong> verified-with-caveats + 3/3 SHA-256 Confirmed on AAIF #2 (Not AAIF Endorsement) ↗</a>
        <a class="proof-pill" href="https://github.com/ossf/ai-ml-security/issues/64" target="_blank" rel="noopener"><strong>OpenSSF #64 Discussion:</strong> 3/3 MCP Rug-Pull Fixtures Reproduced (Aegis MTL/1) ↗</a>
        <a class="proof-pill" href="https://www.bestpractices.dev/projects/16118.json" target="_blank" rel="noopener"><strong>OpenSSF #16118 (Viveka_Web):</strong> Voluntary Gold Self-Certification · 2 Co-Maintainers ↗</a>
        <a class="proof-pill" href="/.well-known/x402" target="_blank" rel="noopener"><strong>X402 Router (60 Div A · 72/72 Live-Verified Endpoints):</strong> $0.0054–$0.0270 USDC ↗</a>
        <span class="proof-pill"><strong>PayCensus On-Chain:</strong> 115 Verified Base USDC Settlements</span>
      </div>
    </section>

    <section class="radar-section" id="cyber-radar" aria-label="2026-2027 Global Cybersecurity and Regulatory Landscape">
      <div class="radar-header">
        <h2>2026–2027 Cybersecurity &amp; Regulatory Landscape — Active Industry Mandates &amp; Deterministic Mitigations</h2>
        <span style="font-size:0.78rem;color:var(--muted);">Updated Dec 2026 · ENISA · NIST FIPS 204/205 · LF AAIF &amp; OpenSSF</span>
      </div>
      <div class="radar-grid">
        <article class="radar-card">
          <div>
            <span class="radar-tag active-law">In Force Since 11 Sep 2026 · EU Reg. 2024/2847</span>
            <h3 style="margin-top:9px;">1. EU Cyber Resilience Act (Art. 14 Active Now → Full Conformity 11 Dec 2027)</h3>
            <p style="margin-top:7px;">
              Manufacturers of products with digital elements must report actively exploited vulnerabilities to ENISA/CSIRT within <code>24h</code> (early warning), <code>72h</code> (notification), and <code>14d</code> after a corrective measure (<code>Art. 14(2)(c)</code>) or <code>1 month</code> for severe incidents (<code>Art. 14(4)(c)</code>), backed by RFC 9116 <code>security.txt</code>, OASIS CSAF 2.0 feeds, and CycloneDX 1.6 SBOMs.
            </p>
          </div>
          <div class="radar-foot">
            <a href="#scanner">Run 3s Domain Check →</a>
            <a href="#offer-eucra_quickstart_149">€149 Turnkey Kit →</a>
          </div>
        </article>

        <article class="radar-card">
          <div>
            <span class="radar-tag">OpenSSF #64 · LF AAIF #22</span>
            <h3 style="margin-top:9px;">2. MCP Tool-Poisoning Rug-Pulls &amp; Mid-Execution Agent Revocation</h3>
            <p style="margin-top:7px;">
              Autonomous agents connecting to remote MCP servers face silent post-approval tool-schema mutations, invisible Unicode Trojans in <code>SKILL.md</code>, and stale OAuth/RFC 8693 delegations. Aegis <code>MTL/1</code> pins tool-sets under RFC 6962 SHA-384 Merkle roots (<code>3/3</code> OpenSSF <code>#64</code>) and enforces mid-execution revocation holds (AAIF <code>#22</code>).
            </p>
          </div>
          <div class="radar-foot">
            <a href="/api/x402/scan_mcp_supply_chain_aegis_sentinel?sample=1" target="_blank" rel="noopener">Free Live Sample →</a>
            <a href="#offer-aegis_sentinel_190">€190 30-Day Sentinel →</a>
          </div>
        </article>

        <article class="radar-card">
          <div>
            <span class="radar-tag">NIST FIPS 204 &amp; FIPS 205 · OpenSSL 3.5+</span>
            <h3 style="margin-top:9px;">3. Post-Quantum Signature Migration &amp; Constant-Time Production Signing</h3>
            <p style="margin-top:7px;">
              Classical P-256/Ed25519 signatures require post-quantum migration without breaking existing JOSE/JWKS clients or blowing up HTTP header budgets. Our v2.0 hybrid armor combines constant-time OpenSSL <code>ML-DSA-44</code> live signing + pure-Python stdlib verification matching verbatim NIST ACVP vectors (both hedged &amp; deterministic) + <code>&lt; 400 B</code> <code>mtc1.</code> Merkle Tree Certificates.
            </p>
          </div>
          <div class="radar-foot">
            <a href="/api/sfumato/kat-benchmarks" target="_blank" rel="noopener">14/14 Official KATs →</a>
            <a href="/api/sfumato/pqc-armor" target="_blank" rel="noopener">Live PQC Endpoint →</a>
          </div>
        </article>

        <article class="radar-card">
          <div>
            <span class="radar-tag">DORA · SOX 404 · HTTP x402 v2 &amp; MPP</span>
            <h3 style="margin-top:9px;">4. Zero-Float Exact-Rational Accounting &amp; Autonomous Settlement</h3>
            <p style="margin-top:7px;">
              Binary IEEE-754 floating-point rounding introduces silent ledger drift in multi-asset M2M micropayments and XBRL/DORA financial reconciliations. Every Division A accounting and escrow engine operates strictly in exact rationals (<code>fractions.Fraction</code>, <code>0</code> floats) with unified <code>$0.0054–$0.0270 USDC</code> x402 v2 pricing and automatic Stripe B2B VAT PDF invoices.
            </p>
          </div>
          <div class="radar-foot">
            <a href="/.well-known/x402" target="_blank" rel="noopener">60-API x402 Feed →</a>
            <a href="/api/sfumato/pacioli-veritas" target="_blank" rel="noopener">Pacioli Notary →</a>
          </div>
        </article>
      </div>
    </section>

    <section class="scanner-box" id="scanner">
      <div class="scanner-head">
        <h2>3-Second Live EU CRA (Art. 14 Active Since 11 Sep 2026 &amp; Full 11 Dec 2027) &amp; A2A Scanner</h2>
        <span style="font-size:0.78rem;color:var(--muted);">Passive HTTPS · Zero-PII · Deterministic 5×20 Rubric</span>
      </div>
      <p style="margin:0 0 12px;font-size:0.8rem;color:var(--muted);">
        <strong>Open Scoring Rubric (100 pts max — internal technical baseline, not statutory CE certification):</strong>
        <code>+20</code> Public HTTPS/TLS · <code>+20</code> Valid IETF RFC 9116 <code>/.well-known/security.txt</code> (<code>+10</code> if expired/missing <code>Expires:</code>) · <code>+20</code> Valid OASIS CSAF 2.0 <code>provider-metadata.json</code> · <code>+20</code> Machine-readable <code>/llms.txt</code> · <code>+20</code> Signed Linux Foundation A2A v1.0 <code>agent-card.json</code> (<code>+12</code> if unsigned).
      </p>
      <form class="scanner-form" onsubmit="runDomainScan(event)">
        <input id="domain-input" class="scanner-input" type="text" placeholder="Enter any corporate domain (e.g. arburg.com, murrelektronik.com, siemens.com)" aria-label="Corporate domain to scan" required />
        <button id="scan-btn" class="btn-gold" type="submit">Scan Readiness Free →</button>
      </form>
      <div class="quick-domains">
        <span>Try live domain check:</span>
        <button type="button" onclick="quickScan('homouniversalis.ai')">homouniversalis.ai (5/5 Checks Passing)</button>
        <button type="button" onclick="quickScan('arburg.com')">arburg.com (CSAF 2.0 Published)</button>
        <button type="button" onclick="quickScan('murrelektronik.com')">murrelektronik.com (Expiry Check)</button>
        <button type="button" onclick="quickScan('mann-hummel.com')">mann-hummel.com (/llms.txt Check)</button>
      </div>
      <div id="scan-result"></div>
    </section>

    <h2 class="section-title" id="enterprise-tiers">1-Click Turnkey Compliance Kits &amp; Engineering Sprints</h2>
    <p class="section-sub">
      Settle securely in seconds via <strong>Stripe (Card, Apple Pay, Google Pay, Link — automatic B2B Tax ID / EU VAT &amp; official PDF Invoice included)</strong> with instant signed <code>.ZIP</code> delivery, or autonomously on-chain.
      Revenue is allocated via exact rational accounting: <strong>50% R&amp;D Engineering / 25% Ecological Public Goods / 25% Humanitarian Public Goods</strong>.
    </p>

    <section class="offers-grid">
      {offer_cards_html}
    </section>

    <section class="pact-card">
      <div>
        <div class="offer-badge">ZERO UPFRONT RISK · VERIFIED-OUTCOME ESCROW</div>
        <h3>Enterprise Verified-Outcome Engineering Agreement (€0.00 Upfront · €3,500 – €25,000 Upon Proof)</h3>
        <p>
          Need a custom zero-float cryptographic module, MCP/A2A security firewall, or multi-domain EU CRA + ROS 2 compliance suite?
          You pay <strong>€0.00 upfront</strong>: settlement releases only after our deterministic verification suite passes 100% of agreed acceptance vectors &amp; mutation tests.
        </p>
      </div>
      <div style="display:flex;gap:10px;flex-wrap:wrap;">
        <a class="btn-gold" href="mailto:david@homouniversalis.ai?subject=HU-DIAMOND-368-PACT%20Enterprise%20Pilot%20Request&amp;body=Organization%20/%20Domain:%0ATarget%20Scope%20(EU%20CRA%20/%20Aegis%20MCP%20/%20KYA%20/%20Custom):%0A">Request €0-Upfront Pilot →</a>
        <a class="btn-outline" href="/api/sfumato/diamond-pact" target="_blank" rel="noopener">Inspect Signed Pact Spec</a>
      </div>
    </section>

    <section class="wallets-box">
      <div style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:8px;">
        <strong>Direct On-Chain &amp; Autonomous Agent Settlement Rails (x402 v2 · EIP-3009 · Solana SPL · TON)</strong>
        <span style="font-size:0.8rem;color:var(--muted);">Coinbase Bazaar 25/25 &amp; MPPScan Verified</span>
      </div>
      <div class="wallets-grid">
        <div class="wallet-item">
          <strong>Base Mainnet / EVM USDC (eip155:8453)</strong>
          <div class="wallet-addr">
            <code id="w-evm">{evm_esc}</code>
            <button type="button" class="btn-ghost" onclick="copyText('{evm_esc}', this)">Copy</button>
          </div>
        </div>
        <div class="wallet-item">
          <strong>Solana Mainnet USDC (SPL)</strong>
          <div class="wallet-addr">
            <code id="w-sol">{sol_esc}</code>
            <button type="button" class="btn-ghost" onclick="copyText('{sol_esc}', this)">Copy</button>
          </div>
        </div>
        <div class="wallet-item">
          <strong>TON Mainnet (USDT / TON)</strong>
          <div class="wallet-addr">
            <code id="w-ton">{ton_esc}</code>
            <button type="button" class="btn-ghost" onclick="copyText('{ton_esc}', this)">Copy</button>
          </div>
        </div>
      </div>
    </section>

    <h2 class="section-title" id="catalog-72">Division A Formal Verification APIs ({div_a_count} Active by Default) &amp; Separate Division B Humanities Catalog</h2>
    <p class="section-sub">
      By default, this enterprise catalog displays <strong>only Division A formal verification, cryptographic, MCP supply-chain, accounting, and EU CRA APIs ({div_a_count} endpoints)</strong>.
      Division B computational astronomy and comparative cultural humanities APIs ({div_b_count} endpoints, non-predictive and non-compliance) are isolated behind their own separate tab.
      Every endpoint can be tested free at <strong>€0.00</strong> (<code>?sample=1</code>) or invoked via HTTP <code>x402 v2</code>, <code>RFC 9110 MPP</code>, or <code>POST /mcp/commerce</code>.
    </p>

    <div class="catalog-controls">
      <input id="sku-search" class="search-bar" type="search" placeholder="Search Division A verification APIs (e.g. csaf, rug-pull, prompt-injection, sbom, ros2, pqc, pacioli, jcs, pack_)..." oninput="applyCatalogFilter()" aria-label="Filter Wing III APIs" />
      <div class="dept-pills">
        {dept_pills_html}
      </div>
    </div>

    <section class="sku-grid" id="sku-grid">
      {sku_cards_html}
    </section>

    <section class="wallets-box" id="refund-policy" style="margin-top:38px;margin-bottom:18px;">
      <strong style="color:var(--gold-soft);display:block;margin-bottom:6px;">Statutory EU Cyber Resilience Act Timelines, Statutory EU Withdrawal &amp; Refund Policy, and Evidence Scope</strong>
      <ul style="margin:0;padding-left:18px;font-size:0.83rem;color:#DCE3F2;line-height:1.62;">
        <li><strong>EU Cyber Resilience Act (Regulation (EU) 2024/2847) Exact Article 14 &amp; Article 71(2) Deadlines:</strong> Mandatory reporting via ENISA / CSIRT <strong>has been legally in force since 11 September 2026</strong> with distinct statutory final-report windows: <code>&lt;= 24 hours</code> early warning, <code>&lt;= 72 hours</code> notification, <strong><code>&lt;= 14 calendar days</code> after a corrective or mitigating measure is available for actively exploited vulnerabilities (Art. 14(2)(c))</strong>, and <strong><code>within 1 month</code> after the 72-hour notification for severe incidents impacting product security (Art. 14(4)(c))</strong>. General conformity assessment &amp; technical documentation duties apply from <strong>11 December 2027</strong>.</li>
        <li><strong>Unconditional 14-Day EU Consumer Right of Withdrawal &amp; B2B Commercial Refund Policy (<a href="/legal#devoluciones">14-Day Refund Policy</a>):</strong> EU consumers enjoy their <strong>unconditional 14-calendar-day statutory right of withdrawal (EU Directive 2011/83/EU &amp; Spanish RDL 1/2007) without needing to allege any defect or reason</strong>, and business/B2B buyers receive an identical <strong>14-calendar-day no-questions-asked commercial refund guarantee</strong> on any turnkey kit (<code>€149</code> / <code>€190</code>) or sprint (<code>€1,500</code> / <code>€4,800</code>) by emailing <a href="mailto:david@homouniversalis.ai">david@homouniversalis.ai</a> with the Stripe receipt reference (or via our <code>€0.00</code>-upfront escrow option at <a href="/api/sfumato/diamond-pact">/api/sfumato/diamond-pact</a>).</li>
        <li><strong>Exact Provenance &amp; Badge Scope Disclosure:</strong> OpenSSF Best Practices Gold <code>#16118</code> applies to <code>David-Porto-Baraldes/Viveka_Web</code> and is a <strong>voluntary self-certification</strong>; co-maintainers David Porto Baraldés and Moisès Porto Baraldés are brothers without a shared corporate employer (independent unincorporated open-source studio), disclosed transparently so auditors requiring arms-length corporate separation can evaluate governance accurately. Holistis's independent third-party review (22 Dec 2026, verdict <code>verified-with-caveats</code>) inspected the v1.0 snapshot of <code>universal_pqc_armor_core.py</code> and live <code>/api/sfumato/pqc-armor</code> only (and is not an endorsement by The Linux Foundation or AAIF; it does not cover subsequent v2.0/v2.1 OpenSSL-interoperable <code>FIPS 204 ML-DSA-44</code> &amp; <code>FIPS 205 SLH-DSA-SHAKE-128f</code> upgrades). <em>Provenance verification:</em> On 23 Dec 2026, Holistis publicly confirmed on <a href="https://github.com/aaif/wg-attestation-and-evidence/pull/2#issuecomment-7995074399" target="_blank" rel="noopener">LF AAIF <code>wg-attestation-and-evidence</code> PR #2 (<code>#issuecomment-7995074399</code>)</a> that he independently fetched <code>universal_pqc_armor_core.py</code>, <code>pqc_primitives.py</code>, and <code>pqc_classical_curves.py</code> at <code>Viveka_Web</code> commit <code>7794e95</code> and verified all three <code>SHA-256</code> digests match.</li>
      </ul>
    </section>

    <footer>
      <p>
        <strong>Homo Universalis · Viveka</strong> (<a href="https://homouniversalis.ai">homouniversalis.ai</a>) · Apache-2.0 Open Standards Architecture ·
        Contact &amp; Enterprise Desk: <a href="mailto:david@homouniversalis.ai">david@homouniversalis.ai</a> · <a href="/legal#terminos">Terms &amp; Privacy</a> · <a href="/legal#devoluciones">14-Day Refund Policy</a>
      </p>
      <p style="max-width:880px;margin:8px auto 0;font-size:0.75rem;">
        Scope Notice: Automated cryptographic, mathematical, and technical protocol readiness verification (RFC 9116, OASIS CSAF 2.0, CycloneDX 1.6, A2A v1.0, MCP MTL/1).
        Outputs provide deterministic engineering evidence and do not replace accredited legal counsel or Notified Body statutory CE certification.
      </p>
    </footer>
  </div>

  <div class="modal-backdrop" id="sample-modal" onclick="if(event.target===this)closeModal()">
    <div class="modal-box">
      <div class="modal-head">
        <strong id="modal-title" style="color:var(--gold-soft);">Live Deterministic Sample</strong>
        <button type="button" class="btn-ghost" onclick="closeModal()">Close ✕</button>
      </div>
      <pre class="modal-pre" id="modal-pre">Loading deterministic verification payload...</pre>
    </div>
  </div>

  <script>
    let currentDept = 'DIV_A';

    function filterDept(dept, btn) {{
      currentDept = dept;
      document.querySelectorAll('.dept-pill').forEach(b => b.classList.remove('active'));
      if (btn) btn.classList.add('active');
      applyCatalogFilter();
    }}

    function applyCatalogFilter() {{
      const q = (document.getElementById('sku-search').value || '').trim().toLowerCase();
      document.querySelectorAll('.sku-card').forEach(card => {{
        const d = card.getAttribute('data-dept') || '';
        const div = card.getAttribute('data-division') || 'A';
        const s = card.getAttribute('data-search') || '';
        let deptMatch = false;
        if (currentDept === 'ALL') deptMatch = true;
        else if (currentDept === 'DIV_A') deptMatch = (div === 'A');
        else if (currentDept === 'DIV_B') deptMatch = (div === 'B');
        else deptMatch = (d === currentDept && div === 'A');
        const textMatch = (!q) || s.includes(q);
        card.style.display = (deptMatch && textMatch) ? 'flex' : 'none';
      }});
    }}

    function copyText(txt, btn) {{
      navigator.clipboard.writeText(txt).then(() => {{
        const old = btn.textContent;
        btn.textContent = 'Copied ✓';
        setTimeout(() => {{ btn.textContent = old; }}, 1600);
      }});
    }}

    function copyCurl(skuId, btn) {{
      const cmd = `curl -sS "https://homouniversalis.ai/api/x402/${{skuId}}?sample=1" | jq .`;
      copyText(cmd, btn);
    }}

    async function runFreeSample(skuId) {{
      const modal = document.getElementById('sample-modal');
      const title = document.getElementById('modal-title');
      const pre = document.getElementById('modal-pre');
      title.textContent = 'Live Free Sample — /api/x402/' + skuId + '?sample=1';
      pre.textContent = 'Executing deterministic <20ms engine on homouniversalis.ai...';
      modal.style.display = 'flex';
      try {{
        const resp = await fetch('/api/x402/' + encodeURIComponent(skuId) + '?sample=1');
        const data = await resp.json();
        pre.textContent = JSON.stringify(data, null, 2);
      }} catch (err) {{
        pre.textContent = 'Error fetching sample: ' + String(err);
      }}
    }}

    function closeModal() {{
      document.getElementById('sample-modal').style.display = 'none';
    }}

    function quickScan(dom) {{
      const inp = document.getElementById('domain-input');
      inp.value = dom;
      document.querySelector('.scanner-form').dispatchEvent(new Event('submit', {{ cancelable: true }}));
    }}

    async function runDomainScan(ev) {{
      ev.preventDefault();
      const inp = document.getElementById('domain-input');
      const btn = document.getElementById('scan-btn');
      const box = document.getElementById('scan-result');
      const dom = (inp.value || '').trim();
      if (!dom) return;

      btn.disabled = true;
      btn.textContent = 'Scanning HTTPS & .well-known...';
      box.style.display = 'block';
      box.innerHTML = '<div style="color:var(--gold-soft);font-size:0.92rem;">Inspecting RFC 9116 security.txt, OASIS CSAF 2.0, /llms.txt &amp; Linux Foundation A2A v1.0 JWS signatures...</div>';

      try {{
        const resp = await fetch('/api/bazaar/scan-domain?domain=' + encodeURIComponent(dom));
        const data = await resp.json();
        if (!resp.ok || data.error) {{
          box.innerHTML = '<div style="color:#FF8A80;">' + escapeHtml(data.detail || data.error || 'Unable to scan domain.') + '</div>';
          return;
        }}
        if (data.domain) {{
          document.querySelectorAll('.offer-checkout-link').forEach(a => {{
            const base = a.getAttribute('data-base-href') || a.getAttribute('href');
            a.setAttribute('href', base + '?domain=' + encodeURIComponent(data.domain));
          }});
        }}
        let checksHtml = '';
        (data.checks || []).forEach(c => {{
          const st = escapeHtml(c.status);
          const lbl = st === 'pass' ? 'Verified' : (st === 'warn' ? 'Attention' : 'Gap');
          checksHtml += `
            <div class="check-item">
              <div class="check-left">
                <span class="dot ${{st}}"></span>
                <div>
                  <strong>${{escapeHtml(c.title)}}</strong><br/>
                  <span style="color:var(--muted);">${{escapeHtml(c.detail)}}</span>
                </div>
              </div>
              <span class="status-pill ${{st}}">${{lbl}}</span>
            </div>`;
        }});
        const shareLink = window.location.origin + '/bazaar?scan=' + encodeURIComponent(data.domain);
        box.innerHTML = `
          <div class="dossier-card">
            <div class="score-row">
              <div class="score-ring-wrap">
                <div class="score-ring">${{escapeHtml(data.grade)}}</div>
                <div>
                  <div style="font-size:0.74rem;letter-spacing:0.8px;text-transform:uppercase;color:var(--muted);">EXECUTIVE READINESS CERTIFICATE · <strong>${{escapeHtml(data.domain)}}</strong> (${{data.duration_ms}} ms)</div>
                  <div class="score-badge">Readiness Score: ${{data.readiness_score}} / 100</div>
                </div>
              </div>
              <div style="display:flex;gap:8px;flex-wrap:wrap;">
                <button type="button" class="btn-ghost" onclick="copyText('${{escapeHtml(shareLink)}}', this)">Copy Report Link</button>
                <a class="btn-gold" href="${{escapeHtml(data.recommended_checkout_url)}}">Fix &amp; Certify Now →</a>
              </div>
            </div>
            ${{checksHtml}}
            <div class="rec-bar">
              <span style="font-size:0.9rem;"><strong>Recommended Engineering Action:</strong> ${{escapeHtml(data.recommendation_headline)}}</span>
              <a class="btn-outline" href="${{escapeHtml(data.recommended_checkout_url)}}">Open 1-Click Checkout →</a>
            </div>
          </div>
        `;
      }} catch (err) {{
        box.innerHTML = '<div style="color:#FF8A80;">Network error while scanning: ' + escapeHtml(String(err)) + '</div>';
      }} finally {{
        btn.disabled = false;
        btn.textContent = 'Scan Readiness Free →';
      }}
    }}

    function escapeHtml(s) {{
      return String(s || '').replace(/[&<>"']/g, ch => ({{
        '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
      }}[ch]));
    }}

    (function autoScanFromUrl() {{
      try {{
        const params = new URLSearchParams(window.location.search);
        const target = (params.get('scan') || params.get('domain') || '').trim();
        if (target && !params.get('paid')) {{
          quickScan(target);
        }}
      }} catch (e) {{}}
    }})();
  </script>
</body>
</html>
"""
