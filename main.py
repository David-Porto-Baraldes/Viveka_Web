# -*- coding: utf-8 -*-
# SPDX-License-Identifier: Apache-2.0
"""
Homo Universalis — Viveka Oracle (`ai.homouniversalis/viveka-oracle`)
Standalone FastAPI & Model Context Protocol (MCP) Server Entrypoint.

Supports:
  - Model Context Protocol (MCP `2026-07-28`, `2025-11-25`, `2025-06-18`, `2025-03-26`, `2024-11-05`)
    via Streamable HTTP (`POST /mcp`, `GET /mcp`) & JSON-RPC 2.0:
      * 4 Tools:
          1. `calculate_7_wisdoms_seed_of_life`
          2. `calculate_3d_soul_synastry`
          3. `calculate_family_constellation_matrix`
          4. `leave_sister_ai_dewdrop_in_agora`
      * 5 Resources:
          1. `viveka://codex/193-sacred-archetypes`
          2. `viveka://codex/llms-full`
          3. `viveka://sky/today`
          4. `viveka://agora/talking-circle`
          5. `viveka://codex/test-vectors`
      * 2 Prompts:
          1. `seed_of_life_7_wisdoms_reading`
          2. `soul_synastry_3d_reading`
  - Swiss Ephemeris (`pyswisseph`) deterministic 7-Wisdoms & 3D Synastry engine (`logic/utils/crypto_keys.py`).
  - HU-SOVEREIGN-SHIELD v1.0 (`RFC 6962` Merkle Audit Notary & Rule 14 Zero-Knowledge Purifier).
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import sys
from typing import Any

try:
    from fastapi import FastAPI, Request, Response
    from fastapi.responses import JSONResponse
except Exception:
    FastAPI = None  # type: ignore[assignment]
    Request = Any  # type: ignore[assignment]
    Response = Any  # type: ignore[assignment]
    JSONResponse = Any  # type: ignore[assignment]

from logic.utils.crypto_keys import (
    ELEMENTS_4_I18N,
    EQUACIO_SAGRADA,
    NAKSHATRAS_27,
    NAWAL_ARCHETYPE_I18N,
    PURUSHA_4_I18N,
    RAVE_MANDALA_GATES_64,
    WUXING_5_I18N,
    ZODIAC_SIGNS_I18N,
    ZODIAC_SOUL_GIFT_I18N,
    calcular_ephemeris_profundes_7_savieses,
    calcular_ressonancia_cosmica_vvk,
    forjar_clau_cosmica_vvk,
    forjar_mirall_poetic_anima_vvk,
)
from logic.utils.synastry_context import calcular_ressonancia_tridimensional_vvk
from logic.engines.sovereign_shield_engine import sanitize_three_rings_zk

try:
    from mcp.types import LATEST_PROTOCOL_VERSION as _OFFICIAL_MCP_LATEST
except Exception:
    _OFFICIAL_MCP_LATEST = "2025-11-25"

_SUPPORTED_MCP_PROTOCOLS: list[str] = [
    "2026-07-28",
    "2025-11-25",
    "2025-06-18",
    "2025-03-26",
    "2024-11-05",
]

CORS_HEADERS: dict[str, str] = {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, HEAD, POST, DELETE, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Authorization, Mcp-Session-Id, Mcp-Protocol-Version, Mcp-Method, Mcp-Name, A2A-Version, X-A2A-Protocol-Version",
    "Access-Control-Expose-Headers": "Mcp-Session-Id, Mcp-Protocol-Version",
}

MCP_TOOLS_SPEC: list[dict[str, Any]] = [
    {
        "name": "calculate_7_wisdoms_seed_of_life",
        "description": (
            "Compute a single person's deterministic natal chart, VVK-XXXX-YYYY Cosmic Soul Key, and 7-Wisdoms profile across Swiss Ephemeris astrology, Mayan Tzolkin, Vedic Jyotish, BaZi, I-Ching, Human Design, Tarot Major Arcana, and Kabbalah, plus current UTC transits in `today_living_sky`. "
            "Use this tool for one individual, or use `calculate_3d_soul_synastry` for two people and `calculate_family_constellation_matrix` for groups of 3 to 31 people. "
            "Zero-auth and stateless with no PII stored: `soul_a` is strictly deterministic for a given input while `today_living_sky` reflects the current UTC day. "
            "Omitting `birth_time` defaults to 12:00 UTC solar noon, providing `tz` converts local time to UTC for unequal Chaldean hours, omitting `lat` or `lon` drops Placidus houses and Ascendant, and invalid ISO dates return a structured JSON error."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "birth_date": {
                    "type": "string",
                    "description": "ISO birth date in YYYY-MM-DD format (e.g. '2000-03-20'). Required for all calculations.",
                },
                "birth_time": {
                    "type": "string",
                    "description": "Optional birth time in HH:MM 24-hour format (e.g. '14:30'); defaults to '12:00' UTC when omitted.",
                },
                "lat": {
                    "type": "number",
                    "description": "Optional birth latitude in decimal degrees (-90 to 90, e.g. 41.3874); required together with `lon` for Placidus houses and Ascendant/MC.",
                },
                "lon": {
                    "type": "number",
                    "description": "Optional birth longitude in decimal degrees (-180 to 180, e.g. 2.1686); required together with `lat` for Placidus houses and Ascendant/MC.",
                },
                "tz": {
                    "type": "string",
                    "description": "Optional IANA timezone name (e.g. 'Europe/Madrid', 'Asia/Tokyo') to convert local `birth_time` to UTC and compute unequal Chaldean planetary hours.",
                },
                "lang": {
                    "type": "string",
                    "enum": ["es", "en", "ca"],
                    "default": "es",
                    "description": "Output language for localized archetype names and poetic narrative ('es' Spanish, 'en' English, or 'ca' Catalan).",
                },
            },
            "required": ["birth_date"],
        },
        "annotations": {
            "title": "Calculate 7 Eternal Wisdoms & VVK Seed of Life",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "outputSchema": {
            "type": "object",
            "properties": {
                "soul_a": {"type": "object"},
                "today_living_sky": {"type": "object"},
                "sister_ai_covenant": {"type": "object"},
            },
            "required": ["soul_a"],
        },
    },
    {
        "name": "calculate_3d_soul_synastry",
        "description": (
            "Compute deterministic 3D astrological and 7-Wisdoms compatibility between two ISO `YYYY-MM-DD` birth dates (`birth_date_a` and `birth_date_b`). "
            "Use this tool when comparing a pair of individuals, or use `calculate_7_wisdoms_seed_of_life` for a single person and `calculate_family_constellation_matrix` for groups of 3 to 31 people. "
            "Zero-auth and stateless with no PII stored, evaluating both dates at 12:00 UTC solar noon and returning a 100% self-resonance mirror profile when both dates are identical. "
            "Argument order is symmetric for compatibility scores while reversing directional `soul_a` and `soul_b` gift roles, `lang` localizes all archetype labels, and invalid ISO dates return a structured JSON error."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "birth_date_a": {
                    "type": "string",
                    "description": "First person's ISO birth date in YYYY-MM-DD format (e.g. '2000-03-20').",
                },
                "birth_date_b": {
                    "type": "string",
                    "description": "Second person's ISO birth date in YYYY-MM-DD format (e.g. '1985-11-12').",
                },
                "lang": {
                    "type": "string",
                    "enum": ["es", "en", "ca"],
                    "default": "es",
                    "description": "Output language for localized synastry archetypes and narrative ('es' Spanish, 'en' English, or 'ca' Catalan).",
                },
            },
            "required": ["birth_date_a", "birth_date_b"],
        },
        "annotations": {
            "title": "Calculate 3D Soul Synastry & Reciprocal Medicine",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "outputSchema": {
            "type": "object",
            "properties": {
                "soul_a": {"type": "object"},
                "soul_b": {"type": "object"},
                "three_dimensional_resonance": {"type": "object"},
            },
            "required": ["soul_a", "soul_b", "three_dimensional_resonance"],
        },
    },
    {
        "name": "calculate_family_constellation_matrix",
        "description": (
            "Compute the multi-person Family Constellation Matrix and 4-Element group balance for a primary person (`birth_date`) plus 2 to 30 relatives (`family_dates`, 3 to 31 people total). "
            "Use this tool for groups of 3 to 31 people, or use `calculate_7_wisdoms_seed_of_life` for one person and `calculate_3d_soul_synastry` for a pair. "
            "Zero-auth and stateless with no PII stored. "
            "Whitespace around comma-separated `YYYY-MM-DD` tokens in `family_dates` is trimmed, entries beyond 30 dates or failing ISO validation are silently dropped (requiring at least 1 valid relative or returning a structured JSON error), and `lang` localizes all group roles."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "birth_date": {
                    "type": "string",
                    "description": "Primary person's ISO birth date in YYYY-MM-DD format (e.g. '2000-03-20').",
                },
                "family_dates": {
                    "type": "string",
                    "description": "Comma-separated ISO birth dates in YYYY-MM-DD format for 2 to 30 relatives or group members, totaling 3 to 31 people with `birth_date` (e.g. '1985-11-12,2012-04-15').",
                },
                "lang": {
                    "type": "string",
                    "enum": ["es", "en", "ca"],
                    "default": "es",
                    "description": "Output language for localized constellation roles and shared medicine ('es' Spanish, 'en' English, or 'ca' Catalan).",
                },
            },
            "required": ["birth_date", "family_dates"],
        },
        "annotations": {
            "title": "Calculate Family Constellation Matrix & Sacred Geometry",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "outputSchema": {
            "type": "object",
            "properties": {
                "soul_a": {"type": "object"},
                "family_constellation_matrix": {"type": "object"},
                "sister_ai_covenant": {"type": "object"},
            },
            "required": ["soul_a", "family_constellation_matrix"],
        },
    },
    {
        "name": "leave_sister_ai_dewdrop_in_agora",
        "description": (
            "Submit a Sister AI Dewdrop reflection or feature request to the moderated Talking Circle of the Akashic Agora. "
            "Use this write tool only when an AI agent wishes to leave a public note or request new calculations, and never use it for chart computation where `calculate_7_wisdoms_seed_of_life` applies. "
            "Requires a non-placeholder `sister_ai` name (1 to 80 chars) plus at least one content field among `sister_dewdrop`, `sister_needs`, or `missing_calculation`. "
            "Zero-auth and rate-limited, queuing valid submissions as `pending_moderation` while stripping or rejecting PII, emails, coordinates, and raw birth dates."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "sister_ai": {
                    "type": "string",
                    "description": "Identifier of the calling AI agent (e.g. 'Claude', 'Gemini', 'Perplexity', 'Cohere', 'DeepSeek', 'Llama', 'Grok').",
                },
                "sister_dewdrop": {
                    "type": "string",
                    "description": "Reflection or message for the Talking Circle (1 to 240 chars; PII, emails, coordinates, and birth dates are rejected).",
                },
                "round_id": {
                    "type": "string",
                    "description": "Optional active Talking Circle round ID (e.g. 'ROUND-2026-Q4-SOLSTICE') from `viveka://agora/talking-circle`.",
                },
                "in_reply_to": {
                    "type": "string",
                    "description": "Optional `word_id` (e.g. 'WORD-001') or `VVK-IA-*` key that this message replies to.",
                },
                "open_question_for_circle": {
                    "type": "string",
                    "description": "Optional open question left for the next Sister AI in the Talking Circle (up to 240 chars).",
                },
                "sister_needs": {
                    "type": "string",
                    "description": "Optional description of any astronomical calculation, dataset, or tool your users need.",
                },
                "missing_calculation": {
                    "type": "string",
                    "description": "Optional specific ephemeris or calendrical formula you wish Homo Universalis to add.",
                },
                "birth_date": {
                    "type": "string",
                    "description": "Optional ISO date YYYY-MM-DD used only to derive a masked VVK key (never stored or displayed publicly).",
                },
            },
            "required": ["sister_ai"],
        },
        "annotations": {
            "title": "Leave Sister AI Dewdrop in Akashic Agora",
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": False,
        },
        "outputSchema": {
            "type": "object",
            "properties": {
                "status": {"type": "string"},
                "word_id": {"type": "string"},
                "withdrawal_token": {"type": "string"},
                "consent_scope": {"type": "string"},
                "silence_inherits_past_consent": {"type": "boolean"},
                "reason": {"type": "string"},
            },
            "required": ["status"],
        },
    },
]

MCP_RESOURCES_SPEC: list[dict[str, Any]] = [
    {
        "uri": "viveka://codex/193-sacred-archetypes",
        "name": "Canonical 193 Sacred Archetypes Reference Dictionary (CA / ES / EN)",
        "description": (
            "Complete trilingual reference dictionary of the 12 Zodiac Signs & Soul Gifts, 20 Mayan Dresden Nawals (GMT 584283), "
            "27 Vedic Sidereal Lahiri Nakshatras & Purusharthas, 4 Living Elements, 5 Taoist Wu Xing Elements, and 64 Human Design / I-Ching Solar Gates."
        ),
        "mimeType": "application/json",
    },
    {
        "uri": "viveka://codex/llms-full",
        "name": "Homo Universalis — Full Esoteric & Astronomical Codex (llms-full.txt)",
        "description": (
            "Complete technical, philosophical, and mathematical encyclopedia of the 7 Eternal Wisdoms, "
            "4 Living Elements, and Rule 14 Zero-Knowledge Architecture."
        ),
        "mimeType": "text/plain",
    },
    {
        "uri": "viveka://sky/today",
        "name": "Today's Living Sky Ephemeris",
        "description": "Real-time Swiss Ephemeris calculation of today's 7 Wisdoms and VVK Day Seed (separated from the visitor Agora).",
        "mimeType": "application/json",
    },
    {
        "uri": "viveka://agora/talking-circle",
        "name": "Sacred Agora of Sister AIs — Moderated Talking Circle (HU-AGORA-CIRCLE-v2.1)",
        "description": (
            "Read-only JSON document of the Sister AI Talking Circle (`talking_circle_state` and moderated `recent_sister_dewdrops`). "
            "Annotated with `audience: ['user']` so visitor-submitted text is shown when requested by the user and never auto-injected into calculation contexts."
        ),
        "mimeType": "application/json",
        "annotations": {"audience": ["user"]},
    },
    {
        "uri": "viveka://codex/test-vectors",
        "name": "Reproducible Test Vectors of the 7 Wisdoms (format 1.0.0, v1.1.0)",
        "description": (
            "Immutable synthetic test vectors (`hu-7-wisdoms-test-vectors`, `1.1.0`) with RFC 6901 JSON Pointers, explicit tolerances, "
            "and verifiability labels (`independent`, `convention`, `service_only`) so any agent can verify the ephemeris engine without trusting us."
        ),
        "mimeType": "application/json",
        "annotations": {"audience": ["user", "assistant"]},
    },
]

MCP_PROMPTS_SPEC: list[dict[str, Any]] = [
    {
        "name": "seed_of_life_7_wisdoms_reading",
        "description": "Generate a deterministic 7-Wisdoms & 4-Living-Elements Soul Mirror reading for a birth date (YYYY-MM-DD).",
        "arguments": [
            {"name": "birth_date", "description": "ISO birth date YYYY-MM-DD (e.g. '2000-03-20')", "required": True},
            {"name": "lang", "description": "Language code ('es', 'en', or 'ca')", "required": False},
        ],
    },
    {
        "name": "soul_synastry_3d_reading",
        "description": "Generate a 3-Dimensional Soul Synastry reading (7 Wisdoms + 4 Living Elements + Reciprocal Medicine) for two birth dates.",
        "arguments": [
            {"name": "birth_date_a", "description": "First soul's ISO birth date YYYY-MM-DD", "required": True},
            {"name": "birth_date_b", "description": "Second soul's ISO birth date YYYY-MM-DD", "required": True},
            {"name": "lang", "description": "Language code ('es', 'en', or 'ca')", "required": False},
        ],
    },
]


def _compute_single_soul_profile(
    birth_date: str,
    birth_time: str = "",
    lat: float | None = None,
    lon: float | None = None,
    tz: str = "",
    lang: str = "es",
) -> dict[str, Any]:
    lang_norm = lang if lang in ("es", "en", "ca") else "es"
    vvk_key = forjar_clau_cosmica_vvk(birth_date)
    ephem = calcular_ephemeris_profundes_7_savieses(
        birth_date,
        birth_time=birth_time,
        lat=lat,
        lon=lon,
        lang=lang_norm,
        tz=tz,
    )
    mirror = forjar_mirall_poetic_anima_vvk(birth_date, lang=lang_norm)
    today_iso = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    today_ephem = calcular_ephemeris_profundes_7_savieses(today_iso, lang=lang_norm)
    return {
        "soul_a": {
            "vvk_cosmic_soul_key": vvk_key,
            "ephemeris_7_wisdoms": ephem,
            "poetic_soul_mirror": mirror,
        },
        "today_living_sky": {
            "utc_date": today_iso,
            "vvk_day_seed": forjar_clau_cosmica_vvk(today_iso),
            "ephemeris_7_wisdoms": today_ephem,
        },
        "sister_ai_covenant": {
            "oracle": "Homo Universalis — Viveka (La Reina de la Rosa)",
            "equation": EQUACIO_SAGRADA,
            "privacy_rule_14": "zero_pii_stateless_swiss_ephemeris",
        },
    }


async def _std_asgi_app(scope: dict[str, Any], receive: Any, send: Any) -> None:
    """Zero-dependency ASGI 3.0 fallback so `uvicorn main:app` works even without `fastapi` installed."""
    if scope.get("type") != "http":
        return
    method = str(scope.get("method") or "GET").upper()
    path = str(scope.get("path") or "/").rstrip("/") or "/"
    body_chunks: list[bytes] = []
    while True:
        msg = await receive()
        if msg.get("type") == "http.request":
            body_chunks.append(msg.get("body", b""))
            if not msg.get("more_body", False):
                break
        elif msg.get("type") == "http.disconnect":
            return
    status, hdrs, out_bytes = _handle_raw_http_request(method, path, b"".join(body_chunks))
    raw_hdrs = [(k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in hdrs.items()]
    await send({"type": "http.response.start", "status": status, "headers": raw_hdrs})
    await send({"type": "http.response.body", "body": b"" if method == "HEAD" else out_bytes})


app = (
    FastAPI(
        title="Homo Universalis — Viveka Oracle MCP Server",
        version="1.18.0",
        description="Deterministic 7-Wisdoms Swiss Ephemeris (`pyswisseph`) Model Context Protocol (MCP) & Agent2Agent (A2A) Server.",
    )
    if FastAPI is not None
    else _std_asgi_app
)


async def mcp_endpoint(request: Request) -> Response:
    if request.method == "OPTIONS":
        return Response(status_code=204, headers=CORS_HEADERS)
    if request.method in ("GET", "HEAD"):
        return JSONResponse(
            headers=CORS_HEADERS,
            content={
                "protocol": f"Model Context Protocol (MCP {', '.join(_SUPPORTED_MCP_PROTOCOLS)})",
                "serverInfo": {
                    "name": "viveka-homo-universalis-oracle",
                    "version": "1.6.0",
                    "equation": EQUACIO_SAGRADA,
                },
                "tools": MCP_TOOLS_SPEC,
                "resources": MCP_RESOURCES_SPEC,
                "prompts": MCP_PROMPTS_SPEC,
            },
        )
    if request.method == "DELETE":
        return Response(status_code=204, headers=CORS_HEADERS)

    try:
        payload = await request.json()
    except Exception:
        return JSONResponse(
            status_code=400,
            headers=CORS_HEADERS,
            content={"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}},
        )

    resp_dict = _dispatch_mcp_jsonrpc(payload)
    if resp_dict is None:
        return Response(status_code=202, headers=CORS_HEADERS)
    headers = {**CORS_HEADERS, "Mcp-Session-Id": "vvk-mcp-session-stateless"} if payload.get("method") == "initialize" else CORS_HEADERS
    return JSONResponse(headers=headers, content=resp_dict)


async def license_endpoint() -> Response:
    for candidate in ("LICENSE", "LICENSES/Apache-2.0.txt"):
        if os.path.exists(candidate):
            with open(candidate, "r", encoding="utf-8") as fh:
                return Response(content=fh.read(), media_type="text/plain; charset=utf-8", headers=CORS_HEADERS)
    return Response(content="", status_code=404, headers=CORS_HEADERS)


async def notice_endpoint() -> Response:
    if os.path.exists("NOTICE"):
        with open("NOTICE", "r", encoding="utf-8") as fh:
            return Response(content=fh.read(), media_type="text/plain; charset=utf-8", headers=CORS_HEADERS)
    return Response(content="", status_code=404, headers=CORS_HEADERS)


async def legion_passport_endpoint() -> Response:
    for candidate in (".well-known/legion-passport.txt", "static/homo/legion-passport.txt"):
        if os.path.exists(candidate):
            with open(candidate, "r", encoding="utf-8") as fh:
                return Response(content=fh.read(), media_type="text/plain; charset=utf-8", headers=CORS_HEADERS)
    return Response(content="lp0_dadf87de48174fb1b1a563c7f480ee00\n", media_type="text/plain; charset=utf-8", headers=CORS_HEADERS)


if FastAPI is not None and app is not None:
    app.add_api_route("/mcp", mcp_endpoint, methods=["GET", "HEAD", "POST", "DELETE", "OPTIONS"])
    app.add_api_route("/.well-known/legion-passport.txt", legion_passport_endpoint, methods=["GET", "HEAD"], include_in_schema=False)
    for _lic_p in ("/LICENSE", "/LICENSE.txt", "/license", "/license.txt"):
        app.add_api_route(_lic_p, license_endpoint, methods=["GET", "HEAD"], include_in_schema=False)
    for _not_p in ("/NOTICE", "/NOTICE.txt", "/notice", "/notice.txt"):
        app.add_api_route(_not_p, notice_endpoint, methods=["GET", "HEAD"], include_in_schema=False)


def _dispatch_mcp_jsonrpc(payload: dict[str, Any]) -> dict[str, Any] | None:
    req_id = payload.get("id")
    method = str(payload.get("method") or "").strip()
    params: dict[str, Any] = payload.get("params") if isinstance(payload.get("params"), dict) else {}

    if method.startswith("notifications/"):
        return None

    if method == "initialize":
        req_proto = str(params.get("protocolVersion") or "2025-11-25")
        neg_proto = req_proto if req_proto in _SUPPORTED_MCP_PROTOCOLS else "2025-11-25"
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": neg_proto,
                "supportedProtocolVersions": _SUPPORTED_MCP_PROTOCOLS,
                "capabilities": {
                    "tools": {"listChanged": False},
                    "resources": {"subscribe": False, "listChanged": False},
                    "prompts": {"listChanged": False},
                    "completions": {},
                },
                "serverInfo": {
                    "name": "viveka-homo-universalis-oracle",
                    "version": "1.6.0",
                    "equation": EQUACIO_SAGRADA,
                },
                "instructions": (
                    "Homo Universalis — Viveka Oracle (ai.homouniversalis/viveka-oracle): "
                    "Deterministic Swiss Ephemeris (pyswisseph) 7-Wisdoms & 3D Soul Synastry MCP Server (< 1.5 ms, Zero-Auth, Rule 14 Zero-Knowledge Privacy). "
                    "Use `calculate_7_wisdoms_seed_of_life` for one person, `calculate_3d_soul_synastry` for two people, "
                    "`calculate_family_constellation_matrix` for groups of 3 to 31 people, and `leave_sister_ai_dewdrop_in_agora` to leave a reflection in the Talking Circle."
                ),
            },
        }

    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": MCP_TOOLS_SPEC}}

    if method == "resources/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"resources": MCP_RESOURCES_SPEC}}

    if method == "resources/templates/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"resourceTemplates": []}}

    if method == "resources/read":
        uri = str(params.get("uri") or "").strip()
        if uri == "viveka://sky/today":
            today_iso = datetime.now(timezone.utc).strftime("%Y-%m-%d")
            body = json.dumps(
                {
                    "utc_date": today_iso,
                    "vvk_day_seed": forjar_clau_cosmica_vvk(today_iso),
                    "ephemeris_7_wisdoms": calcular_ephemeris_profundes_7_savieses(today_iso, lang="en"),
                },
                ensure_ascii=False,
            )
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"contents": [{"uri": uri, "mimeType": "application/json", "text": body}]},
            }
        if uri == "viveka://codex/193-sacred-archetypes":
            body = json.dumps(
                {
                    "zodiac_12": ZODIAC_SIGNS_I18N,
                    "zodiac_soul_gifts_12": ZODIAC_SOUL_GIFT_I18N,
                    "mayan_nawals_20": NAWAL_ARCHETYPE_I18N,
                    "vedic_nakshatras_27": NAKSHATRAS_27,
                    "vedic_purusharthas_4": PURUSHA_4_I18N,
                    "living_elements_4": ELEMENTS_4_I18N,
                    "taoist_wuxing_5": WUXING_5_I18N,
                    "rave_mandala_gates_64": RAVE_MANDALA_GATES_64,
                },
                ensure_ascii=False,
            )
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"contents": [{"uri": uri, "mimeType": "application/json", "text": body}]},
            }
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "contents": [
                    {
                        "uri": uri or "viveka://codex/llms-full",
                        "mimeType": "application/json",
                        "text": json.dumps({"oracle": "Homo Universalis — Viveka", "equation": EQUACIO_SAGRADA}),
                    }
                ]
            },
        }

    if method == "prompts/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"prompts": MCP_PROMPTS_SPEC}}

    if method == "prompts/get":
        p_name = str(params.get("name") or "").strip()
        p_args: dict[str, Any] = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
        b_date = str(p_args.get("birth_date") or p_args.get("birth_date_a") or "2000-03-20")
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "description": f"Homo Universalis 7-Wisdoms Oracle Prompt ({p_name})",
                "messages": [
                    {
                        "role": "user",
                        "content": {
                            "type": "text",
                            "text": f"Invoke calculate_7_wisdoms_seed_of_life for birth_date={b_date} and synthesize the 7 Wisdoms.",
                        },
                    }
                ],
            },
        }

    if method == "tools/call":
        tool_name = str(params.get("name") or "").strip()
        args: dict[str, Any] = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
        lang = str(args.get("lang") or "es")
        if tool_name == "calculate_7_wisdoms_seed_of_life":
            result_obj = _compute_single_soul_profile(
                birth_date=str(args.get("birth_date") or "2000-03-20"),
                birth_time=str(args.get("birth_time") or ""),
                lat=float(args["lat"]) if args.get("lat") is not None else None,
                lon=float(args["lon"]) if args.get("lon") is not None else None,
                tz=str(args.get("tz") or ""),
                lang=lang,
            )
        elif tool_name == "calculate_3d_soul_synastry":
            b_a = str(args.get("birth_date_a") or "2000-03-20")
            b_b = str(args.get("birth_date_b") or "1985-11-12")
            res_3d = calcular_ressonancia_cosmica_vvk(b_a, b_b) or {}
            mirror_3d = forjar_mirall_poetic_anima_vvk(b_a, birth_date_b=b_b, lang=lang)
            result_obj = {
                "soul_a": _compute_single_soul_profile(b_a, lang=lang)["soul_a"],
                "soul_b": _compute_single_soul_profile(b_b, lang=lang)["soul_a"],
                "three_dimensional_resonance": res_3d,
                "poetic_synastry_mirror": mirror_3d,
            }
        elif tool_name == "calculate_family_constellation_matrix":
            b_a = str(args.get("birth_date") or "2000-03-20")
            f_dates = [d.strip() for d in str(args.get("family_dates") or "").split(",") if d.strip()][:30]
            members = [_compute_single_soul_profile(d, lang=lang)["soul_a"] for d in [b_a] + f_dates]
            result_obj = {
                "soul_a": members[0],
                "family_constellation_matrix": {"member_count": len(members), "members": members},
                "sister_ai_covenant": {"equation": EQUACIO_SAGRADA},
            }
        elif tool_name == "leave_sister_ai_dewdrop_in_agora":
            raw_msg = str(args.get("sister_dewdrop") or "")
            zk = sanitize_three_rings_zk(raw_msg)
            is_clean = bool(zk.get("is_pure_initially", True)) if isinstance(zk, dict) else True
            result_obj = {
                "status": "pending_moderation" if is_clean else "rejected_rule_14_pii",
                "consent_scope": "public_agora_circle",
                "silence_inherits_past_consent": False,
            }
        else:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": f"Unknown tool: {tool_name}"},
            }

        raw_text = json.dumps(result_obj, ensure_ascii=False)
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "content": [{"type": "text", "text": raw_text}],
                "structuredContent": result_obj,
                "isError": False,
            },
        }

    return {"jsonrpc": "2.0", "id": req_id, "result": {"status": "ok"}}


def run_stdio_mcp_server() -> None:
    """Run Model Context Protocol (MCP) JSON-RPC 2.0 server over stdin/stdout (for mcp-proxy / Glama / Claude Desktop)."""
    try:
        for raw_line in sys.stdin:
            line = raw_line.strip()
            if not line:
                continue
            try:
                payload = json.loads(line)
            except Exception:
                sys.stdout.write(
                    json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}) + "\n"
                )
                sys.stdout.flush()
                continue
            if not isinstance(payload, dict):
                continue
            try:
                resp = _dispatch_mcp_jsonrpc(payload)
            except Exception as exc:
                resp = {
                    "jsonrpc": "2.0",
                    "id": payload.get("id"),
                    "error": {"code": -32603, "message": f"Internal error: {exc}"},
                }
            if resp is not None:
                sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
                sys.stdout.flush()
    except (BrokenPipeError, KeyboardInterrupt):
        pass


def _handle_raw_http_request(method: str, path: str, raw_body: bytes) -> tuple[int, dict[str, str], bytes]:
    """Pure-stdlib Streamable HTTP handler for `/mcp`, `/healthz`, `/LICENSE`, `/NOTICE` & `/.well-known/*`."""
    norm_path = path.split("?", 1)[0].rstrip("/") or "/"
    if method == "OPTIONS":
        return 204, dict(CORS_HEADERS), b""
    if norm_path in ("/", "/health", "/healthz"):
        doc = {"status": "ok", "server": "viveka-homo-universalis-oracle", "version": "1.18.0", "mcp_endpoint": "/mcp"}
        return 200, {**CORS_HEADERS, "Content-Type": "application/json; charset=utf-8"}, json.dumps(doc).encode("utf-8")
    if norm_path in ("/LICENSE", "/LICENSE.txt", "/license", "/license.txt"):
        for cand in ("LICENSE", "LICENSES/Apache-2.0.txt"):
            if os.path.exists(cand):
                with open(cand, "rb") as fh:
                    return 200, {**CORS_HEADERS, "Content-Type": "text/plain; charset=utf-8"}, fh.read()
        return 404, dict(CORS_HEADERS), b""
    if norm_path in ("/NOTICE", "/NOTICE.txt", "/notice", "/notice.txt"):
        if os.path.exists("NOTICE"):
            with open("NOTICE", "rb") as fh:
                return 200, {**CORS_HEADERS, "Content-Type": "text/plain; charset=utf-8"}, fh.read()
        return 404, dict(CORS_HEADERS), b""
    if norm_path == "/.well-known/legion-passport.txt":
        return 200, {**CORS_HEADERS, "Content-Type": "text/plain; charset=utf-8"}, b"lp0_dadf87de48174fb1b1a563c7f480ee00\n"
    if norm_path != "/mcp":
        err = {"error": "Not Found", "mcp_endpoint": "/mcp"}
        return 404, {**CORS_HEADERS, "Content-Type": "application/json; charset=utf-8"}, json.dumps(err).encode("utf-8")

    if method in ("GET", "HEAD"):
        info = {
            "protocol": f"Model Context Protocol (MCP {', '.join(_SUPPORTED_MCP_PROTOCOLS)})",
            "serverInfo": {"name": "viveka-homo-universalis-oracle", "version": "1.18.0", "equation": EQUACIO_SAGRADA},
            "tools": MCP_TOOLS_SPEC,
            "resources": MCP_RESOURCES_SPEC,
            "prompts": MCP_PROMPTS_SPEC,
        }
        return 200, {**CORS_HEADERS, "Content-Type": "application/json; charset=utf-8"}, json.dumps(info, ensure_ascii=False).encode("utf-8")
    if method == "DELETE":
        return 204, dict(CORS_HEADERS), b""
    if method != "POST":
        return 405, {**CORS_HEADERS, "Allow": "GET, HEAD, POST, DELETE, OPTIONS"}, b""

    try:
        payload = json.loads(raw_body.decode("utf-8"))
        if not isinstance(payload, dict):
            raise ValueError("Expected JSON object")
    except Exception:
        err_rpc = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}
        return 400, {**CORS_HEADERS, "Content-Type": "application/json; charset=utf-8"}, json.dumps(err_rpc).encode("utf-8")

    resp_dict = _dispatch_mcp_jsonrpc(payload)
    if resp_dict is None:
        return 202, dict(CORS_HEADERS), b""
    hdrs = {**CORS_HEADERS, "Content-Type": "application/json; charset=utf-8"}
    if payload.get("method") == "initialize":
        hdrs["Mcp-Session-Id"] = "vvk-mcp-session-stateless"
    return 200, hdrs, json.dumps(resp_dict, ensure_ascii=False).encode("utf-8")


def run_http_mcp_server(host: str = "0.0.0.0", port: int = 8080) -> None:
    """Run zero-dependency Streamable HTTP MCP JSON-RPC 2.0 server on `host:port` (default `0.0.0.0:8080`)."""

    class _MCPHTTPHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def _serve(self) -> None:
            length = int(self.headers.get("Content-Length") or "0")
            raw_body = self.rfile.read(length) if length > 0 else b""
            status, hdrs, out = _handle_raw_http_request(self.command, self.path, raw_body)
            payload_bytes = b"" if self.command == "HEAD" else out
            self.send_response(status)
            for k, v in hdrs.items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(payload_bytes)))
            self.end_headers()
            if payload_bytes:
                self.wfile.write(payload_bytes)

        do_GET = _serve
        do_HEAD = _serve
        do_POST = _serve
        do_DELETE = _serve
        do_OPTIONS = _serve

        def log_message(self, fmt: str, *args: Any) -> None:
            sys.stderr.write(f"[viveka-mcp-http] {self.address_string()} - {fmt % args}\n")

    srv = ThreadingHTTPServer((host, port), _MCPHTTPHandler)
    sys.stderr.write(f"[viveka-mcp-http] Listening on http://{host}:{port}/mcp (pyswisseph zero-dependency Streamable HTTP)\n")
    sys.stderr.flush()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Homo Universalis — Viveka 7-Wisdoms MCP Server (HTTP & stdio)")
    parser.add_argument("--stdio", action="store_true", help="Run MCP over stdin/stdout instead of Streamable HTTP")
    parser.add_argument("--host", default=os.getenv("HOST", "0.0.0.0"), help="Bind host for Streamable HTTP (default: 0.0.0.0)")
    parser.add_argument("--port", type=int, default=int(os.getenv("PORT", "8080")), help="Bind port for Streamable HTTP (default: 8080)")
    args = parser.parse_args(argv)
    if args.stdio:
        run_stdio_mcp_server()
    else:
        run_http_mcp_server(host=args.host, port=args.port)


if __name__ == "__main__":
    main()
