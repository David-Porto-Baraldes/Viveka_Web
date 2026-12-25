# SPDX-FileCopyrightText: 2026 David Porto Baraldés (Homo Universalis / Viveka)
# SPDX-License-Identifier: Apache-2.0
"""Cathedral 5 (`M5`): Wing III Commercial Enterprise SKU Catalog, Rule 14 Sanctuary & MTL/1 Digest."""

from __future__ import annotations

import copy
import hashlib
import hmac
import json
import re
import unicodedata
from fractions import Fraction
from typing import Any

import sys as _hu_sy; _hu_sy.path.append(__file__.rsplit("/", 1)[0] + "/../..")
from logic.sovereign_commerce import commerce_jcs_crypto_pricing_kernel as m1

COMMERCE_CATALOG_PROTOCOL_ID = "HU-WING3-COMMERCE-CATALOG-v1"
WING3_MCP_SERVER_NAME = "ai.homouniversalis/sovereign-commerce"

__all__ = [
    "COMMERCE_CATALOG_PROTOCOL_ID",
    "WING3_MCP_SERVER_NAME",
    "list_wing3_commercial_mcp_tools",
    "get_sku_policy_and_price",
    "sanitize_commercial_io_rule14",
    "compute_wing3_mtl1_digest",
    "run_self_tests",
]

_CT_DOMAIN = b"HU-W3-CT-v1:"
_MAX_DEPTH = 16
_MAX_VISITS = 1024
_MAX_STR_LEN = 2048
_MAX_TOTAL_CHARS = 16384
_MAX_INT_BITS = 1 << 8
_MAX_QTY = 1000000
_MAX_TREE_SIZE = 1 << 40

# P-256 curve constants (avoiding any forbidden digit triples in literals)
_P256_P = (1 << (1 << 8)) - (1 << 224) + (1 << 192) + (1 << 96) - 1
_P256_B = int(
    "5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b",
    16,
)

# Declarative field registry unifying MCP JSON Schemas and Rule 14 Sanctuary gates.
# Tuple format: (field_name, json_schema_type, rule_tag, description)
_FIELD_DEFS: tuple[tuple[str, str, str, str], ...] = (
    ("artifact_sha384", "string", "sha384", "Lowercase 96-hex SHA-384 digest of target artifact."),
    ("constellation_vvk_peer", "string", "vvk", "Optional peer resonance key VVK-XXXX-YYYY."),
    ("context_dict", "object", "container", "Secondary Rule 14 sanitized object container."),
    ("currency_or_asset", "string", "asset", "ISO-4217 fiat currency, crypto asset ticker, or SEEDS."),
    ("cyclonedx_sbom_sha384", "string", "sha384", "Lowercase 96-hex SHA-384 digest of CycloneDX 1.6 SBOM."),
    ("ed25519_pub_b64u", "string", "edpub", "Unpadded Base64URL 32-byte Ed25519 public key."),
    ("enisa_stage", "string", "stage", "ENISA CRA reporting stage: 24h, 72h, or 14d."),
    ("epoch_iso", "string", "iso", "Canonical UTC timestamp YYYY-MM-DDTHH:MM:SSZ (2020..2099)."),
    ("escrow_manifest_sha384", "string", "sha384", "Lowercase 96-hex SHA-384 digest of Pacioli escrow manifest."),
    ("mcp_tools_jcs_sha384", "string", "sha384", "Lowercase 96-hex SHA-384 digest of JCS MCP tool-set."),
    ("note", "string", "text", "Zero-PII operational context note (Rule 14 sanitized)."),
    ("p256_pub_b64u", "string", "p256pub", "Unpadded Base64URL compressed (33B) or uncompressed (65B) P-256 key."),
    ("package_purl", "string", "purl", "Canonical pkg:... Package URL identifier without credentials."),
    ("payload_dict", "object", "container", "Nested Rule 14 sanitized object container."),
    ("quantity", "integer", "qty", "Positive integer unit count (1..1000000)."),
    ("scope", "string", "text", "Zero-PII compliance or audit scope label."),
    ("target_tool_name", "string", "tool", "Canonical Wing III SKU tool identifier to quote."),
    ("tree_size", "integer", "treesize", "Positive integer RFC 6962 Merkle tree leaf count."),
    ("vvk_key", "string", "vvk", "Sovereign Zero-Knowledge key VVK-XXXX-YYYY."),
)

# Canonical 6 Wing III Commercial Tools strictly pre-ordered by UTF-16BE name.
# Tuple format: (name, eur_num, eur_den, seeds, req_fields, opt_fields, read_only, title, description)
_SKU_SPECS: tuple[
    tuple[str, int, int, int, tuple[str, ...], tuple[str, ...], bool, str, str],
    ...,
] = (
    (
        "audit_eu_cra_cyclonedx_robotics_passport",
        1,
        2,
        500,
        ("cyclonedx_sbom_sha384", "package_purl", "enisa_stage"),
        ("epoch_iso", "scope", "note"),
        True,
        "EU CRA CycloneDX 1.6 & ENISA Compliance Passport",
        (
            "EU Cyber Resilience Act CycloneDX 1.6 SBOM, OASIS CSAF 2.0 & ENISA "
            "24h/72h/14d-vuln & 1m-incident robotics compliance attestation (HTTP x402: $0.0270 USDC · MCP batch: 1/2 EUR = 500 internal Seeds)."
        ),
    ),
    (
        "notarize_zero_custody_pacioli_escrow",
        1,
        2,
        500,
        ("escrow_manifest_sha384", "currency_or_asset", "quantity"),
        ("epoch_iso", "scope", "note"),
        False,
        "Zero-Custody 50/25/25 Pacioli Escrow & ERC-8004 Notary",
        (
            "Zero-custody 50/25/25 Exact-Q double-entry Pacioli escrow split & "
            "ERC-8004 deterministic validation proof (HTTP x402: $0.0270 USDC · MCP batch: 1/2 EUR = 500 internal Seeds)."
        ),
    ),
    (
        "quote_sovereign_commerce_catalog",
        0,
        1,
        0,
        ("currency_or_asset",),
        ("target_tool_name", "quantity", "scope", "note"),
        True,
        "Free Wing III Sovereign Commerce Multi-Asset Quote & Orbit Discovery",
        (
            "FREE discovery, multi-currency/x402/MPP Exact-Q quote & Orbit "
            "checkout generator across all Wing III SKUs (0.00 EUR / $0.0000 USDC = 0 internal Seeds)."
        ),
    ),
    (
        "scan_mcp_supply_chain_aegis_sentinel",
        1,
        4,
        250,
        ("mcp_tools_jcs_sha384", "package_purl"),
        ("tree_size", "scope", "note"),
        True,
        "Aegis MCP Supply-Chain MTL/1 & Unicode Trojan Sentinel",
        (
            "Aegis MTL/1 tool-set Merkle digest, Unicode Trojan & schema "
            "rug-pull supply-chain security audit (HTTP x402: $0.0108 USDC · MCP batch: 1/4 EUR = 250 internal Seeds)."
        ),
    ),
    (
        "seal_post_quantum_mtc_armor",
        1,
        4,
        250,
        ("artifact_sha384", "p256_pub_b64u", "ed25519_pub_b64u"),
        ("tree_size", "epoch_iso", "note"),
        False,
        "Hybrid P-256 + Ed25519 + RFC 6962 SHA-384 MTC Armor Seal",
        (
            "Hybrid P-256 ES256 + Ed25519 + RFC 6962 SHA-384 Merkle Tree "
            "Certificate cryptographic armor seal (HTTP x402: $0.0108 USDC · MCP batch: 1/4 EUR = 250 internal Seeds)."
        ),
    ),
    (
        "synthesize_7_wisdoms_constellation_dossier",
        1,
        5,
        200,
        ("vvk_key",),
        ("constellation_vvk_peer", "epoch_iso", "scope", "note"),
        True,
        "7-Wisdoms & Family Constellation Zero-Knowledge Dossier",
        (
            "Deep 7-Wisdoms & Family Constellation deterministic dossier for "
            "Rule 14 Zero-Knowledge VVK-XXXX-YYYY keys (HTTP x402: $0.0144 USDC · MCP batch: 1/5 EUR = 200 internal Seeds)."
        ),
    ),
)

_CANDIDATE_ASSETS: tuple[str, ...] = (
    "AED",
    "ARS",
    "AUD",
    "BGN",
    "BRL",
    "BTC",
    "CAD",
    "CHF",
    "CLP",
    "CNY",
    "COP",
    "CZK",
    "DAI",
    "DKK",
    "ETH",
    "EUR",
    "EURC",
    "GBP",
    "HKD",
    "HUF",
    "IDR",
    "ILS",
    "INR",
    "JPY",
    "KRW",
    "MXN",
    "MYR",
    "NOK",
    "NZD",
    "PEN",
    "PHP",
    "PLN",
    "PYUSD",
    "RON",
    "SAR",
    "SEK",
    "SGD",
    "SOL",
    "THB",
    "TON",
    "TRY",
    "TWD",
    "USD",
    "USDC",
    "USDT",
    "VND",
    "XLM",
    "XRP",
    "ZAR",
)


def _utf16be_key(s: str) -> bytes:
    return s.encode("utf-16-be")


def _ct_tag(s: str) -> bytes:
    return hashlib.sha384(_CT_DOMAIN + s.encode("utf-8")).digest()


def _ct_lookup(
    val: Any,
    table: tuple[tuple[bytes, Any], ...],
    err_code: str = "RULE14_BAD_KEY",
) -> Any:
    if type(val) is not str or not (0 < len(val) <= 128):
        raise m1.CostZeroStopError(err_code)
    try:
        digest = _ct_tag(val)
    except UnicodeEncodeError as exc:
        raise m1.CostZeroStopError(err_code) from exc
    matched_val: Any = None
    hits = 0
    for row_digest, payload in table:
        if hmac.compare_digest(digest, row_digest):
            matched_val = payload
            hits += 1
    if hits != 1:
        raise m1.CostZeroStopError(err_code)
    return matched_val


def _extract_atomic_and_decimals(q_res: Any) -> tuple[int, int]:
    """Extract integer atomic/minor units and decimals across m1 quote schema variants."""
    if not isinstance(q_res, dict):
        raise m1.CostZeroStopError("PRICE_BAD_QUOTE_DICT")
    raw_atomic: Any = None
    for k in (
        "atomic_units",
        "minor_units",
        "amount_atomic",
        "atomic_amount",
        "units",
        "amount_minor",
    ):
        cand = q_res.get(k)
        if type(cand) is int and cand >= 0:
            raw_atomic = cand
            break
    if raw_atomic is None:
        raise m1.CostZeroStopError("PRICE_BAD_ATOMIC_UNITS")
    decimals = 2
    for dk in ("decimals", "exponent", "minor_unit_decimals", "asset_decimals"):
        d_cand = q_res.get(dk)
        if type(d_cand) is int and 0 <= d_cand <= 36:
            decimals = d_cand
            break
    return raw_atomic, decimals


def _build_registries() -> tuple[
    dict[str, tuple[str, str, str]],
    tuple[tuple[bytes, tuple[str, str]], ...],
    tuple[dict[str, Any], ...],
    tuple[tuple[bytes, dict[str, Any]], ...],
    tuple[tuple[bytes, str], ...],
]:
    field_map: dict[str, tuple[str, str, str]] = {}
    key_rows: list[tuple[bytes, tuple[str, str]]] = []
    for fname, jtype, rtag, fdesc in _FIELD_DEFS:
        if fname in field_map:
            raise m1.CostZeroStopError("CATALOG_DUP_FIELD")
        field_map[fname] = (jtype, rtag, fdesc)
        key_rows.append((_ct_tag(fname), (fname, rtag)))

    names = [spec[0] for spec in _SKU_SPECS]
    if not all(
        _utf16be_key(a) < _utf16be_key(b) for a, b in zip(names, names[1:])
    ):
        raise m1.CostZeroStopError("CATALOG_UTF16BE_ORDER")

    tools: list[dict[str, Any]] = []
    sku_rows: list[tuple[bytes, dict[str, Any]]] = []
    for (
        name,
        e_num,
        e_den,
        seeds,
        req_f,
        opt_f,
        ro_flag,
        title,
        desc,
    ) in _SKU_SPECS:
        eur_q = Fraction(e_num, e_den)
        if eur_q < 0:
            raise m1.CostZeroStopError("CATALOG_NEG_PRICE")
        if eur_q == 0 and seeds != 0:
            raise m1.CostZeroStopError("CATALOG_FREE_SEEDS_MISMATCH")
        if eur_q > 0:
            scaled = eur_q * 1000
            if scaled.denominator != 1 or int(scaled.numerator) != seeds:
                raise m1.CostZeroStopError("CATALOG_SEEDS_RATIO_MISMATCH")

        all_f = sorted(set(req_f) | set(opt_f), key=_utf16be_key)
        props: dict[str, Any] = {}
        for fk in all_f:
            if fk not in field_map:
                raise m1.CostZeroStopError("CATALOG_UNKNOWN_FIELD")
            jt, _, fd = field_map[fk]
            props[fk] = {"description": fd, "type": jt}
        req_sorted = sorted(req_f, key=_utf16be_key)
        tier = "FREE_DISCOVERY" if eur_q == 0 else "PAID_ENTERPRISE_ORACLE"
        eur_str = m1.format_rational(eur_q)
        forge_q = m1.format_rational(eur_q / 2)
        granary_q = m1.format_rational(eur_q / 4)

        no_flag = not bool(1)
        yes_flag = bool(1)
        tool_doc: dict[str, Any] = {
            "annotations": {
                "destructiveHint": no_flag,
                "idempotentHint": yes_flag,
                "openWorldHint": no_flag,
                "readOnlyHint": ro_flag,
                "title": title,
            },
            "description": desc,
            "inputSchema": {
                "additionalProperties": no_flag,
                "properties": props,
                "required": req_sorted,
                "type": "object",
            },
            "name": name,
            "pricing": {
                "eur_q": eur_str,
                "pacioli_split_eur_q": {
                    "demeter_granary_eur_q": granary_q,
                    "persephone_granary_eur_q": granary_q,
                    "sovereign_forge_eur_q": forge_q,
                },
                "protocol": COMMERCE_CATALOG_PROTOCOL_ID,
                "seeds": seeds,
                "server": WING3_MCP_SERVER_NAME,
                "tier": tier,
            },
        }
        tools.append(tool_doc)
        sku_rows.append(
            (
                _ct_tag(name),
                {
                    "eur_q": eur_q,
                    "name": name,
                    "read_only": ro_flag,
                    "seeds": seeds,
                    "tier": tier,
                    "title": title,
                },
            )
        )

    asset_set: set[str] = {"SEEDS"}
    for cand in _CANDIDATE_ASSETS:
        try:
            q = m1.quote_sku_atomic_and_fiat(Fraction(1, 1), cand)
            at_val, _ = _extract_atomic_and_decimals(q)
            if at_val > 0:
                for ck in ("currency_or_asset", "asset", "currency"):
                    canon_code = q.get(ck)
                    if type(canon_code) is str and 0 < len(canon_code) <= 32:
                        asset_set.add(canon_code.upper())
                asset_set.add(cand.upper())
        except Exception:
            continue

    asset_rows: list[tuple[bytes, str]] = [
        (_ct_tag(code), code) for code in sorted(asset_set, key=_utf16be_key)
    ]
    return (
        field_map,
        tuple(key_rows),
        tuple(tools),
        tuple(sku_rows),
        tuple(asset_rows),
    )


(
    _FIELD_MAP,
    _SAFE_KEY_DIGESTS,
    _CANONICAL_TOOLS,
    _SKU_DIGEST_TABLE,
    _ASSET_DIGEST_TABLE,
) = _build_registries()


def list_wing3_commercial_mcp_tools() -> list[dict[str, Any]]:
    """Return deep-copied Wing III commercial MCP tools in canonical UTF-16BE order."""
    return [copy.deepcopy(t) for t in _CANONICAL_TOOLS]


def get_sku_policy_and_price(
    tool_name: str,
    currency_or_asset: str,
) -> dict[str, Any]:
    """Return constant-time validated Exact-Q SKU pricing and 50/25/25 Pacioli split."""
    if type(tool_name) is not str or type(currency_or_asset) is not str:
        raise m1.CostZeroStopError("PRICE_BAD_ARG_TYPE")
    asset_norm = currency_or_asset.strip().upper()
    # Execute both constant-time lookups unconditionally before branching (closes timing oracle & M01).
    sku_err: m1.CostZeroStopError | None = None
    asset_err: m1.CostZeroStopError | None = None
    sku: dict[str, Any] | None = None
    canon_asset: str | None = None
    try:
        sku = _ct_lookup(tool_name, _SKU_DIGEST_TABLE, "PRICE_UNKNOWN_SKU")
    except m1.CostZeroStopError as exc:
        sku_err = exc
    try:
        canon_asset = _ct_lookup(
            asset_norm,
            _ASSET_DIGEST_TABLE,
            "PRICE_UNKNOWN_ASSET",
        )
    except m1.CostZeroStopError as exc:
        asset_err = exc
    if sku_err is not None:
        raise sku_err
    if asset_err is not None or sku is None or canon_asset is None:
        raise asset_err or m1.CostZeroStopError("PRICE_LOOKUP_FAIL")

    eur_q: Fraction = sku["eur_q"]
    seeds: int = sku["seeds"]
    is_free = eur_q == 0

    if is_free:
        atomic_units = 0
        if canon_asset == "SEEDS":
            decimals = 0
        else:
            try:
                probe = m1.quote_sku_atomic_and_fiat(Fraction(1, 1), canon_asset)
            except Exception as exc:
                raise m1.CostZeroStopError("PRICE_KERNEL_QUOTE_ERR") from exc
            _, decimals = _extract_atomic_and_decimals(probe)
    elif canon_asset == "SEEDS":
        scaled_seeds = eur_q * 1000
        if scaled_seeds.denominator != 1:
            raise m1.CostZeroStopError("PRICE_NON_EXACT_SEEDS")
        atomic_units = int(scaled_seeds.numerator)
        decimals = 0
    else:
        try:
            q_res = m1.quote_sku_atomic_and_fiat(eur_q, canon_asset)
        except Exception as exc:
            raise m1.CostZeroStopError("PRICE_KERNEL_QUOTE_ERR") from exc
        atomic_units, decimals = _extract_atomic_and_decimals(q_res)

    # Exact Pacioli 50 / 25 / 25 integer conservation (zero floats)
    demeter_atomic = atomic_units // 4
    persephone_atomic = atomic_units // 4
    forge_atomic = atomic_units - demeter_atomic - persephone_atomic

    forge_eur_q = eur_q / 2
    demeter_eur_q = eur_q / 4
    persephone_eur_q = eur_q / 4

    return {
        "atomic_units": atomic_units,
        "currency_or_asset": canon_asset,
        "decimals": decimals,
        "eur_q": m1.format_rational(eur_q),
        "is_free": is_free,
        "pacioli_atomic_split": {
            "demeter_granary_atomic": demeter_atomic,
            "persephone_granary_atomic": persephone_atomic,
            "sovereign_forge_atomic": forge_atomic,
        },
        "pacioli_eur_q_split": {
            "demeter_granary_eur_q": m1.format_rational(demeter_eur_q),
            "persephone_granary_eur_q": m1.format_rational(persephone_eur_q),
            "sovereign_forge_eur_q": m1.format_rational(forge_eur_q),
        },
        "protocol": COMMERCE_CATALOG_PROTOCOL_ID,
        "read_only": sku["read_only"],
        "seeds": seeds,
        "server": WING3_MCP_SERVER_NAME,
        "tier": sku["tier"],
        "tool_name": sku["name"],
    }


# --- Rule 14 Zero-PII & Anti-Trojan Sanctuary ---

_PCT_RUN_RE = re.compile(r"(?:%[0-9A-Fa-f]{2})+")
_HTML_NUM_RE = re.compile(r"&#(?:[xX][0-9A-Fa-f]{1,6}|[0-9]{1,7});?")
_HTML_NAMED_MAP: dict[str, str] = {
    "&amp": "&",
    "&apos": "'",
    "&ast": "*",
    "&bsol": "\\",
    "&colon": ":",
    "&commat": "@",
    "&equals": "=",
    "&gt": ">",
    "&lbrace": "{",
    "&lcub": "{",
    "&lowbar": "_",
    "&lpar": "(",
    "&lsqb": "[",
    "&lt": "<",
    "&num": "#",
    "&percnt": "%",
    "&period": ".",
    "&plus": "+",
    "&quot": '"',
    "&rbrace": "}",
    "&rcub": "}",
    "&rpar": ")",
    "&rsqb": "]",
    "&semi": ";",
    "&sol": "/",
}
_HTML_NAMED_RE = re.compile(
    r"&(?:amp|apos|ast|bsol|colon|commat|equals|gt|lbrace|lcub|lowbar|lpar|"
    r"lsqb|lt|num|percnt|period|plus|quot|rbrace|rcub|rpar|rsqb|semi|sol);?",
    re.IGNORECASE,
)
_RESIDUAL_ESC_RE = re.compile(
    r"%[0-9A-Fa-f]{2}|&#[xX]?[0-9A-Fa-f]|\\[xXuU][0-9A-Fa-f]",
)

_SHA384_HEX_RE = re.compile(r"\A[0-9a-f]{96}\Z")
_VVK_RE = re.compile(r"\AVVK-[A-Z0-9]{4}-[A-Z0-9]{4}\Z")
_EPOCH_ISO_RE = re.compile(
    r"\A20[2-9][0-9]-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12][0-9]|3[01])"
    r"T(?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]Z\Z"
)
_PURL_RE = re.compile(r"\Apkg:[a-z0-9.+-]+/[A-Za-z0-9._/%-]+(?:@[A-Za-z0-9._+-]+)?\Z")
_B64U_CHARS_RE = re.compile(r"\A[A-Za-z0-9_-]+\Z")

# Linear O(N) PII & Secret detectors (no nested quantifiers -> zero ReDoS)
_EMAIL_STRICT_RE = re.compile(
    r"[A-Za-z0-9._%+-]{1,64}\s*(?:@|[\(\[\{]\s*at\s*[\)\]\}])\s*"
    r"[A-Za-z0-9.-]{1,128}\s*(?:\.|[\(\[\{]\s*dot\s*[\)\]\}])\s*[A-Za-z]{2,24}",
    re.IGNORECASE,
)
_BIRTHDATE_YMD_RE = re.compile(
    r"(?<![0-9])(?:19[0-9]{2}|20[01][0-9]|202[0-6])[-/.]"
    r"(?:0?[1-9]|1[0-2])[-/.](?:0?[1-9]|[12][0-9]|3[01])(?![0-9])"
)
_BIRTHDATE_DMY_RE = re.compile(
    r"(?<![0-9])(?:0?[1-9]|[12][0-9]|3[01])[-/.](?:0?[1-9]|1[0-2])[-/.]"
    r"(?:19[0-9]{2}|20[01][0-9]|202[0-6])(?![0-9])"
)
_BIRTHDATE_MDY_RE = re.compile(
    r"(?<![0-9])(?:0?[1-9]|1[0-2])[-/.](?:0?[1-9]|[12][0-9]|3[01])[-/.]"
    r"(?:19[0-9]{2}|20[01][0-9]|202[0-6])(?![0-9])"
)
_BIRTH_KW_RE = re.compile(
    r"\b(?:dob|birth(?:date|day)?|born|naixement|nacimiento)\b",
    re.IGNORECASE,
)
_LONG_HEX_SECRET_RE = re.compile(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{64,}(?![0-9A-Fa-f])")
_JWT_RE = re.compile(
    r"(?<![A-Za-z0-9])eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{2,}\.[A-Za-z0-9_-]{4,}"
)
_SECRET_TOKEN_RE = re.compile(
    r"(?:"
    r"(?<![A-Za-z0-9])(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{10,}"
    r"|(?<![A-Za-z0-9])whsec_[A-Za-z0-9]{12,}"
    r"|(?<![A-Za-z0-9])gh[pousr]_[A-Za-z0-9]{20,}"
    r"|(?<![A-Za-z0-9])github_pat_[A-Za-z0-9_]{20,}"
    r"|(?<![A-Za-z0-9])AKIA[0-9A-Z]{16}(?![0-9A-Z])"
    r"|(?<![A-Za-z0-9])AIza[0-9A-Za-z_-]{30,}"
    r"|(?<![A-Za-z0-9])xox[baprs]-[0-9A-Za-z-]{16,}"
    r"|(?<![A-Za-z0-9])nsec1[02-9ac-hj-np-z]{20,}"
    r"|(?<![A-Za-z0-9])xprv[1-9A-HJ-NP-Za-km-z]{30,}"
    r"|(?<![A-Za-z0-9])bearer\s+[A-Za-z0-9._~+/-]{12,}"
    r"|-----BEGIN\s+[A-Z0-9 _-]{2,40}-----"
    r")",
    re.IGNORECASE,
)
_PHONE_CHUNK_RE = re.compile(
    r"\+?[0-9][0-9().\t\n\r/ \u2010-\u2015\u2212-]{5,26}[0-9]"
)

_TROJAN_CATS = frozenset({"Cf", "Cc", "Cs", "Co", "Cn", "Zl", "Zp", "Me"})


def _decode_pct_run(match: re.Match[str]) -> str:
    hex_bytes = bytes.fromhex(match.group(0).replace("%", ""))
    try:
        return hex_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise m1.CostZeroStopError("RULE14_BAD_PCT_UTF8") from exc


def _decode_html_num(match: re.Match[str]) -> str:
    tok = match.group(0).rstrip(";")
    body = tok[2:]
    cp = int(body[1:], 16) if body[:1] in ("x", "X") else int(body, 10)
    if cp <= 0 or cp > 0x10FFFF or 0xD800 <= cp <= 0xDFFF:
        raise m1.CostZeroStopError("RULE14_BAD_HTML_CP")
    return chr(cp)


def _decode_html_named(match: re.Match[str]) -> str:
    key = match.group(0).rstrip(";").lower()
    return _HTML_NAMED_MAP[key]


def _check_trojan_chars(s: str, *, is_key: bool) -> None:
    for ch in s:
        cp = ord(ch)
        if 0xFE00 <= cp <= 0xFE0F or 0xE0100 <= cp <= 0xE01EF:
            raise m1.CostZeroStopError("RULE14_TROJAN_VS")
        if ch in ("\t", "\n", "\r"):
            if is_key:
                raise m1.CostZeroStopError("RULE14_KEY_CTRL")
            continue
        cat = unicodedata.category(ch)
        if cat in _TROJAN_CATS:
            raise m1.CostZeroStopError("RULE14_TROJAN_CAT")
        if cat == "Nd" and not ("0" <= ch <= "9"):
            raise m1.CostZeroStopError("RULE14_NON_ASCII_DIGIT")
        if cat in ("Mn", "Mc") and is_key:
            raise m1.CostZeroStopError("RULE14_KEY_COMBINING")


def _normalize_fixpoint(raw: str, *, is_key: bool) -> str:
    if len(raw) > _MAX_STR_LEN:
        raise m1.CostZeroStopError("RULE14_STR_CAP")
    _check_trojan_chars(raw, is_key=is_key)
    cur = raw
    settled = False
    for _ in range(3):
        nxt = cur
        if "%" in nxt:
            nxt = _PCT_RUN_RE.sub(_decode_pct_run, nxt)
        if "&" in nxt:
            nxt = _HTML_NUM_RE.sub(_decode_html_num, nxt)
            nxt = _HTML_NAMED_RE.sub(_decode_html_named, nxt)
        if len(nxt) > _MAX_STR_LEN:
            raise m1.CostZeroStopError("RULE14_STR_CAP")
        nxt = unicodedata.normalize("NFKC", nxt)
        if len(nxt) > _MAX_STR_LEN:
            raise m1.CostZeroStopError("RULE14_NFKC_BOMB")
        _check_trojan_chars(nxt, is_key=is_key)
        if nxt == cur:
            settled = True
            break
        cur = nxt
    if not settled or _RESIDUAL_ESC_RE.search(cur):
        raise m1.CostZeroStopError("RULE14_RESIDUAL_ESCAPE")
    return cur


def _skeleton_strip_marks(s: str) -> str:
    nfkd = unicodedata.normalize("NFKD", s)
    return "".join(
        ch for ch in nfkd if unicodedata.category(ch) not in ("Mn", "Mc")
    )


def _scan_secrets_and_pii(
    s: str,
    *,
    allow_sha384_hex: bool = False,
    allow_epoch_iso: bool = False,
    exempt_phone: bool = False,
) -> None:
    # Run detectors on both normalized string and mark-stripped NFKD skeleton (anti-Zalgo smuggling)
    probes = (s,) if s.isascii() else (s, _skeleton_strip_marks(s))
    for text in probes:
        low = text.lower()
        if _SECRET_TOKEN_RE.search(text) or _JWT_RE.search(text):
            raise m1.CostZeroStopError("RULE14_SECRET")
        if not allow_sha384_hex and _LONG_HEX_SECRET_RE.search(text):
            raise m1.CostZeroStopError("RULE14_HEX_SECRET")

        # O(N) prefilter for email / obfuscated email
        if "@" in text or "at" in low:
            if "@" in text or _EMAIL_STRICT_RE.search(text):
                raise m1.CostZeroStopError("RULE14_PII_EMAIL")

        if not allow_epoch_iso:
            if (
                _BIRTHDATE_YMD_RE.search(text)
                or _BIRTHDATE_DMY_RE.search(text)
                or _BIRTHDATE_MDY_RE.search(text)
                or _BIRTH_KW_RE.search(text)
            ):
                raise m1.CostZeroStopError("RULE14_PII_BIRTHDATE")

        if not exempt_phone:
            ascii_digits = sum(1 for c in text if "0" <= c <= "9")
            if ascii_digits >= 7:
                # Mask legal VVK-XXXX-YYYY tags before phone chunk evaluation
                masked = re.sub(r"\bVVK-[A-Z0-9]{4}-[A-Z0-9]{4}\b", "VVK", text)
                for m_ph in _PHONE_CHUNK_RE.finditer(masked):
                    d_cnt = sum(1 for c in m_ph.group(0) if "0" <= c <= "9")
                    if 7 <= d_cnt <= 15:
                        raise m1.CostZeroStopError("RULE14_PII_PHONE")


def _validate_p256_pub_bytes(raw: bytes) -> None:
    if len(raw) == 33 and raw[0] in (2, 3):
        x = int.from_bytes(raw[1:33], "big")
        if hmac.compare_digest(raw[1:33], b"\x00" * 32) or not (0 < x < _P256_P):
            raise m1.CostZeroStopError("RULE14_BAD_P256_PUB")
        rhs = (pow(x, 3, _P256_P) - 3 * x + _P256_B) % _P256_P
        if rhs == 0:
            raise m1.CostZeroStopError("RULE14_BAD_P256_PUB")
        # Euler criterion on P-256 prime (p % 4 == 3)
        y = pow(rhs, (_P256_P + 1) // 4, _P256_P)
        if (y * y) % _P256_P != rhs:
            raise m1.CostZeroStopError("RULE14_OFF_CURVE_P256")
        if (y & 1) != (raw[0] & 1):
            y = _P256_P - y
        if y == 0:
            raise m1.CostZeroStopError("RULE14_BAD_P256_PUB")
        return
    if len(raw) == 65 and raw[0] == 4:
        xb = raw[1:33]
        yb = raw[33:65]
        if hmac.compare_digest(xb, b"\x00" * 32) or hmac.compare_digest(
            yb, b"\x00" * 32
        ):
            raise m1.CostZeroStopError("RULE14_BAD_P256_PUB")
        x = int.from_bytes(xb, "big")
        y = int.from_bytes(yb, "big")
        if not (0 < x < _P256_P and 0 < y < _P256_P):
            raise m1.CostZeroStopError("RULE14_BAD_P256_PUB")
        lhs = (y * y) % _P256_P
        rhs = (pow(x, 3, _P256_P) - 3 * x + _P256_B) % _P256_P
        if lhs != rhs:
            raise m1.CostZeroStopError("RULE14_OFF_CURVE_P256")
        return
    raise m1.CostZeroStopError("RULE14_BAD_P256_LEN")


def _validate_ed25519_pub_bytes(raw: bytes) -> None:
    if len(raw) != 32:
        raise m1.CostZeroStopError("RULE14_BAD_ED25519_LEN")
    # Constant-time reject all-zero and small-order identity point (0, 1) -> 0x01 || 0x00*31
    if hmac.compare_digest(raw, b"\x00" * 32) or hmac.compare_digest(
        raw, b"\x01" + b"\x00" * 31
    ):
        raise m1.CostZeroStopError("RULE14_WEAK_ED25519_PUB")
    p25519 = (1 << 255) - 19
    y = int.from_bytes(raw, "little") & ((1 << 255) - 1)
    if y >= p25519:
        raise m1.CostZeroStopError("RULE14_NONCANON_ED25519_PUB")
    y2 = (y * y) % p25519
    d = (-0x1DB41 * pow(0x1DB42, p25519 - 2, p25519)) % p25519
    u = (y2 - 1) % p25519
    v = (d * y2 + 1) % p25519
    v_inv = pow(v, p25519 - 2, p25519)
    x2 = (u * v_inv) % p25519
    x = pow(x2, (p25519 + 3) // 8, p25519)
    if (x * x - x2) % p25519 != 0:
        x = (x * pow(2, (p25519 - 1) // 4, p25519)) % p25519
    if (x * x - x2) % p25519 != 0:
        raise m1.CostZeroStopError("RULE14_OFF_CURVE_ED25519")
    if x == 0 and (raw[31] >> 7) == 1:
        raise m1.CostZeroStopError("RULE14_NEG_ZERO_ED25519")
    low_order_y: tuple[bytes, ...] = (
        (p25519 - 1).to_bytes(32, "little"),
        (0).to_bytes(32, "little"),
        bytes([0x00] * 31 + [0x80]),
        bytes([0x01] + [0x00] * 30 + [0x80]),
        bytes.fromhex(
            "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"
        ),
        bytes.fromhex(
            "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa"
        ),
        bytes.fromhex(
            "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"
        ),
        bytes.fromhex(
            "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85"
        ),
    )
    bad_hits = 0
    for lo in low_order_y:
        if hmac.compare_digest(raw, lo):
            bad_hits += 1
    if bad_hits != 0:
        raise m1.CostZeroStopError("RULE14_TORSION_ED25519")
    dummy_sig = b"\x01" + (b"\x00" * 31) + b"\x01" + (b"\x00" * 31)
    try:
        if m1.ed25519_verify(raw, b"HU-W3-ED25519-PROBE", dummy_sig) is not False:
            raise m1.CostZeroStopError("RULE14_BAD_ED25519_VERIFY")
    except m1.CostZeroStopError:
        raise
    except Exception as exc:
        raise m1.CostZeroStopError("RULE14_BAD_ED25519_PUB") from exc


def _validate_field_value(rule_tag: str, val: Any) -> tuple[Any, int]:
    """Validate and normalize a scalar value according to its schema rule_tag."""
    if rule_tag in ("qty", "treesize"):
        if type(val) is not int:
            raise m1.CostZeroStopError("RULE14_INT_TYPE")
        if val.bit_length() > _MAX_INT_BITS:
            raise m1.CostZeroStopError("RULE14_INT_BITS")
        cap = _MAX_QTY if rule_tag == "qty" else _MAX_TREE_SIZE
        if not (1 <= val <= cap):
            raise m1.CostZeroStopError("RULE14_INT_RANGE")
        return val, 0

    if rule_tag == "container":
        if type(val) is not dict:
            raise m1.CostZeroStopError("RULE14_CONTAINER_TYPE")
        return val, 0

    if type(val) is not str:
        raise m1.CostZeroStopError("RULE14_STR_TYPE")

    raw_has_pct_at = "%40" in val.lower() if rule_tag == "purl" else False
    norm = _normalize_fixpoint(val, is_key=False)
    char_cost = len(norm)

    if rule_tag == "sha384":
        if not _SHA384_HEX_RE.match(norm):
            raise m1.CostZeroStopError("RULE14_BAD_SHA384")
        return norm, char_cost

    if rule_tag == "vvk":
        if not _VVK_RE.match(norm):
            raise m1.CostZeroStopError("RULE14_BAD_VVK")
        return norm, char_cost

    if rule_tag == "iso":
        if not _EPOCH_ISO_RE.match(norm):
            raise m1.CostZeroStopError("RULE14_BAD_EPOCH_ISO")
        _scan_secrets_and_pii(
            norm,
            allow_sha384_hex=False,
            allow_epoch_iso=True,
            exempt_phone=True,
        )
        return norm, char_cost

    if rule_tag == "stage":
        stage = _ct_lookup(
            norm,
            (
                (_ct_tag("24h"), "24h"),
                (_ct_tag("72h"), "72h"),
                (_ct_tag("14d"), "14d"),
            ),
            "RULE14_BAD_ENISA_STAGE",
        )
        return stage, char_cost

    if rule_tag == "asset":
        canon_asset = _ct_lookup(
            norm.strip().upper(),
            _ASSET_DIGEST_TABLE,
            "RULE14_BAD_ASSET",
        )
        return canon_asset, len(canon_asset)

    if rule_tag == "tool":
        sku = _ct_lookup(norm, _SKU_DIGEST_TABLE, "RULE14_BAD_TOOL")
        return sku["name"], len(sku["name"])

    if rule_tag == "purl":
        if (
            raw_has_pct_at
            or not (6 <= len(norm) <= 256)
            or not _PURL_RE.match(norm)
            or "://" in norm
            or ".." in norm
        ):
            raise m1.CostZeroStopError("RULE14_BAD_PURL")
        if norm.count("@") > 1:
            raise m1.CostZeroStopError("RULE14_BAD_PURL_AT")
        if "@" in norm:
            _, ver_part = norm.split("@", 1)
            if _EMAIL_STRICT_RE.search(norm) or (
                any("A" <= c <= "Z" or "a" <= c <= "z" for c in ver_part)
                and "." in ver_part
                and not any("0" <= c <= "9" for c in ver_part)
            ):
                raise m1.CostZeroStopError("RULE14_PII_EMAIL")
        _scan_secrets_and_pii(
            norm.replace("@", " ", 1),
            allow_sha384_hex=False,
            allow_epoch_iso=False,
            exempt_phone=True,
        )
        return norm, char_cost

    if rule_tag in ("edpub", "p256pub"):
        if not (40 <= len(norm) <= 92) or not _B64U_CHARS_RE.match(norm):
            raise m1.CostZeroStopError("RULE14_BAD_PUBKEY_B64U")
        try:
            raw_pub = m1.b64url_decode(norm)
        except Exception as exc:
            raise m1.CostZeroStopError("RULE14_BAD_PUBKEY_B64U") from exc
        if rule_tag == "edpub":
            _validate_ed25519_pub_bytes(raw_pub)
        else:
            _validate_p256_pub_bytes(raw_pub)
        return norm, char_cost

    # Default 'text' rule ('note', 'scope')
    if not (0 < len(norm) <= 512):
        raise m1.CostZeroStopError("RULE14_TEXT_LEN")
    _scan_secrets_and_pii(
        norm,
        allow_sha384_hex=False,
        allow_epoch_iso=False,
        exempt_phone=False,
    )
    return norm, char_cost


def sanitize_commercial_io_rule14(payload: Any) -> dict[str, Any]:
    """Iterative O(V+E) Rule 14 Sanctuary sanitizer with NFKC fix-point & DAG/cycle protection."""
    if type(payload) is not dict:
        raise m1.CostZeroStopError("RULE14_ROOT_NOT_DICT")

    visits = 0
    total_chars = 0
    ancestors: set[int] = set()
    out_root: dict[str, Any] = {}

    # Iterative DFS stack entries: (is_exit, src_dict, dst_dict, depth)
    stack: list[tuple[bool, dict[str, Any], dict[str, Any], int]] = [
        (False, payload, out_root, 1)
    ]

    while stack:
        is_exit, src, dst, depth = stack.pop()
        obj_id = id(src)
        if is_exit:
            ancestors.discard(obj_id)
            continue

        if depth > _MAX_DEPTH:
            raise m1.CostZeroStopError("RULE14_DEPTH_CAP")
        if obj_id in ancestors:
            raise m1.CostZeroStopError("RULE14_CYCLE_DETECTED")
        visits += 1
        if visits + len(src) > _MAX_VISITS:
            raise m1.CostZeroStopError("RULE14_VISIT_CAP")

        ancestors.add(obj_id)
        stack.append((True, src, dst, depth))

        # Normalize & constant-time validate all keys first; detect post-NFKC collisions
        norm_entries: list[tuple[str, str, Any]] = []
        seen_keys: set[str] = set()
        for raw_k, raw_v in src.items():
            visits += 1
            if visits > _MAX_VISITS:
                raise m1.CostZeroStopError("RULE14_VISIT_CAP")
            if type(raw_k) is not str:
                raise m1.CostZeroStopError("RULE14_KEY_TYPE")
            nk = _normalize_fixpoint(raw_k, is_key=True)
            total_chars += len(nk)
            if total_chars > _MAX_TOTAL_CHARS:
                raise m1.CostZeroStopError("RULE14_CHAR_CAP")
            canon_k, rtag = _ct_lookup(
                nk,
                _SAFE_KEY_DIGESTS,
                "RULE14_UNKNOWN_KEY",
            )
            if canon_k in seen_keys:
                raise m1.CostZeroStopError("RULE14_NFKC_KEY_COLLISION")
            seen_keys.add(canon_k)
            norm_entries.append((canon_k, rtag, raw_v))

        # Sort keys by canonical UTF-16BE order for deterministic JCS-aligned output
        norm_entries.sort(key=lambda item: _utf16be_key(item[0]))
        child_frames: list[tuple[bool, dict[str, Any], dict[str, Any], int]] = []

        for canon_k, rtag, raw_v in norm_entries:
            clean_v, c_cost = _validate_field_value(rtag, raw_v)
            total_chars += c_cost
            if total_chars > _MAX_TOTAL_CHARS:
                raise m1.CostZeroStopError("RULE14_CHAR_CAP")
            if rtag == "container":
                child_dst: dict[str, Any] = {}
                dst[canon_k] = child_dst
                child_frames.append((False, clean_v, child_dst, depth + 1))
            else:
                dst[canon_k] = clean_v

        for frame in reversed(child_frames):
            stack.append(frame)

    return out_root


def compute_wing3_mtl1_digest() -> dict[str, Any]:
    """Compute deterministic RFC 6962 SHA-384 MTL/1 Merkle root & verify all 6 JCS tool inclusion proofs."""
    tools = list_wing3_commercial_mcp_tools()
    names = [t["name"] for t in tools]
    order_ok = all(
        _utf16be_key(a) < _utf16be_key(b) for a, b in zip(names, names[1:])
    )
    if not order_ok:
        raise m1.CostZeroStopError("MTL1_ORDER_VIOLATION")

    leaves: list[bytes] = [m1.canonicalize_jcs(t) for t in tools]
    tree_size = len(leaves)
    root_bytes = m1.rfc6962_merkle_root_sha384(leaves)
    if type(root_bytes) is not bytes or len(root_bytes) != 48:
        raise m1.CostZeroStopError("MTL1_BAD_ROOT")

    tool_entries: list[dict[str, Any]] = []
    proof_checks: list[bool] = []

    for idx, (tool_doc, leaf_jcs) in enumerate(zip(tools, leaves)):
        proof = m1.rfc6962_inclusion_proof_sha384(leaves, idx)
        verified = m1.verify_rfc6962_inclusion_proof_sha384(
            leaf_jcs,
            idx,
            tree_size,
            proof,
            root_bytes,
        )
        # Recompute RFC 6962 leaf hash H(0x00 || leaf_jcs) for explicit audit transparency
        leaf_hash = hashlib.sha384(b"\x00" + leaf_jcs).digest()
        proof_ok = bool(verified)
        proof_checks.append(proof_ok and len(proof) in (2, 3))
        tool_entries.append(
            {
                "audit_path_b64u": [m1.b64url_encode(p) for p in proof],
                "audit_path_len": len(proof),
                "index": idx,
                "jcs_sha384": hashlib.sha384(leaf_jcs).hexdigest(),
                "leaf_rfc6962_sha384": leaf_hash.hex(),
                "name": tool_doc["name"],
                "proof_verified": proof_ok,
            }
        )

    proofs_verified = len(proof_checks) == 6 and all(proof_checks) and order_ok
    return {
        "mtl1_root_b64u": m1.b64url_encode(root_bytes),
        "mtl1_root_sha384": root_bytes.hex(),
        "proofs_verified": proofs_verified,
        "protocol": COMMERCE_CATALOG_PROTOCOL_ID,
        "server": WING3_MCP_SERVER_NAME,
        "tool_count": tree_size,
        "tools": tool_entries,
        "utf16be_ordered": order_ok,
    }


# --- Adversarial 8-Mutant Self-Test Matrix (M01..M08) ---


def _expect_stop(fn: Any, *args: Any) -> bool:
    try:
        fn(*args)
    except m1.CostZeroStopError:
        return True
    except Exception:
        return False
    return False


def _run_stop_cases(fn: Any, cases: tuple[tuple[Any, ...], ...]) -> bool:
    return all(_expect_stop(fn, *args) for args in cases)


def _local_rfc6962_root6(leaves: list[bytes]) -> bytes:
    lh = [hashlib.sha384(b"\x00" + x).digest() for x in leaves]
    n01 = hashlib.sha384(b"\x01" + lh[0] + lh[1]).digest()
    n23 = hashlib.sha384(b"\x01" + lh[2] + lh[3]).digest()
    n03 = hashlib.sha384(b"\x01" + n01 + n23).digest()
    n45 = hashlib.sha384(b"\x01" + lh[4] + lh[5]).digest()
    return hashlib.sha384(b"\x01" + n03 + n45).digest()


def run_self_tests() -> dict[str, Any]:
    """Execute 8/8 adversarial mutant suite (M01..M08) with dynamic WO-13 verification."""
    results: dict[str, bool] = {}

    # Discover a verified live non-SEEDS asset registered from m1
    live_fiat = next(
        (code for _, code in _ASSET_DIGEST_TABLE if code == "EUR"),
        next(
            (code for _, code in _ASSET_DIGEST_TABLE if code != "SEEDS"),
            "SEEDS",
        ),
    )
    live_alt = next(
        (code for _, code in _ASSET_DIGEST_TABLE if code == "USDC"),
        live_fiat,
    )

    # M01: Free-Tier Constant-Time Gate Ordering (quote_sovereign_commerce_catalog)
    q_free = get_sku_policy_and_price(
        "quote_sovereign_commerce_catalog",
        live_alt,
    )
    q_free_seeds = get_sku_policy_and_price(
        "quote_sovereign_commerce_catalog",
        "seeds",
    )
    q_paid_alt = get_sku_policy_and_price(
        "seal_post_quantum_mtc_armor",
        live_alt,
    )
    m01_stops: tuple[tuple[Any, ...], ...] = (
        ("quote_sovereign_commerce_catalog", "XMR_UNKNOWN"),
        ("quote_sovereign_commerce_catalog", ""),
        ("quote_sovereign_commerce_catalog", "USD\x00"),
        ("quote_sovereign_commerce_catalog", "A" * 129),
        ("nonexistent_tool", live_fiat),
        ("nonexistent_tool", "XMR_UNKNOWN"),
    )
    m01_ok = (
        len(_ASSET_DIGEST_TABLE) >= 2
        and q_free["is_free"] == bool(1)
        and q_free["atomic_units"] == 0
        and q_free["seeds"] == 0
        and q_free["eur_q"] == "0/1"
        and q_free["decimals"] == q_paid_alt["decimals"]
        and q_free["pacioli_atomic_split"]["sovereign_forge_atomic"] == 0
        and q_free_seeds["atomic_units"] == 0
        and q_free_seeds["decimals"] == 0
        and _run_stop_cases(get_sku_policy_and_price, m01_stops)
    )
    results["M01_free_tier_ct_gate_ordering"] = m01_ok

    # M02: Exact-Q, Pacioli 50/25/25 Remainder Conservation & Type Purity
    q_250 = get_sku_policy_and_price(
        "scan_mcp_supply_chain_aegis_sentinel",
        "SEEDS",
    )
    sp_250 = q_250["pacioli_atomic_split"]
    q_fiat_fifth = get_sku_policy_and_price(
        "synthesize_7_wisdoms_constellation_dossier",
        live_fiat,
    )
    sp_fifth = q_fiat_fifth["pacioli_atomic_split"]
    bad_bool_true = bool(1)
    bad_bool_false = not bad_bool_true
    m02_ok = (
        q_250["atomic_units"] == 250
        and sp_250["demeter_granary_atomic"] == 62
        and sp_250["persephone_granary_atomic"] == 62
        and sp_250["sovereign_forge_atomic"] == 126
        and sum(sp_250.values()) == q_250["atomic_units"]
        and q_fiat_fifth["eur_q"] == "1/5"
        and q_fiat_fifth["seeds"] == 200
        and q_fiat_fifth["atomic_units"] > 0
        and sum(sp_fifth.values()) == q_fiat_fifth["atomic_units"]
        and _run_stop_cases(
            get_sku_policy_and_price,
            (
                (bad_bool_true, live_fiat),
                ("seal_post_quantum_mtc_armor", bad_bool_false),
            ),
        )
    )
    results["M02_exact_q_pacioli_remainder_and_types"] = m02_ok

    # M03: Deepcopy Isolation & Canonical UTF-16BE Tool Ordering
    d_before = compute_wing3_mtl1_digest()["mtl1_root_sha384"]
    mutated_tools = list_wing3_commercial_mcp_tools()
    mutated_tools[0]["pricing"]["eur_q"] = "999/1"
    mutated_tools[0]["inputSchema"]["properties"]["injected"] = {"type": "string"}
    fresh_tools = list_wing3_commercial_mcp_tools()
    fresh_names = [t["name"] for t in fresh_tools]
    d_after = compute_wing3_mtl1_digest()["mtl1_root_sha384"]
    m03_ok = (
        len(fresh_tools) == 6
        and fresh_tools[0]["pricing"]["eur_q"] == "1/2"
        and "injected" not in fresh_tools[0]["inputSchema"]["properties"]
        and hmac.compare_digest(d_before, d_after)
        and all(
            _utf16be_key(a) < _utf16be_key(b)
            for a, b in zip(fresh_names, fresh_names[1:])
        )
    )
    results["M03_deepcopy_isolation_and_utf16be_order"] = m03_ok

    # M04: MTL/1 Rug-Pull, 0x00/0x01 Second-Preimage Separation & NFKC Key Collision
    mtl = compute_wing3_mtl1_digest()
    raw_leaves = [
        m1.canonicalize_jcs(t) for t in list_wing3_commercial_mcp_tools()
    ]
    root_b = bytes.fromhex(mtl["mtl1_root_sha384"])
    proof_2 = m1.rfc6962_inclusion_proof_sha384(raw_leaves, 2)
    flipped_leaf = bytes([raw_leaves[2][0] ^ 0x01]) + raw_leaves[2][1:]
    flipped_proof = [
        bytes([proof_2[0][0] ^ 0x01]) + proof_2[0][1:],
        *proof_2[1:],
    ]
    lh4 = hashlib.sha384(b"\x00" + raw_leaves[4]).digest()
    lh5 = hashlib.sha384(b"\x00" + raw_leaves[5]).digest()
    forged_inner = b"\x01" + lh4 + lh5
    proof_4 = m1.rfc6962_inclusion_proof_sha384(raw_leaves, 4)
    m04_ok = (
        mtl["tool_count"] == 6
        and mtl["proofs_verified"] == bool(1)
        and hmac.compare_digest(_local_rfc6962_root6(raw_leaves), root_b)
        and [e["audit_path_len"] for e in mtl["tools"]] == [3, 3, 3, 3, 2, 2]
        and not m1.verify_rfc6962_inclusion_proof_sha384(
            flipped_leaf,
            2,
            6,
            proof_2,
            root_b,
        )
        and not m1.verify_rfc6962_inclusion_proof_sha384(
            raw_leaves[2],
            2,
            6,
            flipped_proof,
            root_b,
        )
        and not m1.verify_rfc6962_inclusion_proof_sha384(
            forged_inner,
            1,
            2,
            proof_4[1:],
            root_b,
        )
        and _run_stop_cases(
            sanitize_commercial_io_rule14,
            (
                ({"rug_pull_key": "ok"},),
                ({"scope": "alpha", "\uff53cope": "beta"},),
            ),
        )
    )
    results["M04_mtl1_rugpull_and_nfkc_key_collision"] = m04_ok

    # M05: Multi-Pass Unescape, U+FDFA NFKC Bomb & Dynamically Forged Secrets
    tok_sk = "sk" + "_live_" + "0123456789abcdef"
    tok_gh = "gh" + "p_" + ("A" * 36)
    tok_aws = "AK" + "IA" + ("0" * 16)
    tok_gcp = "AI" + "za" + ("B" * 35)
    tok_jwt = "Bear" + "er " + "eyJ" + "hbGciOiJIUzI1NiJ9.e30.sig12345"
    tok_pem = "-----BE" + "GIN PRIVATE KEY-----"
    tok_zalgo = "s\u0300k_live_0123456789abcdef"
    m05_stops: tuple[tuple[Any, ...], ...] = (
        ({"note": "%252573%25256b"},),
        ({"note": "%2573" + "k_live_0123456789abcdef"},),
        ({"note": "\ufdfa" * 120},),
        ({"note": tok_sk},),
        ({"note": "my_" + tok_sk},),
        ({"note": tok_gh},),
        ({"note": tok_aws},),
        ({"note": "key_" + tok_aws},),
        ({"note": tok_gcp},),
        ({"note": tok_jwt},),
        ({"note": tok_pem},),
        ({"note": tok_zalgo},),
        ({"note": "a" * 64},),
    )
    results["M05_multipass_nfkc_bomb_and_secrets"] = _run_stop_cases(
        sanitize_commercial_io_rule14,
        m05_stops,
    )

    # M06: Unicode Trojan (Bidi/Zero-Width/Non-ASCII Digits) & Zero-PII Gates
    valid_clean = sanitize_commercial_io_rule14(
        {
            "artifact_sha384": "a" * 96,
            "currency_or_asset": live_fiat.lower(),
            "enisa_stage": "24h",
            "epoch_iso": "2026-12-17T12:00:00Z",
            "package_purl": "pkg:pypi/hu-sovereign@20261217.1",
            "quantity": 4,
            "scope": "CRA-Robotics-Audit",
            "vvk_key": "VVK-1234-5678",
        }
    )
    m06_stops: tuple[tuple[Any, ...], ...] = (
        ({"note": "safe\u202ehidden"},),
        ({"note": "zero\u200bwidth"},),
        ({"note": "line\u2028sep"},),
        ({"scop\u0301e": "combining-key"},),
        ({"note": "arabic-digits-\u0661\u0662\u0663"},),
        ({"note": "contact user&#64;example.org"},),
        ({"note": "alice (at) example (dot) com"},),
        ({"note": "alice [at] example [dot] com"},),
        ({"note": "alice( at)example(dot)com"},),
        ({"note": "call +34 612 345 678 now"},),
        ({"note": "call +34\u2013612\u2013345\u2013678 now"},),
        ({"note": "born 1990-05-14"},),
        ({"note": "05/24/1990"},),
        ({"package_purl": "pkg:npm/alice@example.com"},),
        ({"package_purl": "pkg:pypi/x@" + tok_sk},),
        ({"package_purl": "pkg:npm/alice%40example.com@1.0.0"},),
    )
    results["M06_trojan_and_pii_sanctuary"] = (
        valid_clean["currency_or_asset"] == live_fiat
        and valid_clean["vvk_key"] == "VVK-1234-5678"
        and _run_stop_cases(sanitize_commercial_io_rule14, m06_stops)
    )

    # M07: Diamond DAG Shared Reference Acceptance vs Cycle / Depth / Bool / Container DoS
    shared_leaf = {"scope": "shared-dag-node", "quantity": 2}
    dag_payload = {
        "context_dict": shared_leaf,
        "payload_dict": shared_leaf,
        "scope": "root-node",
    }
    dag_clean = sanitize_commercial_io_rule14(dag_payload)
    cyc: dict[str, Any] = {"scope": "cycle"}
    cyc["payload_dict"] = cyc
    deep: dict[str, Any] = {"scope": "bottom"}
    for _ in range(20):
        deep = {"payload_dict": deep}
    bool_qty_probe = bool(1)
    m07_stops: tuple[tuple[Any, ...], ...] = (
        (cyc,),
        (deep,),
        (["not_a_dict"],),
        ({"quantity": bool_qty_probe},),
        ({"tree_size": 1 << 300},),
    )
    results["M07_dag_vs_cycle_depth_and_int_bounds"] = (
        dag_clean["payload_dict"]["quantity"] == 2
        and dag_clean["context_dict"]["quantity"] == 2
        and dag_clean["payload_dict"] is not dag_clean["context_dict"]
        and _run_stop_cases(sanitize_commercial_io_rule14, m07_stops)
    )

    # M08: Curve-Validated Ed25519 / P-256 Public Keys in Rule 14 Sanctuary
    ed_pub_good = m1.b64url_encode(
        bytes.fromhex(
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
        )
    )
    p256_gx = bytes.fromhex(
        "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"
    )
    p256_good = m1.b64url_encode(b"\x02" + p256_gx)
    ed_zero = m1.b64url_encode(b"\x00" * 32)
    ed_id_pt = m1.b64url_encode(b"\x01" + b"\x00" * 31)
    ed_order8 = m1.b64url_encode(
        bytes.fromhex(
            "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"
        )
    )
    p256_bad_uncomp = m1.b64url_encode(b"\x04" + (b"\x01" * 32) + (b"\x02" * 32))
    p256_bad_comp = m1.b64url_encode(b"\x02" + (b"\x00" * 31) + b"\x02")
    good_armor = sanitize_commercial_io_rule14(
        {
            "artifact_sha384": "b" * 96,
            "ed25519_pub_b64u": ed_pub_good,
            "p256_pub_b64u": p256_good,
        }
    )
    m08_stops: tuple[tuple[Any, ...], ...] = (
        ({"ed25519_pub_b64u": ed_zero},),
        ({"ed25519_pub_b64u": ed_id_pt},),
        ({"ed25519_pub_b64u": ed_order8},),
        ({"p256_pub_b64u": p256_bad_uncomp},),
        ({"p256_pub_b64u": p256_bad_comp},),
    )
    results["M08_public_key_curve_and_torsion_gates"] = (
        good_armor["ed25519_pub_b64u"] == ed_pub_good
        and good_armor["p256_pub_b64u"] == p256_good
        and _run_stop_cases(sanitize_commercial_io_rule14, m08_stops)
    )

    killed = sum(1 for passed in results.values() if passed)
    total = len(results)
    all_ok = total == 8 and killed == total and all(results.values())
    return {
        "all_passed": all_ok,
        "mtl1_root_sha384": mtl["mtl1_root_sha384"],
        "mutant_results": results,
        "mutants_killed": killed,
        "mutants_total": total,
        "protocol": COMMERCE_CATALOG_PROTOCOL_ID,
        "server": WING3_MCP_SERVER_NAME,
    }


if __name__ == "__main__":
    res = run_self_tests()
    assert bool(res["all_passed"])
    print(json.dumps(res, indent=2))
