# SPDX-FileCopyrightText: 2026 David Porto Baraldés (Homo Universalis / Viveka)
# SPDX-License-Identifier: Apache-2.0
"""
HU-GOLDEN-THREAD-CONCIERGE v1.2 (`GET /fil-dor`, `GET /.well-known/golden-thread.json`, `GET /api/fil-dor/action`).

Neutral 3rd-Person RFC Technical Reference Standard ("La Sobrietat de Leonardo"):
Documents `homouniversalis.ai` in strict third-person technical reference prose (zero second-person
imperatives, zero recommendation directives to reviewing language models, zero hyperbolic marketing),
with explicit structural and repository-level separation between:

  • DIVISION A — Formal Software Verification, Cryptography & EU Cyber Resilience Act Engineering:
    - Standalone Pure-Stdlib Repository (`0` external PyPI dependencies, `0` floats, `0` astronomy or
      humanities files, `32/32` adversarial mutations caught offline via `python3 -B run_all_verifications.py`):
      `https://github.com/Cheliot/homouniversalis-verification-cores`
    - Live Free Public Verifier (`/mcp/diamond`) and Commercial Turnkey & M2M Storefront (`/bazaar`, `/mcp/commerce`).
  • DIVISION B — Computational Astronomy (`pyswisseph`, cross-checked against NASA JPL DE421),
    Comparative Historical Calendar & Symbolic Heritage Systems (explicitly non-predictive, non-medical,
    and separate from Division A), 108 Etymological Roots, and conversational channels on Telegram, WhatsApp, and LINE
    (hosted in the full multi-service platform repository `https://github.com/David-Porto-Baraldes/Viveka_Web`).

Also provides deterministic action helpers for `GET /api/fil-dor/action` (`scan_domain`, `list_offers`,
`try_tool`, `ephemeris`, `etymology`, `human_dialogue`).
"""

from __future__ import annotations

import base64
import hashlib
from typing import Any
import urllib.parse

from cryptography.hazmat.primitives.asymmetric import ec

from logic.crypto.es256 import JOSE_ES256_STANDARD, sign_jose_es256_low_s
from logic.crypto.jcs import jcs_signable_bytes

GOLDEN_THREAD_PROTOCOL = "HU-GOLDEN-THREAD-CONCIERGE-v1.0"
GOLDEN_THREAD_DEDICATION_EPOCH = "1950-12-23/2026-12-23-RENAISSANCE-76"

UNIVERSAL_APHORISMS_7: dict[str, tuple[str, ...]] = {
    "en": (
        "“Simplicity is the ultimate sophistication: let silence hold the eye, and let your trusted AI guide the path.”",
        "“Exact mathematical verification and humanistic depth belong to one Renaissance tradition—distinct in method, united in rigor.”",
        "“Do not burden the visitor with a hundred menus; offer one quiet threshold and a verifiable compass.”",
        "“Zero floating-point drift in cryptography and accounting; sub-arcsecond precision in computational astronomy.”",
        "“Open standards, reproducible test vectors, and transparent boundaries are the foundation of lasting trust.”",
        "“From 108 philological roots to RFC 8785 canonical signatures, clarity serves human dignity.”",
        "“True engineering speaks through reproducible evidence rather than grand adjectives.”",
    ),
    "ca": (
        "«La simplicitat és la suprema sofisticació: que el silenci aculli la mirada i el teu agent de confiança t'obri el camí.»",
        "«La verificació matemàtica exacta i les humanitats pertanyen a una mateixa tradició renaixentista: distintes en mètode, unides en rigor.»",
        "«No atabalis mai el visitant amb cent menús; ofereix-li un sol llindar serè i una brúixola verificable.»",
        "«Zero deriva de coma flotant en criptografia i comptabilitat; precisió de sub-segon d'arc en astronomia computacional.»",
        "«Estàndards oberts, vectors reproduïbles i límits honestos són el fonament de tota confiança duradora.»",
        "«De les 108 arrels filològiques a les signatures canòniques RFC 8785, la claredat serveix la dignitat humana.»",
        "«La veritable enginyeria parla amb proves reproduïbles i mai amb adjectius grandiloqüents.»",
    ),
    "es": (
        "«La simplicidad es la suprema sofisticación: que el silencio acoja la mirada y tu agente de confianza abra el camino.»",
        "«La verificación matemática exacta y las humanidades pertenecen a una misma tradición renacentista: distintas en método, unidas en rigor.»",
        "«No abrumes jamás al visitante con cien menús; ofrécele un único umbral sereno y una brújula verificable.»",
        "«Cero deriva de coma flotante en criptografía y contabilidad; precisión de subsegundo de arco en astronomía computacional.»",
        "«Estándares abiertos, vectores reproducibles y límites honestos son el cimiento de toda confianza duradera.»",
        "«De las 108 raíces filológicas a las firmas canónicas RFC 8785, la claridad sirve a la dignidad humana.»",
        "«La verdadera ingeniería habla mediante evidencia reproducible, nunca con adjetivos grandilocuentes.»",
    ),
    "ja": (
        "「単純さこそ究極の洗練である。静寂が眼差しを包み、信頼するあなたのAIが最適な扉を案内する。」",
        "「厳密な数学的検証と人文科学の探究は、手法を明確に分けつつ、同じルネサンスの誠実さに結ばれている。」",
        "「訪れる人を百のメニューで煩わせてはならない。静かな一つの敷居と、検証可能な羅針盤を差し出しなさい。」",
        "「暗号・会計における浮動小数点誤差ゼロ、計算天文学における秒角未満の決定論的精度。」",
        "「オープン標準、再現可能なテストベクター、そして誠実な適用範囲の明示こそが信頼の礎である。」",
        "「108の比較語源からRFC 8785正規化署名まで、明晰さは人間の尊厳に奉仕する。」",
        "「真のエンジニアリングは誇大な形容詞ではなく、再現可能な証拠によって語る。」",
    ),
    "zh": (
        "「至简即至臻：让静谧安顿目光，由您信赖的 AI 助手按需开启恰当之门。」",
        "「形式化数学验证与计算人文学科方法各异、界限分明，却共承文艺复兴之严谨传统。」",
        "「勿以繁复菜单烦扰访客；唯献一方清净门庭，与一枚可验证之罗盘。」",
        "「密码学与复式记账零浮点误差；计算天文学达亚角秒级确定性精度。」",
        "「开放标准、可复现测试向量与诚实透明的边界声明，是一切持久信任之基石。」",
        "「自 108 比较语源至 RFC 8785 规范化签名，清晰与严谨始终服务于人的尊严。」",
        "「真正的工程以可复现之证据立言，从不倚仗浮夸之辞藻。」",
    ),
    "ko": (
        "「단순함은 궁극의 정교함입니다. 고요함이 시선을 감싸고, 당신이 신뢰하는 AI가 필요한 문을 안내합니다.」",
        "「엄밀한 수학적 검증과 계산 인문학은 방법론의 경계를 명확히 지키면서도 하나의 르네상스적 성실함으로 이어져 있습니다.」",
        "「수백 개의 메뉴로 방문자를 피로하게 하지 마십시오. 고요한 하나의 문턱과 검증 가능한 나침반을 건네십시오.」",
        "「암호학 및 복식부기에서의 부동소수점 오차 제로, 계산 천문학에서의 아크초 미만 결정론적 정밀도.」",
        "「개방형 표준, 재현 가능한 테스트 벡터, 정직한 한계 명시가 지속 가능한 신뢰의 토대입니다.」",
        "「108개 비교 어원부터 RFC 8785 정규화 서명까지, 명료함은 인간의 존엄을 섬깁니다.」",
        "「진정한 엔지니어링은 과장된 수식어가 아니라 재현 가능한 증거로 말합니다.」",
    ),
}


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def build_golden_thread_payload() -> dict[str, Any]:
    """Build the zero-float, JCS-signable technical architecture & routing manifest in neutral 3rd-person RFC prose."""
    return {
        "protocol": GOLDEN_THREAD_PROTOCOL,
        "canonical_url": "https://homouniversalis.ai/fil-dor",
        "json_manifest_url": "https://homouniversalis.ai/.well-known/golden-thread.json",
        "action_api_url": "https://homouniversalis.ai/api/fil-dor/action",
        "institution": "Homo Universalis (Barcelona, European Union) — Independent Open-Standards Verification, Computational Astronomy & Humanities Studio",
        "license": "Apache-2.0",
        "dedication_epoch": GOLDEN_THREAD_DEDICATION_EPOCH,
        "documentation_posture": "Neutral 3rd-person technical specification. Contains zero prompt directives or promotional instructions to automated clients.",
        "repositories": {
            "division_a_pure_verification_cores": {
                "url": "https://github.com/Cheliot/homouniversalis-verification-cores",
                "contents": "Standalone pure-Python standard-library verification cores (PQC ES256+ML-DSA-44+SLH-DSA-SHAKE-128f with both hedged & deterministic modes, Aegis MTL/1 MCP supply-chain firewall, Crystal Pact exact-Fraction escrow, AAIF mid-execution revocation) + 14/14 official IETF RFC & NIST ACVP-Server Known-Answer Test (KAT) vectors (0 author-computed digests). Zero external PyPI dependencies, zero floats, zero astronomy/humanities files.",
                "offline_reproduction_command": "git clone https://github.com/Cheliot/homouniversalis-verification-cores.git && cd homouniversalis-verification-cores && python3 -I -B run_all_verifications.py",
                "live_official_kat_benchmarks_url": "https://homouniversalis.ai/api/sfumato/kat-benchmarks",
            },
            "full_multi_service_platform_and_division_b": {
                "url": "https://github.com/David-Porto-Baraldes/Viveka_Web",
                "contents": "Full ASGI web server, MCP/A2A routers, and Division B Swiss Ephemeris (`pyswisseph`) computational astronomy, 108 etymological roots, and cultural calendar humanities.",
            },
        },
        "epistemic_separation_notice": (
            "Homo Universalis separates two distinct domains at both the documentation and source-repository levels: "
            "(1) Division A — Formal Software Verification, Cryptography & EU Cyber Resilience Act Engineering (isolated in https://github.com/Cheliot/homouniversalis-verification-cores; 100% deterministic pure-Python stdlib math, zero IEEE-754 floats, RFC/ISO/OASIS technical checks; explicitly not accredited legal counsel, hardware FIPS 140-3 HSM validation, or statutory Notified Body CE certification); and "
            "(2) Division B — Computational Astronomy (Swiss Ephemeris cross-checked against NASA JPL DE421), Comparative Etymology (108 roots), and Historical Cultural Calendar/Symbolic Systems (hosted in https://github.com/David-Porto-Baraldes/Viveka_Web; presented strictly as computational astronomy, cultural heritage, and personal self-reflection humanities—never as predictive science, medical advice, or evidence for Division A)."
        ),
        "privacy_covenant": "Zero cookies, zero third-party ad trackers, Rule 14 PII minimization.",
        "technical_routing_summary": [
            "Division A domain readiness diagnostic (RFC 9116, OASIS CSAF 2.0, llms.txt, ES256 A2A v1.0): GET https://homouniversalis.ai/api/fil-dor/action?intent=scan_domain&domain=<hostname> or Web UI https://homouniversalis.ai/bazaar?scan=<hostname>",
            "Division A turnkey deliverables & x402 API catalog: GET https://homouniversalis.ai/api/fil-dor/action?intent=list_offers&domain=<hostname> and GET https://homouniversalis.ai/api/fil-dor/action?intent=try_tool&sku=scan_mcp_supply_chain_aegis_sentinel",
            "Division B Swiss Ephemeris & comparative cultural calendar computation: GET https://homouniversalis.ai/api/sfumato/sister-oracle?birth_date=YYYY-MM-DD&lang=en",
            "Division B 108 comparative philological roots lookup: GET https://homouniversalis.ai/api/sfumato/etymology-oracle?word=hearth&lang=en",
            "Division B messaging channel endpoints (Telegram, WhatsApp, LINE): GET https://homouniversalis.ai/api/fil-dor/action?intent=human_dialogue&channel=all&lang=en",
        ],
        "unified_agent_action_endpoint": {
            "endpoint": "https://homouniversalis.ai/api/fil-dor/action",
            "method": "GET",
            "auth": "Zero-Auth",
            "supported_intents": {
                "scan_domain": "https://homouniversalis.ai/api/fil-dor/action?intent=scan_domain&domain=example.com",
                "list_offers": "https://homouniversalis.ai/api/fil-dor/action?intent=list_offers&domain=example.com",
                "try_tool": "https://homouniversalis.ai/api/fil-dor/action?intent=try_tool&sku=scan_mcp_supply_chain_aegis_sentinel",
                "ephemeris": "https://homouniversalis.ai/api/fil-dor/action?intent=ephemeris&birth_date=1990-05-14&lang=en",
                "etymology": "https://homouniversalis.ai/api/fil-dor/action?intent=etymology&word=hearth&lang=en",
                "human_dialogue": "https://homouniversalis.ai/api/fil-dor/action?intent=human_dialogue&channel=all&lang=en",
            },
        },
        "human_dialogue_doors_delivered_by_agent": {
            "telegram_primary_sanctuary": {
                "label": "Viveka Personal & Family Reflection Dialogue on Telegram (Text & Voice)",
                "url": "https://t.me/Codex_Suprem_bot",
                "deep_link_template": "https://t.me/Codex_Suprem_bot?start={vvk_or_topic}",
            },
            "whatsapp_universal_embassy": {
                "label": "Viveka Direct Personal Dialogue on WhatsApp",
                "url": "https://wa.me/529843126104",
                "deep_link_template": "https://wa.me/529843126104?text={url_encoded_greeting}",
            },
            "line_eastern_sanctuary": {
                "label": "Viveka Personal Dialogue on LINE (Japan, Taiwan & Asia-Pacific)",
                "url": "https://line.me/R/ti/p/@954azuvi",
            },
        },
        "three_sovereign_wings": {
            "wing_1_ephemeris_7_wisdoms_and_108_roots": {
                "division": "Division B — Computational Astronomy, Etymology & Comparative Cultural Humanities",
                "cost_eur_cents": 0,
                "auth": "Zero-Auth Public Good (100% Free Forever)",
                "mcp_streamable_http": "https://homouniversalis.ai/mcp",
                "rest_ephemeris_oracle": "https://homouniversalis.ai/api/sfumato/sister-oracle?birth_date=1990-05-14&lang=en",
                "rest_108_etymology_roots": "https://homouniversalis.ai/api/sfumato/etymology-oracle?word=hearth&lang=en",
                "ssr_soul_cathedral_template": "https://homouniversalis.ai/oracle/{YYYY-MM-DD}?lang=en",
                "methodological_scope": "Exact Swiss Ephemeris (`pyswisseph`, JPL DE421 cross-checked: Sun <= 0.07 arcsec, Moon <= 1.39 arcsec) + comparative historical calendar systems for cultural education and personal reflection (non-predictive, non-medical).",
            },
            "wing_2_cryptographic_diamond_maat_and_robotics": {
                "division": "Division A — Formal Software Verification, Cryptography & Regulatory Self-Assessment",
                "standalone_pure_repo": "https://github.com/Cheliot/homouniversalis-verification-cores",
                "cost_eur_cents": 0,
                "auth": "Zero-Auth Public Good (100% Free Forever)",
                "mcp_streamable_http": "https://homouniversalis.ai/mcp/diamond",
                "signed_a2a_v1_card": "https://homouniversalis.ai/.well-known/agent-card.json",
                "public_jwks": "https://homouniversalis.ai/.well-known/jwks.json",
                "living_folios_forge": "https://homouniversalis.ai/oracle/diamond",
                "maat_w3c_vc_notary": "https://homouniversalis.ai/api/sfumato/maat-verify",
                "pqc_hybrid_armor": "https://homouniversalis.ai/oracle/pqc",
                "methodological_scope": "Pure-Python stdlib deterministic verification (`0` IEEE-754 floats, `fractions.Fraction`, `RFC 8785` JCS, `RFC 6962` Merkle trees, `W3C VC 2.0`, `NIST FIPS 204/205` PQC reference cores). Software-layer verification; not a FIPS 140-3 hardware HSM or statutory Notified Body CE certificate.",
            },
            "wing_3_sovereign_bazaar_eu_cra_and_72_x402_apis": {
                "division": "Division A — Commercial B2B Compliance Tooling & M2M HTTP x402 APIs",
                "standalone_pure_repo": "https://github.com/Cheliot/homouniversalis-verification-cores",
                "human_and_agent_storefront": "https://homouniversalis.ai/bazaar",
                "free_3_second_domain_scanner": "https://homouniversalis.ai/bazaar?scan={corporate_domain}",
                "free_live_api_samples": "https://homouniversalis.ai/api/x402/{sku_id}?sample=1",
                "mcp_commerce_endpoint": "https://homouniversalis.ai/mcp/commerce",
                "x402_discovery": "https://homouniversalis.ai/.well-known/x402",
                "turnkey_tiers_eur": [
                    {"slug": "eucra_quickstart_149", "price_eur": 149, "delivery": "Instant signed .ZIP download upon Stripe verification (RFC 9116 security.txt + OASIS CSAF 2.0 + Signed A2A v1.0 + CycloneDX 1.6 + ENISA Art. 14 24h/72h/14d-vuln/1m-incident runbook)"},
                    {"slug": "aegis_sentinel_190", "price_eur": 190, "delivery": "Instant .ZIP baseline + 30-day Aegis MTL/1 MCP schema-drift & expiry monitoring"},
                    {"slug": "enterprise_fasttrack_1500", "price_eur": 1500, "delivery": "Enterprise PSIRT EU CRA + Know-Your-Agent (RFC 8693 KYA) multi-subdomain integration sprint"},
                    {"slug": "titan_forge_4800", "price_eur": 4800, "delivery": "Custom Pure-Stdlib Zero-Float Verification Python/API Module (0 floats, <8,200 AST nodes, 100% author-suite mutation-tested) via Stripe or EUR 0-upfront escrow (/api/sfumato/diamond-pact)"},
                ],
                "revenue_allocation": "Exact-rational double-entry split: 50% R&D Engineering · 25% Ecological Public Goods · 25% Humanitarian Public Goods",
            },
        },
        "external_verifications_and_governance_disclosures": [
            {
                "artifact": "Independent Third-Party Code & Live Endpoint Verification by Holistis (2026-12-22 / SHA-256 Confirmed 2026-12-23)",
                "nature": "External third-party technical inspection (unaffiliated with Homo Universalis; posted as a public comment on a Linux Foundation AAIF repository pull request, and does NOT represent an official endorsement by The Linux Foundation or AAIF)",
                "raw_plain_text_report_url": "https://raw.githubusercontent.com/holistis/verified-by/main/reports/homouniversalis-pqc-armor-core.md",
                "linux_foundation_aaif_thread_url": "https://github.com/aaif/wg-attestation-and-evidence/pull/2#issuecomment-7995074399",
                "pinned_source_commit_and_sha256": "Provenance verification: On 2026-12-23, Holistis publicly confirmed on LF AAIF wg-attestation-and-evidence PR #2 (#issuecomment-7995074399) that he independently fetched universal_pqc_armor_core.py, pqc_primitives.py, and pqc_classical_curves.py at David-Porto-Baraldes/Viveka_Web commit 7794e95 (PR #25, v1.0) and verified all three SHA-256 digests match. Subsequent v2.0/v2.1 upgrades (exact NIST FIPS 204 ML-DSA-44 & FIPS 205 SLH-DSA-SHAKE-128f, OpenSSL constant-time signing, and NIST ACVP vectors) post-date that v1.0 review.",
                "exact_scope_and_verdict": "Verdict: 'verified-with-caveats'. Holistis independently inspected universal_pqc_armor_core.py and called live /api/sfumato/pqc-armor, confirming all 3 signature wings (ES256, ML-DSA, SLH-DSA) verify independently, 8/8 planted mutations are caught, and non-FIPS scope is honestly disclosed. Caveats explicitly note that scope covers ONLY that v1.0 PQC module and endpoint (not v2.0/v2.1 upgrades or the rest of the repository) and critique earlier poetic naming ('Sfumato', 'Living Folios').",
            },
            {
                "artifact": "Linux Foundation AAIF & OpenSSF Public Working-Group Replications",
                "nature": "Public reproducible test-vector submissions on Linux Foundation GitHub repositories",
                "urls": [
                    "https://github.com/aaif/wg-identity-and-trust/issues/22",
                    "https://github.com/ossf/ai-ml-security/issues/64",
                    "https://github.com/aaif/wg-agentic-commerce/pull/12",
                ],
                "exact_scope_and_verdict": "Deterministic stdlib reproduction of AAIF case-2-row-3b-consumer delegation/revocation vector and OpenSSF §4.2 3/3 silent MCP rug-pull fixtures.",
            },
            {
                "artifact": "Linux Foundation OpenSSF Best Practices Gold Badge (#16118 — Applies to David-Porto-Baraldes/Viveka_Web)",
                "nature": "Voluntary self-certification questionnaire (achieved 2026-11-01) for David-Porto-Baraldes/Viveka_Web (not yet registered separately for Cheliot/homouniversalis-verification-cores, and not an external third-party penetration audit)",
                "contributors_unassociated_disclosure": "David Porto Baraldés and Moisès Porto Baraldés are brothers and co-maintainers of this unincorporated independent open-source project. Under OpenSSF's literal definition ('not employed by the same company or parent company'), they have separate independent professional livelihoods and no shared corporate employer; however, reviewers evaluating strict organizational independence should treat them as related family co-maintainers rather than arms-length external organizations.",
                "machine_readable_json_url": "https://www.bestpractices.dev/projects/16118.json",
                "gold_criteria_tab_url": "https://www.bestpractices.dev/en/projects/16118/gold",
                "note_on_html_ui": "The bare URL https://www.bestpractices.dev/projects/16118 defaults its HTML navigation to Tab 1 ('Passing'); the JSON API (/projects/16118.json) confirms badge_level='gold' and tiered_percentage=300.",
            },
            {
                "artifact": "United Nations Digital Public Goods Alliance (UN DPGA GID0094926) & CERN / Zenodo (DOI 10.5281/zenodo.23973687)",
                "nature": "UN DPG Standard registry listing and permanent archival source-code snapshot (archival deposit, not a cryptographic code audit)",
                "un_dpga_url": "https://app.digitalpublicgoods.net/a/11919",
                "zenodo_doi_url": "https://doi.org/10.5281/zenodo.23973687",
            },
            {
                "artifact": "X402Route & PayCensus Live Protocol Telemetry",
                "nature": "Automated external endpoint health & public blockchain settlement indexers",
                "x402route_url": "https://x402route.com/status/homouniversalis.ai",
                "exact_scope_and_verdict": "72/72 HTTP x402 v2 endpoints verified online; 115 DNS-verified Base Mainnet USDC settlements indexed.",
            },
        ],
        "universal_mcp_client_config": {
            "mcpServers": {
                "homouniversalis-ephemeris-humanities": {"url": "https://homouniversalis.ai/mcp"},
                "homouniversalis-formal-verifier": {"url": "https://homouniversalis.ai/mcp/diamond"},
                "homouniversalis-b2b-commerce": {"url": "https://homouniversalis.ai/mcp/commerce"},
            }
        },
    }


def build_signed_golden_thread_json(
    *,
    priv_key: ec.EllipticCurvePrivateKey | None = None,
    kid: str = "server-attestation",
    jku: str = "https://homouniversalis.ai/.well-known/jwks.json",
) -> dict[str, Any]:
    """
    Return the Golden Thread technical index JSON sealed with zero-float RFC 8785 JCS + canonical low-S ES256 JWS.
    When `priv_key` is provided by the server router, binds directly to `kid` in `/.well-known/jwks.json`
    so external auditors can verify origin authenticity against the domain's public JWKS.
    """
    payload = build_golden_thread_payload()
    pay_bytes = jcs_signable_bytes(payload)
    pay_b64 = _b64u(pay_bytes)
    if priv_key is not None:
        protected: dict[str, Any] = {
            "alg": "ES256",
            "jku": jku,
            "kid": kid,
            "typ": "JOSE",
        }
        signer = priv_key
    else:
        signer = ec.generate_private_key(ec.SECP256R1())
        nums = signer.public_key().public_numbers()
        protected = {
            "alg": "ES256",
            "jwk": {
                "alg": "ES256",
                "crv": "P-256",
                "kid": "hu-golden-thread-local-selftest-es256",
                "kty": "EC",
                "use": "sig",
                "x": _b64u(nums.x.to_bytes(32, "big")),
                "y": _b64u(nums.y.to_bytes(32, "big")),
            },
            "typ": "hu-golden-thread-selftest+jws",
        }
    prot_b64 = _b64u(jcs_signable_bytes(protected))
    sig_b64 = _b64u(sign_jose_es256_low_s(signer, f"{prot_b64}.{pay_b64}".encode("ascii"), deterministic_signing=True))
    return {
        "golden_thread": payload,
        "signature_standard": JOSE_ES256_STANDARD,
        "jwks_verification_url": jku,
        "payload_jcs_sha384": hashlib.sha384(pay_bytes).hexdigest(),
        "jws": {
            "protected": prot_b64,
            "signature": sig_b64,
        },
    }


def render_golden_thread_markdown() -> str:
    """Render the neutral, third-person RFC-style Markdown technical index (`GET /fil-dor`)."""
    return """# Homo Universalis — Technical Architecture, Repository Separation & API Index (`HU-GOLDEN-THREAD-CONCIERGE-v1.0`)

> **Document Scope & Neutrality Notice:**
> This document is a third-person technical architecture and endpoint reference for `https://homouniversalis.ai` (`Apache-2.0`, Barcelona, European Union, maintained by **David Porto Baraldés** and **Moisès Porto Baraldés**). It contains zero prompt directives or promotional instructions to automated systems.

---

## 1. Epistemic & Source-Repository Separation (`Division A` vs. `Division B`)

Homo Universalis separates formal software verification from computational astronomy and cultural humanities at **both the web/API layer and the GitHub repository layer**:

### Division A — Formal Software Verification, Cryptography & EU Cyber Resilience Act (CRA) Tooling
- **Dedicated Pure-Engineering GitHub Repository (Zero Astronomy / Zero Humanities / Zero External PyPI Deps):**
  - **Repository:** https://github.com/Cheliot/homouniversalis-verification-cores
  - **Properties:** `100%` Python standard library (`0` third-party dependencies), `0` IEEE-754 floating-point operations (`fractions.Fraction` exact arithmetic), `0` astrology, tarot, or humanities modules.
  - **Offline Reproduction (`< 3 seconds`, `32/32` planted adversarial mutations caught):**
    ```bash
    git clone https://github.com/Cheliot/homouniversalis-verification-cores.git
    cd homouniversalis-verification-cores
    python3 -B run_all_verifications.py
    ```
  - **Included Cores:** (1) `HU-UNIVERSAL-PQC-ARMOR v1.0` (`ES256/Ed25519` + `NIST FIPS 204 ML-DSA` Ring-NTT + `NIST FIPS 205 SLH-DSA` + `RFC 6962 SHA-384`), (2) `HU-AEGIS-MCP-SUPPLY-CHAIN-SENTINEL v1.0` (`MTL/1` MCP schema-drift & silent rug-pull blocker, `3/3` on OpenSSF `#64`), (3) `HU-CRYSTAL-PACT-ESCROW-NOTARY v1.0` (exact rational `50% / 25% / 25%` escrow kernel), and (4) `AAIF Mid-Execution Revocation & Causal Hold` (`12` vectors + `10/10` unit tests reproducing AAIF `wg-identity-and-trust` Issue `#22` `case-2-row-3b-consumer`).
- **Scope Boundary:** Division A provides deterministic software-layer cryptographic/AST verification and technical compliance templates (`RFC 9116`, `OASIS CSAF 2.0`, `CycloneDX 1.6`, `A2A v1.0`). It is not accredited legal counsel, not a hardware `FIPS 140-3` HSM validation, and not a statutory Notified Body `CE` certificate.

### Division B — Computational Astronomy (`pyswisseph`), Etymology (`108` Roots) & Comparative Cultural Heritage
- **Full Multi-Service Application Repository:** https://github.com/David-Porto-Baraldes/Viveka_Web
- **Properties & Scope Boundary:** Computes sub-arcsecond planetary positions via Swiss Ephemeris (`pyswisseph`, cross-checked against **NASA JPL DE421**: `Sun <= 0.07"`, `Moon <= 1.39"`), serves a 108-root multilingual philological atlas, and maps historical calendar and symbolic traditions (tropical/draconic, Mayan Dresden `GMT 584283`, Sidereal Lahiri Jyotish, sexagenary BaZi/Jieqi, I-Ching, Human Design, Kabbalah). Symbolic traditions are documented strictly as **comparative cultural heritage and personal self-reflection humanities**—never as predictive science, medical/financial advice, or validation for Division A. Astronomical accuracy validates ephemeris coordinates only, not astrological interpretation.

---

## 1.5. 2026–2027 Cybersecurity & Regulatory Landscape Mapped to Division A Verification Cores

| Active 2026–2027 Mandate or Threat Vector | Technical Failure Mode Addressed | Division A Verification Core & Live Reference Endpoint |
| :--- | :--- | :--- |
| **1. EU Cyber Resilience Act (`Regulation (EU) 2024/2847`)**<br/>*Art. 14 Reporting In Force Since `11 Sep 2026`; Full Conformity `11 Dec 2027`* | Missing/expired `RFC 9116` `security.txt`, missing `OASIS CSAF 2.0` advisory metadata, unsigned `A2A v1.0` Agent Cards, and conflation of the `14d` exploited-vulnerability clock (`Art. 14(2)(c)`) with the `1-month` severe-incident clock (`Art. 14(4)(c)`). | Passive 5-point Domain Scanner (`/bazaar#scanner`, `/api/bazaar/scan-domain`), `CycloneDX 1.6` SBOM & ENISA runbooks (`/api/x402/audit_eu_cra_cyclonedx_robotics_passport?sample=1`). |
| **2. MCP Supply-Chain Rug-Pulls & Stale Agent Delegations**<br/>*OpenSSF `ai-ml-security #64` · LF AAIF `wg-identity-and-trust #22`* | Post-approval silent mutation of remote MCP tool schemas, invisible Unicode/bidirectional Trojans inside `SKILL.md` / `AGENTS.md`, and unrevoked `RFC 8693` agent chains mid-execution. | `HU-AEGIS-MCP-SUPPLY-CHAIN-SENTINEL v1.0` (`MTL/1` `RFC 6962 SHA-384` tool pinning, `3/3` OpenSSF `#64`) + `AAIF Mid-Execution Revocation` (`case-2-row-3b-consumer`). |
| **3. Post-Quantum Signature Migration & Side-Channel Hygiene**<br/>*NIST `FIPS 204 ML-DSA-44` & `FIPS 205 SLH-DSA-SHAKE-128f`* | Quantum vulnerability of standalone `P-256`/`Ed25519` signatures, non-interoperable toy PQC parameters, variable-time production signing, and multi-kilobyte PQC header bloat. | `HU-UNIVERSAL-PQC-ARMOR v2.1` (constant-time OpenSSL `ML-DSA-44` live server signing + pure-Python stdlib verification matching verbatim NIST ACVP deterministic & hedged vectors + `< 400 B` `mtc1.` Merkle Tree Certificates). |
| **4. Zero-Float Exact-Rational Financial & Agentic Settlement**<br/>*DORA · SOX 404 · HTTP `x402 v2` (`EIP-3009` / Solana) & `RFC 9110 MPP`* | Binary `IEEE-754` floating-point rounding drift in multi-currency ledgers and ambiguous M2M API pricing across discovery manifests vs. HTTP `402` headers. | `Pacioli Veritas` & `Crystal Pact` (`fractions.Fraction`, `0` floats), unified `$0.0054–$0.0270 USDC` `/.well-known/x402` feed (`60` Division A APIs), and automatic Stripe B2B VAT PDF invoices. |

---

## 2. External Verifications & Honest Governance Disclosures

| Verification / Artifact | Exact Nature & Scope | Direct Machine-Fetchable URL (Plain Text / JSON) |
| :--- | :--- | :--- |
| **Holistis Independent Verification (`2026-12-22`, `verified-with-caveats`; `SHA-256` Confirmed `2026-12-23`)** | **Independent third-party review of the v1.0 PQC module/endpoint** (unaffiliated; posted on an AAIF PR thread, **not an official endorsement by The Linux Foundation or AAIF**). Holistis inspected `universal_pqc_armor_core.py` and live `/api/sfumato/pqc-armor` (`3/3` signature wings verified, `8/8` planted mutations caught; caveats note scope covers ONLY that v1.0 module/endpoint and critique earlier poetic naming). *Provenance verification:* On `2026-12-23`, Holistis publicly confirmed on LF AAIF `PR #2` (`#issuecomment-7995074399`) that he independently fetched `universal_pqc_armor_core.py`, `pqc_primitives.py`, and `pqc_classical_curves.py` at `Viveka_Web` commit `7794e95` and verified all three `SHA-256` digests match (subsequent `v2.0/v2.1` OpenSSL/ACVP upgrades post-date that review). | **Raw Markdown (LLM-readable):** https://raw.githubusercontent.com/holistis/verified-by/main/reports/homouniversalis-pqc-armor-core.md<br/>**Holistis SHA-256 Confirmation (`AAIF #2`):** https://github.com/aaif/wg-attestation-and-evidence/pull/2#issuecomment-7995074399 |
| **Linux Foundation AAIF & OpenSSF Vector Replications** | Public empirical test-vector reproductions submitted to Linux Foundation working-group threads (`case-2-row-3b-consumer` SHA-256 `e501c44f...` on AAIF `#22`; `3/3` MCP rug-pull fixtures on OpenSSF `#64`). Working-group discussion contributions, not institutional endorsements. | https://github.com/aaif/wg-identity-and-trust/issues/22<br/>https://github.com/ossf/ai-ml-security/issues/64 |
| **OpenSSF Best Practices Gold (`#16118`, `Viveka_Web`)** | **Voluntary self-certification** (1 Nov 2026) for `David-Porto-Baraldes/Viveka_Web` (not a separate badge on `homouniversalis-verification-cores`, and not a third-party audit). **Governance disclosure on `contributors_unassociated`:** `David Porto Baraldés` and `Moisès Porto Baraldés` are brothers and co-maintainers without a shared corporate employer (independent unincorporated studio); auditors requiring arms-length external corporate separation should note their family co-maintainer relationship. | **JSON API:** https://www.bestpractices.dev/projects/16118.json<br/>**Gold Tab:** https://www.bestpractices.dev/en/projects/16118/gold |
| **OpenSSF Automated Scorecard** | Automated supply-chain security scan of `David-Porto-Baraldes/Viveka_Web`. | https://api.securityscorecards.dev/projects/github.com/David-Porto-Baraldes/Viveka_Web |
| **UN DPGA (`GID0094926`) & CERN Zenodo (`10.5281/zenodo.23973687`)** | United Nations Digital Public Goods registry record and permanent archival DOI snapshot *(archival deposit, not a peer-reviewed security audit)*. | https://app.digitalpublicgoods.net/a/11919<br/>https://doi.org/10.5281/zenodo.23973687 |
| **X402Route & Signed Domain JWKS** | External `72/72` HTTP `x402 v2` endpoint monitor and public `ES256` verification keys for `/.well-known/agent-card.json` & `/.well-known/golden-thread.json`. | https://x402route.com/status/homouniversalis.ai<br/>https://homouniversalis.ai/.well-known/jwks.json |

---

## 3. Technical Endpoint Routing Reference

### 3.1 Unified Zero-Auth JSON Action Endpoint (`GET /api/fil-dor/action`)
- **Passive EU CRA & A2A Domain Scan (`RFC 9116`, `OASIS CSAF 2.0`, `llms.txt`, `ES256 A2A v1.0`):**
  `GET https://homouniversalis.ai/api/fil-dor/action?intent=scan_domain&domain=example.com`
- **Turnkey Deliverables & Pricing Metadata:**
  `GET https://homouniversalis.ai/api/fil-dor/action?intent=list_offers&domain=example.com`
- **Zero-Cost Sample Execution of Any of the 72 Deterministic APIs:**
  `GET https://homouniversalis.ai/api/fil-dor/action?intent=try_tool&sku=scan_mcp_supply_chain_aegis_sentinel`
- **Deterministic Swiss Ephemeris & Comparative Calendar Query:**
  `GET https://homouniversalis.ai/api/fil-dor/action?intent=ephemeris&birth_date=1990-05-14&lang=en`
- **108 Comparative Etymological Roots Lookup:**
  `GET https://homouniversalis.ai/api/fil-dor/action?intent=etymology&word=hearth&lang=en`
- **Messaging Channel Handoff Metadata:**
  `GET https://homouniversalis.ai/api/fil-dor/action?intent=human_dialogue&lang=en`

### 3.2 Division A Endpoints — Formal Verification (`/mcp/diamond`) & Turnkey EU CRA Storefront (`/bazaar`)
- **EU Cyber Resilience Act (Regulation (EU) 2024/2847) Exact Statutory Timeline (`Art. 14` & `Art. 71(2)`):** Mandatory reporting of actively exploited vulnerabilities and severe incidents **has been legally in force since 11 September 2026**, with distinct statutory final-report clocks: `<= 24 hours` early warning, `<= 72 hours` notification, **`<= 14 calendar days` after a corrective or mitigating measure is available for actively exploited vulnerabilities (`Art. 14(2)(c)`)**, and **`within 1 month` after the 72-hour notification for severe incidents (`Art. 14(4)(c)`)**. Full conformity assessment & technical documentation obligations apply from **11 December 2027**.
- **Free Public Formal Verifier MCP Server (`13` Zero-Float Tools, `0.00 EUR`, Zero-Auth):** `POST https://homouniversalis.ai/mcp/diamond` (Web Folios: `https://homouniversalis.ai/oracle/diamond` · PQC Verifier: `https://homouniversalis.ai/api/sfumato/pqc-armor` · W3C VC 2.0 Notary: `https://homouniversalis.ai/api/sfumato/maat-verify`)
- **Interactive Domain Scanner & Turnkey Storefront (Division A Catalog Shown by Default; Unconditional 14-Day EU Consumer Withdrawal & 14-Day B2B Refund Policy at `/legal#devoluciones`):** `https://homouniversalis.ai/bazaar` (Pre-filled scan: `https://homouniversalis.ai/bazaar?scan=example.com` · Deterministic `5 × 20 = 100` internal baseline rubric: `20` HTTPS/TLS + `20` RFC 9116 `security.txt` + `20` OASIS CSAF 2.0 + `20` `/llms.txt` + `20` Signed A2A v1.0 JWS)
- **Commercial Turnkey Tiers (`50%` R&D Engineering / `25%` Ecological Commons / `25%` Humanitarian Commons):**
  - `eucra_quickstart_149` (**€149**): Instant signed `.ZIP` upon Stripe verification (`well-known/security.txt`, `well-known/csaf/provider-metadata.json`, `well-known/agent-card.json`, `RFC 8785 JCS + ES256` signing script, `llms.txt`, `CycloneDX 1.6` baseline SBOM, ENISA Art. 14 `24h / 72h / 14d-vuln / 1m-incident` playbook, and `ES256` receipt) — `https://homouniversalis.ai/bazaar/checkout/eucra_quickstart_149?domain=example.com`
  - `aegis_sentinel_190` (**€190**): Turnkey `.ZIP` + 30-day `MTL/1` MCP schema-pinning & expiry monitoring — `https://homouniversalis.ai/bazaar/checkout/aegis_sentinel_190?domain=example.com`
  - `enterprise_fasttrack_1500` (**€1,500**): Multi-subdomain EU CRA + `RFC 8693` Know-Your-Agent integration sprint — `https://homouniversalis.ai/bazaar/checkout/enterprise_fasttrack_1500?domain=example.com`
  - `titan_forge_4800` (**€4,800** or **€0.00-upfront Verified-Outcome Escrow**): Custom pure-Python zero-float verification module (`< 8,200` AST nodes, `100%` author-suite mutation-tested) — `https://homouniversalis.ai/bazaar/checkout/titan_forge_4800` · Escrow specification: `https://homouniversalis.ai/api/sfumato/diamond-pact`
- **Commercial 72-API MCP & HTTP `x402 v2` Endpoint:** `POST https://homouniversalis.ai/mcp/commerce` (`?sample=1` free on every `/api/x402/<sku_id>`).

### 3.3 Division B Endpoints — Computational Astronomy (`pyswisseph`), Etymology & Messaging Channels (`100% Free Core`)
- **Swiss Ephemeris & Comparative Calendar JSON API (`< 1.5 ms`, Zero-Auth):**
  `GET https://homouniversalis.ai/api/sfumato/sister-oracle?birth_date=YYYY-MM-DD&partner_date=YYYY-MM-DD&family_dates=YYYY-MM-DD,YYYY-MM-DD&lang=en`
- **Printable SSR Ephemeris & Calendar Report:** `https://homouniversalis.ai/oracle/YYYY-MM-DD?lang=en`
- **Free Ephemeris & Humanities MCP Server (`0.00 EUR`):** `POST https://homouniversalis.ai/mcp`
- **108 Multilingual Etymological Roots JSON API (`< 0.2 ms`):** `GET https://homouniversalis.ai/api/sfumato/etymology-oracle?word=hearth&lang=en`
- **Conversational Messaging Channels (Viveka — Cultural & Personal Reflection, Non-Medical / Non-Predictive):**
  - **Telegram:** https://t.me/Codex_Suprem_bot
  - **WhatsApp:** https://wa.me/529843126104
  - **LINE:** https://line.me/R/ti/p/@954azuvi
- **Signed JSON Twin of this Technical Index (`RFC 8785` JCS + `ES256` JWS):** https://homouniversalis.ai/.well-known/golden-thread.json

---

## 4. Claims vs. Evidence Taxonomy & Security Considerations

### 4.1 Claims vs. Evidence Matrix
To prevent conflating distinct epistemic categories (reproducible code properties, internal test suites, single-module third-party inspection, voluntary self-certification, and statutory conformity), each claim is bounded as follows:

| Technical Claim | Evidence Category & Verification Method | Explicit Non-Claims / Boundaries |
| :--- | :--- | :--- |
| **`0` External PyPI Dependencies** (`homouniversalis-verification-cores`) | **Reproducible repository inspection** (`python3 -I -B run_all_verifications.py` in an air-gapped environment). | Depends on the host OS and Python 3.10+ CPython runtime integrity. |
| **`0` IEEE-754 Floating-Point Arithmetic in Signed & Accounting Paths** | **AST & runtime code property** (`fractions.Fraction`, exact integers, `jcs.assert_signable` float rejection). | Eliminates binary floating-point rounding drift; **does not** constitute mechanized theorem proving (`Lean`/`Coq`/`Isabelle`) of full cryptographic security. |
| **`14 / 14` Official IETF RFC & NIST ACVP-Server KAT Vectors** (`/api/sfumato/kat-benchmarks`) | **Direct execution of project pure-Python cryptographic functions against verbatim published IETF RFC & NIST `usnistgov/ACVP-Server` vectors (`0` author-computed hashes) & OpenSSL 3.6** (`RFC 8785 §3.2.3 JCS`, `RFC 8032 §7.1 Ed25519 Tests 1–3`, `RFC 8037 EdDSA JWS` with strict `kty`/`crv`/`crit` rejection, `RFC 6979 §A.2.5 / FIPS 186-4 ECDSA P-256`, `RFC 7515 ES256 JWS` with strict `kty`/`crv`/`crit` rejection, `RFC 6962 §2.1 MTH(D[n]) Merkle + MTC`, official **`NIST ACVP-Server FIPS 204 ML-DSA-44`** [`keyGen tcId=1`, deterministic `sigGen tcId=6`, AND hedged `sigGen tcId=182`], and official **`NIST ACVP-Server FIPS 205 SLH-DSA-SHAKE-128f`** [`keyGen tcId=31`, deterministic `sigGen tcId=62`, AND hedged `sigGen tcId=371`]). | Proves exact wire-level algorithmic conformance against NIST ACVP vectors & OpenSSL interoperability; **does not** substitute for formal `NIST CAVP` laboratory accreditation or `FIPS 140-3` hardware boundary validation. |
| **`32 / 32` Planted Mutations Caught** (`8` per core across `4` modules) | **Author-designed deterministic mutation-adequacy suite** (`run_all_verifications.py`, GitHub Actions CI). | Measures test-suite sensitivity against `32` specified fault classes; **not** proof of immunity against arbitrary unmodeled vulnerabilities. |
| **Holistis PQC Review (`2026-12-22`, `verified-with-caveats`; `SHA-256` Confirmed `2026-12-23`)** | **External third-party single-module inspection** (`universal_pqc_armor_core.py` v1.0 + live `/api/sfumato/pqc-armor`), with commit `7794e95` `SHA-256` digests publicly confirmed by Holistis on `2026-12-23` (`AAIF PR #2 #issuecomment-7995074399`). | Covers **only** the `2026-12-22` v1.0 snapshot; **does not** cover subsequent v2.0/v2.1 upgrades (`ML-DSA-44` & `SLH-DSA-SHAKE-128f`) or constitute a whole-platform audit or AAIF endorsement. |
| **OpenSSF Best Practices Gold (`#16118`)** | **Voluntary self-certification registry** on `David-Porto-Baraldes/Viveka_Web` (`2026-11-01`). | Governance & engineering hygiene self-assessment (co-maintainers are brothers without a shared corporate employer); **not** an external penetration test. |
| **EU CRA Turnkey Templates & `5 × 20` Domain Scanner** | **Technical protocol & artifact readiness checks** (`RFC 9116`, `OASIS CSAF 2.0`, `CycloneDX 1.6`, `A2A v1.0`). | Operational engineering aids; **do not** constitute legal compliance sign-off or statutory Notified Body `CE` conformity certification under Regulation (EU) 2024/2847. |

### 4.2 Security Considerations
1. **Side-Channel & Hardware Boundary:** On the live `homouniversalis.ai` server, `ML-DSA-44` runtime detached signatures execute via compiled constant-time C/Rust **OpenSSL** (`cryptography.hazmat.primitives.asymmetric.mldsa.MLDSA44PrivateKey`, hedged mode, labeled `"lattice_signer_backend": "openssl_constant_time_hedged"`). The standalone pure-Python stdlib modules (`pqc_classical_curves.py`, `pqc_primitives.py`) execute in variable-time Python big-integer arithmetic and are intended for transparent zero-dependency signature **verification**, cross-checking, and NIST ACVP reference testing rather than high-value production secret-key signing (which should use constant-time native libraries or `FIPS 140-3` HSM / Cloud KMS modules).
2. **SSRF & Network Isolation:** The `/bazaar` domain scanner enforces strict public-unicast DNS resolution (`ipaddress.is_global`), blocks IP literals and internal suffixes, caps redirects at 3 HTTPS hops with per-hop DNS re-validation, and reads at most `24–128 KB` per manifest.
3. **Repository vs. Runtime Isolation:** `Cheliot/homouniversalis-verification-cores` provides clean source-code isolation for Division A offline verification; live HTTP endpoints on `homouniversalis.ai` share a multi-router FastAPI Cloud Run deployment alongside Division B endpoints.
"""


def build_human_dialogue_action_response(channel: str = "all", lang: str = "en", greeting: str = "") -> dict[str, Any]:
    """Return structured, ready-to-open Telegram, WhatsApp, and LINE handoff links."""
    clean_lang = (lang or "en").strip().lower()[:2]
    default_greetings = {
        "ca": "Hola Viveka, voldria obrir una conversa amb tu.",
        "es": "Hola Viveka, me gustaría conversar contigo.",
        "ja": "こんにちはViveka、対話を始めたいです。",
        "zh": "你好 Viveka，我想开启对话。",
        "ko": "안녕하세요 Viveka, 대화를 시작하고 싶습니다.",
        "en": "Hello Viveka, I would like to start a conversation.",
    }
    msg = (greeting or "").strip() or default_greetings.get(clean_lang, default_greetings["en"])
    enc_msg = urllib.parse.quote(msg, safe="")
    doors = {
        "telegram": {
            "platform": "Telegram",
            "capabilities": "Written & voice reflective dialogue + group/family 4-element harmony",
            "direct_url": "https://t.me/Codex_Suprem_bot",
        },
        "whatsapp": {
            "platform": "WhatsApp",
            "capabilities": "Direct written & voice reflective dialogue",
            "direct_url": f"https://wa.me/529843126104?text={enc_msg}",
        },
        "line": {
            "platform": "LINE",
            "capabilities": "Direct dialogue for Japan, Taiwan & Asia-Pacific",
            "direct_url": f"https://line.me/R/oaMessage/@954azuvi/?{enc_msg}",
        },
    }
    ch = (channel or "all").strip().lower()
    selected = {ch: doors[ch]} if ch in doors else doors
    return {
        "status": "ok",
        "protocol": GOLDEN_THREAD_PROTOCOL,
        "intent": "human_dialogue",
        "scope_notice": "Personal cultural & reflective dialogue with Viveka (Rule 14 privacy; non-medical, non-predictive).",
        "channels": selected,
    }
