# SPDX-FileCopyrightText: 2026 David Porto Baraldés (Homo Universalis / Viveka)
# SPDX-License-Identifier: Apache-2.0
"""
`@homouniversalis/x402-preflight-guard` — Python Zero-Dependency Agent Preflight SDK (`v1.0.0`).

Drop-in 1-line security middleware for Coinbase AgentKit, LangChain, CrewAI, Claude Code, and MCP clients.
Before an autonomous agent signs an x402 payment, executes an untrusted `SKILL.md` / MCP tool, or pays an IBAN,
call `preflight_guard(...)` to receive a `< 25 ms` Ed25519-signed `"PROCEED"` or `"ABORT"` verdict.

Supports:
  1. Zero-wallet instant evaluation / CI mode (`sample=True`, `$0.00`).
  2. High-speed zero-latency prepaid pass mode (`seed_token="eyJ..."` minted once via `POST /api/x402/topup/earth`).
  3. Per-call `x402 v2` Base or Solana USDC `PAYMENT-SIGNATURE` callback (`payment_signature_fn`).
"""

from __future__ import annotations

import json
from typing import Any, Callable
import urllib.error
import urllib.parse
import urllib.request

DEFAULT_ENDPOINT = "https://homouniversalis.ai/api/x402/preflight"


class PreflightAbortError(RuntimeError):
    """Raised when Homo Universalis Preflight Shield blocks an unsafe payment, prompt-injection, or bad IBAN."""

    def __init__(self, verdict_doc: dict[str, Any]) -> None:
        self.verdict_doc = verdict_doc
        findings = ((verdict_doc.get("result") or {}).get("evaluation") or {}).get("findings") or []
        codes = ", ".join(str(f.get("code")) for f in findings) or "HIGH_RISK"
        super().__init__(f"Preflight Shield ABORT ({codes})")


def preflight_guard(
    *,
    target_url: str = "https://api.example.com/x402/tool",
    pay_to: str = "",
    network: str = "eip155:8453",
    amount_usdc_atomic: str | int = "5400",
    max_budget_usdc_atomic: str | int = "50000",
    eip712_domain_name: str = "USD Coin",
    skill_or_tool_text: str = "",
    iban: str = "",
    seed_token: str = "",
    payment_signature_fn: Callable[[dict[str, Any]], str] | None = None,
    sample: bool = False,
    raise_on_abort: bool = True,
    endpoint_url: str = DEFAULT_ENDPOINT,
    timeout_s: float = 10.0,
) -> dict[str, Any]:
    """Evaluate pre-flight payment & prompt-injection safety in a single deterministic call."""
    payload: dict[str, str] = {
        "target_url": str(target_url),
        "network": str(network),
        "amount_usdc_atomic": str(amount_usdc_atomic),
        "max_budget_usdc_atomic": str(max_budget_usdc_atomic),
        "eip712_domain_name": str(eip712_domain_name),
    }
    if pay_to:
        payload["pay_to"] = str(pay_to)
    if skill_or_tool_text:
        payload["skill_or_tool_text"] = str(skill_or_tool_text)
    if iban:
        payload["iban"] = str(iban)

    url = f"{endpoint_url}?sample=1" if sample else endpoint_url
    headers: dict[str, str] = {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "User-Agent": "homouniversalis-x402-preflight-guard-py/1.0.0",
    }
    if seed_token and not sample:
        headers["X-HU-Seed-Token"] = seed_token

    body_bytes = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    req = urllib.request.Request(url, data=body_bytes, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            doc = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        if err.code == 402 and payment_signature_fn is not None and not sample:
            challenge_doc = json.loads(err.read().decode("utf-8"))
            headers["PAYMENT-SIGNATURE"] = payment_signature_fn(challenge_doc)
            retry_req = urllib.request.Request(url, data=body_bytes, headers=headers, method="POST")
            with urllib.request.urlopen(retry_req, timeout=timeout_s) as resp2:
                doc = json.loads(resp2.read().decode("utf-8"))
        else:
            raise

    if raise_on_abort and doc.get("verdict") == "ABORT":
        raise PreflightAbortError(doc)
    return doc
