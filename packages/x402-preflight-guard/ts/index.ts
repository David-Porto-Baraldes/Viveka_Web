// SPDX-FileCopyrightText: 2026 David Porto Baraldés (Homo Universalis / Viveka)
// SPDX-License-Identifier: Apache-2.0
/**
 * `@homouniversalis/x402-preflight-guard` — Zero-Dependency TypeScript / Node / Edge SDK (`v1.0.0`).
 *
 * 1-line pre-flight security shield for `@x402/fetch`, Coinbase AgentKit, Solana Agent Kit, Claude Code & MCP agents:
 *   - Verifies x402 v2 payment envelopes (blocks `0x000...` burn addresses, wrong EIP-712 domain names, budget overflows)
 *   - Scans untrusted `SKILL.md`, MCP tool descriptions & RAG chunks for Unicode Bidi Trojans & prompt-injection
 *   - Validates ISO-13616 IBAN modulo-97 checksums
 *   - Supports zero-latency `X-HU-Seed-Token` prepaid passes (`/api/x402/topup/earth`) or per-call `$0.0054 USDC` x402!
 */

export interface PreflightInput {
  target_url?: string;
  pay_to?: string;
  network?: string;
  amount_usdc_atomic?: string;
  max_budget_usdc_atomic?: string;
  eip712_domain_name?: string;
  skill_or_tool_text?: string;
  iban?: string;
}

export interface PreflightOptions {
  seedToken?: string;
  sample?: boolean;
  raiseOnAbort?: boolean;
  endpointUrl?: string;
  fetchImpl?: typeof fetch;
  signX402Challenge?: (challengeDoc: Record<string, unknown>) => Promise<string>;
}

export interface PreflightResponse {
  protocol: string;
  sku_id: string;
  verified: boolean;
  verdict: "PROCEED" | "ABORT";
  risk_score_q: string;
  merkle_root_sha384: string;
  result: {
    evaluation: {
      verdict: "PROCEED" | "ABORT";
      findings_count: number;
      findings: Array<{ code: string; severity: string }>;
      [key: string]: unknown;
    };
    ed25519_signature_b64u: string;
  };
  [key: string]: unknown;
}

export async function preflightGuard(
  input: PreflightInput,
  options: PreflightOptions = {},
): Promise<PreflightResponse> {
  const base = options.endpointUrl ?? "https://homouniversalis.ai/api/x402/preflight";
  const url = options.sample ? `${base}?sample=1` : base;
  const fx = options.fetchImpl ?? fetch;

  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    Accept: "application/json",
  };
  if (options.seedToken && !options.sample) {
    headers["X-HU-Seed-Token"] = options.seedToken;
  }

  const body = JSON.stringify(input);
  let res = await fx(url, { method: "POST", headers, body });

  if (res.status === 402 && options.signX402Challenge && !options.sample) {
    const challengeDoc = (await res.json()) as Record<string, unknown>;
    headers["PAYMENT-SIGNATURE"] = await options.signX402Challenge(challengeDoc);
    res = await fx(url, { method: "POST", headers, body });
  }

  if (!res.ok) {
    throw new Error(`Preflight HTTP ${res.status}: ${await res.text()}`);
  }

  const doc = (await res.json()) as PreflightResponse;
  if ((options.raiseOnAbort ?? true) && doc.verdict === "ABORT") {
    const codes = doc.result?.evaluation?.findings?.map((f) => f.code).join(", ") || "HIGH_RISK";
    throw new Error(`Preflight Shield ABORT (${codes})`);
  }
  return doc;
}
