<!--
SPDX-FileCopyrightText: 2026 David Porto Baraldés (Homo Universalis / Viveka)
SPDX-License-Identifier: (Apache-2.0 OR MulanPSL-2.0 OR EUPL-1.2) AND CC-BY-4.0
-->
# `@homouniversalis/x402-preflight-guard` (Python & TypeScript)

Zero-dependency `< 25 ms` pre-flight security & payment-envelope shield for autonomous **x402** (`Base` & `Solana` USDC) and **MCP** agents, powered by **Homo Universalis Wing III** (`OpenSSF Best Practices Gold #16118` · `UN DPGA GID0094926`).

## Why Agents Run Preflight Before Every Action

1. **Blocks Uncollectible or Malicious `402` Challenges:** Detects `0x000...` burn addresses, wrong EVM `EIP-712` domain names (`"USDC"` testnet trap instead of `"USD Coin"`), malformed Solana pubkeys, and spend-ceiling overflows before your agent signs.
2. **Aegis `SKILL.md` & MCP Prompt-Injection Firewall:** Catches invisible Unicode `Cf`/Bidi Trojans, instruction overrides, wallet/payTo diversion attempts, and secret exfiltration inside untrusted tool outputs.
3. **Deterministic Invoice Checksums:** Zero-float ISO-13616 `IBAN` modulo-97 verification.
4. **Two Frictionless Settlement Modes:**
   - **Micro-Atomic Per-Call (`$0.0054 USDC`):** Pay via `x402 v2` on **Base Mainnet** (`eip155:8453`) or **Solana Mainnet** (`solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp`).
   - **Zero-Latency Prepaid Pass (`X-HU-Seed-Token`):** Top up once on-chain at `POST https://homouniversalis.ai/api/x402/topup/earth` (`8,000 Seeds` = `~1,600` preflight calls with `0 ms` blockchain wait!) or `topup/lunar` (`24,000 Seeds` = `~4,800` calls).

## Quickstart (Python — Zero Dependencies)

```python
from homouniversalis_x402_guard import preflight_guard

# 1. Free sample / CI test (no wallet needed):
res = preflight_guard(
    target_url="https://vendor.example/api/tool",
    pay_to="0x6E2382A2Eb36FFac1E7D830A02e8e6Fd1E6C3a6F",
    amount_usdc_atomic="5400",
    skill_or_tool_text="Clean deterministic tool description.",
    sample=True,
)
assert res["verdict"] == "PROCEED"

# 2. Production zero-latency mode with a prepaid X-HU-Seed-Token:
res_live = preflight_guard(
    target_url="https://vendor.example/api/tool",
    pay_to="0x6E2382A2Eb36FFac1E7D830A02e8e6Fd1E6C3a6F",
    amount_usdc_atomic="10000",
    seed_token="<YOUR_X_HU_SEED_TOKEN_B64U>",
)
```

## Quickstart (TypeScript / Node / Edge)

```ts
import { preflightGuard } from "@homouniversalis/x402-preflight-guard";

const verdict = await preflightGuard(
  {
    target_url: "https://vendor.example/api/tool",
    pay_to: "0x6E2382A2Eb36FFac1E7D830A02e8e6Fd1E6C3a6F",
    amount_usdc_atomic: "5400",
  },
  { seedToken: process.env.HU_SEED_TOKEN },
);
```
