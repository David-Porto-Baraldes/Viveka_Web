# SPDX-FileCopyrightText: 2026 David Porto Baraldés (Homo Universalis / Viveka)
# SPDX-License-Identifier: Apache-2.0
"""Cathedral 2 (M2): Linux Foundation x402 V2 HTTP & MCP Protocol Engine.

Implements normative x402 Version 2 across HTTP (`PAYMENT-REQUIRED`,
`PAYMENT-SIGNATURE`, `PAYMENT-RESPONSE`) and MCP JSON-RPC (`_meta['x402/payment']`,
`_meta['x402/payment-response']`) reusing `commerce_jcs_crypto_pricing_kernel` (`m1`).
"""

from __future__ import annotations

from fractions import Fraction
import hashlib
import hmac
import json
from typing import Any

import sys as _hu_sy; _hu_sy.path.append(__file__.rsplit("/", 1)[0] + "/../..")
from logic.sovereign_commerce import commerce_jcs_crypto_pricing_kernel as m1

__all__ = [
    "X402_V2_PROTOCOL_ID",
    "build_x402_v2_payment_challenge",
    "encode_x402_http_headers",
    "verify_x402_v2_payment_proof",
    "build_x402_v2_settlement_response",
    "run_self_tests",
]

X402_V2_PROTOCOL_ID: str = "HU-X402-V2-MCP-HTTP-1.0"
_X402_VERSION: int = 2
_EVM_NETWORK: str = "eip155:8453"
_EVM_USDC_ASSET: str = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
_TON_NETWORK: str = "ton:mainnet"
_TON_USDT_ASSET: str = "USDT"
_DEFAULT_TIMEOUT_S: int = 60
_MAX_WIRE_BYTES: int = 65536
_MAX_DAG_DEPTH: int = 48
_MAX_DAG_NODES: int = 1024
_MAX_STR_LEN: int = 8192
_MAX_ACCEPTS: int = 16


def _stop(reason: str) -> Exception:
    """Construct `m1.CostZeroStopError` safely regardless of constructor arity."""
    try:
        return m1.CostZeroStopError(reason)
    except TypeError:
        return m1.CostZeroStopError()


def _require_int(val: Any, field: str) -> int:
    """Enforce exact Python `int` (rejecting `bool`, `float`, and subclasses)."""
    if type(val) is not int:
        raise _stop(f"invalid_int:{field}")
    return val


def _require_nonempty_str(val: Any, field: str, max_len: int = 2048) -> str:
    """Enforce non-empty bounded UTF-8 `str` without NUL or surrogate codepoints."""
    if type(val) is not str:
        raise _stop(f"invalid_str_type:{field}")
    if not val or len(val) > max_len or "\x00" in val:
        raise _stop(f"invalid_str_bounds:{field}")
    for ch in val:
        cp = ord(ch)
        if 0xD800 <= cp <= 0xDFFF:
            raise _stop(f"surrogate_char:{field}")
    return val


def _parse_strict_uint_str(val: Any, field: str) -> int:
    """Parse canonical non-negative ASCII base-10 integer string."""
    if type(val) is int:
        if val < 0:
            raise _stop(f"negative_int:{field}")
        return val
    s = _require_nonempty_str(val, field, 128)
    if not s.isascii() or not s.isdigit():
        raise _stop(f"non_digit_uint:{field}")
    if len(s) > 1 and s[0] == "0":
        raise _stop(f"leading_zero_uint:{field}")
    return int(s, 10)


def _validate_dag_bounds(root: Any) -> None:
    """Iterative cycle, depth, node-count, and zero-float guard prior to JCS."""
    stack: list[tuple[Any, int, tuple[int, ...]]] = [(root, 0, ())]
    nodes = 0
    while stack:
        cur, depth, ancestors = stack.pop()
        nodes += 1
        if nodes > _MAX_DAG_NODES or depth > _MAX_DAG_DEPTH:
            raise _stop("dag_bounds_exceeded")
        t = type(cur)
        if cur is None or t is bool or t is int:
            continue
        if t is str:
            if len(cur) > _MAX_STR_LEN:
                raise _stop("str_len_exceeded")
            continue
        if t is dict:
            oid = id(cur)
            if oid in ancestors:
                raise _stop("cyclic_structure")
            if len(cur) > 128:
                raise _stop("dict_width_exceeded")
            next_anc = ancestors + (oid,)
            for k, v in cur.items():
                if type(k) is not str or len(k) > 256:
                    raise _stop("invalid_dict_key")
                stack.append((v, depth + 1, next_anc))
            continue
        if t is list:
            oid = id(cur)
            if oid in ancestors:
                raise _stop("cyclic_structure")
            if len(cur) > 128:
                raise _stop("list_width_exceeded")
            next_anc = ancestors + (oid,)
            for item in cur:
                stack.append((item, depth + 1, next_anc))
            continue
        raise _stop(f"unsupported_jcs_type:{t.__name__}")


def _jcs_bytes(obj: Any) -> bytes:
    """Validate bounds and serialize via `m1.canonicalize_jcs`."""
    _validate_dag_bounds(obj)
    try:
        out = m1.canonicalize_jcs(obj)
    except Exception as exc:
        raise _stop(f"jcs_canonicalize_failed:{exc}") from exc
    if type(out) is not bytes:
        raise _stop("jcs_not_bytes")
    return out


def _extract_atomic_units(quote: Any, label: str) -> int:
    """Extract positive integer atomic units from `m1.quote_sku_atomic_and_fiat`."""
    if type(quote) is int:
        if quote <= 0:
            raise _stop(f"non_positive_atomic:{label}")
        return quote
    if type(quote) is not dict:
        raise _stop(f"quote_not_dict:{label}")
    preferred_keys = (
        "atomic_units",
        "amount_atomic",
        "minor_units",
        "atomic_amount",
        "atomic",
        "units_atomic",
        "amount_minor",
        "minor_amount",
        "quoted_atomic",
        "quoted_minor_units",
        "usdc_atomic",
        "usdt_atomic",
        "ton_atomic",
        "eur_cents",
        "cents",
        "units",
        "amount",
    )
    for key in preferred_keys:
        if key in quote:
            raw = quote[key]
            if type(raw) is int and raw > 0:
                return raw
            if type(raw) is str and raw.isascii() and raw.isdigit():
                val = _parse_strict_uint_str(raw, f"{label}.{key}")
                if val > 0:
                    return val
    for k, v in quote.items():
        if type(k) is str and any(tok in k.lower() for tok in ("atomic", "minor", "unit", "cent")):
            if type(v) is int and v > 0 and k.lower() not in ("decimals", "exponent", "scale"):
                return v
            if type(v) is str and v.isascii() and v.isdigit() and k.lower() not in ("decimals", "exponent", "scale"):
                val = _parse_strict_uint_str(v, f"{label}.{k}")
                if val > 0:
                    return val
    raise _stop(f"missing_atomic_key:{label}:{list(quote.keys())}")


def _quote_asset_atomic(price_q: Fraction, candidates: tuple[str, ...]) -> int:
    """Quote atomic units across candidate asset symbols in `m1`."""
    last_err: Exception | None = None
    for sym in candidates:
        for arg in (price_q, m1.format_rational(price_q)):
            try:
                q_doc = m1.quote_sku_atomic_and_fiat(arg, sym)
                return _extract_atomic_units(q_doc, sym)
            except Exception as exc:
                last_err = exc
    raise _stop(f"quote_failed:{candidates[0]}:{last_err}")


def _compute_challenge_id(
    sku_id: str,
    resource_url: str,
    pay_to_evm: str,
    pay_to_ton: str,
    usdc_atomic: int,
    ton_atomic: int,
    nonce: str,
    expires_at_s: int,
) -> str:
    """Deterministic SHA-256 hex challenge ID bound to SKU, rails, and nonce."""
    seed_doc = {
        "protocol": X402_V2_PROTOCOL_ID,
        "x402Version": _X402_VERSION,
        "sku_id": sku_id,
        "resource_url": resource_url,
        "pay_to_evm": pay_to_evm,
        "pay_to_ton": pay_to_ton,
        "usdc_atomic": str(usdc_atomic),
        "ton_atomic": str(ton_atomic),
        "nonce": nonce,
        "expires_at_s": expires_at_s,
    }
    return hashlib.sha256(_jcs_bytes(seed_doc)).hexdigest()


def _rail_sig_message(
    challenge_id: str,
    expires_at_s: int,
    resource_url: str,
    network: str,
    asset: str,
    amount_str: str,
    pay_to: str,
    extra_name: str,
) -> bytes:
    """Canonical JCS preimage signed by server `signer_seed32` per rail."""
    return _jcs_bytes(
        {
            "domain": "x402-v2-challenge-rail",
            "x402Version": _X402_VERSION,
            "challenge_id": challenge_id,
            "expires_at_s": expires_at_s,
            "resource_url": resource_url,
            "scheme": "exact",
            "network": network,
            "asset": asset,
            "amount": amount_str,
            "payTo": pay_to,
            "maxTimeoutSeconds": _DEFAULT_TIMEOUT_S,
            "name": extra_name,
            "version": "2",
        }
    )


def _payment_auth_preimage(
    challenge_id: str,
    expires_at_s: int,
    resource_url: str,
    scheme: str,
    network: str,
    asset: str,
    pay_to: str,
    amount_str: str,
    nonce: str,
    payer: str,
    alg: str,
) -> bytes:
    """Canonical JCS authorization preimage signed by the payer key (`Ed25519` or `ES256`)."""
    return _jcs_bytes(
        {
            "domain": "x402-v2-payment-authorization",
            "x402Version": _X402_VERSION,
            "alg": alg,
            "challenge_id": challenge_id,
            "expires_at_s": expires_at_s,
            "resource_url": resource_url,
            "scheme": scheme,
            "network": network,
            "asset": asset,
            "payTo": pay_to,
            "amount": amount_str,
            "nonce": nonce,
            "payer": payer,
        }
    )


def _extract_challenge_core(doc: Any) -> dict[str, Any]:
    """Unwrap either direct x402 V2 challenge dict or envelope containing `challenge`."""
    if type(doc) is not dict:
        raise _stop("challenge_not_dict")
    core = doc.get("challenge") if "x402Version" not in doc and type(doc.get("challenge")) is dict else doc
    if type(core) is not dict:
        raise _stop("invalid_challenge_envelope")
    ver = _require_int(core.get("x402Version"), "challenge.x402Version")
    if ver != _X402_VERSION:
        raise _stop("unsupported_challenge_x402_version")
    _require_nonempty_str(core.get("challenge_id"), "challenge.challenge_id", 128)
    exp = _require_int(core.get("expires_at_s"), "challenge.expires_at_s")
    if exp <= 0:
        raise _stop("invalid_challenge_expiry")
    res = core.get("resource")
    if type(res) is not dict:
        raise _stop("invalid_challenge_resource")
    _require_nonempty_str(res.get("url"), "challenge.resource.url")
    _require_nonempty_str(res.get("description"), "challenge.resource.description")
    _require_nonempty_str(res.get("mimeType"), "challenge.resource.mimeType", 128)
    accepts = core.get("accepts")
    if type(accepts) is not list or not accepts or len(accepts) > _MAX_ACCEPTS:
        raise _stop("invalid_challenge_accepts")
    for idx, rail in enumerate(accepts):
        if type(rail) is not dict:
            raise _stop(f"invalid_rail:{idx}")
        if rail.get("scheme") != "exact":
            raise _stop(f"invalid_rail_scheme:{idx}")
        _require_nonempty_str(rail.get("network"), f"rail[{idx}].network", 128)
        _require_nonempty_str(rail.get("asset"), f"rail[{idx}].asset", 128)
        _require_nonempty_str(rail.get("payTo"), f"rail[{idx}].payTo", 256)
        amt = _parse_strict_uint_str(rail.get("amount"), f"rail[{idx}].amount")
        if amt <= 0:
            raise _stop(f"non_positive_rail_amount:{idx}")
        extra = rail.get("extra")
        if type(extra) is not dict:
            raise _stop(f"invalid_rail_extra:{idx}")
        _require_nonempty_str(extra.get("challenge_sig_ed25519"), f"rail[{idx}].sig", 256)
    return {
        "x402Version": _X402_VERSION,
        "error": _require_nonempty_str(core.get("error"), "challenge.error", 256),
        "challenge_id": core["challenge_id"],
        "expires_at_s": exp,
        "resource": {
            "url": res["url"],
            "description": res["description"],
            "mimeType": res["mimeType"],
        },
        "accepts": accepts,
    }


def build_x402_v2_payment_challenge(
    sku_id: str,
    resource_url: str,
    description: str,
    price_eur_q: Any,
    pay_to_evm: str,
    pay_to_ton: str,
    nonce: str,
    expires_at_s: int,
    signer_seed32: bytes,
) -> dict[str, Any]:
    """Build normative x402 Version 2 challenge document and MCP JSON-RPC 402 error object."""
    sku_s = _require_nonempty_str(sku_id, "sku_id", 256)
    url_s = _require_nonempty_str(resource_url, "resource_url", 2048)
    desc_s = _require_nonempty_str(description, "description", 2048)
    evm_s = _require_nonempty_str(pay_to_evm, "pay_to_evm", 256)
    ton_s = _require_nonempty_str(pay_to_ton, "pay_to_ton", 256)
    nonce_s = _require_nonempty_str(nonce, "nonce", 256)
    exp_i = _require_int(expires_at_s, "expires_at_s")
    if exp_i <= 0:
        raise _stop("non_positive_expires_at_s")
    if type(signer_seed32) is not bytes or len(signer_seed32) != 32:
        raise _stop("invalid_signer_seed32")

    try:
        price_q = m1.parse_exact_rational(price_eur_q)
    except Exception as exc:
        raise _stop(f"invalid_price_eur_q:{exc}") from exc
    if type(price_q) is not Fraction or price_q <= Fraction(0, 1):
        raise _stop("non_positive_price_eur_q")

    usdc_atomic = _quote_asset_atomic(
        price_q, ("USDC", "USDC_BASE", "eip155:8453/erc20:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", "USD")
    )
    ton_atomic = _quote_asset_atomic(
        price_q, ("USDT_TON", "USDT", "TON_USDT", "ton:mainnet/jetton:USDT", "TON", "USDC")
    )

    usdc_str = str(usdc_atomic)
    ton_str = str(ton_atomic)
    challenge_id = _compute_challenge_id(
        sku_id=sku_s,
        resource_url=url_s,
        pay_to_evm=evm_s,
        pay_to_ton=ton_s,
        usdc_atomic=usdc_atomic,
        ton_atomic=ton_atomic,
        nonce=nonce_s,
        expires_at_s=exp_i,
    )

    evm_sig_msg = _rail_sig_message(
        challenge_id, exp_i, url_s, _EVM_NETWORK, _EVM_USDC_ASSET, usdc_str, evm_s, "USD Coin"
    )
    ton_sig_msg = _rail_sig_message(
        challenge_id, exp_i, url_s, _TON_NETWORK, _TON_USDT_ASSET, ton_str, ton_s, "USDT_TON"
    )
    evm_sig_b64 = m1.b64url_encode(m1.ed25519_sign(signer_seed32, evm_sig_msg))
    ton_sig_b64 = m1.b64url_encode(m1.ed25519_sign(signer_seed32, ton_sig_msg))

    evm_rail: dict[str, Any] = {
        "scheme": "exact",
        "network": _EVM_NETWORK,
        "amount": usdc_str,
        "asset": _EVM_USDC_ASSET,
        "payTo": evm_s,
        "maxTimeoutSeconds": _DEFAULT_TIMEOUT_S,
        "extra": {
            "name": "USD Coin",
            "version": "2",
            "challenge_sig_ed25519": evm_sig_b64,
        },
    }
    ton_rail: dict[str, Any] = {
        "scheme": "exact",
        "network": _TON_NETWORK,
        "amount": ton_str,
        "asset": _TON_USDT_ASSET,
        "payTo": ton_s,
        "maxTimeoutSeconds": _DEFAULT_TIMEOUT_S,
        "extra": {
            "name": "USDT_TON",
            "version": "2",
            "challenge_sig_ed25519": ton_sig_b64,
        },
    }

    resource_obj: dict[str, Any] = {
        "url": url_s,
        "description": desc_s,
        "mimeType": "application/json",
    }
    mcp_data: dict[str, Any] = {
        "x402Version": _X402_VERSION,
        "error": "Payment required",
        "challenge_id": challenge_id,
        "expires_at_s": exp_i,
        "resource": resource_obj,
        "accepts": [evm_rail, ton_rail],
    }
    mcp_error: dict[str, Any] = {
        "code": 402,
        "message": "Payment required",
        "data": mcp_data,
    }
    return {
        "x402Version": _X402_VERSION,
        "error": "Payment required",
        "challenge_id": challenge_id,
        "expires_at_s": exp_i,
        "resource": resource_obj,
        "accepts": [evm_rail, ton_rail],
        "mcp_error": mcp_error,
    }


def encode_x402_http_headers(challenge_doc: dict[str, Any]) -> dict[str, Any]:
    """Encode normative x402 V2 challenge into HTTP 402 `PAYMENT-REQUIRED` headers."""
    core = _extract_challenge_core(challenge_doc)
    b64_jcs = m1.b64url_encode(_jcs_bytes(core))
    return {
        "status_code": 402,
        "headers": {
            "PAYMENT-REQUIRED": b64_jcs,
            "Cache-Control": "no-store",
        },
    }


def _decode_proof_input(proof_or_header: Any) -> tuple[dict[str, Any], str]:
    """Decode either HTTP `PAYMENT-SIGNATURE` Base64URL header or MCP `_meta['x402/payment']` dict."""
    if type(proof_or_header) is str:
        if not proof_or_header or len(proof_or_header) > _MAX_WIRE_BYTES:
            raise _stop("invalid_payment_header_length")
        try:
            raw_bytes = m1.b64url_decode(proof_or_header)
        except Exception as exc:
            raise _stop(f"malformed_payment_header_b64url:{exc}") from exc
        if not raw_bytes or len(raw_bytes) > _MAX_WIRE_BYTES:
            raise _stop("invalid_decoded_header_size")
        try:
            text = raw_bytes.decode("utf-8")
            parsed = json.loads(
                text,
                parse_float=lambda _s: (_ for _ in ()).throw(_stop("float_forbidden_in_proof")),
                parse_constant=lambda _c: (_ for _ in ()).throw(_stop("nan_inf_forbidden_in_proof")),
            )
        except Exception as exc:
            if isinstance(exc, m1.CostZeroStopError):
                raise
            raise _stop(f"malformed_payment_header_json:{exc}") from exc
        if type(parsed) is not dict:
            raise _stop("decoded_proof_not_dict")
        _validate_dag_bounds(parsed)
        return parsed, "http"

    if type(proof_or_header) is dict:
        _validate_dag_bounds(proof_or_header)
        if "_meta" in proof_or_header and type(proof_or_header["_meta"]) is dict:
            meta_obj = proof_or_header["_meta"]
            if "x402/payment" not in meta_obj or type(meta_obj["x402/payment"]) is not dict:
                raise _stop("missing_mcp_x402_payment_meta")
            return meta_obj["x402/payment"], "mcp"
        if "x402/payment" in proof_or_header and type(proof_or_header["x402/payment"]) is dict:
            return proof_or_header["x402/payment"], "mcp"
        return proof_or_header, "mcp"

    raise _stop("unsupported_proof_container")


def _verify_payer_signature(
    alg: str,
    payer_pubkey: Any,
    preimage: bytes,
    sig_bytes: bytes,
) -> bool:
    """Verify 64-byte cryptographic signature via `m1` (`Ed25519` or low-S `ES256`)."""
    if len(sig_bytes) != 64:
        raise _stop("invalid_signature_length")
    alg_up = alg.upper()
    if alg_up == "ED25519":
        if type(payer_pubkey) is not bytes or len(payer_pubkey) != 32:
            raise _stop("invalid_ed25519_pubkey")
        try:
            ok = m1.ed25519_verify(payer_pubkey, preimage, sig_bytes)
        except Exception as exc:
            raise _stop(f"ed25519_verify_error:{exc}") from exc
        return bool(ok)
    if alg_up == "ES256":
        if payer_pubkey is None or type(payer_pubkey) is bool:
            raise _stop("invalid_es256_pubkey")
        try:
            ok = m1.p256_verify_es256_low_s(payer_pubkey, preimage, sig_bytes)
        except Exception as exc:
            raise _stop(f"es256_verify_error:{exc}") from exc
        return bool(ok)
    raise _stop(f"unsupported_signature_alg:{alg}")


def verify_x402_v2_payment_proof(
    proof_or_header: Any,
    expected_challenge: dict[str, Any],
    payer_pubkey: Any,
    now_s: int,
    spent_nonces: Any,
) -> dict[str, Any]:
    """Verify x402 V2 HTTP `PAYMENT-SIGNATURE` or MCP `_meta['x402/payment']` proof."""
    now_i = _require_int(now_s, "now_s")
    if now_i < 0:
        raise _stop("negative_now_s")
    if type(spent_nonces) not in (set, frozenset, dict, list, tuple):
        raise _stop("invalid_spent_nonces_container")

    challenge = _extract_challenge_core(expected_challenge)
    if now_i > challenge["expires_at_s"]:
        raise _stop("challenge_expired")

    proof, transport = _decode_proof_input(proof_or_header)
    ver = _require_int(proof.get("x402Version"), "proof.x402Version")
    if ver != _X402_VERSION:
        raise _stop("x402_version_downgrade_or_mismatch")

    accepted_block = proof.get("accepted") if type(proof.get("accepted")) is dict else proof
    payload_block = proof.get("payload") if type(proof.get("payload")) is dict else proof
    auth_block = (
        payload_block.get("authorization")
        if type(payload_block.get("authorization")) is dict
        else payload_block
    )

    scheme = _require_nonempty_str(
        accepted_block.get("scheme", proof.get("scheme", "exact")), "proof.scheme", 64
    )
    if scheme != "exact":
        raise _stop("unsupported_payment_scheme")

    network = _require_nonempty_str(
        accepted_block.get("network", auth_block.get("network")), "proof.network", 128
    )
    asset = _require_nonempty_str(
        accepted_block.get("asset", auth_block.get("asset")), "proof.asset", 128
    )
    pay_to = _require_nonempty_str(
        auth_block.get("payTo", accepted_block.get("payTo")), "proof.payTo", 256
    )

    matched_rail: dict[str, Any] | None = None
    network_known = False
    for rail in challenge["accepts"]:
        if hmac.compare_digest(rail["network"], network):
            network_known = True
            if not hmac.compare_digest(rail["asset"], asset):
                raise _stop("asset_mismatch")
            if not hmac.compare_digest(rail["payTo"], pay_to):
                raise _stop("pay_to_mismatch")
            matched_rail = rail
            break

    if not network_known or matched_rail is None:
        raise _stop("unsupported_caip2_network")

    proof_cid = auth_block.get("challenge_id", proof.get("challenge_id"))
    cid_str = _require_nonempty_str(proof_cid, "proof.challenge_id", 128)
    if not hmac.compare_digest(cid_str, challenge["challenge_id"]):
        raise _stop("challenge_id_mismatch")

    proof_res = proof.get("resource")
    if proof_res is not None:
        if type(proof_res) is not dict:
            raise _stop("invalid_proof_resource")
        res_url = _require_nonempty_str(proof_res.get("url"), "proof.resource.url", 2048)
        if not hmac.compare_digest(res_url, challenge["resource"]["url"]):
            raise _stop("resource_url_mismatch")

    raw_amount = auth_block.get("amount", payload_block.get("amount", accepted_block.get("amount")))
    paid_amount = _parse_strict_uint_str(raw_amount, "proof.amount")
    required_amount = _parse_strict_uint_str(matched_rail["amount"], "challenge.amount")
    if paid_amount < required_amount:
        raise _stop("underpayment_atomic_units")

    nonce = _require_nonempty_str(
        auth_block.get("nonce", payload_block.get("nonce", proof.get("nonce"))),
        "proof.nonce",
        256,
    )
    nonce_sha256 = hashlib.sha256(nonce.encode("utf-8")).hexdigest()
    if nonce in spent_nonces or nonce_sha256 in spent_nonces:
        raise _stop("replayed_nonce")

    payer_id = _require_nonempty_str(
        auth_block.get("payer", payload_block.get("payer", proof.get("payer"))),
        "proof.payer",
        256,
    )
    default_alg = (
        "Ed25519" if (type(payer_pubkey) is bytes and len(payer_pubkey) == 32) else "ES256"
    )
    alg = _require_nonempty_str(
        payload_block.get("alg", auth_block.get("alg", proof.get("alg", default_alg))),
        "proof.alg",
        32,
    )
    sig_b64 = _require_nonempty_str(
        payload_block.get("signature", proof.get("signature")),
        "proof.signature",
        512,
    )
    try:
        sig_bytes = m1.b64url_decode(sig_b64)
    except Exception as exc:
        raise _stop(f"malformed_signature_b64url:{exc}") from exc

    preimage = _payment_auth_preimage(
        challenge_id=challenge["challenge_id"],
        expires_at_s=challenge["expires_at_s"],
        resource_url=challenge["resource"]["url"],
        scheme="exact",
        network=network,
        asset=asset,
        pay_to=pay_to,
        amount_str=str(paid_amount),
        nonce=nonce,
        payer=payer_id,
        alg=alg.upper(),
    )
    sig_ok = _verify_payer_signature(alg, payer_pubkey, preimage, sig_bytes)
    if not sig_ok:
        raise _stop("invalid_payment_signature")

    receipt_leaf = _jcs_bytes(
        {
            "challenge_id": challenge["challenge_id"],
            "network": network,
            "asset": asset,
            "payTo": pay_to,
            "amount": str(paid_amount),
            "nonce": nonce,
            "payer": payer_id,
        }
    )
    merkle_root_hex = m1.rfc6962_merkle_root_sha384([preimage, receipt_leaf]).hex()
    verified_flag = bool(
        sig_ok
        and ver == _X402_VERSION
        and paid_amount >= required_amount
        and now_i <= challenge["expires_at_s"]
    )
    return {
        "verified": verified_flag,
        "x402Version": _X402_VERSION,
        "transport": transport,
        "challenge_id": challenge["challenge_id"],
        "network": network,
        "asset": asset,
        "payTo": pay_to,
        "amount_paid": paid_amount,
        "required_amount": required_amount,
        "nonce": nonce,
        "payer": payer_id,
        "alg": alg.upper(),
        "audit_merkle_root_sha384": merkle_root_hex,
    }


def build_x402_v2_settlement_response(
    verified_proof: dict[str, Any],
    tx_hash: str,
    settled_at_s: int,
    signer_seed32: bytes | None = None,
) -> dict[str, Any]:
    """Build x402 V2 settlement response for both HTTP `PAYMENT-RESPONSE` and MCP `_meta`."""
    if type(verified_proof) is not dict or verified_proof.get("verified") is not True:
        raise _stop("unverified_proof_for_settlement")
    tx_s = _require_nonempty_str(tx_hash, "tx_hash", 256)
    settled_i = _require_int(settled_at_s, "settled_at_s")
    if settled_i <= 0:
        raise _stop("invalid_settled_at_s")

    network = _require_nonempty_str(verified_proof.get("network"), "verified.network", 128)
    asset = _require_nonempty_str(verified_proof.get("asset"), "verified.asset", 128)
    pay_to = _require_nonempty_str(verified_proof.get("payTo"), "verified.payTo", 256)
    payer = _require_nonempty_str(verified_proof.get("payer"), "verified.payer", 256)
    cid = _require_nonempty_str(verified_proof.get("challenge_id"), "verified.challenge_id", 128)
    nonce = _require_nonempty_str(verified_proof.get("nonce"), "verified.nonce", 256)
    amount_paid = _require_int(verified_proof.get("amount_paid"), "verified.amount_paid")
    if amount_paid <= 0:
        raise _stop("invalid_settled_amount")

    settlement_ok = bool(verified_proof.get("verified") is True and len(tx_s) > 0 and amount_paid > 0)
    core_settlement: dict[str, Any] = {
        "x402Version": _X402_VERSION,
        "success": settlement_ok,
        "transaction": tx_s,
        "network": network,
        "asset": asset,
        "payTo": pay_to,
        "payer": payer,
        "amount": str(amount_paid),
        "challenge_id": cid,
        "nonce": nonce,
        "settled_at_s": settled_i,
    }
    if signer_seed32 is not None:
        if type(signer_seed32) is not bytes or len(signer_seed32) != 32:
            raise _stop("invalid_settlement_signer_seed32")
        receipt_sig = m1.ed25519_sign(signer_seed32, _jcs_bytes(core_settlement))
        core_settlement["settlement_sig_ed25519"] = m1.b64url_encode(receipt_sig)

    header_b64 = m1.b64url_encode(_jcs_bytes(core_settlement))
    return {
        "settlement": core_settlement,
        "http_headers": {
            "PAYMENT-RESPONSE": header_b64,
            "Cache-Control": "no-store",
        },
        "mcp_meta": {
            "x402/payment-response": core_settlement,
        },
    }


# RFC 8032 §7.1 Test Vector 1 & 2 deterministic Ed25519 keypairs (zero curve bloat in M2)
_TV_SERVER_ED25519_SEED: bytes = bytes.fromhex(
    "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
)
_TV_SERVER_ED25519_PUB: bytes = bytes.fromhex(
    "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
)
_TV_PAYER_ED25519_SEED: bytes = bytes.fromhex(
    "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb"
)
_TV_PAYER_ED25519_PUB: bytes = bytes.fromhex(
    "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"
)

# NIST P-256 generator d=1 -> Q=G and d=2 -> Q=2G deterministic keypairs + group order N
_P256_ORDER_N: int = int(
    "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16
)
_P256_KEY_VECTORS: tuple[tuple[int, bytes, bytes], ...] = (
    (
        2,
        bytes.fromhex("7cf27b188d034f7e8a52380304b51ac3c08969e277f21b35a60b48fc47669978"),
        bytes.fromhex("07775510db8ed040293d9ac69f7430dbba7dade63ce982299e04b79d227873d1"),
    ),
    (
        1,
        bytes.fromhex("6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"),
        bytes.fromhex("4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"),
    ),
)


def _resolve_m1_es256_test_keypair() -> tuple[Any, Any]:
    """Probe `m1` accepted P-256 key representation across d=2 (2G) and d=1 (G)."""
    probe_msg = b"x402-v2-es256-key-format-probe"
    for d_int, qx_bytes, qy_bytes in _P256_KEY_VECTORS:
        priv_bytes = d_int.to_bytes(32, "big")
        qx_int = int.from_bytes(qx_bytes, "big")
        qy_int = int.from_bytes(qy_bytes, "big")
        pub_sec1_uncomp = b"\x04" + qx_bytes + qy_bytes
        pub_sec1_comp = (b"\x03" if (qy_int & 1) else b"\x02") + qx_bytes
        pub_raw64 = qx_bytes + qy_bytes
        jwk_pub = {
            "kty": "EC",
            "crv": "P-256",
            "x": m1.b64url_encode(qx_bytes),
            "y": m1.b64url_encode(qy_bytes),
        }
        jwk_priv = dict(jwk_pub, d=m1.b64url_encode(priv_bytes))

        priv_candidates: tuple[Any, ...] = (
            d_int,
            priv_bytes,
            priv_bytes.hex(),
            jwk_priv,
            {"d": d_int},
            {"d": priv_bytes},
        )
        pub_candidates: tuple[Any, ...] = (
            pub_sec1_uncomp,
            pub_raw64,
            pub_sec1_comp,
            (qx_int, qy_int),
            (qx_bytes, qy_bytes),
            jwk_pub,
            {"x": qx_int, "y": qy_int},
            {"x": qx_bytes, "y": qy_bytes},
            pub_sec1_uncomp.hex(),
            pub_raw64.hex(),
        )
        for priv in priv_candidates:
            try:
                sig = m1.p256_sign_es256_low_s(priv, probe_msg)
            except Exception:
                continue
            if type(sig) is not bytes or len(sig) != 64:
                continue
            for pub in pub_candidates:
                try:
                    if m1.p256_verify_es256_low_s(pub, probe_msg, sig) is True:
                        return priv, pub
                except Exception:
                    continue
    raise _stop("m1_es256_keypair_probe_failed")


def _forge_signed_proof_dict(
    challenge: dict[str, Any],
    rail_index: int,
    nonce: str,
    payer: str,
    alg: str,
    signer_key: Any,
    amount_override: str | None = None,
    pay_to_override: str | None = None,
    network_override: str | None = None,
    version_override: int = _X402_VERSION,
) -> dict[str, Any]:
    """Construct a signed x402 V2 proof dict for baseline & mutant tests."""
    rail = challenge["accepts"][rail_index]
    network = network_override if network_override is not None else rail["network"]
    pay_to = pay_to_override if pay_to_override is not None else rail["payTo"]
    amount_s = amount_override if amount_override is not None else rail["amount"]
    alg_up = alg.upper()
    preimage = _payment_auth_preimage(
        challenge_id=challenge["challenge_id"],
        expires_at_s=challenge["expires_at_s"],
        resource_url=challenge["resource"]["url"],
        scheme="exact",
        network=network,
        asset=rail["asset"],
        pay_to=pay_to,
        amount_str=amount_s,
        nonce=nonce,
        payer=payer,
        alg=alg_up,
    )
    if alg_up == "ED25519":
        sig_bytes = m1.ed25519_sign(signer_key, preimage)
    else:
        sig_bytes = m1.p256_sign_es256_low_s(signer_key, preimage)
    return {
        "x402Version": version_override,
        "resource": dict(challenge["resource"]),
        "accepted": {
            "scheme": "exact",
            "network": network,
            "amount": rail["amount"],
            "asset": rail["asset"],
            "payTo": pay_to,
            "maxTimeoutSeconds": rail["maxTimeoutSeconds"],
        },
        "payload": {
            "alg": alg_up,
            "signature": m1.b64url_encode(sig_bytes),
            "authorization": {
                "challenge_id": challenge["challenge_id"],
                "payer": payer,
                "payTo": pay_to,
                "amount": amount_s,
                "nonce": nonce,
            },
        },
    }


def run_self_tests() -> dict[str, Any]:
    """Execute positive HTTP/MCP x402 V2 flows and kill 8/8 mutants (`M01..M08`)."""
    checks_passed = 0
    total_checks = 4

    challenge = build_x402_v2_payment_challenge(
        sku_id="HU-SKU-ORACLE-SYNTHESIS-01",
        resource_url="https://homouniversalis.ai/mcp",
        description="7-Wisdoms Deterministic Ephemeris Synthesis",
        price_eur_q="5/2",
        pay_to_evm="0x71C7656EC7ab88b098defB751B7401B5f6d8976F",
        pay_to_ton="EQDtFpEwcFAEcRe5mLVh2N6C0x-_hJEM7W61_JLnSF74p4q2",
        nonce="vvk-nonce-2026-alpha-0001",
        expires_at_s=1800000600,
        signer_seed32=_TV_SERVER_ED25519_SEED,
    )

    # Check 1: Challenge schema, server Ed25519 rail signatures, HTTP 402 & MCP 402
    http_402 = encode_x402_http_headers(challenge)
    decoded_hdr = json.loads(m1.b64url_decode(http_402["headers"]["PAYMENT-REQUIRED"]).decode("utf-8"))
    evm_rail, ton_rail = challenge["accepts"][0], challenge["accepts"][1]
    evm_rail_ok = m1.ed25519_verify(
        _TV_SERVER_ED25519_PUB,
        _rail_sig_message(
            challenge["challenge_id"],
            challenge["expires_at_s"],
            challenge["resource"]["url"],
            _EVM_NETWORK,
            _EVM_USDC_ASSET,
            evm_rail["amount"],
            evm_rail["payTo"],
            "USD Coin",
        ),
        m1.b64url_decode(evm_rail["extra"]["challenge_sig_ed25519"]),
    )
    ton_rail_ok = m1.ed25519_verify(
        _TV_SERVER_ED25519_PUB,
        _rail_sig_message(
            challenge["challenge_id"],
            challenge["expires_at_s"],
            challenge["resource"]["url"],
            _TON_NETWORK,
            _TON_USDT_ASSET,
            ton_rail["amount"],
            ton_rail["payTo"],
            "USDT_TON",
        ),
        m1.b64url_decode(ton_rail["extra"]["challenge_sig_ed25519"]),
    )
    if (
        http_402["status_code"] == 402
        and http_402["headers"]["Cache-Control"] == "no-store"
        and decoded_hdr["x402Version"] == 2
        and challenge["mcp_error"]["code"] == 402
        and evm_rail_ok is True
        and ton_rail_ok is True
    ):
        checks_passed += 1

    # Check 2: Positive HTTP `PAYMENT-SIGNATURE` proof over TON rail (Ed25519)
    ton_proof_dict = _forge_signed_proof_dict(
        challenge=challenge,
        rail_index=1,
        nonce="vvk-nonce-2026-alpha-0001",
        payer="EQPayerTon SovereignNode001",
        alg="Ed25519",
        signer_key=_TV_PAYER_ED25519_SEED,
    )
    ton_header_b64 = m1.b64url_encode(_jcs_bytes(ton_proof_dict))
    verified_http = verify_x402_v2_payment_proof(
        proof_or_header=ton_header_b64,
        expected_challenge=challenge,
        payer_pubkey=_TV_PAYER_ED25519_PUB,
        now_s=1800000100,
        spent_nonces=set(),
    )
    if verified_http["verified"] is True and verified_http["transport"] == "http":
        checks_passed += 1

    # Check 3: Positive MCP `_meta['x402/payment']` proof over EVM rail (ES256 low-S)
    es256_priv, es256_pub = _resolve_m1_es256_test_keypair()
    evm_proof_dict = _forge_signed_proof_dict(
        challenge=challenge,
        rail_index=0,
        nonce="vvk-nonce-2026-alpha-0002",
        payer="0xPayerBaseSovereignAgent0002",
        alg="ES256",
        signer_key=es256_priv,
    )
    verified_mcp = verify_x402_v2_payment_proof(
        proof_or_header={"_meta": {"x402/payment": evm_proof_dict}},
        expected_challenge=challenge,
        payer_pubkey=es256_pub,
        now_s=1800000200,
        spent_nonces=set(),
    )
    if verified_mcp["verified"] is True and verified_mcp["transport"] == "mcp":
        checks_passed += 1

    # Check 4: Settlement response (`PAYMENT-RESPONSE` + `_meta['x402/payment-response']`)
    settlement = build_x402_v2_settlement_response(
        verified_proof=verified_mcp,
        tx_hash="0x9f8e7d6c5b4a392817161514131211100f0e0d0c0b0a09080706050403020100",
        settled_at_s=1800000205,
        signer_seed32=_TV_SERVER_ED25519_SEED,
    )
    decoded_settle = json.loads(
        m1.b64url_decode(settlement["http_headers"]["PAYMENT-RESPONSE"]).decode("utf-8")
    )
    if (
        decoded_settle["success"] is True
        and settlement["mcp_meta"]["x402/payment-response"]["transaction"] == decoded_settle["transaction"]
    ):
        checks_passed += 1

    # Mutant Matrix M01..M08
    req_evm_amt = int(evm_rail["amount"], 10)

    # Build M05 high-S signature from valid ES256 low-S signature: (r, N - s)
    valid_es256_sig = m1.b64url_decode(evm_proof_dict["payload"]["signature"])
    r_bytes = valid_es256_sig[:32]
    s_low = int.from_bytes(valid_es256_sig[32:], "big")
    high_s_sig = r_bytes + (_P256_ORDER_N - s_low).to_bytes(32, "big")
    m05_high_s_proof = json.loads(json.dumps(evm_proof_dict))
    m05_high_s_proof["payload"]["signature"] = m1.b64url_encode(high_s_sig)

    forged_ed_sig = bytearray(m1.b64url_decode(ton_proof_dict["payload"]["signature"]))
    forged_ed_sig[0] ^= 0xFF
    m05_forged_ed_proof = json.loads(json.dumps(ton_proof_dict))
    m05_forged_ed_proof["payload"]["signature"] = m1.b64url_encode(bytes(forged_ed_sig))

    mutant_results: dict[str, bool] = {}

    # M01: Underpayment by 1 atomic unit
    m01_proof = _forge_signed_proof_dict(
        challenge, 0, "nonce-m01", "0xPayerM01", "ES256", es256_priv, amount_override=str(req_evm_amt - 1)
    )
    try:
        verify_x402_v2_payment_proof(
            m1.b64url_encode(_jcs_bytes(m01_proof)), challenge, es256_pub, 1800000100, set()
        )
        mutant_results["M01_underpayment_by_1_atomic"] = False
    except m1.CostZeroStopError:
        mutant_results["M01_underpayment_by_1_atomic"] = True

    # M02: Wrong payTo address
    m02_proof = _forge_signed_proof_dict(
        challenge,
        0,
        "nonce-m02",
        "0xPayerM02",
        "ES256",
        es256_priv,
        pay_to_override="0x000000000000000000000000000000000000dEaD",
    )
    try:
        verify_x402_v2_payment_proof(
            {"_meta": {"x402/payment": m02_proof}}, challenge, es256_pub, 1800000100, set()
        )
        mutant_results["M02_wrong_pay_to"] = False
    except m1.CostZeroStopError:
        mutant_results["M02_wrong_pay_to"] = True

    # M03: Expired challenge (now_s == expires_at_s + 1)
    try:
        verify_x402_v2_payment_proof(
            ton_header_b64,
            challenge,
            _TV_PAYER_ED25519_PUB,
            challenge["expires_at_s"] + 1,
            set(),
        )
        mutant_results["M03_expired_challenge"] = False
    except m1.CostZeroStopError:
        mutant_results["M03_expired_challenge"] = True

    # M04: Replayed nonce (both raw nonce and SHA-256 hex digest rejected)
    m04_raw_killed = False
    m04_hash_killed = False
    try:
        verify_x402_v2_payment_proof(
            {"_meta": {"x402/payment": evm_proof_dict}},
            challenge,
            es256_pub,
            1800000200,
            {"vvk-nonce-2026-alpha-0002"},
        )
    except m1.CostZeroStopError:
        m04_raw_killed = True
    try:
        verify_x402_v2_payment_proof(
            ton_header_b64,
            challenge,
            _TV_PAYER_ED25519_PUB,
            1800000100,
            {hashlib.sha256(b"vvk-nonce-2026-alpha-0001").hexdigest()},
        )
    except m1.CostZeroStopError:
        m04_hash_killed = True
    mutant_results["M04_replayed_nonce"] = bool(m04_raw_killed and m04_hash_killed)

    # M05: High-S ES256 malleability & forged Ed25519 signature
    m05_high_s_killed = False
    m05_ed_killed = False
    try:
        verify_x402_v2_payment_proof(
            {"_meta": {"x402/payment": m05_high_s_proof}}, challenge, es256_pub, 1800000200, set()
        )
    except m1.CostZeroStopError:
        m05_high_s_killed = True
    try:
        verify_x402_v2_payment_proof(
            m1.b64url_encode(_jcs_bytes(m05_forged_ed_proof)),
            challenge,
            _TV_PAYER_ED25519_PUB,
            1800000100,
            set(),
        )
    except m1.CostZeroStopError:
        m05_ed_killed = True
    mutant_results["M05_high_s_and_forged_signature"] = bool(m05_high_s_killed and m05_ed_killed)

    # M06: Malformed Base64URL header (padding / non-alphabet characters)
    m06_pad_killed = False
    m06_badchar_killed = False
    try:
        verify_x402_v2_payment_proof(
            ton_header_b64 + "=", challenge, _TV_PAYER_ED25519_PUB, 1800000100, set()
        )
    except m1.CostZeroStopError:
        m06_pad_killed = True
    try:
        verify_x402_v2_payment_proof(
            "%%%not_valid_base64url%%%", challenge, _TV_PAYER_ED25519_PUB, 1800000100, set()
        )
    except m1.CostZeroStopError:
        m06_badchar_killed = True
    mutant_results["M06_malformed_b64url"] = bool(m06_pad_killed and m06_badchar_killed)

    # M07: Wrong CAIP-2 network (Base Sepolia eip155:84532 instead of eip155:8453)
    m07_proof = _forge_signed_proof_dict(
        challenge,
        0,
        "nonce-m07",
        "0xPayerM07",
        "ES256",
        es256_priv,
        network_override="eip155:84532",
    )
    try:
        verify_x402_v2_payment_proof(
            {"_meta": {"x402/payment": m07_proof}}, challenge, es256_pub, 1800000100, set()
        )
        mutant_results["M07_wrong_caip2_network"] = False
    except m1.CostZeroStopError:
        mutant_results["M07_wrong_caip2_network"] = True

    # M08: Version downgrade (x402Version == 1)
    m08_proof = _forge_signed_proof_dict(
        challenge,
        1,
        "nonce-m08",
        "EQPayerM08",
        "Ed25519",
        _TV_PAYER_ED25519_SEED,
        version_override=1,
    )
    try:
        verify_x402_v2_payment_proof(
            m1.b64url_encode(_jcs_bytes(m08_proof)),
            challenge,
            _TV_PAYER_ED25519_PUB,
            1800000100,
            set(),
        )
        mutant_results["M08_version_downgrade"] = False
    except m1.CostZeroStopError:
        mutant_results["M08_version_downgrade"] = True

    mutants_killed = sum(1 for v in mutant_results.values() if v is True)
    expected_mutants = len(mutant_results)
    all_passed = bool(
        checks_passed == total_checks
        and expected_mutants == 8
        and mutants_killed == expected_mutants
    )
    return {
        "protocol_id": X402_V2_PROTOCOL_ID,
        "baseline_checks_passed": checks_passed,
        "baseline_checks_total": total_checks,
        "mutants_killed": mutants_killed,
        "mutants_total": expected_mutants,
        "mutant_matrix": mutant_results,
        "all_passed": all_passed,
    }


if __name__ == "__main__":
    res = run_self_tests()
    assert res["all_passed"] is True
    print(json.dumps(res, indent=2))
