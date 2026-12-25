# SPDX-FileCopyrightText: 2026 David Porto Baraldés (Homo Universalis / Viveka)
# SPDX-License-Identifier: Apache-2.0
"""Cathedral 3 (M3): Canonical x402, W3C Payment Manifest & MPP Signed Catalog Engine."""

from __future__ import annotations

import ast
import base64
import copy
from fractions import Fraction
import hashlib
import hmac
import json
from pathlib import Path
import re
from typing import Any
import unicodedata

import sys as _hu_sy; _hu_sy.path.append(__file__.rsplit("/", 1)[0] + "/../..")
from logic.abundance_treasury import exact_q_multicurrency_pricing_kernel as m1

__all__ = [
    "X402_CATALOG_PROTOCOL_ID",
    "build_wellknown_x402_catalog",
    "build_w3c_payment_manifest",
    "build_mpp_discovery_document",
    "verify_machine_commerce_bundle",
    "run_self_tests",
]

X402_CATALOG_PROTOCOL_ID = "HU-X402-MPP-CATALOG-v1"
_ORBIT_TIERS = ("impulse", "starter", "grower", "abundant")
_BOOL_FLAG_KEYS = frozenset({"auth_required", "payment_required"})
_SIGNED_ATT_KEYS = frozenset("body_sha384 domain ed25519_sig_b64u es256_sig_b64u status".split())
_SIGNER_KEYS = frozenset({"ed25519_pub_b64u", "p256_pub_b64u"})
_X402_BODY_KEYS = frozenset(
    "country_or_prefix currency diamond_pact kernel_protocol_id locale_hint mcp_pillars origin "
    "protocol_id resolved_traveler_currency seed_orbits signer status wo13_honest_scope_note".split()
)
_MPP_BODY_KEYS = frozenset(
    "leaves merkle_root_sha384 origin protocol_id signer status total_leaves "
    "w3c_manifest_sha384 wo13_honest_scope_note x402_catalog_sha384".split()
)
_W3C_KEYS = frozenset(
    "default_applications protocol_id supported_origins wo13_honest_scope_note x402_catalog_sha384".split()
)
_MCP_PILLAR_KEYS = frozenset("access_tier auth_required endpoint path payment_required price_q tools_count".split())
_PACT_KEYS = frozenset(
    "crypto_rails endpoint escrow_mode https_rail pact_id path payment_required split_q titans_supported upfront_risk_q".split()
)
_ORBIT_KEYS = frozenset(
    "checkout_url crypto_rails currency https_rail minor_units payment_required seed_ratio_q tier_id".split()
)
_LEAF_KEYS = frozenset("kind leaf_index leaf_jcs_sha384 proof_b64u".split())
_SECRET_KEYS = frozenset(
    "secret password privkey private_key p256_private_key signing_key ed25519_seed32 seed32 "
    "mnemonic api_key access_token authorization email phone birth_date birth_place".split()
)
_BANNED_TLDS = frozenset("localhost local internal arpa invalid test example".split())

_P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551

_M64 = (1 << 64) - 1
_KECCAK_IDX = bytes.fromhex("0a070b1112030510081518040f17130d0c02140e16090601")
_KECCAK_ROT = bytes.fromhex("0103060a0f151c242d37020e1b293808192b3e12273d142c")
_B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_B58_INDEX = {ch: idx for idx, ch in enumerate(_B58_ALPHABET)}

_X402_SIG_DOMAIN = b"HU-X402-CATALOG-SIG-v1\x00"
_MPP_SIG_DOMAIN = b"HU-MPP-DISCOVERY-SIG-v1\x00"

_RE_PII_OR_SECRET = re.compile(
    r"(?:(?<![A-Za-z0-9_])VVK-[A-Za-z0-9]{4}-[A-Za-z0-9]{4}(?![A-Za-z0-9_])"
    r"|(?<![A-Za-z0-9_-])(?:sk|rk|whsec)_[A-Za-z0-9_]{6,}"
    r"|(?<![A-Za-z0-9_-])(?:eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}|eyJ(?:hbGci|0eXAi|raWQi)[A-Za-z0-9_-]{4,})"
    r"|-----BEGIN [A-Z0-9 ]+-----"
    r"|[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"
    r"|(?<![A-Za-z0-9_-])(?:[0-9a-f]{64}|[0-9A-F]{64})(?![A-Za-z0-9_-]))"
)
_RE_HOST_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
_RE_TLD = re.compile(r"^[a-z]{2,63}\Z")
_RE_HEX_LOWER = re.compile(r"^[0-9a-f]+\Z")
_RE_EVM_HEX = re.compile(r"^[0-9a-fA-F]{40}\Z")
_RE_B64URL = re.compile(r"^[A-Za-z0-9_-]+\Z")
_RE_Q_CANON = re.compile(r"^-?[0-9]+/[1-9][0-9]*\Z")


def _b64u_enc(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64u_dec(token: Any, expected_len: int) -> bytes:
    if type(token) is not str or not token or not _RE_B64URL.match(token) or (len(token) & 3) == 1:
        raise m1.CostZeroStopError("ERR_ZERO_STOP_B64URL")
    raw = base64.urlsafe_b64decode((token + ("=" * ((4 - (len(token) & 3)) & 3))).encode("ascii"))
    if len(raw) != expected_len or _b64u_enc(raw) != token:
        raise m1.CostZeroStopError("ERR_ZERO_STOP_B64URL")
    return raw


def _sha384_hex(data: bytes) -> str:
    return hashlib.sha384(data).hexdigest()


def _is_sha384(s: Any) -> bool:
    return type(s) is str and len(s) == 96 and bool(_RE_HEX_LOWER.match(s))


def _fmt_q(v: int | str | Fraction) -> str:
    if type(v) not in (int, str, Fraction):
        raise m1.CostZeroStopError("ERR_ZERO_STOP_TYPE")
    q = m1.parse_exact_rational(v)
    if type(q.numerator) is not int or type(q.denominator) is not int:
        raise m1.CostZeroStopError("ERR_ZERO_STOP_INT")
    qn = Fraction(q.numerator, q.denominator)
    return f"{qn.numerator}/{qn.denominator}"


def _strict_q(s: Any) -> Fraction | None:
    if type(s) is not str or not _RE_Q_CANON.match(s):
        return None
    try:
        q = m1.parse_exact_rational(s)
    except Exception:
        return None
    return q if f"{q.numerator}/{q.denominator}" == s else None


def _check_clean_str(s: str) -> bytes:
    try:
        s.encode("utf-16-be")
        utf8 = s.encode("utf-8")
    except UnicodeError as exc:
        raise m1.CostZeroStopError("ERR_R14_SURROGATE") from exc
    if unicodedata.normalize("NFKC", s) != s or _RE_PII_OR_SECRET.search(s):
        raise m1.CostZeroStopError("ERR_R14_STR")
    for ch in s:
        cp = ord(ch)
        if (unicodedata.category(ch) in ("Cf", "Cc", "Cs") and ch not in ("\n", "\t")) or (
            0x200B <= cp <= 0x200F or 0x202A <= cp <= 0x202E or 0x2060 <= cp <= 0x206F or cp == 0xFEFF
        ):
            raise m1.CostZeroStopError("ERR_R14_CHAR")
    return utf8


def _guard_r14(obj: Any) -> None:
    st = [0, 0]
    anc: set[int] = set()

    def _walk(node: Any, depth: int, pkey: str | None) -> None:
        st[0] += 1
        t = type(node)
        if depth > 16 or st[0] > 4096:
            raise m1.CostZeroStopError("ERR_R14_BOUND")
        if node is None:
            return
        if t is bool:
            if pkey not in _BOOL_FLAG_KEYS:
                raise m1.CostZeroStopError("ERR_R14_BOOL_SLOT")
            return
        if t is int:
            if node.bit_length() > 256:
                raise m1.CostZeroStopError("ERR_R14_INT_BITS")
            return
        if t is str:
            st[1] += len(_check_clean_str(node))
            if st[1] > (1 << 18):
                raise m1.CostZeroStopError("ERR_R14_BYTES")
            return
        if t not in (list, dict) or id(node) in anc:
            raise m1.CostZeroStopError("ERR_R14_NODE")
        anc.add(id(node))
        if t is list:
            for item in node:
                _walk(item, depth + 1, None)
        else:
            seen: set[str] = set()
            for k, v in node.items():
                if type(k) is not str:
                    raise m1.CostZeroStopError("ERR_R14_KEY_TYPE")
                st[1] += len(_check_clean_str(k))
                kl = k.lower()
                if st[1] > (1 << 18) or kl in seen or kl in _SECRET_KEYS:
                    raise m1.CostZeroStopError("ERR_R14_KEY")
                seen.add(kl)
                _walk(v, depth + 1, k)
        anc.remove(id(node))

    _walk(obj, 0, None)


def _val_currency(cur: Any) -> str:
    if type(cur) is not str:
        raise m1.CostZeroStopError("ERR_ZERO_STOP_CURRENCY_TYPE")
    _check_clean_str(cur)
    up = cur.strip().upper()
    if len(up) != 3 or not (up.isascii() and up.isalpha()):
        raise m1.CostZeroStopError("ERR_ZERO_STOP_CURRENCY")
    return up


def _extract_traveler_cur(trav: Any) -> str:
    raw = trav.get("currency") if type(trav) is dict else None
    if type(raw) is not str or raw != raw.strip():
        raise m1.CostZeroStopError("ERR_ZERO_STOP_TRAVELER_CURRENCY")
    return _val_currency(raw)


def _extract_quote(q_info: Any) -> tuple[int, str]:
    minor = q_info.get("minor_amount") if type(q_info) is dict else None
    if type(minor) is not int or minor <= 0:
        raise m1.CostZeroStopError("ERR_ZERO_STOP_MINOR_UNITS")
    return minor, _fmt_q(q_info.get("seed_ratio_q", "1/1"))


def _keccak256_40(ascii40: bytes) -> bytes:
    buf = bytearray(136)
    buf[:40], buf[40] = ascii40, 0x01
    buf[135] |= 0x80
    lanes = [int.from_bytes(buf[i * 8 : (i + 1) * 8], "little") if i < 17 else 0 for i in range(25)]
    lfsr = 1
    for _ in range(24):
        c = [lanes[x] ^ lanes[x + 5] ^ lanes[x + 10] ^ lanes[x + 15] ^ lanes[x + 20] for x in range(5)]
        for x in range(5):
            cx = c[(x + 1) % 5]
            d = c[(x - 1) % 5] ^ (((cx << 1) | (cx >> 63)) & _M64)
            for y in range(0, 25, 5):
                lanes[x + y] ^= d
        cur = lanes[1]
        for idx, rot in zip(_KECCAK_IDX, _KECCAK_ROT):
            cur, lanes[idx] = lanes[idx], ((cur << rot) | (cur >> (64 - rot))) & _M64
        for y in range(0, 25, 5):
            row = lanes[y : y + 5]
            for x in range(5):
                lanes[y + x] = row[x] ^ ((~row[(x + 1) % 5] & _M64) & row[(x + 2) % 5])
        rc = 0
        for j in range(7):
            if lfsr & 1:
                rc |= 1 << ((1 << j) - 1)
            lfsr = ((lfsr << 1) ^ (0x71 if (lfsr & 0x80) else 0)) & 0xFF
        lanes[0] ^= rc
    return b"".join(lanes[i].to_bytes(8, "little") for i in range(4))


def _eip55_checksum(raw20: bytes) -> str:
    low = raw20.hex()
    dig = _keccak256_40(low.encode("ascii"))
    return "0x" + "".join(
        ch.upper() if (ch >= "a" and ((dig[i >> 1] >> (4 if (i & 1) == 0 else 0)) & 0xF) >= 8) else ch
        for i, ch in enumerate(low)
    )


def _val_evm_eip55(addr: str) -> str:
    if type(addr) is not str or len(addr) != 42 or not addr.startswith("0x") or not _RE_EVM_HEX.match(addr[2:]):
        raise m1.CostZeroStopError("ERR_ZERO_STOP_EVM_ADDR")
    raw20 = bytes.fromhex(addr[2:].lower())
    if not any(raw20) or _eip55_checksum(raw20) != addr:
        raise m1.CostZeroStopError("ERR_ZERO_STOP_EVM_EIP55")
    return addr


def _b58_encode_32(raw32: bytes) -> str:
    zeros = len(raw32) - len(raw32.lstrip(b"\x00"))
    acc = int.from_bytes(raw32, "big")
    digs: list[str] = []
    while acc > 0:
        acc, rem = divmod(acc, 58)
        digs.append(_B58_ALPHABET[rem])
    return ("1" * zeros) + "".join(reversed(digs))


def _val_solana_b58(addr: str) -> str:
    if type(addr) is not str or not (32 <= len(addr) <= 44) or any(c not in _B58_INDEX for c in addr):
        raise m1.CostZeroStopError("ERR_ZERO_STOP_SOL_ADDR")
    zeros, acc = len(addr) - len(addr.lstrip("1")), 0
    for ch in addr:
        acc = acc * 58 + _B58_INDEX[ch]
    tlen = 32 - zeros
    if tlen < 0 or acc.bit_length() > tlen * 8:
        raise m1.CostZeroStopError("ERR_ZERO_STOP_SOL_LEN")
    raw32 = (b"\x00" * zeros) + (acc.to_bytes(tlen, "big") if tlen else b"")
    if not any(raw32) or _b58_encode_32(raw32) != addr:
        raise m1.CostZeroStopError("ERR_ZERO_STOP_SOL_ZERO")
    return addr


def _crc16_xmodem(data: bytes) -> int:
    crc = 0
    for b in data:
        crc ^= b << 8
        for _ in range(8):
            crc = ((crc << 1) ^ (0x1021 if (crc & 0x8000) else 0)) & 0xFFFF
    return crc


def _ton_pack_mainnet(tag: int, wc: int, acct32: bytes) -> str:
    p = bytes([tag, wc]) + acct32
    return base64.urlsafe_b64encode(p + _crc16_xmodem(p).to_bytes(2, "big")).decode("ascii")


def _val_ton_mainnet(addr: str) -> str:
    if type(addr) is not str or len(addr) != 48 or not _RE_B64URL.match(addr):
        raise m1.CostZeroStopError("ERR_ZERO_STOP_TON_ADDR")
    raw36 = base64.urlsafe_b64decode(addr.encode("ascii"))
    if (
        len(raw36) != 36
        or base64.urlsafe_b64encode(raw36).decode("ascii") != addr
        or raw36[0] not in (0x11, 0x51)
        or raw36[1] not in (0x00, 0xFF)
        or not any(raw36[2:34])
        or not hmac.compare_digest(raw36[34:36], _crc16_xmodem(raw36[:34]).to_bytes(2, "big"))
    ):
        raise m1.CostZeroStopError("ERR_ZERO_STOP_TON")
    return addr


def _val_wallets(wallets: dict[str, str] | None) -> dict[str, str]:
    if wallets is None:
        return {}
    if type(wallets) is not dict:
        raise m1.CostZeroStopError("ERR_ZERO_STOP_WALLETS_TYPE")
    vals = {"eip155:8453": _val_evm_eip55, "solana:mainnet": _val_solana_b58, "ton:mainnet": _val_ton_mainnet}
    out: dict[str, str] = {}
    for rail, addr in wallets.items():
        if type(rail) is not str or rail not in vals:
            raise m1.CostZeroStopError("ERR_ZERO_STOP_WALLET_RAIL")
        out[rail] = vals[rail](addr)
    return out


def _val_origin(origin: Any) -> str:
    if type(origin) is not str or len(origin) > 255:
        raise m1.CostZeroStopError("ERR_ZERO_STOP_ORIGIN")
    _check_clean_str(origin)
    if not (origin.isascii() and origin.startswith("https://")):
        raise m1.CostZeroStopError("ERR_ZERO_STOP_ORIGIN_HTTPS")
    host = origin[8:]
    if not host or host[0] == "." or host[-1] == "." or ".." in host or any(c.isspace() or c in "/\\:@?#" for c in host):
        raise m1.CostZeroStopError("ERR_ZERO_STOP_ORIGIN_HOST")
    labels = host.split(".")
    if (
        len(labels) < 2
        or any(lb.startswith("xn--") or not _RE_HOST_LABEL.match(lb) for lb in labels)
        or not _RE_TLD.match(labels[-1])
        or labels[-1] in _BANNED_TLDS
    ):
        raise m1.CostZeroStopError("ERR_ZERO_STOP_ORIGIN_LABEL")
    return origin


def _val_same_origin_url(url: Any, exp_origin: str) -> bool:
    if type(url) is not str or not url.isascii() or len(url) > 512 or not url.startswith(exp_origin + "/"):
        return False
    try:
        _check_clean_str(url)
    except m1.CostZeroStopError:
        return False
    rest = url[len(exp_origin) + 1 :]
    return bool(rest) and not (any(c.isspace() for c in rest) or "\\" in rest or "#" in rest or ".." in rest or "//" in rest)


def _p256_pub_from_priv(priv: int | bytes) -> tuple[int, bytes]:
    d = int.from_bytes(priv, "big") if (type(priv) is bytes and len(priv) == 32) else (priv if type(priv) is int else 0)
    if not (1 <= d < _P256_N):
        raise m1.CostZeroStopError("ERR_ZERO_STOP_P256_KEY")
    aff = m1._p256_aff(m1._p256_mul(d, (m1._P256_GX, m1._P256_GY, 1)))
    if aff is None:
        raise m1.CostZeroStopError("ERR_ZERO_STOP_P256_INF")
    return d, b"\x04" + aff[0].to_bytes(32, "big") + aff[1].to_bytes(32, "big")


def _norm_p256_pub(pub: bytes | tuple[int, int]) -> bytes:
    qa = m1._p256_pub(pub)
    if qa is None:
        raise m1.CostZeroStopError("ERR_ZERO_STOP_P256_PUB")
    return b"\x04" + qa[0].to_bytes(32, "big") + qa[1].to_bytes(32, "big")


def _ed25519_pub_from_seed(seed32: bytes) -> bytes:
    return m1._ed_expand(seed32)[2]


def _mpp_leaf_bytes(origin: str, idx: int, kind: str, payload: dict[str, Any]) -> bytes:
    leaf_obj = {"domain": "HU-MPP-LEAF-v1", "index": idx, "kind": kind, "origin": origin, "payload": payload}
    _guard_r14(leaf_obj)
    return m1.canonicalize_jcs(leaf_obj)


def _sign_doc(body: dict[str, Any], domain: bytes, label: str, d_priv: int, ed_seed: bytes) -> dict[str, Any]:
    jcs = m1.canonicalize_jcs(body)
    msg = domain + jcs
    return {
        "attestation": {
            "body_sha384": _sha384_hex(jcs),
            "domain": label,
            "ed25519_sig_b64u": _b64u_enc(m1.ed25519_sign(ed_seed, msg)),
            "es256_sig_b64u": _b64u_enc(m1.p256_sign_es256_low_s(d_priv, msg)),
            "status": "SIGNED",
        },
        "body": body,
    }


def _verify_sigs(
    pub_p256: bytes, pub_ed: bytes, domain: bytes, label: str, body: dict[str, Any], att: dict[str, Any]
) -> bool:
    signer = body.get("signer")
    jcs_bytes = m1.canonicalize_jcs(body)
    if (
        set(att) != _SIGNED_ATT_KEYS
        or type(signer) is not dict
        or (body.get("status"), att["status"], att["domain"], signer, att["body_sha384"])
        != ("SIGNED", "SIGNED", label, {"ed25519_pub_b64u": _b64u_enc(pub_ed), "p256_pub_b64u": _b64u_enc(pub_p256)}, _sha384_hex(jcs_bytes))
    ):
        return False
    try:
        sig_p256, sig_ed = _b64u_dec(att["es256_sig_b64u"], 64), _b64u_dec(att["ed25519_sig_b64u"], 64)
    except m1.CostZeroStopError:
        return False
    msg = domain + jcs_bytes
    return m1.p256_verify_es256_low_s(pub_p256, msg, sig_p256) and m1.ed25519_verify(pub_ed, msg, sig_ed)


def build_wellknown_x402_catalog(
    origin: str = "https://homouniversalis.ai",
    currency: str = "EUR",
    country_or_prefix: str = "ES",
    wallets: dict[str, str] | None = None,
    p256_private_key: int | bytes | None = None,
    ed25519_seed32: bytes | None = None,
    locale_hint: str = "",
) -> dict[str, Any]:
    """Build deterministic RFC 8785 JCS-signed /.well-known/x402.json machine-commerce catalog."""
    clean_origin = _val_origin(origin)
    if type(country_or_prefix) is not str or type(locale_hint) is not str:
        raise m1.CostZeroStopError("ERR_ZERO_STOP_ARG_TYPE")
    _check_clean_str(country_or_prefix)
    _check_clean_str(locale_hint)
    cur_up = _val_currency(currency)
    clean_wallets = _val_wallets(wallets)

    has_p256 = p256_private_key is not None
    if has_p256 ^ (ed25519_seed32 is not None):
        raise m1.CostZeroStopError("ERR_ZERO_STOP_PARTIAL_SIGNING_KEYS")

    resolved_cur = _extract_traveler_cur(m1.resolve_traveler_currency_and_methods(country_or_prefix, locale_hint))
    orbits = [
        {
            "checkout_url": f"{clean_origin}/api/stripe/checkout?tier={tier}&currency={cur_up}",
            "crypto_rails": dict(clean_wallets),
            "currency": cur_up,
            "https_rail": "stripe",
            "minor_units": mn,
            "payment_required": mn > 0,
            "seed_ratio_q": rq,
            "tier_id": tier,
        }
        for tier in _ORBIT_TIERS
        for mn, rq in (_extract_quote(m1.quote_orbit_in_local_currency(tier, cur_up)),)
    ]

    zero_q = _fmt_q(0)
    free_flag = zero_q != "0/1"
    mcp_pillars = [
        {
            "access_tier": "ZERO_AUTH_PUBLIC_FREE",
            "auth_required": free_flag,
            "endpoint": f"{clean_origin}{p_path}",
            "path": p_path,
            "payment_required": free_flag,
            "price_q": zero_q,
            "tools_count": t_cnt,
        }
        for p_path, t_cnt in (("/mcp", 4), ("/mcp/diamond", 13))
    ]

    diamond_pact: dict[str, Any] = {
        "crypto_rails": dict(clean_wallets),
        "endpoint": f"{clean_origin}/api/sfumato/diamond-pact",
        "escrow_mode": "PAY_ON_VERIFIED_CODE",
        "https_rail": "stripe",
        "pact_id": "HU-DIAMOND-368-PACT",
        "path": "/api/sfumato/diamond-pact",
        "payment_required": not free_flag,
        "split_q": {"demeter": "1/4", "forge": "1/2", "persephone": "1/4"},
        "titans_supported": [368, 2944],
        "upfront_risk_q": zero_q,
    }

    status = "SIGNED" if has_p256 else "UNSIGNED_PREVIEW"
    signer_block: dict[str, str] = {}
    d_scalar, ed_seed = 0, b""
    if has_p256 and ed25519_seed32 is not None and p256_private_key is not None:
        d_scalar, p256_pub = _p256_pub_from_priv(p256_private_key)
        ed_seed = ed25519_seed32
        signer_block = {"ed25519_pub_b64u": _b64u_enc(_ed25519_pub_from_seed(ed_seed)), "p256_pub_b64u": _b64u_enc(p256_pub)}

    body: dict[str, Any] = {
        "country_or_prefix": country_or_prefix,
        "currency": cur_up,
        "diamond_pact": diamond_pact,
        "kernel_protocol_id": m1.ABUNDANCE_KERNEL_PROTOCOL_ID,
        "locale_hint": locale_hint,
        "mcp_pillars": mcp_pillars,
        "origin": clean_origin,
        "protocol_id": X402_CATALOG_PROTOCOL_ID,
        "resolved_traveler_currency": resolved_cur,
        "seed_orbits": orbits,
        "signer": signer_block,
        "status": status,
        "wo13_honest_scope_note": m1.WO13_HONEST_SCOPE_NOTE,
    }
    _guard_r14(body)
    catalog = (
        _sign_doc(body, _X402_SIG_DOMAIN, "HU-X402-CATALOG-SIG-v1", d_scalar, ed_seed)
        if status == "SIGNED"
        else {
            "attestation": {
                "body_sha384": _sha384_hex(m1.canonicalize_jcs(body)),
                "domain": "HU-X402-CATALOG-SIG-v1",
                "status": status,
            },
            "body": body,
        }
    )
    _guard_r14(catalog)
    return copy.deepcopy(catalog)


def _check_signed_catalog(x402_catalog: Any) -> tuple[dict[str, Any], dict[str, Any], str]:
    if type(x402_catalog) is not dict or set(x402_catalog) != {"attestation", "body"}:
        raise m1.CostZeroStopError("ERR_ZERO_STOP_CATALOG_TYPE")
    _guard_r14(x402_catalog)
    body, att = x402_catalog["body"], x402_catalog["attestation"]
    if type(body) is not dict or type(att) is not dict or body.get("status") != "SIGNED" or att.get("status") != "SIGNED":
        raise m1.CostZeroStopError("ERR_ZERO_STOP_UNSIGNED_CATALOG")
    signer = body.get("signer")
    if type(signer) is not dict or set(signer) != _SIGNER_KEYS:
        raise m1.CostZeroStopError("ERR_ZERO_STOP_SIGNER")
    pub_p256, pub_ed = _norm_p256_pub(_b64u_dec(signer["p256_pub_b64u"], 65)), _b64u_dec(signer["ed25519_pub_b64u"], 32)
    if not _verify_sigs(pub_p256, pub_ed, _X402_SIG_DOMAIN, "HU-X402-CATALOG-SIG-v1", body, att):
        raise m1.CostZeroStopError("ERR_ZERO_STOP_CATALOG_SIG")
    return body, att, _val_origin(body.get("origin"))


def build_w3c_payment_manifest(x402_catalog: dict[str, Any]) -> dict[str, Any]:
    """Build W3C Payment Method Manifest (/.well-known/payment-manifest) bound to a SIGNED x402 catalog."""
    body, _, origin = _check_signed_catalog(x402_catalog)
    manifest: dict[str, Any] = {
        "default_applications": [f"{origin}/.well-known/mpp"],
        "protocol_id": X402_CATALOG_PROTOCOL_ID,
        "supported_origins": [origin],
        "wo13_honest_scope_note": m1.WO13_HONEST_SCOPE_NOTE,
        "x402_catalog_sha384": _sha384_hex(m1.canonicalize_jcs(body)),
    }
    _guard_r14(manifest)
    return copy.deepcopy(manifest)


def _merkle_items(
    mcp_list: Any, pact: Any, orbits: Any, man: dict[str, Any]
) -> list[tuple[str, dict[str, Any]]] | None:
    if type(mcp_list) is not list or len(mcp_list) != 2 or type(pact) is not dict or type(orbits) is not list or len(orbits) != 4 or not all(type(x) is dict for x in mcp_list + orbits):
        return None
    return [("mcp_pillar", x) for x in mcp_list] + [("diamond_pact", pact)] + [("seed_orbit", x) for x in orbits] + [("w3c_manifest", man)]


def build_mpp_discovery_document(
    x402_catalog: dict[str, Any],
    w3c_manifest: dict[str, Any],
    p256_private_key: int | bytes,
    ed25519_seed32: bytes,
) -> dict[str, Any]:
    """Build RFC 6962 SHA-384 Merkle-anchored & dual-signed /.well-known/mpp discovery document."""
    if type(w3c_manifest) is not dict:
        raise m1.CostZeroStopError("ERR_ZERO_STOP_MPP_INPUT")
    _guard_r14(w3c_manifest)
    body, att, origin = _check_signed_catalog(x402_catalog)
    d_scalar, p256_pub = _p256_pub_from_priv(p256_private_key)
    ed_pub = _ed25519_pub_from_seed(ed25519_seed32)
    if not _verify_sigs(p256_pub, ed_pub, _X402_SIG_DOMAIN, "HU-X402-CATALOG-SIG-v1", body, att):
        raise m1.CostZeroStopError("ERR_ZERO_STOP_CATALOG_SIG")

    cat_sha = _sha384_hex(m1.canonicalize_jcs(body))
    if w3c_manifest.get("x402_catalog_sha384") != cat_sha:
        raise m1.CostZeroStopError("ERR_ZERO_STOP_MANIFEST_BIND")

    items = _merkle_items(body.get("mcp_pillars"), body.get("diamond_pact"), body.get("seed_orbits"), w3c_manifest)
    if items is None:
        raise m1.CostZeroStopError("ERR_ZERO_STOP_ITEMS_SHAPE")

    raw_leaves = [_mpp_leaf_bytes(origin, idx, kind, payload) for idx, (kind, payload) in enumerate(items)]
    mpp_body: dict[str, Any] = {
        "leaves": [
            {
                "kind": kind,
                "leaf_index": idx,
                "leaf_jcs_sha384": _sha384_hex(raw_leaves[idx]),
                "proof_b64u": [_b64u_enc(n) for n in m1.rfc6962_inclusion_proof_sha384(raw_leaves, idx)],
            }
            for idx, (kind, _) in enumerate(items)
        ],
        "merkle_root_sha384": m1.rfc6962_merkle_root_sha384(raw_leaves).hex(),
        "origin": origin,
        "protocol_id": X402_CATALOG_PROTOCOL_ID,
        "signer": {"ed25519_pub_b64u": _b64u_enc(ed_pub), "p256_pub_b64u": _b64u_enc(p256_pub)},
        "status": "SIGNED",
        "total_leaves": 8,
        "w3c_manifest_sha384": _sha384_hex(m1.canonicalize_jcs(w3c_manifest)),
        "wo13_honest_scope_note": m1.WO13_HONEST_SCOPE_NOTE,
        "x402_catalog_sha384": cat_sha,
    }
    _guard_r14(mpp_body)
    doc = _sign_doc(mpp_body, _MPP_SIG_DOMAIN, "HU-MPP-DISCOVERY-SIG-v1", d_scalar, ed25519_seed32)
    _guard_r14(doc)
    return copy.deepcopy(doc)


def _ok_mcp(p: Any, origin: str, path: str, tools: int) -> bool:
    return (
        type(p) is dict
        and set(p) == _MCP_PILLAR_KEYS
        and (p["path"], p["endpoint"], p["access_tier"], p["auth_required"], p["payment_required"], p["tools_count"], p["price_q"])
        == (path, f"{origin}{path}", "ZERO_AUTH_PUBLIC_FREE", False, False, tools, "0/1")
    )


def _ok_pact(pact: Any, origin: str) -> tuple[bool, bool, dict[str, str]]:
    if type(pact) is not dict or set(pact) != _PACT_KEYS:
        return False, False, {}
    sp, ti = pact["split_q"], pact["titans_supported"]
    pact_ok = (
        type(sp) is dict
        and sp == {"forge": "1/2", "demeter": "1/4", "persephone": "1/4"}
        and ti == [368, 2944]
        and all(type(t) is int for t in ti)
        and (pact["pact_id"], pact["path"], pact["endpoint"], pact["escrow_mode"], pact["https_rail"], pact["payment_required"], pact["upfront_risk_q"])
        == ("HU-DIAMOND-368-PACT", "/api/sfumato/diamond-pact", f"{origin}/api/sfumato/diamond-pact", "PAY_ON_VERIFIED_CODE", "stripe", True, "0/1")
    )
    try:
        if type(pact["crypto_rails"]) is dict:
            return pact_ok, True, _val_wallets(pact["crypto_rails"])
    except m1.CostZeroStopError:
        pass
    return pact_ok, False, {}


def _ok_orbits(
    c_body: dict[str, Any], origin: str, exp_cur: str | None, pact_rails_ok: bool, pact_rails: dict[str, str]
) -> tuple[bool, bool]:
    cat_cur, orbits = c_body.get("currency"), c_body.get("seed_orbits")
    if exp_cur is not None:
        try:
            if cat_cur != _val_currency(exp_cur):
                return False, False
        except m1.CostZeroStopError:
            return False, False
    try:
        cp, lh = c_body.get("country_or_prefix"), c_body.get("locale_hint")
        trav_ok = type(cp) is str and type(lh) is str and c_body.get("resolved_traveler_currency") == _extract_traveler_cur(m1.resolve_traveler_currency_and_methods(cp, lh))
    except Exception:
        trav_ok = False
    if not (trav_ok and type(cat_cur) is str and len(cat_cur) == 3 and cat_cur.isascii() and cat_cur.isalpha() and cat_cur.isupper() and type(orbits) is list and len(orbits) == 4):
        return False, False

    wallets_ok = pact_rails_ok
    for idx, tier in enumerate(_ORBIT_TIERS):
        it = orbits[idx]
        if type(it) is not dict or set(it) != _ORBIT_KEYS:
            return False, False
        try:
            ref_minor, ref_ratio = _extract_quote(m1.quote_orbit_in_local_currency(tier, cat_cur))
        except Exception:
            return False, False
        c_url = it["checkout_url"]
        if (
            type(it["minor_units"]) is not int
            or not _val_same_origin_url(c_url, origin)
            or _strict_q(it["seed_ratio_q"]) is None
            or (it["tier_id"], it["currency"], it["https_rail"], it["payment_required"], it["minor_units"], it["seed_ratio_q"], c_url)
            != (tier, cat_cur, "stripe", True, ref_minor, ref_ratio, f"{origin}/api/stripe/checkout?tier={tier}&currency={cat_cur}")
        ):
            return False, False
        try:
            if type(it["crypto_rails"]) is not dict or _val_wallets(it["crypto_rails"]) != pact_rails:
                wallets_ok = False
        except m1.CostZeroStopError:
            wallets_ok = False
    return True, wallets_ok


def verify_machine_commerce_bundle(
    x402_catalog: dict[str, Any],
    w3c_manifest: dict[str, Any],
    mpp_document: dict[str, Any],
    p256_public_key: bytes | tuple[int, int],
    ed25519_public_key: bytes,
    expected_origin: str = "https://homouniversalis.ai",
    expected_currency: str | None = None,
) -> dict[str, Any]:
    """Verify full cryptographic, pricing, zero-paywall, wallet, W3C, Merkle & WO-13 invariants."""
    if type(x402_catalog) is not dict or type(w3c_manifest) is not dict or type(mpp_document) is not dict:
        raise m1.CostZeroStopError("ERR_ZERO_STOP_BUNDLE_TYPES")
    _guard_r14(x402_catalog)
    _guard_r14(w3c_manifest)
    _guard_r14(mpp_document)

    pub_p256 = _norm_p256_pub(p256_public_key)
    if type(ed25519_public_key) is not bytes or len(ed25519_public_key) != 32:
        raise m1.CostZeroStopError("ERR_ZERO_STOP_ED25519_PUB")
    pub_ed = ed25519_public_key

    c_body, c_att = x402_catalog.get("body"), x402_catalog.get("attestation")
    m_body, m_att = mpp_document.get("body"), mpp_document.get("attestation")
    if (
        type(c_body) is not dict
        or type(c_att) is not dict
        or type(m_body) is not dict
        or type(m_att) is not dict
        or set(x402_catalog) != {"attestation", "body"}
        or set(mpp_document) != {"attestation", "body"}
    ):
        raise m1.CostZeroStopError("ERR_ZERO_STOP_ENVELOPE_KEYS")

    c_keys_ok, m_keys_ok = set(c_body) == _X402_BODY_KEYS, set(m_body) == _MPP_BODY_KEYS
    origin_ok, clean_org = False, ""
    try:
        clean_org = _val_origin(expected_origin)
        origin_ok = c_keys_ok and m_keys_ok and _val_origin(c_body["origin"]) == clean_org == _val_origin(m_body["origin"])
    except m1.CostZeroStopError:
        pass

    protocol_ok = (
        c_keys_ok
        and m_keys_ok
        and c_body["protocol_id"] == w3c_manifest.get("protocol_id") == m_body["protocol_id"] == X402_CATALOG_PROTOCOL_ID
        and c_body["kernel_protocol_id"] == m1.ABUNDANCE_KERNEL_PROTOCOL_ID
    )

    mcp_p = c_body.get("mcp_pillars")
    mcp_free_ok = origin_ok and type(mcp_p) is list and len(mcp_p) == 2 and _ok_mcp(mcp_p[0], clean_org, "/mcp", 4) and _ok_mcp(mcp_p[1], clean_org, "/mcp/diamond", 13)

    pact_ok, pact_rails_ok, pact_rails = _ok_pact(c_body["diamond_pact"], clean_org) if origin_ok else (False, False, {})
    orbits_ok, wallets_ok = _ok_orbits(c_body, clean_org, expected_currency, pact_rails_ok, pact_rails) if origin_ok else (False, False)

    x402_sig_ok = c_keys_ok and _verify_sigs(pub_p256, pub_ed, _X402_SIG_DOMAIN, "HU-X402-CATALOG-SIG-v1", c_body, c_att)
    mpp_sig_ok = m_keys_ok and _verify_sigs(pub_p256, pub_ed, _MPP_SIG_DOMAIN, "HU-MPP-DISCOVERY-SIG-v1", m_body, m_att)

    cat_sha, man_sha = _sha384_hex(m1.canonicalize_jcs(c_body)), _sha384_hex(m1.canonicalize_jcs(w3c_manifest))
    w3c_ok = (
        origin_ok
        and set(w3c_manifest) == _W3C_KEYS
        and (w3c_manifest["default_applications"], w3c_manifest["supported_origins"], w3c_manifest["x402_catalog_sha384"], m_body["x402_catalog_sha384"], m_body["w3c_manifest_sha384"])
        == ([f"{clean_org}/.well-known/mpp"], [clean_org], cat_sha, cat_sha, man_sha)
    )

    merkle_root_ok = merkle_proofs_ok = False
    leaves_f, m_root = m_body.get("leaves"), m_body.get("merkle_root_sha384")
    exp_items = _merkle_items(mcp_p, c_body.get("diamond_pact"), c_body.get("seed_orbits"), w3c_manifest) if origin_ok else None
    if exp_items and type(leaves_f) is list and len(leaves_f) == 8 and m_body.get("total_leaves") == 8 and _is_sha384(m_root):
        recomp = [_mpp_leaf_bytes(clean_org, i, k, p) for i, (k, p) in enumerate(exp_items)]
        claimed = bytes.fromhex(m_root)
        merkle_root_ok = all_p = hmac.compare_digest(claimed, m1.rfc6962_merkle_root_sha384(recomp))
        for idx, (exp_k, _) in enumerate(exp_items):
            ent = leaves_f[idx]
            if type(ent) is not dict or set(ent) != _LEAF_KEYS or (ent["leaf_index"], ent["kind"], ent["leaf_jcs_sha384"]) != (idx, exp_k, _sha384_hex(recomp[idx])) or type(ent["proof_b64u"]) is not list:
                all_p = False
                break
            try:
                if not m1.verify_rfc6962_inclusion_proof_sha384(recomp[idx], idx, 8, [_b64u_dec(t, 48) for t in ent["proof_b64u"]], claimed):
                    all_p = False
                    break
            except m1.CostZeroStopError:
                all_p = False
                break
        merkle_proofs_ok = all_p

    s_ref = m1.WO13_HONEST_SCOPE_NOTE
    wo13_ok = bool(s_ref) and c_keys_ok and m_keys_ok and c_body["wo13_honest_scope_note"] == w3c_manifest.get("wo13_honest_scope_note") == m_body["wo13_honest_scope_note"] == s_ref

    checks = {
        "diamond_pact_invariant": pact_ok,
        "mcp_free_invariant": mcp_free_ok,
        "merkle_proofs_valid": merkle_proofs_ok,
        "merkle_root_valid": merkle_root_ok,
        "mpp_signatures_valid": mpp_sig_ok,
        "origin_https_valid": origin_ok,
        "protocol_id_valid": protocol_ok,
        "seed_orbits_valid": orbits_ok,
        "w3c_manifest_binding": w3c_ok,
        "wallets_and_urls_valid": wallets_ok,
        "wo13_scope_note_present": wo13_ok,
        "x402_signatures_valid": x402_sig_ok,
    }
    bundle_ok = len(checks) == 12 and all(checks.values())
    return {
        "checks": checks,
        "cost_zero_stop": not bundle_ok,
        "protocol_id": X402_CATALOG_PROTOCOL_ID,
        "valid": bundle_ok,
    }


def _expect_stop(fn: Any, *args: Any, **kwargs: Any) -> bool:
    try:
        fn(*args, **kwargs)
    except m1.CostZeroStopError:
        return True
    return False


def run_self_tests() -> dict[str, Any]:
    """Execute AST purity self-audit and deterministic M01..M08 mutant-killing verification gate."""
    src = Path(__file__).read_text(encoding="utf-8")
    nodes = list(ast.walk(ast.parse(src)))
    ast_nodes = len(nodes)
    purity_ok = ast_nodes <= 8200 and not any(isinstance(n, ast.Constant) and type(n.value) is float for n in nodes) and ("".join(("2", "1", "6")) not in src) and (("sort_" + "keys") not in src)

    d_priv = 0xC9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721
    _, pub_p256 = _p256_pub_from_priv(d_priv)
    ed_seed = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    pub_ed = _ed25519_pub_from_seed(ed_seed)

    wallets = {
        "eip155:8453": _eip55_checksum(hashlib.sha384(b"HU-VAULT:evm").digest()[:20]),
        "solana:mainnet": _b58_encode_32(hashlib.sha384(b"HU-VAULT:sol").digest()[:32]),
        "ton:mainnet": _ton_pack_mainnet(0x11, 0x00, hashlib.sha384(b"HU-VAULT:ton").digest()[:32]),
    }
    cat0 = build_wellknown_x402_catalog(wallets=wallets, p256_private_key=d_priv, ed25519_seed32=ed_seed)
    man0 = build_w3c_payment_manifest(cat0)
    mpp0 = build_mpp_discovery_document(cat0, man0, d_priv, ed_seed)
    base_res = verify_machine_commerce_bundle(cat0, man0, mpp0, pub_p256, pub_ed, "https://homouniversalis.ai", "EUR")
    cat_free = build_wellknown_x402_catalog()
    baseline_ok = base_res["valid"] and not base_res["cost_zero_stop"] and cat_free["attestation"]["status"] == "UNSIGNED_PREVIEW"

    def _mut_check(fn_edit: Any) -> dict[str, Any]:
        b = copy.deepcopy(cat0["body"])
        fn_edit(b)
        cm = _sign_doc(b, _X402_SIG_DOMAIN, "HU-X402-CATALOG-SIG-v1", d_priv, ed_seed)
        wm = build_w3c_payment_manifest(cm)
        return verify_machine_commerce_bundle(cm, wm, build_mpp_discovery_document(cm, wm, d_priv, ed_seed), pub_p256, pub_ed)["checks"]

    evm0 = wallets["eip155:8453"]
    ia = next(i for i, c in enumerate(evm0) if i >= 2 and c.isalpha())
    bad_evm = evm0[:ia] + evm0[ia].swapcase() + evm0[ia + 1 :]
    ton_b = bytearray(base64.urlsafe_b64decode(wallets["ton:mainnet"].encode("ascii")))
    ton_b[35] ^= 1
    bad_ton = base64.urlsafe_b64encode(bytes(ton_b)).decode("ascii")

    c3 = copy.deepcopy(cat0)
    rsig = _b64u_dec(c3["attestation"]["es256_sig_b64u"], 64)
    c3["attestation"]["es256_sig_b64u"] = _b64u_enc(rsig[:32] + (_P256_N - int.from_bytes(rsig[32:], "big")).to_bytes(32, "big"))

    bad_num = Fraction(999, 100)
    c_bad = copy.deepcopy(cat0)
    c_bad["body"]["seed_orbits"][0]["minor_units"] = "999"

    w6 = dict(man0, default_applications=["https://homouniversalis.ai/.well-known/x402.json"])
    p7 = copy.deepcopy(mpp0["body"])
    p7["leaves"][0]["proof_b64u"].append(_b64u_enc(b"\xaa" * 48))

    killed = {
        "M01": not (
            _mut_check(lambda b: b["mcp_pillars"][0].__setitem__("price_q", "1/100"))["mcp_free_invariant"]
            or _mut_check(lambda b: b["mcp_pillars"][1].__setitem__("payment_required", not b["mcp_pillars"][1]["payment_required"]))["mcp_free_invariant"]
        ),
        "M02": all(
            _expect_stop(build_wellknown_x402_catalog, wallets=bw)
            for bw in ({"eip155:8453": bad_evm}, {"solana:mainnet": "0" + wallets["solana:mainnet"][1:]}, {"ton:mainnet": bad_ton})
        )
        and not _mut_check(lambda b: b["diamond_pact"]["crypto_rails"].__setitem__("eip155:8453", bad_evm))["wallets_and_urls_valid"],
        "M03": not verify_machine_commerce_bundle(c3, man0, mpp0, pub_p256, pub_ed)["checks"]["x402_signatures_valid"]
        and _expect_stop(build_w3c_payment_manifest, cat_free)
        and _expect_stop(build_mpp_discovery_document, c3, man0, d_priv, ed_seed),
        "M04": all(
            _expect_stop(build_wellknown_x402_catalog, origin=bo)
            for bo in "http://homouniversalis.ai https://127.0.0.1 https://node.local https://xn--b1a.ai https://homouniversalis.ai:8443".split()
        )
        and not _mut_check(lambda b: b["seed_orbits"][0].__setitem__("checkout_url", "http://homouniversalis.ai/api/stripe/checkout"))["seed_orbits_valid"],
        "M05": _expect_stop(_fmt_q, None)
        and _expect_stop(_fmt_q, not baseline_ok)
        and not verify_machine_commerce_bundle(c_bad, man0, mpp0, pub_p256, pub_ed)["checks"]["seed_orbits_valid"]
        and not (
            _mut_check(lambda b: b["seed_orbits"][0].__setitem__("seed_ratio_q", "9.99"))["seed_orbits_valid"]
            or _mut_check(lambda b: b["diamond_pact"].__setitem__("split_q", {"demeter": "1/3", "forge": "1/2", "persephone": "1/6"}))["diamond_pact_invariant"]
        ),
        "M06": not verify_machine_commerce_bundle(cat0, w6, build_mpp_discovery_document(cat0, w6, d_priv, ed_seed), pub_p256, pub_ed)["checks"]["w3c_manifest_binding"],
        "M07": not verify_machine_commerce_bundle(cat0, man0, _sign_doc(p7, _MPP_SIG_DOMAIN, "HU-MPP-DISCOVERY-SIG-v1", d_priv, ed_seed), pub_p256, pub_ed)["checks"]["merkle_proofs_valid"],
        "M08": all(_expect_stop(_guard_r14, lk) for lk in ({"n": "VVK-" + "1234-ABCD"}, {"t": "sk_" + "live_99999999"}, {"ed25519_seed32": "x"}, {"b": "\u200bx"}))
        and not _mut_check(lambda b: b.__setitem__("wo13_honest_scope_note", ""))["wo13_scope_note_present"],
    }

    killed_count = sum(1 for v in killed.values() if v)
    gate_ok = purity_ok and baseline_ok and (killed_count == 8)
    return {
        "all_passed": gate_ok,
        "ast_nodes": ast_nodes,
        "mutant_results": killed,
        "mutants_killed": killed_count,
        "protocol_id": X402_CATALOG_PROTOCOL_ID,
        "purity_passed": purity_ok,
    }


if __name__ == "__main__":
    res = run_self_tests()
    assert res["all_passed"] is True
    print(json.dumps(res, indent=2))
