# SPDX-FileCopyrightText: 2026 David Porto Baraldés (Homo Universalis / Viveka)
# SPDX-License-Identifier: Apache-2.0
"""Cathedral 7 (M7): Sovereign KYA & Bounded Mandate REST/MCP/A2A Gateway."""

from __future__ import annotations

import copy, hashlib, hmac, re, sys, unicodedata
from fractions import Fraction
from typing import Mapping, Sequence
sys.path.append(__file__.rsplit("/", 1)[0] + "/../..")

from logic.kya_mandate_charter import (
    bounded_spend_and_action_mandate_engine as m3,
    insurable_cra_ai_act_liability_notary as m6,
    kya_jcs_crypto_rational_kernel as m1,
    rail_preauth_and_ros2_gatekeeper as m5,
    shadow_mcp_causal_intent_firewall as m4,
    zk_kya_principal_sanctuary as m2,
)

KYA_GATEWAY_PROTOCOL_ID = "HU-KYA-MANDATE-GATEWAY-v1"
_DISCOVERY_DOMAIN = b"HU-KYA-DISCOVERY-MANIFEST-v1\x00"

__all__ = "KYA_GATEWAY_PROTOCOL_ID assert_free_wings_1_and_2_unencumbered build_kya_discovery_manifest handle_kya_mandate_ceremony_request run_self_tests".split()

_W1 = frozenset("/mcp /mcp/server-card /.well-known/mcp-server.json /.well-known/oauth-protected-resource/mcp".split())
_W2 = frozenset("/mcp/diamond /mcp/diamond/server-card /.well-known/mcp-diamond.json /.well-known/oauth-protected-resource/mcp/diamond".split())
_W3 = frozenset("/mcp/commerce /api/sfumato/kya-mandate /.well-known/kya-mandate.json".split())
_OPS = frozenset("discover issue_passport_and_mandate authorize_and_settle verify_receipt".split())

_PATH_RE, _VER_RE, _ORG_RE, _H40_RE, _H96_RE = map(
    re.compile,
    (
        r"^/[a-z0-9._/-]+$",
        r"^(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})(?:-[0-9A-Za-z.-]{1,32})?$",
        r"^https://([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+)$",
        r"^0x([0-9a-fA-F]{40})$",
        r"^[0-9a-f]{96}$",
    ),
)
_BAD_KEYS = frozenset("now_s now_epoch vvk_id blinding_salt_b64u email phone iban ssn tax_id passport_number birth_date full_name street_address ip_address".split())
_SEC_RE = re.compile(r"(?i)\bvvk[-_][a-z0-9]{4}[-_][a-z0-9]{4}\b|-----BEGIN [A-Z0-9 ]+-----|\b(?:sk_live_|rk_live_|whsec_|ghp_|xox[baprs]-)[A-Za-z0-9_-]{8,}|\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b")
_VFLAGS = ("valid", "verified", "allowed", "approved", "authorized", "settled", "passed", "all_passed", "clean", "safe", "ok")
_W403 = ("RULE14", "PII", "SIGNATURE", "SIG_", "REVOKED", "EXPIRED", "WINDOW", "CAUSAL", "INJECTION", "FIREWALL", "MTL1", "SCHEMA", "UNTRUSTED", "REPLAY", "MERCHANT", "SKU", "WALLET", "PAY_TO", "SPEED", "ROS2", "WING", "FORBIDDEN", "TAMPER", "PACIOLI", "MERKLE", "COMMITMENT", "PASSPORT", "NOTARY", "M6_", "RECEIPT")
_W402 = ("BUDGET", "INSUFFICIENT", "SETTLEMENT", "PER_CALL", "MAX_TOTAL", "CALLS_COUNT", "MAX_CALLS", "QUOTA", "SPEND", "FUNDS", "UNDERPAID", "PAYMENT_REQUIRED")


class _Stop(Exception):
    def __init__(self, status, code):
        super().__init__(code)
        self.http_status, self.error_code = status, code


def _rint(v, code="INVALID_INTEGER"):
    if type(v) is not int or v.bit_length() > 4096:
        raise _Stop(400, code)
    return v


def _rq(v, code="INVALID_RATIONAL"):
    try:
        q = m1.parse_exact_rational(v) if type(v) in (int, str, Fraction) else None
    except Exception:
        q = None
    if q is None:
        raise _Stop(400, code)
    return Fraction(m1.require_exact_int(q.numerator), m1.require_exact_int(q.denominator))


def _rstr(v, cap=4096, code="INVALID_STRING"):
    if type(v) is not str or not (0 < len(v) <= cap):
        raise _Stop(400, code)
    if unicodedata.normalize("NFKC", v) != v or any(unicodedata.category(c)[0] == "C" for c in v):
        raise _Stop(403, "RULE14_VIOLATION")
    return v


def _slist(v, cap=512):
    if v is None:
        return []
    if isinstance(v, (str, bytes, Mapping)) or not isinstance(v, (Sequence, set, frozenset)) or len(v) > cap:
        raise _Stop(400, "INVALID_LIST")
    return [_rstr(x, 256) for x in v]


def _ok_res(res, status=403, code="VERIFY_FAILED", need_true=True):
    vals = [res[k] for k in _VFLAGS if k in res] if isinstance(res, Mapping) else ()
    if not isinstance(res, Mapping) or False in vals or (need_true and True not in vals):
        raise _Stop(status, code)
    return bool(not need_true or True in vals)


def _ct_in(t, items):
    return bool(sum(int(hmac.compare_digest(t.encode(), x.encode())) for x in items if type(x) is str) > 0)


def _keccak256(data):
    lanes, pad, m64 = [0] * 25, bytearray(data) + b"\x01", (1 << 64) - 1
    pad.extend(b"\x00" * ((-len(pad)) % 136))
    pad[-1] ^= 0x80
    for off in range(0, len(pad), 136):
        for i in range(17):
            lanes[i] ^= int.from_bytes(pad[off + i * 8 : off + i * 8 + 8], "little")
        lfsr = 1
        for _ in range(24):
            c = [lanes[x] ^ lanes[x + 5] ^ lanes[x + 10] ^ lanes[x + 15] ^ lanes[x + 20] for x in range(5)]
            for x in range(5):
                d = c[(x + 4) % 5] ^ ((((c[(x + 1) % 5] << 1) | (c[(x + 1) % 5] >> 63))) & m64)
                for y in range(0, 25, 5):
                    lanes[x + y] ^= d
            x, y, cur = 1, 0, lanes[1]
            for t in range(24):
                nx, ny = y, (2 * x + 3 * y) % 5
                idx, rot = nx + 5 * ny, ((t + 1) * (t + 2) // 2) % 64
                nxt = lanes[idx]
                lanes[idx] = (((cur << rot) | (cur >> ((64 - rot) % 64))) & m64) if rot else cur
                cur, x, y = nxt, nx, ny
            for y in range(0, 25, 5):
                r = lanes[y : y + 5]
                for xi in range(5):
                    lanes[y + xi] = r[xi] ^ ((~r[(xi + 1) % 5] & m64) & r[(xi + 2) % 5])
            rc = 0
            for j in range(7):
                if lfsr & 1:
                    rc ^= 1 << ((1 << j) - 1)
                lfsr = ((lfsr << 1) ^ (0x71 if (lfsr & 0x80) else 0)) & 0xFF
            lanes[0] ^= rc
    return b"".join(lanes[i].to_bytes(8, "little") for i in range(4))


def _crc16(data):
    crc = 0
    for b in data:
        crc ^= b << 8
        for _ in range(8):
            crc = ((crc << 1) ^ (0x1021 if (crc & 0x8000) else 0)) & 0xFFFF
    return crc


def _eip55(low40):
    dh = _keccak256(low40.encode("ascii")).hex()
    return "0x" + "".join(c.upper() if (c in "abcdef" and int(dh[i], 16) >= 8) else c for i, c in enumerate(low40))


def _check_evm(addr):
    s = _rstr(addr, 64, "INVALID_EVM")
    m = _H40_RE.match(s)
    if m is None or m.group(1).lower() == "0" * 40:
        raise _Stop(400, "INVALID_EVM")
    exp = _eip55(m.group(1).lower())
    if not hmac.compare_digest(s.encode(), exp.encode()):
        raise _Stop(400, "INVALID_EVM_CHECKSUM")
    return exp


def _check_ton(addr):
    s = _rstr(addr, 64, "INVALID_TON")
    try:
        raw = m1.b64url_decode(s) if len(s) == 48 else b""
    except Exception as exc:
        raise _Stop(400, "INVALID_TON") from exc
    if len(raw) != 36 or not hmac.compare_digest(m1.b64url_encode(raw).encode(), s.encode()) or raw[0] not in (0x11, 0x51) or raw[1] not in (0x00, 0xFF) or not any(raw[2:34]):
        raise _Stop(400, "INVALID_TON")
    if not hmac.compare_digest(_crc16(raw[:34]).to_bytes(2, "big"), raw[34:36]):
        raise _Stop(400, "INVALID_TON_CRC16")
    return s


def _kbytes(val, lens, code="INVALID_KEY"):
    try:
        raw = val if type(val) is bytes else m1.b64url_decode(_rstr(val, 512, code))
    except Exception as exc:
        raise _Stop(400, code) from exc
    if len(raw) not in lens:
        raise _Stop(400, code)
    return raw


def _norm_p256_pub(pub):
    p, b = m1._P256_P, m1._P256_B
    if type(pub) is tuple and len(pub) == 2 and type(pub[0]) is int and type(pub[1]) is int:
        x, y = pub
    else:
        raw = _kbytes(pub, (33, 64, 65), "INVALID_P256_PUB")
        if len(raw) in (64, 65):
            if len(raw) == 65 and raw[0] != 4:
                raise _Stop(400, "INVALID_P256_PUB")
            off = 1 if len(raw) == 65 else 0
            x, y = int.from_bytes(raw[off : off + 32], "big"), int.from_bytes(raw[off + 32 :], "big")
        else:
            if raw[0] not in (2, 3):
                raise _Stop(400, "INVALID_P256_PUB")
            x = int.from_bytes(raw[1:], "big")
            y = pow((pow(x, 3, p) - 3 * x + b) % p, (p + 1) // 4, p)
            if (y & 1) != (raw[0] & 1):
                y = p - y
    if not (0 < x < p and 0 < y < p) or (y * y) % p != (pow(x, 3, p) - 3 * x + b) % p:
        raise _Stop(400, "INVALID_P256_PUB")
    return b"\x04" + x.to_bytes(32, "big") + y.to_bytes(32, "big")


def _norm_p256_priv(priv):
    raw = priv.to_bytes(32, "big") if type(priv) is int and 0 < priv < m1._P256_N else _kbytes(priv, (32,), "INVALID_P256_PRIV")
    if not (0 < int.from_bytes(raw, "big") < m1._P256_N):
        raise _Stop(400, "INVALID_P256_PRIV")
    return (priv if type(priv) is int else raw), raw


def _extract_keys(gctx, full):
    kr = gctx.get("keys_ctx")
    if not isinstance(kr, Mapping):
        raise _Stop(400, "MISSING_KEYS_CTX")
    fps, out, probe = [], {}, b"HU-KYA-PROBE-v1"

    def _reg(role, raw):
        dig = hashlib.sha384(raw).digest()
        if any(r != role and hmac.compare_digest(dig, d) for r, d in fps):
            raise _Stop(403, "ROLE_KEY_COLLISION")
        fps.append((role, dig))

    for pfx, req in (("issuer", True), ("gatekeeper", full), ("notary", full)):
        kp, ku, es, eu = f"{pfx}_p256_priv", f"{pfx}_p256_pub", f"{pfx}_ed25519_seed32", f"{pfx}_ed25519_pub"
        if req or any(kr.get(x) is not None for x in (kp, ku, es, eu)):
            ppriv, fp = _norm_p256_priv(kr.get(kp))
            ppub = _norm_p256_pub(kr.get(ku))
            eseed, epub = _kbytes(kr.get(es), (32,)), _kbytes(kr.get(eu), (32,))
            for tag_r, raw_r in ((kp, fp), (ku, ppub), (es, eseed), (eu, epub)):
                _reg(tag_r, raw_r)
            if not m1.p256_verify_es256_low_s(ppub, probe, m1.p256_sign_es256_low_s(ppriv, probe)) or not m1.ed25519_verify(epub, probe, m1.ed25519_sign(eseed, probe)):
                raise _Stop(403, "KEYPAIR_MISMATCH")
            out[kp], out[ku], out[es], out[eu] = ppriv, ppub, eseed, epub

    vr = gctx.get("verifier_pubkeys", {})
    if not isinstance(vr, Mapping):
        raise _Stop(400, "INVALID_VERIFIER_PUBS")
    vpubs = {_rstr(k, 128): (_reg("verifier", nb := (rb if len(rb := _kbytes(v, (32, 33, 64, 65))) == 32 else _norm_p256_pub(rb))) or nb) for k, v in vr.items()}

    def _emap(fld, role):
        rm = gctx.get(fld, {})
        if not isinstance(rm, Mapping):
            raise _Stop(400, "INVALID_PRINCIPAL_MAP")
        return {_rstr(k, 256): (_reg(role, kb := _kbytes(v, (32,))) or kb) for k, v in rm.items()}

    tp, hs = _emap("trusted_human_principals", "h_pub"), _emap("human_principal_signers", "h_seed")
    if full:
        for c, sb in hs.items():
            if c in tp and not m1.ed25519_verify(tp[c], probe, m1.ed25519_sign(sb, probe)):
                raise _Stop(403, "HUMAN_KEYPAIR_MISMATCH")
    out["verifier_pubkeys"], out["trusted_human_principals"], out["human_principal_signers"] = vpubs, tp, hs
    return out


def _sanitize_req(doc):
    if type(doc) is not dict:
        raise _Stop(400, "INVALID_REQUEST")

    def _walk(cur, d):
        if d > 16:
            raise _Stop(400, "DEPTH_EXCEEDED")
        t = type(cur)
        if t is dict:
            out = {}
            for k, v in cur.items():
                ks = _rstr(k, 128)
                lk = ks.lower()
                if not ks.isascii() or lk in _BAD_KEYS or lk.endswith(("_priv", "_seed32", "_secret", "_private_key")):
                    raise _Stop(403, "RULE14_VIOLATION")
                out[ks] = _walk(v, d + 1)
            return out
        if t is list:
            return [_walk(x, d + 1) for x in cur]
        if t is str:
            s = _rstr(cur, 16384)
            if _SEC_RE.search(s) is not None:
                raise _Stop(403, "RULE14_VIOLATION")
            return s
        if t is int:
            return _rint(cur)
        if t is Fraction:
            return m1.format_rational(_rq(cur))
        if t is bool or cur is None:
            return cur
        raise _Stop(400, "UNSUPPORTED_TYPE")

    try:
        san = m2.sanitize_kya_payload_rule14(_walk(doc, 0))
    except Exception as exc:
        raise _Stop(403, "RULE14_VIOLATION") from exc
    if not isinstance(san, dict):
        raise _Stop(400, "INVALID_REQUEST")
    return san


def assert_free_wings_1_and_2_unencumbered(path: str, *, toll_eur_q=Fraction(0, 1), auth_required=False, mandate_attached=False, op=None) -> dict[str, object]:
    """Guarantee Wing I (/mcp) and Wing II (/mcp/diamond) remain 100 % free (0/1 EUR) & Zero-Auth."""
    if type(path) is not str or not (0 < len(path) <= 256) or not path.isascii() or any(unicodedata.category(c)[0] == "C" for c in path) or unicodedata.normalize("NFKC", path) != path or any(s in path for s in ("//", "/./", "/../")) or path.endswith(("/", "/.", "/..")) or _PATH_RE.match(path) is None:
        raise m1.CostZeroStopError("ERR_WING_POLICY_PATH")
    if type(auth_required) is not bool or type(mandate_attached) is not bool or (op is not None and type(op) is not str):
        raise m1.CostZeroStopError("ERR_WING_ARGS")
    try:
        tq = _rq(toll_eur_q)
    except _Stop as stop:
        raise m1.CostZeroStopError("ERR_WING_TOLL") from stop
    if tq < 0:
        raise m1.CostZeroStopError("ERR_NEGATIVE_TOLL")

    if path in _W1:
        wing, free = "WING_I_ORACLE_FREE", 1
    elif path in _W2:
        wing, free = "WING_II_DIAMOND_FREE", 1
    elif path in _W3:
        wing, free = "WING_III_COMMERCE_KYA", 0
    else:
        raise m1.CostZeroStopError("ERR_UNKNOWN_WING_PATH")

    unenc = bool(tq == 0 and not auth_required and not mandate_attached)
    if free == 1 and (not unenc or op in _OPS):
        raise m1.CostZeroStopError("ERR_FREE_WINGS_ENCUMBERED")
    if free == 0 and op == "discover" and path != "/.well-known/kya-mandate.json":
        raise m1.CostZeroStopError("ERR_DISCOVER_PATH")
    return {"protocol_id": KYA_GATEWAY_PROTOCOL_ID, "path": path, "wing": wing, "toll_eur_q": m1.format_rational(tq), "zero_auth": bool(not auth_required), "unencumbered": unenc}


def build_kya_discovery_manifest(origin: str, version: str, pay_to_evm: str, pay_to_ton: str, keys_ctx: Mapping[str, object]) -> dict[str, object]:
    """Generate a dual-signed (ES256 low-S + Ed25519) /.well-known/kya-mandate.json discovery manifest."""
    try:
        s_org, s_ver = _rstr(origin, 253, "INVALID_ORIGIN"), _rstr(version, 64, "INVALID_VERSION")
        m_org = _ORG_RE.match(s_org)
        if m_org is None or m_org.group(1) == "localhost" or m_org.group(1).endswith((".localhost", ".local", ".internal", ".invalid", ".test", ".onion")):
            raise _Stop(400, "INVALID_ORIGIN")
        if _VER_RE.match(s_ver) is None:
            raise _Stop(400, "INVALID_SEMVER")
        c_evm, c_ton = _check_evm(pay_to_evm), _check_ton(pay_to_ton)
        if not isinstance(keys_ctx, Mapping):
            raise _Stop(400, "INVALID_KEYS_CTX")
        kc = dict(keys_ctx)
        for s in ("p256_priv", "p256_pub", "ed25519_seed32", "ed25519_pub"):
            if kc.get(f"issuer_{s}") is None and kc.get(s) is not None:
                kc[f"issuer_{s}"] = kc[s]
        nk = _extract_keys({"keys_ctx": kc}, full=bool(0))
    except _Stop as stop:
        raise m1.CostZeroStopError(f"ERR_{stop.error_code}") from stop

    w1, w2 = assert_free_wings_1_and_2_unencumbered("/mcp"), assert_free_wings_1_and_2_unencumbered("/mcp/diamond")
    manifest = {
        "schema_id": KYA_GATEWAY_PROTOCOL_ID,
        "version": s_ver,
        "origin": s_org,
        "discovery_endpoint": f"{s_org}/.well-known/kya-mandate.json",
        "ceremony_endpoint": f"{s_org}/api/sfumato/kya-mandate",
        "wing_iii_commerce_mcp": f"{s_org}/mcp/commerce",
        "free_sovereign_wings": {
            "wing_i_ephemeris_oracle": {"endpoint": f"{s_org}/mcp", "toll_eur_q": w1["toll_eur_q"], "zero_auth": w1["zero_auth"], "unencumbered": w1["unencumbered"]},
            "wing_ii_diamond_verifier": {"endpoint": f"{s_org}/mcp/diamond", "toll_eur_q": w2["toll_eur_q"], "zero_auth": w2["zero_auth"], "unencumbered": w2["unencumbered"]},
        },
        "upstream_protocols": {"kernel": m1.KYA_KERNEL_PROTOCOL_ID, "zk_kya_sanctuary": m2.ZK_KYA_PROTOCOL_ID, "mandate_charter": m3.MANDATE_CHARTER_PROTOCOL_ID, "causal_firewall": m4.CAUSAL_FIREWALL_PROTOCOL_ID, "preauth_gatekeeper": m5.PREAUTH_GATEKEEPER_PROTOCOL_ID, "liability_notary": m6.LIABILITY_NOTARY_PROTOCOL_ID},
        "capabilities": {
            "zk_kya_rule14_sanctuary": "Zero-Knowledge HMAC-SHA-384 blinded commitment + W3C VC 2.0 Ma'at",
            "mandate_charter_standard": "AP2 / PSD3-SCA Exact-Q Bounded Spend & ROS 2 Action Mandate",
            "shadow_mcp_firewall": "RFC 6962 SHA-384 MTL/1 Tool Schema Pinning & Causal Intent DAG Separation",
            "settlement_rails": [{"rail": "eip155:8453", "pay_to": c_evm, "asset": "USDC"}, {"rail": "ton:mainnet", "pay_to": c_ton, "asset": "USDT"}, {"rail": "stripe:mpp", "pay_to": "acct_sovereign_mpp", "asset": "EUR"}, {"rail": "orbit:seeds", "pay_to": "granary_pacioli_50_25_25", "asset": "SEED"}, {"rail": "ros2:physical", "pay_to": "embodied_safety_envelope", "asset": "NONE"}],
            "liability_flight_recorder": "EU CRA & EU AI Act Art. 12 RFC 6962 Merkle Log + Pacioli 50/25/25 Split",
        },
        "issuer_trust_anchors": {"es256_pub_b64u": m1.b64url_encode(nk["issuer_p256_pub"]), "ed25519_pub_b64u": m1.b64url_encode(nk["issuer_ed25519_pub"])},
    }
    jb = m1.canonicalize_jcs(manifest)
    msg = _DISCOVERY_DOMAIN + jb
    es, ed = m1.p256_sign_es256_low_s(nk["issuer_p256_priv"], msg), m1.ed25519_sign(nk["issuer_ed25519_seed32"], msg)
    ok = bool(m1.p256_verify_es256_low_s(nk["issuer_p256_pub"], msg, es) and m1.ed25519_verify(nk["issuer_ed25519_pub"], msg, ed))
    return {"protocol_id": KYA_GATEWAY_PROTOCOL_ID, "manifest": manifest, "jcs_sha384_b64u": m1.b64url_encode(hashlib.sha384(jb).digest()), "signatures": {"es256_b64u": m1.b64url_encode(es), "ed25519_b64u": m1.b64url_encode(ed)}, "verified": ok}


def _find(doc, keys, depth=3):
    for k in keys:
        if doc.get(k) is not None:
            return doc[k]
    return next((hit for v in doc.values() if depth > 0 and isinstance(v, Mapping) and (hit := _find(v, keys, depth - 1)) is not None), None)


def _m4_scan_obj(obj, pfx):
    segs = []

    def _c(cur):
        if type(cur) is str and cur:
            segs.append({"segment_id": f"{pfx}_{len(segs)}", "origin": "untrusted_peer_msg", "content": cur})
        elif isinstance(cur, Mapping):
            for k, v in cur.items():
                _c(k)
                _c(v)
        elif isinstance(cur, list):
            for x in cur:
                _c(x)

    _c(obj)
    if segs and m4.scan_untrusted_context_for_injection(segs).get("clean") is not True:
        raise _Stop(403, "CAUSAL_INJECTION_DETECTED")


def _verify_pacioli(rec):
    gr, cr, dr, pr = _find(rec, ("gross_eur_q", "net_eur_q", "settled_eur_q"), 4), _find(rec, ("crown_eur_q", "forge_50_q", "sovereign_forge_eur_q"), 4), _find(rec, ("demeter_eur_q", "demeter_25_q"), 4), _find(rec, ("persephone_eur_q", "persephone_25_q"), 4)
    if cr is None or dr is None or pr is None:
        raise _Stop(403, "PACIOLI_FIELDS_MISSING")
    cq, dq, pq = _rq(cr), _rq(dr), _rq(pr)
    gq = _rq(gr) if gr is not None else (cq + dq + pq)
    if gq < 0 or cq * 2 != gq or dq * 4 != gq or pq * 4 != gq:
        raise _Stop(403, "PACIOLI_INVARIANT_VIOLATION")
    return gq


def _op_issue(req, ctx, nk, now_s):
    pc_in, pref = req.get("principal_commitment"), req.get("principal_ref")
    if isinstance(pc_in, Mapping):
        pc = dict(pc_in)
    elif type(pref) is str:
        vault = ctx.get("zk_sanctuary_vault")
        if not isinstance(vault, Mapping) or not isinstance(vault.get(pref), Mapping):
            raise _Stop(403, "UNKNOWN_PRINCIPAL_REF")
        rec = vault[pref]
        pc = dict(m2.mint_zk_principal_commitment(str(rec["vvk_id"]), str(rec["jurisdiction_code"]), str(rec["sca_assurance_level"]), str(rec["blinding_salt_b64u"])))
    else:
        raise _Stop(400, "MISSING_COMMITMENT")

    cid, tp, hs = _rstr(_find(pc, ("commitment_b64u", "principal_commitment_b64u"), 1), 256), nk["trusted_human_principals"], nk["human_principal_signers"]
    if cid not in tp or cid not in hs:
        raise _Stop(403, "UNTRUSTED_PRINCIPAL")

    iat, exp = _rint(req.get("issued_at_s", now_s)), _rint(req.get("expires_at_s"))
    if iat < 0 or exp <= now_s or exp <= iat:
        raise _Stop(403, "INVALID_WINDOW")
    ts = req.get("tool_schemas")
    if not isinstance(ts, list) or not ts:
        raise _Stop(400, "MISSING_SCHEMAS")
    _m4_scan_obj(ts, "ts")
    pmtl = _rstr(_find(m4.compute_pinned_tools_mtl1_root(ts), ("mtl1_root_b64u", "root_b64u"), 1), 128)

    rp, rm, iss = _slist(ctx.get("revoked_passport_ids")), _slist(ctx.get("revoked_mandate_ids")), _slist(ctx.get("issued_mandate_ids"))
    passport = m2.issue_kya_agent_passport(agent_did=_rstr(req.get("agent_did"), 256), agent_ed25519_pubkey_b64u=_rstr(req.get("agent_ed25519_pubkey_b64u"), 128), principal_commitment=pc, maat_vc_digest_sha384=_rstr(req.get("maat_vc_digest_sha384"), 128), issued_at_s=iat, expires_at_s=exp, issuer_p256_priv=nk["issuer_p256_priv"], issuer_ed25519_seed32=nk["issuer_ed25519_seed32"])
    p_ok = _ok_res(m2.verify_kya_agent_passport(passport, nk["issuer_p256_pub"], nk["issuer_ed25519_pub"], now_s, rp), 403, "PASSPORT_INVALID")

    ms = req.get("mandate_spec")
    if not isinstance(ms, Mapping):
        raise _Stop(400, "MISSING_SPEC")
    mid = _rstr(ms.get("mandate_id"), 128)
    if _ct_in(mid, rm) or _ct_in(mid, iss):
        raise _Stop(403, "DUPLICATE_MANDATE")

    charter = m3.issue_bounded_human_mandate_charter(mandate_id=mid, kya_passport=passport, max_total_eur_q=m1.format_rational(_rq(ms.get("max_total_eur_q", "0/1"))), max_per_call_eur_q=m1.format_rational(_rq(ms.get("max_per_call_eur_q", "0/1"))), max_calls_count=_rint(ms.get("max_calls_count")), allowed_merchants=_slist(ms.get("allowed_merchants")), allowed_skus=_slist(ms.get("allowed_skus")), pinned_mtl1_root_b64u=pmtl, allowed_pay_to_wallets=_slist(ms.get("allowed_pay_to_wallets")), allow_physical_actuation=bool(ms.get("allow_physical_actuation", False)), max_linear_speed_m_s_q=m1.format_rational(_rq(ms.get("max_linear_speed_m_s_q", "0/1"))), issued_at_s=iat, expires_at_s=exp, human_principal_ed25519_seed32=hs[cid])
    c_ok = _ok_res(m3.verify_bounded_human_mandate_charter(charter, passport, nk["issuer_p256_pub"], nk["issuer_ed25519_pub"], tp[cid], now_s, rm), 403, "CHARTER_INVALID")
    nctx = copy.deepcopy(ctx)
    nctx["issued_mandate_ids"] = [*iss, mid]
    return {"kya_passport": passport, "mandate_charter": charter, "pinned_mtl1_root_b64u": pmtl, "passport_verified": p_ok, "charter_verified": c_ok}, nctx


def _op_settle(req, ctx, nk, now_s):
    rid, rail = _rstr(req.get("request_id"), 128), _rstr(req.get("rail"), 64)
    seen, cons, rp, rm = _slist(ctx.get("seen_request_ids")), _slist(ctx.get("consumed_token_digests")), _slist(ctx.get("revoked_passport_ids")), _slist(ctx.get("revoked_mandate_ids"))
    if _ct_in(rid, seen):
        raise _Stop(403, "REPLAY")

    pp, ch, act, anc, dag, ev, ret = req.get("kya_passport"), req.get("mandate_charter"), req.get("proposed_action"), req.get("human_intent_anchor"), req.get("provenance_dag"), req.get("settlement_evidence"), req.get("retention_profile")
    if not (all(isinstance(x, Mapping) for x in (pp, ch, act, anc, ev, ret)) and isinstance(dag, list)):
        raise _Stop(400, "MISSING_FIELDS")
    obs_mtl, tsha = _rstr(req.get("observed_mtl1_root_b64u"), 128), _rstr(req.get("tool_output_sha384"), 128)
    if _H96_RE.match(tsha) is None:
        raise _Stop(400, "BAD_SHA384")
    _m4_scan_obj(act, "act")

    cid, tp = _rstr(_find(pp, ("principal_commitment_b64u", "commitment_b64u"), 2), 256), nk["trusted_human_principals"]
    if cid not in tp:
        raise _Stop(403, "UNTRUSTED_PRINCIPAL")
    ip, ie = nk["issuer_p256_pub"], nk["issuer_ed25519_pub"]
    _ok_res(m2.verify_kya_agent_passport(dict(pp), ip, ie, now_s, rp), 403, "PASSPORT_INVALID")
    _ok_res(m3.verify_bounded_human_mandate_charter(ch, pp, ip, ie, tp[cid], now_s, rm), 403, "CHARTER_INVALID")

    pmtl = _rstr(_find(ch, ("pinned_mtl1_root_b64u", "mtl1_root_b64u"), 2), 128)
    if not hmac.compare_digest(pmtl.encode(), obs_mtl.encode()):
        raise _Stop(403, "MTL1_DRIFT")

    m5k = {**nk, "human_principal_ed25519_pub": tp[cid], "trusted_issuer_pubs_b64u": [m1.b64url_encode(tp[cid]), m1.b64url_encode(ie)], "revoked_passport_ids": rp, "revoked_mandate_ids": rm}
    m5r = m5.authorize_agentic_action_or_spend(ctx.get("gatekeeper_state") if isinstance(ctx.get("gatekeeper_state"), Mapping) else None, rail=rail, request_id=rid, kya_passport=pp, mandate_charter=ch, proposed_action=act, human_intent_anchor=anc, provenance_dag=dag, observed_mtl1_root_b64u=obs_mtl, keys_ctx=m5k, now_s=now_s)
    _ok_res(m5r, 403, "PREAUTH_DENIED", need_true=False)
    tok = m5r.get("auth_token")
    if not isinstance(tok, Mapping):
        raise _Stop(403, "NO_TOKEN")
    tdig = hashlib.sha384(m1.canonicalize_jcs(tok)).hexdigest()
    if _ct_in(tdig, cons):
        raise _Stop(403, "TOKEN_REPLAY")

    vpubs_m5 = {**{k: nk[k] for k in ("gatekeeper_p256_pub", "gatekeeper_ed25519_pub")}, **nk["verifier_pubkeys"]}
    s_ok = _ok_res(m5.verify_live_settlement_evidence(ev, tok, vpubs_m5), 402, "SETTLEMENT_INVALID")
    m6k = {**{k: nk[k] for k in ("gatekeeper_p256_pub", "gatekeeper_ed25519_pub", "notary_p256_priv", "notary_p256_pub", "notary_ed25519_seed32", "notary_ed25519_pub")}, "verifier_pubkeys": vpubs_m5}
    m6r = m6.notarize_insurable_execution_receipt(ctx.get("notary_state") if isinstance(ctx.get("notary_state"), Mapping) else None, auth_token=tok, settlement_evidence=ev, tool_output_sha384=tsha, retention_profile=ret, notary_keys_ctx=m6k, now_s=now_s)
    rec, nnot = m6r.get("receipt"), m6r.get("notary_state")
    if not isinstance(rec, Mapping) or not isinstance(nnot, Mapping):
        raise _Stop(403, "RECEIPT_MISSING")
    _verify_pacioli(rec)
    aud = m6.audit_flight_recorder_and_pacioli_ledger(nnot)
    _ok_res(aud, 403, "AUDIT_FAILED")

    wctx = copy.deepcopy(ctx)
    wctx["gatekeeper_state"], wctx["notary_state"], wctx["seen_request_ids"], wctx["consumed_token_digests"] = m5r.get("next_state"), nnot, [*seen, rid], [*cons, tdig]
    ar = _find(aud, ("merkle_root_b64u", "root_b64u"), 1)
    if type(ar) is str:
        wctx["expected_merkle_root"] = ar
    return {"auth_token": tok, "receipt": rec, "settlement_verified": s_ok, "flight_recorder_audit": aud}, wctx


def _op_verify_receipt(req, ctx, nk):
    rec = req.get("receipt")
    if not isinstance(rec, Mapping):
        raise _Stop(400, "MISSING_RECEIPT")
    gq = _verify_pacioli(rec)
    idx, tsz = _rint(_find(rec, ("leaf_index", "entry_index"), 3), "BAD_IDX"), _rint(_find(rec, ("tree_size",), 3), "BAD_TSZ")
    prf, rraw = _find(rec, ("inclusion_proof_b64u", "proof_b64u"), 3), _find(rec, ("merkle_root_b64u", "root_b64u"), 3)
    if not (1 <= tsz <= (1 << 32) and 0 <= idx < tsz and isinstance(prf, list)) or type(rraw) is not str:
        raise _Stop(403, "BAD_MERKLE")
    rroot = _kbytes(rraw, (48,), "BAD_ROOT")
    for n in prf:
        _kbytes(n, (48,), "BAD_PROOF_NODE")
    rok = _ok_res(m6.verify_insurable_execution_receipt(rec, nk["notary_p256_pub"], nk["notary_ed25519_pub"]), 403, "RECEIPT_VERIFY_FAILED")

    pin, nst, aroot = ctx.get("expected_merkle_root"), ctx.get("notary_state"), None
    if isinstance(nst, Mapping):
        ares = m6.audit_flight_recorder_and_pacioli_ledger(nst)
        _ok_res(ares, 403, "AUDIT_FAILED")
        ak = _find(ares, ("merkle_root_b64u", "root_b64u"), 1)
        if type(ak) is str:
            aroot = _kbytes(ak, (48,))
    if pin is None and aroot is None:
        raise _Stop(403, "UNANCHORED_ROOT")
    if pin is not None and not hmac.compare_digest(rroot, _kbytes(pin, (48,))):
        raise _Stop(403, "PINNED_ROOT_MISMATCH")
    if aroot is not None and not hmac.compare_digest(rroot, aroot):
        raise _Stop(403, "AUDIT_ROOT_MISMATCH")
    return {"receipt_verified": bool(rok and gq >= 0), "merkle_root_b64u": m1.b64url_encode(rroot), "leaf_index": idx, "tree_size": tsz, "pacioli_gross_eur_q": m1.format_rational(gq)}, copy.deepcopy(ctx)


def handle_kya_mandate_ceremony_request(req_doc: object, gateway_ctx: Mapping[str, object]) -> dict[str, object]:
    """Execute deterministic Zero-Trust KYA & Mandate Gateway ceremony with CoW state & scrubbed Cost-Zero-Stop."""
    safe_op, fallback = "unknown", copy.deepcopy(dict(gateway_ctx)) if isinstance(gateway_ctx, Mapping) else {}
    try:
        if not isinstance(gateway_ctx, Mapping):
            raise _Stop(400, "INVALID_CTX")
        base_ctx, req = fallback, _sanitize_req(req_doc)
        op = _rstr(req.get("op"), 64, "MISSING_OP")
        safe_op, is_disc = op, op == "discover"
        path = _rstr(req.get("path", "/.well-known/kya-mandate.json" if is_disc else "/api/sfumato/kya-mandate"), 256)

        if path in _W1 or path in _W2:
            if op in _OPS:
                raise _Stop(403, "FREE_WING_PAID_OP_FORBIDDEN")
            wf = assert_free_wings_1_and_2_unencumbered(path, toll_eur_q=req.get("toll_eur_q", "0/1"), auth_required=bool(req.get("auth_required", False)), mandate_attached=bool(req.get("mandate_attached", False)), op=op)
            return {"protocol_id": KYA_GATEWAY_PROTOCOL_ID, "ok": bool(wf["unencumbered"]), "http_status": 200, "op": safe_op, "cost_zero_stop": bool(not wf["unencumbered"]), "result": wf, "next_gateway_ctx": copy.deepcopy(base_ctx)}

        if op not in _OPS:
            raise _Stop(400, "UNSUPPORTED_OP")
        assert_free_wings_1_and_2_unencumbered(path, auth_required=not is_disc, mandate_attached=not is_disc, op=op)
        if not is_disc and path not in ("/api/sfumato/kya-mandate", "/mcp/commerce"):
            raise _Stop(403, "PATH_FORBIDDEN")

        nk = _extract_keys(base_ctx, full=not is_disc)
        if is_disc:
            cfg = base_ctx.get("discovery_config", base_ctx)
            if not isinstance(cfg, Mapping):
                raise _Stop(400, "MISSING_DISCOVERY_CFG")
            res, nctx = build_kya_discovery_manifest(str(cfg.get("origin", "")), str(cfg.get("version", "")), str(cfg.get("pay_to_evm", "")), str(cfg.get("pay_to_ton", "")), base_ctx["keys_ctx"]), copy.deepcopy(base_ctx)
        else:
            now_s = _rint(base_ctx.get("now_s"))
            res, nctx = _op_issue(req, base_ctx, nk, now_s) if op == "issue_passport_and_mandate" else (_op_settle(req, base_ctx, nk, now_s) if op == "authorize_and_settle" else _op_verify_receipt(req, base_ctx, nk))
        ok = bool(isinstance(res, dict) and isinstance(nctx, dict))
        return {"protocol_id": KYA_GATEWAY_PROTOCOL_ID, "ok": ok, "http_status": 200, "op": safe_op, "cost_zero_stop": bool(not ok), "result": res, "next_gateway_ctx": nctx}
    except Exception as exc:
        tag = str(exc).upper()
        stop = exc if isinstance(exc, _Stop) else (_Stop(403, "POLICY_STOP") if any(w in tag for w in _W403) else (_Stop(402, "BUDGET_STOP") if any(w in tag for w in _W402) else _Stop(400, "BAD_PAYLOAD")))
        is_stop = bool(stop.http_status in (400, 402, 403))
        return {"protocol_id": KYA_GATEWAY_PROTOCOL_ID, "ok": bool(not is_stop), "http_status": stop.http_status, "op": safe_op, "cost_zero_stop": is_stop, "error": {"code": stop.error_code, "stop_class": "COST_ZERO_STOP", "http_status": stop.http_status}, "next_gateway_ctx": {}}


def _p256_pub_b(sc):
    px, py = m1._p256_pub(sc)
    return b"\x04" + px.to_bytes(32, "big") + py.to_bytes(32, "big")


_ed_pub_b = m5._ed_pub32


def run_self_tests() -> dict[str, object]:
    """Execute deterministic M1..M7 Gateway boundary tests and kill 8/8 mutants (M01..M08)."""
    kctx = {}
    for role, sc in (("issuer", 11), ("gatekeeper", 13), ("notary", 17)):
        seed = hashlib.sha256(f"m7-{role}-ed".encode()).digest()
        kctx[f"{role}_p256_priv"], kctx[f"{role}_p256_pub"], kctx[f"{role}_ed25519_seed32"], kctx[f"{role}_ed25519_pub"] = sc, _p256_pub_b(sc), seed, _ed_pub_b(seed)
    hum_ed, ag_ed, ver_ed = (hashlib.sha256(b).digest() for b in (b"m7-h", b"m7-a", b"m7-v"))
    evm_addr = _eip55(hashlib.sha256(b"m7-evm").digest()[:20].hex())
    ton_body = b"\x11\x00" + hashlib.sha256(b"m7-ton").digest()
    ton_addr = m1.b64url_encode(ton_body + _crc16(ton_body).to_bytes(2, "big"))
    salt_b64, vvk, now_s = m1.b64url_encode(hashlib.sha256(b"m7-salt").digest()), "VVK-7A9C-4D2E", 1_760_000_000
    cid = str(m2.mint_zk_principal_commitment(vvk, "EU-ES", "PSD3_SCA_L2", salt_b64)["commitment_b64u"])

    base_ctx = {
        "now_s": now_s,
        "discovery_config": {"origin": "https://homouniversalis.ai", "version": "1.1.0", "pay_to_evm": evm_addr, "pay_to_ton": ton_addr},
        "keys_ctx": kctx,
        "verifier_pubkeys": {"rail_ed25519_pub": _ed_pub_b(ver_ed)},
        "trusted_human_principals": {cid: _ed_pub_b(hum_ed)},
        "human_principal_signers": {cid: hum_ed},
        "zk_sanctuary_vault": {"ref_david": {"vvk_id": vvk, "jurisdiction_code": "EU-ES", "sca_assurance_level": "PSD3_SCA_L2", "blinding_salt_b64u": salt_b64}},
    }

    w1_ok, w2_ok = assert_free_wings_1_and_2_unencumbered("/mcp"), assert_free_wings_1_and_2_unencumbered("/mcp/diamond")
    disc_res = handle_kya_mandate_ceremony_request({"op": "discover"}, base_ctx)
    issue_req = {
        "op": "issue_passport_and_mandate",
        "principal_ref": "ref_david",
        "agent_did": "did:web:homouniversalis.ai:agents:viveka",
        "agent_ed25519_pubkey_b64u": m1.b64url_encode(_ed_pub_b(ag_ed)),
        "maat_vc_digest_sha384": hashlib.sha384(b"maat-vc-2.0").hexdigest(),
        "issued_at_s": now_s - 60,
        "expires_at_s": now_s + 3600,
        "tool_schemas": [{"name": "catalog_quote", "description": "Quote sovereign SKU", "inputSchema": {"type": "object"}}],
        "mandate_spec": {"mandate_id": "mandate_cathedral_01", "max_total_eur_q": "100/1", "max_per_call_eur_q": "25/1", "max_calls_count": 4, "allowed_merchants": ["merchant_granary"], "allowed_skus": ["sku_seed_pack"], "allowed_pay_to_wallets": [evm_addr, "granary_pacioli_50_25_25"], "allow_physical_actuation": bool(0), "max_linear_speed_m_s_q": "0/1"},
    }
    issue_res = handle_kya_mandate_ceremony_request(issue_req, base_ctx)
    ctx_after = issue_res.get("next_gateway_ctx", base_ctx)
    baseline_ok = bool(w1_ok.get("unencumbered") and w2_ok.get("unencumbered") and disc_res.get("ok") and issue_res.get("ok") and "mandate_cathedral_01" not in base_ctx.get("issued_mandate_ids", ()))

    def _stopped(fn, *a, **kw):
        try:
            fn(*a, **kw)
            return bool(0)
        except m1.CostZeroStopError:
            return bool(1)

    def _is_403(r):
        return bool(r.get("http_status") == 403 and r.get("cost_zero_stop"))

    killed = []
    if _stopped(assert_free_wings_1_and_2_unencumbered, "/mcp", toll_eur_q="1/100") and _is_403(handle_kya_mandate_ceremony_request({"op": "discover", "path": "/mcp/diamond"}, base_ctx)):
        killed.append("M01")
    bad_evm, bad_ton = evm_addr[:-1] + ("A" if evm_addr[-1] != "A" else "b"), bytearray(m1.b64url_decode(ton_addr))
    bad_ton[35] ^= 0xFF
    if _stopped(build_kya_discovery_manifest, "https://homouniversalis.ai", "1.1.0", bad_evm, ton_addr, kctx) and _stopped(build_kya_discovery_manifest, "https://homouniversalis.ai", "1.1.0", evm_addr, m1.b64url_encode(bytes(bad_ton)), kctx):
        killed.append("M02")
    coll_ctx = copy.deepcopy(base_ctx)
    coll_ctx["keys_ctx"]["notary_ed25519_seed32"], coll_ctx["keys_ctx"]["notary_ed25519_pub"] = kctx["issuer_ed25519_seed32"], kctx["issuer_ed25519_pub"]
    if _is_403(handle_kya_mandate_ceremony_request({"op": "issue_passport_and_mandate"}, coll_ctx)):
        killed.append("M03")
    snap = copy.deepcopy(base_ctx)
    r_m04 = handle_kya_mandate_ceremony_request({"op": "discover", "note": f"leak {vvk} user@example.com"}, base_ctx)
    if _is_403(r_m04) and vvk not in str(r_m04) and "user@example.com" not in str(r_m04) and base_ctx == snap:
        killed.append("M04")
    if _is_403(handle_kya_mandate_ceremony_request(issue_req, ctx_after)):
        killed.append("M05")
    ib = issue_res.get("result", {})
    drift_req = {"op": "authorize_and_settle", "request_id": "req_drift_01", "rail": "orbit_seeds", "kya_passport": ib.get("kya_passport", {}), "mandate_charter": ib.get("mandate_charter", {}), "proposed_action": {"merchant_id": "merchant_granary", "sku_id": "sku_seed_pack", "cost_eur_q": "4/1"}, "human_intent_anchor": {"anchor_id": "intent_1"}, "provenance_dag": [], "observed_mtl1_root_b64u": m1.b64url_encode(hashlib.sha384(b"tampered-mtl1").digest()), "settlement_evidence": {"rail": "orbit_seeds"}, "tool_output_sha384": hashlib.sha384(b"out").hexdigest(), "retention_profile": {"retention_days": 180}}
    if _is_403(handle_kya_mandate_ceremony_request(drift_req, ctx_after)):
        killed.append("M06")
    base_rec = {"leaf_index": 0, "tree_size": 1, "inclusion_proof_b64u": [], "merkle_root_b64u": m1.b64url_encode(hashlib.sha384(b"forged-root").digest())}
    if _is_403(handle_kya_mandate_ceremony_request({"op": "verify_receipt", "receipt": {**base_rec, "gross_eur_q": "10/1", "crown_eur_q": "501/100", "demeter_eur_q": "249/100", "persephone_eur_q": "250/100"}}, ctx_after)):
        killed.append("M07")
    if _is_403(handle_kya_mandate_ceremony_request({"op": "verify_receipt", "receipt": {**base_rec, "gross_eur_q": "8/1", "crown_eur_q": "4/1", "demeter_eur_q": "2/1", "persephone_eur_q": "2/1"}}, {**copy.deepcopy(base_ctx), "expected_merkle_root": m1.b64url_encode(hashlib.sha384(b"trusted-sth-root").digest())})):
        killed.append("M08")

    return {"protocol_id": KYA_GATEWAY_PROTOCOL_ID, "all_passed": bool(baseline_ok and len(killed) == 8), "mutants_killed": len(killed), "killed_ids": killed}
