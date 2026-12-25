# SPDX-FileCopyrightText: 2026 David Porto Baraldés (Homo Universalis / Viveka)
# SPDX-License-Identifier: Apache-2.0
"""M7 — Cathedral 7: Unified A2A v1.0 + MCP 2026-07-28 Zero-Trust Mesh Gateway."""

from __future__ import annotations

import base64
from collections.abc import Mapping, Sequence
from fractions import Fraction
import hashlib
import hmac
import json
import re

import sys as _hu_sy; _hu_sy.path.append(__file__.rsplit("/", 1)[0] + "/../..")
from logic.trust_mesh import (
    eu_cra_cyclonedx_csaf_enisa_engine as _m4,
    jcs_p256_ed25519_merkle_kernel as _m1,
    mcp_a2a_dpop_rfc8707_guard as _m2,
    plants_mtc09_c2sp_tlog_verifier as _m3,
    rule14_epistemic_receipt_sanctuary as _m5,
    x402_erc8004_escrow_arbiter as _m6,
)

AAIF_GATEWAY_PROTOCOL_ID = "HU-M7-AAIF-ZERO-TRUST-GATEWAY-v1"
__all__ = [
    "AAIF_GATEWAY_PROTOCOL_ID",
    "CostZeroStopError",
    "attest_agent_runtime_posture",
    "authorize_a2a_or_mcp_exchange",
    "run_self_tests",
]


class CostZeroStopError(ValueError):
    """Fail-closed zero-trust gate exception with Rule 14 redacted digest."""


_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
_B64U_RE = re.compile(r"^[A-Za-z0-9_-]+\Z", re.ASCII)
_HEX96_RE = re.compile(r"^[0-9a-fA-F]{96}\Z")
_HEX128_RE = re.compile(r"^[0-9a-fA-F]{128}\Z")
_URL_RE = re.compile(r"^(https?)://(\[[0-9a-fA-F:]+\]|[a-zA-Z0-9.-]+)(?::([1-9][0-9]{0,4}))?(/[^\s?#\\]*)?\Z", re.ASCII)
_PROTOS = frozenset({"a2a/1.0", "mcp/2026-07-28"})
_HTMS = frozenset({"POST", "GET", "DELETE"})


def _is_int(v):
    return type(v) is int


def _ct_eq(a, b):
    if type(a) is not type(b) or not isinstance(a, (str, bytes)):
        return False
    return hmac.compare_digest(a.encode() if isinstance(a, str) else a, b.encode() if isinstance(b, str) else b)


def _jcs(obj):
    out = _m1.canonicalize_jcs(obj)
    return out.encode() if isinstance(out, str) else bytes(out)


def _cz(code, detail, salt):
    sc = re.sub(r"[^A-Z0-9_]", "_", str(code).upper())[:48] or "STOP"
    es = salt if (type(salt) is bytes and len(salt) >= 16) else b"HU_M7_FALLBACK_SALT_0001"
    try:
        pl = _jcs(_m5.redact_pii_and_secrets_rule14({"code": sc, "detail": str(detail)[:120]}, salt=es))
    except Exception:
        pl = sc.encode("ascii")
    raise CostZeroStopError(f"COST_ZERO_STOP:{sc}:{hmac.new(es, pl, hashlib.sha384).hexdigest()[:24]}")


def _req(cond, code, detail, salt):
    if not cond:
        _cz(code, detail, salt)


def _keys(salt, hkey):
    _req(type(salt) is bytes and len(salt) >= 16, "BAD_SALT", "salt", b"HU_M7_BOOTSTRAP_SALT_16B")
    _req(type(hkey) is bytes and len(hkey) >= 32 and not _ct_eq(salt, hkey), "BAD_HMAC", "hmac_key", salt)
    return salt, hkey


def _b64u_enc(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


def _b64u_dec(s, salt):
    _req(isinstance(s, str) and s and _B64U_RE.match(s) and len(s) % 4 != 1, "B64U", "invalid", salt)
    raw = base64.urlsafe_b64decode(s + "=" * ((4 - len(s) % 4) % 4))
    _req(_b64u_enc(raw) == s, "B64U_CANON", "pad", salt)
    return raw


def _rq(v, salt):
    try:
        q = _m1.exact_fraction(v)
    except Exception as exc:
        _cz("BAD_Q", exc, salt)
    _req(isinstance(q, Fraction) and abs(q.numerator) <= 10**18 and q.denominator <= 10**18, "Q_BOUND", "bound", salt)
    return q


def _loads(raw, salt):
    if isinstance(raw, Mapping):
        return json.loads(_jcs(dict(raw)).decode("utf-8"))
    _req(isinstance(raw, (str, bytes)), "JSON_IN", "type", salt)
    txt = raw if isinstance(raw, str) else bytes(raw).decode("utf-8")
    _req(len(txt) <= 262144, "JSON_LEN", "256K", salt)
    try:
        return json.loads(
            txt,
            parse_float=lambda t: _cz("JSON_FLOAT", t[:8], salt),
            parse_constant=lambda t: _cz("JSON_FLOAT", t[:8], salt),
        )
    except CostZeroStopError:
        raise
    except Exception as exc:
        _cz("JSON_ERR", exc, salt)


def _lock_url(url, *, allow_http_local, salt):
    _req(isinstance(url, str) and 8 <= len(url) <= 2048 and "@" not in url, "URL", "bad", salt)
    low = url.lower()
    _req(not any(t in low for t in ("%2e", "%25", "%2f", "%5c", "%00")), "URL_ENC", "tok", salt)
    m = _URL_RE.match(url)
    _req(m is not None, "URL_SYN", "syn", salt)
    sch, host, ps, path = m.group(1).lower(), m.group(2).lower(), m.group(3), m.group(4) or "/"
    _req("//" not in path and "/." not in path and ".." not in path, "URL_PATH", "trav", salt)
    port = int(ps, 10) if ps else (443 if sch == "https" else 80)
    _req(1 <= port <= 65535, "PORT", "range", salt)
    loop = host in ("localhost", "127.0.0.1", "[::1]")
    if not loop:
        lb = host.split(".")
        _req(not host.startswith("[") and len(lb) >= 2 and not all(x.isdigit() for x in lb) and lb[-1] not in ("local", "internal", "invalid", "onion"), "HOST_SSRF", "host", salt)
    _req((loop and allow_http_local is True) or (not loop and sch == "https"), "URL_SCHEME", "scheme", salt)
    nl = host if port == (443 if sch == "https" else 80) else f"{host}:{port}"
    return host, f"{sch}://{nl}{path}"


def _orig(u):
    i = u.find("/", u.find("://") + 3)
    return u if i == -1 else u[:i]


def _covers(ep, htu):
    return _ct_eq(ep, htu) or (_orig(ep) == _orig(htu) and htu.startswith(ep.rstrip("/") + "/"))


def _pub_p256(pub, salt):
    if isinstance(pub, tuple) and len(pub) == 2:
        x, y = pub
    elif type(pub) is bytes and ((len(pub) == 65 and pub[0] == 4) or len(pub) == 64):
        r = pub[1:] if len(pub) == 65 else pub
        x, y = int.from_bytes(r[:32], "big"), int.from_bytes(r[32:], "big")
    else:
        _cz("P256_FMT", "pubkey", salt)
    _req(_is_int(x) and _is_int(y) and 1 <= x < _P and 1 <= y < _P and (y * y - (x * x * x - 3 * x + _B)) % _P == 0, "P256_PT", "curve", salt)
    return (x, y)


def _jwks_p256(jwks, salt):
    ks = jwks.get("keys")
    _req(isinstance(ks, list) and 1 <= len(ks) <= 64, "JWKS", "keys", salt)
    out, jkts = {}, set()
    for e in ks:
        _req(isinstance(e, Mapping) and e.get("kty") == "EC" and e.get("crv") == "P-256" and "d" not in e, "JWK_ALG", "ES256", salt)
        kid, xs, ys = e.get("kid"), e.get("x"), e.get("y")
        _req(isinstance(kid, str) and kid and kid not in out and isinstance(xs, str) and isinstance(ys, str), "JWK_ID", "kid/xy", salt)
        xb, yb = _b64u_dec(xs, salt), _b64u_dec(ys, salt)
        pt = _pub_p256((int.from_bytes(xb, "big"), int.from_bytes(yb, "big")), salt)
        jkt = _m2.compute_jwk_sha256_thumbprint({"crv": "P-256", "kty": "EC", "x": xs, "y": ys})
        _req(jkt not in jkts, "JWK_DUP", "dup", salt)
        jkts.add(jkt)
        out[kid] = (pt, jkt)
    return out


def _b48(v, salt):
    if type(v) is bytes and len(v) == 48:
        return v
    if isinstance(v, str) and _HEX96_RE.match(v):
        return bytes.fromhex(v)
    _cz("B48", "digest48", salt)


def _seal(dom, pairs, salt):
    lfs = [_jcs([dom, t, p]) for t, p in pairs]
    tr = _m1.build_rfc6962_sha384_tree(lfs)
    rb, pfs = tr["root"], tr["audit_paths"]
    for i, lf in enumerate(lfs):
        _req(_m1.verify_rfc6962_sha384_inclusion(lf, rb, i, len(lfs), pfs[i]), "MERKLE_INC", "fail", salt)
    return rb.hex()


def _pleaves(p):
    return [
        ("card", [p["card_digest_sha384"], p["expected_origin"], p["attested_signer_jkt"], p["signer_kid"]]),
        ("eps", [p["a2a_endpoints"], p["mcp_endpoints"], p["mcp_attested"], p["jwks_thumbprints"]]),
        ("tlog", [p["c2sp_note_origin"], p["c2sp_tree_size"], p["c2sp_root_hex"], p["mtc_leaf_index"]]),
        ("cra", [p["csaf_sha384"], p["tlog_cra_digest"], p["p256_ca_sunset_ts"]]),
    ]


def attest_agent_runtime_posture(
    *,
    agent_card,
    jwks,
    expected_origin,
    c2sp_note,
    log_pub_key,
    witness_keys,
    mtc_inclusion,
    cra_vex_doc,
    eval_unix_s,
    salt,
    hmac_key,
    mcp_server_card=None,
    enisa_packet=None,
    enisa_p256_pub=None,
    enisa_ed25519_pub=None,
    product_cpe_or_purl=None,
    awareness_unix_s=None,
    remediated_unix_s=None,
    pqc_envelope=None,
    legacy_p256_ca=None,
    p256_ca_sunset_ts=None,
    quorum=1,
    ttl_s=300,
    gateway_priv_p256=None,
    gateway_pub_p256=None,
    allow_http_local=False,
):
    """Stage I: Attest A2A v1.0 + MCP 2026-07-28 runtime posture across M1..M4."""
    sb, hb = _keys(salt, hmac_key)
    try:
        _req(type(allow_http_local) is bool and _is_int(eval_unix_s) and eval_unix_s >= 0 and _is_int(ttl_s) and 1 <= ttl_s <= 86400 and _is_int(quorum) and quorum >= 1, "ARGS", "bounds", sb)
        _req(isinstance(witness_keys, Mapping) and quorum <= len(witness_keys) <= 64 and type(log_pub_key) is bytes and len(log_pub_key) == 32, "TLOG_KEYS", "keys", sb)
        ehost, enorm = _lock_url(expected_origin, allow_http_local=allow_http_local, salt=sb)
        corig = _orig(enorm)
        _req(enorm == corig + "/", "ORIGIN", "bare", sb)

        cobj, jobj = _loads(agent_card, sb), _loads(jwks, sb)
        _req(isinstance(cobj, Mapping) and isinstance(jobj, Mapping), "CARD_MAP", "obj", sb)
        jmap = _jwks_p256(jobj, sb)

        sigs = cobj.get("signatures")
        _req(isinstance(sigs, list) and len(sigs) == 1 and isinstance(sigs[0], Mapping), "CARD_SIGS", "jws", sb)
        pb64, sb64 = sigs[0].get("protected"), sigs[0].get("signature")
        hdr = _loads(_b64u_dec(pb64, sb), sb)
        kid = hdr.get("kid") if isinstance(hdr, Mapping) else None
        _req(isinstance(hdr, Mapping) and hdr.get("alg") == "ES256" and isinstance(kid, str) and kid in jmap, "CARD_HDR", "hdr", sb)
        sraw = _b64u_dec(sb64, sb)
        cjcs = _jcs({k: v for k, v in cobj.items() if k != "signatures"})
        ppt, sjkt = jmap[kid]
        _req(_m1.ecdsa_p256_verify_low_s(ppt, f"{pb64}.{_b64u_enc(cjcs)}".encode("ascii"), sraw), "CARD_JWS", "verify", sb)

        raw_urls = ([cobj["url"]] if isinstance(cobj.get("url"), str) else []) + [x["url"] for x in (cobj.get("supportedInterfaces") or []) if isinstance(x, Mapping) and isinstance(x.get("url"), str)]
        a2a_eps = []
        for ru in raw_urls:
            _, un = _lock_url(ru, allow_http_local=allow_http_local, salt=sb)
            _req(_orig(un) == corig, "EP_ORIG", "mismatch", sb)
            if un not in a2a_eps:
                a2a_eps.append(un)
        _req(bool(a2a_eps), "NO_EP", "empty", sb)

        mcp_eps = []
        if mcp_server_card is not None:
            mo = _loads(mcp_server_card, sb)
            mep = (mo.get("endpoint") or mo.get("url")) if isinstance(mo, Mapping) else None
            _req(isinstance(mo, Mapping) and (mo.get("protocolVersion") or mo.get("protocol_version")) == "2026-07-28" and isinstance(mep, str), "MCP_CARD", "bad", sb)
            _, mn = _lock_url(mep, allow_http_local=allow_http_local, salt=sb)
            _req(_orig(mn) == corig, "MCP_ORIG", "mismatch", sb)
            mcp_eps.append(mn)

        _req(isinstance(c2sp_note, str) and "\n\n" in c2sp_note, "C2SP", "fmt", sb)
        lns = c2sp_note.split("\n\n", 1)[0].split("\n")
        _req(len(lns) >= 3 and (lns[0] == ehost or lns[0].startswith(ehost + "/")) and lns[1].isdigit() and int(lns[1], 10) >= 1, "C2SP_HDR", "hdr", sb)
        nsz, norig = int(lns[1], 10), lns[0]
        nroot = base64.b64decode(lns[2].encode("ascii"), validate=True)
        _req(len(nroot) == 48, "C2SP_ROOT48", "48B", sb)

        cres = _m3.verify_c2sp_checkpoint_cosignatures(
            c2sp_note, norig, log_pub_key, dict(witness_keys), quorum=quorum, eval_unix_ts=eval_unix_s,
            pqc_envelope=dict(pqc_envelope) if pqc_envelope is not None else None,
            legacy_p256_ca=dict(legacy_p256_ca) if legacy_p256_ca is not None else None,
        )
        _req(isinstance(cres, Mapping) and cres.get("valid") is True, "C2SP_VER", cres.get("reason") if isinstance(cres, Mapping) else "fail", sb)

        _req(p256_ca_sunset_ts is None or (_is_int(p256_ca_sunset_ts) and eval_unix_s < p256_ca_sunset_ts), "SUNSET", "expired", sb)

        _req(isinstance(mtc_inclusion, Mapping), "MTC_MAP", "map", sb)
        li, ss, se, lsz = (mtc_inclusion.get(k) for k in ("leaf_index", "sub_start", "sub_end", "landmark_tree_size"))
        _req(all(_is_int(x) for x in (li, ss, se, lsz)) and lsz == nsz and (ss, se) in _m3.find_mtc_subtrees(0, lsz) and ss <= li < se, "MTC_IDX", "dyadic", sb)
        sroot, lroot = _b48(mtc_inclusion.get("sub_root"), sb), _b48(mtc_inclusion.get("landmark_root"), sb)
        rsp, rbp, sleaf = mtc_inclusion.get("sub_audit_path"), mtc_inclusion.get("landmark_bridge_proof"), mtc_inclusion.get("leaf_data")
        eleaf = cjcs + b"|" + sjkt.encode("ascii")
        _req(_ct_eq(lroot, nroot) and isinstance(rsp, (list, tuple)) and isinstance(rbp, (list, tuple)) and (sleaf is None or _ct_eq(bytes(sleaf), eleaf)), "MTC_BIND", "leaf/root", sb)
        mres = _m3.verify_mtc_landmark_inclusion(eleaf, li, ss, se, sroot, [_b48(p, sb) for p in rsp], lsz, lroot, [_b48(p, sb) for p in rbp])
        mok = isinstance(mres, Mapping) and mres.get("valid") is True
        _req(mok, "MTC_VER", mres.get("reason") if isinstance(mres, Mapping) else "fail", sb)

        vobj = _loads(cra_vex_doc, sb)
        csaf = _m4.translate_cyclonedx16_to_csaf20_vex(vobj, target_format="csaf_2_0", timestamp_unix_s=eval_unix_s)
        cdxv, csafv = list(vobj.get("vulnerabilities") or []), list(csaf.get("vulnerabilities") or [])
        for v in cdxv:
            st = (v.get("analysis") or {}).get("state") if isinstance(v, Mapping) else None
            _req(st in ("not_affected", "resolved", "resolved_with_pedigree", "false_positive"), "VEX_DIRTY", st, sb)
        for cv in csafv:
            ps = cv.get("product_status") if isinstance(cv, Mapping) else {}
            _req(not ps.get("known_affected") and not ps.get("under_investigation"), "CSAF_DIRTY", "status", sb)

        if awareness_unix_s is not None:
            dl = _m4.compute_cra_art14_deadlines(awareness_unix_s, now_unix_s=eval_unix_s, remediated_unix_s=remediated_unix_s)
            _req(not (dl.get("overdue") or {}).get("any_overdue") or remediated_unix_s is not None, "CRA_SLA", "overdue", sb)

        if enisa_packet is not None:
            eres = _m4.verify_enisa_srp_dossier_packet(dict(enisa_packet), p256_pub_key=enisa_p256_pub, ed25519_pub_key=enisa_ed25519_pub)
            _req(isinstance(eres, Mapping) and eres.get("valid") is True, "ENISA_VER", "fail", sb)
            if product_cpe_or_purl is not None:
                pp = (enisa_packet.get("payload") or {}).get("primary_product_id")
                _req(isinstance(pp, str) and _ct_eq(pp, product_cpe_or_purl), "ENISA_PURL", "mismatch", sb)

        _req((gateway_priv_p256 is None) == (gateway_pub_p256 is None), "GW_KEYS", "pair", sb)
        csha = hashlib.sha384(_jcs(csaf)).hexdigest()
        tcd = hashlib.sha384(_jcs([nroot.hex(), csha, len(cdxv)])).hexdigest()
        jkts = sorted({j for _, j in jmap.values()})
        exp_s = eval_unix_s + ttl_s
        core = {
            "protocol_id": AAIF_GATEWAY_PROTOCOL_ID,
            "expected_origin": corig,
            "card_digest_sha384": hashlib.sha384(cjcs).hexdigest(),
            "attested_signer_jkt": sjkt,
            "jwks_thumbprints": jkts,
            "allowed_endpoints": list(a2a_eps) + [e for e in mcp_eps if e not in a2a_eps],
            "a2a_endpoints": a2a_eps,
            "mcp_endpoints": mcp_eps,
            "mcp_attested": len(mcp_eps) == 1,
            "p256_ca_sunset_ts": p256_ca_sunset_ts,
            "tlog_cra_digest": tcd,
            "csaf_sha384": csha,
            "c2sp_note_origin": norig,
            "c2sp_tree_size": nsz,
            "c2sp_root_hex": nroot.hex(),
            "mtc_leaf_index": li,
            "signer_kid": kid,
            "eval_unix_s": eval_unix_s,
            "expires_at_s": exp_s,
        }
        mhex = _seal("M7-POSTURE-v1", _pleaves(core), sb)
        core["merkle_root_hex"] = mhex
        core_b = _jcs(core)
        phmac = hmac.new(hb, core_b, hashlib.sha384).hexdigest()
        gsig, sok = None, (gateway_priv_p256 is None)
        if gateway_priv_p256 is not None:
            sigb = _m1.ecdsa_p256_sign_low_s(gateway_priv_p256, core_b)
            sok = bool(_m1.ecdsa_p256_verify_low_s(_pub_p256(gateway_pub_p256, sb), core_b, sigb))
            _req(sok, "GW_SIG", "fail", sb)
            gsig = sigb.hex()
        pok = bool(_HEX96_RE.match(mhex)) and bool(_HEX96_RE.match(phmac)) and sjkt in jkts and exp_s > eval_unix_s and mok and sok
        return {**core, "posture_hmac": phmac, "gateway_sig_hex": gsig, "posture_ok": pok}
    except CostZeroStopError:
        raise
    except Exception as exc:
        _cz("POSTURE_ERR", exc, sb)


def authorize_a2a_or_mcp_exchange(
    *,
    posture,
    protocol,
    htm,
    htu,
    dpop_proof_jws,
    session_id,
    now_s,
    salt,
    hmac_key,
    access_token=None,
    token_claims=None,
    expected_resource=None,
    expected_nonce=None,
    jti_cache=None,
    prose_response=None,
    structured_claims=None,
    receipts=None,
    trusted_receipt_pubkeys=None,
    require_receipt_for_claims=True,
    escrow_challenge=None,
    escrow_registry=None,
    delivery_dpop_proof_jws=None,
    delivery_htm="POST",
    delivery_htu=None,
    arbiter_priv_p256=None,
    arbiter_pub_p256=None,
    erc8004_agent_id=None,
    chain_id=8453,
    registry_contract=None,
    gateway_pub_p256=None,
    allow_http_local=False,
):
    """Stage II: Authorize an A2A v1.0 or MCP 2026-07-28 exchange across M2, M5, and M6."""
    sb, hb = _keys(salt, hmac_key)
    try:
        _req(type(allow_http_local) is bool and type(require_receipt_for_claims) is bool and _is_int(now_s) and now_s >= 0 and isinstance(session_id, str) and 1 <= len(session_id) <= 256, "CTX", "args", sb)
        _req(protocol in _PROTOS and htm in _HTMS and isinstance(posture, Mapping), "PROTO", "args", sb)
        sh, ss = posture.get("posture_hmac"), posture.get("gateway_sig_hex")
        _req(posture.get("protocol_id") == AAIF_GATEWAY_PROTOCOL_ID and posture.get("posture_ok") is True and isinstance(sh, str) and bool(_HEX96_RE.match(sh)), "POST_BAD", "state", sb)
        core_b = _jcs({k: v for k, v in posture.items() if k not in ("posture_hmac", "gateway_sig_hex", "posture_ok")})
        _req(_ct_eq(sh, hmac.new(hb, core_b, hashlib.sha384).hexdigest()), "POST_HMAC", "tamper", sb)
        if gateway_pub_p256 is not None or ss is not None:
            _req(gateway_pub_p256 is not None and isinstance(ss, str) and bool(_HEX128_RE.match(ss)) and _m1.ecdsa_p256_verify_low_s(_pub_p256(gateway_pub_p256, sb), core_b, bytes.fromhex(ss)), "POST_SIG", "tamper", sb)
        _req(isinstance(posture.get("merkle_root_hex"), str) and _ct_eq(_seal("M7-POSTURE-v1", _pleaves(posture), sb), posture["merkle_root_hex"]), "POST_MERKLE", "tamper", sb)
        ev, ex, sun = posture.get("eval_unix_s"), posture.get("expires_at_s"), posture.get("p256_ca_sunset_ts")
        _req(_is_int(ev) and _is_int(ex) and ev <= now_s <= ex and (sun is None or (_is_int(sun) and now_s < sun)), "POST_TIME", "window", sb)

        _, nhtu = _lock_url(htu, allow_http_local=allow_http_local, salt=sb)
        _req(protocol != "mcp/2026-07-28" or posture.get("mcp_attested") is True, "MCP_UNATT", "mcp", sb)
        peps = list((posture.get("mcp_endpoints") if protocol == "mcp/2026-07-28" else posture.get("a2a_endpoints")) or [])
        _, nres = _lock_url(expected_resource if expected_resource is not None else nhtu, allow_http_local=allow_http_local, salt=sb)
        _req(any(_covers(e, nhtu) for e in peps) and (_covers(nres, nhtu) or _covers(nhtu, nres)), "EP_RES", "uncovered", sb)

        sjti = dict(jti_cache) if jti_cache is not None else {}
        eff_res = nres if (expected_resource is not None or token_claims is not None) else None
        dres = _m2.verify_dpop_and_rfc8707_binding(
            dpop_proof_jws, expected_htm=htm, expected_htu=nhtu, expected_resource=eff_res, access_token=access_token,
            token_claims=dict(token_claims) if token_claims is not None else None, expected_nonce=expected_nonce,
            now_ts=now_s, jti_cache=sjti, allow_http_local=allow_http_local,
        )
        djkt = dres.get("jkt") if isinstance(dres, Mapping) and dres.get("valid") is True else None
        _req(isinstance(djkt, str) and len(djkt) == 43, "DPOP", "fail", sb)
        pin_ok = sum(1 for c in list(posture.get("jwks_thumbprints") or []) if _ct_eq(djkt, c)) == 1 and _ct_eq(djkt, posture["attested_signer_jkt"])
        _req(pin_ok, "DPOP_PIN", "unpinned", sb)

        pts = ([prose_response] if isinstance(prose_response, str) else []) + ([_jcs(_loads(structured_claims, sb)).decode()] if structured_claims is not None else [])
        prose = "\n".join(pts)
        ercpts = list(receipts) if receipts is not None else []
        epubs = dict(trusted_receipt_pubkeys) if trusted_receipt_pubkeys is not None else {}

        if prose or ercpts:
            m5r = _m5.verify_prose_claims_against_receipts(prose, receipts=ercpts, trusted_pubkeys=epubs, now_s=now_s, expected_session_id=session_id, require_receipt_for_claims=require_receipt_for_claims)
            _req(isinstance(m5r, Mapping) and m5r.get("valid") is True, "M5", "claims", sb)
            m5d = hashlib.sha384(_jcs([m5r.get("verified_receipt_ids", []), _m5.redact_pii_and_secrets_rule14({"p": prose}, salt=sb)])).hexdigest()
        else:
            m5d = hashlib.sha384(_jcs([session_id, "no_prose"])).hexdigest()

        eact, m6r, sreg = (escrow_challenge is not None), None, None
        m6l = {"enabled": eact}
        if eact:
            _req(isinstance(escrow_challenge, Mapping) and isinstance(escrow_registry, dict) and arbiter_priv_p256 is not None and arbiter_pub_p256 is not None, "ESC_ARGS", "bad", sb)
            _req(isinstance(delivery_dpop_proof_jws, str) and delivery_dpop_proof_jws and not _ct_eq(dpop_proof_jws, delivery_dpop_proof_jws), "ESC_DPOP", "reuse", sb)
            terms = escrow_challenge.get("terms") or {}
            _, durl = _lock_url(delivery_htu or str(terms.get("canonical_resource_uri") or nhtu), allow_http_local=allow_http_local, salt=sb)
            cjkt, amt = terms.get("bound_jkt"), _rq(terms.get("amount_q"), sb)
            _req(any(_covers(e, durl) for e in peps) and isinstance(cjkt, str) and _ct_eq(cjkt, djkt) and amt > Fraction(0, 1), "ESC_BIND", "htu/jkt/amt", sb)
            sreg = dict(escrow_registry)
            stl = _m6.settle_or_refund_escrow_with_receipts(
                dict(escrow_challenge), arbiter_priv_p256=arbiter_priv_p256, arbiter_pub_p256=arbiter_pub_p256, now_s=now_s, salt=sb,
                trusted_receipt_pubkeys=epubs, receipts=ercpts, prose_delivery=prose or None, delivery_dpop_proof_jws=delivery_dpop_proof_jws,
                delivery_htm=delivery_htm, delivery_htu=durl, access_token=access_token, token_claims=dict(token_claims) if token_claims is not None else None,
                expected_nonce=expected_nonce, jti_cache=sjti, escrow_registry=sreg, allow_http_local=allow_http_local,
            )
            _req(isinstance(stl, Mapping) and stl.get("state") == "SETTLED" and stl.get("settled") is True, "ESC_REFUND", "refund", sb)
            sp = stl.get("split_q") or {}
            f_q, d_q, p_q, r_q = _rq(sp.get("forge_q"), sb), _rq(sp.get("demeter_q"), sb), _rq(sp.get("persephone_q"), sb), _rq(sp.get("refund_q"), sb)
            _req(f_q + d_q + p_q == amt and f_q * 2 == amt and d_q * 4 == amt and p_q * 4 == amt and r_q == 0, "ESC_LAW", "50/25/25", sb)
            aid = erc8004_agent_id or "eip155:8453:hu-agent"
            erc = _m6.build_erc8004_validation_registry_record(
                dict(stl), erc8004_agent_id=aid, chain_id=chain_id, registry_contract=registry_contract or "0x0000000000000000000000000000000000008004",
                arbiter_priv_p256=arbiter_priv_p256, arbiter_pub_p256=arbiter_pub_p256, salt=sb,
            )
            cr = (erc.get("record_body") or {}).get("merkle_root_sha384") if isinstance(erc, Mapping) else None
            _req(isinstance(cr, str) and bool(_HEX96_RE.match(cr)), "ERC_ROOT", "bad", sb)
            m6r = cr
            m6l = {"enabled": eact, "escrow_id": str(terms.get("escrow_id", "")), "settled_q": _m1.format_rational(amt), "erc8004_root": m6r, "chain_id": chain_id}

        if jti_cache is not None:
            jti_cache.clear()
            jti_cache.update(sjti)
        if escrow_registry is not None and sreg is not None:
            escrow_registry.clear()
            escrow_registry.update(sreg)

        droot = _seal("M7-EXCHANGE-v1", [
            ("posture", [posture["merkle_root_hex"], posture["card_digest_sha384"]]),
            ("transport", [protocol, htm, nhtu, nres]),
            ("dpop", [djkt, hashlib.sha384(str(dres.get("jti")).encode()).hexdigest()]),
            ("tlog", [posture["tlog_cra_digest"], posture["p256_ca_sunset_ts"], now_s]),
            ("session", hashlib.sha384(session_id.encode()).hexdigest()),
            ("m5", [m5d, len(ercpts)]),
            ("m6", m6l),
        ], sb)
        dhmac = hmac.new(hb, bytes.fromhex(droot), hashlib.sha384).hexdigest()
        auth = bool(_HEX96_RE.match(droot)) and bool(_HEX96_RE.match(dhmac)) and pin_ok and (not eact or (m6r is not None and bool(_HEX96_RE.match(m6r))))
        return {
            "protocol_id": AAIF_GATEWAY_PROTOCOL_ID,
            "posture_root_hex": posture["merkle_root_hex"],
            "protocol": protocol,
            "htm": htm,
            "htu": nhtu,
            "dpop_jkt": djkt,
            "m5_digest": m5d,
            "m6_erc8004_root": m6r,
            "decision_merkle_root_hex": droot,
            "decision_hmac": dhmac,
            "now_s": now_s,
            "authorized": auth,
        }
    except CostZeroStopError:
        raise
    except Exception as exc:
        _cz("EXCHANGE_ERR", exc, sb)


def _p256_kp(priv, kid):
    pts = {
        1: (0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296, 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5),
        2: (0x7CF27B188D034F7E8A52380304B51AC3C08969E277F21B35A60B48FC47669978, 0x07775510DB8ED040293D9AC69F7430DBBA7DADE63CE982299E04B79D227873D1),
        3: (0x5ECBE4D1A6330A44C8F7EF951D4BF165E6C6B721EFADA985FB41661BC6E7FD6C, 0x8734640C4998FF7E374B06CE1A64A2ECD82AB036384FB83D9A79B127A27D5032),
        4: (0xE2534A3532D08FBBA02DDE659EE62BD0031FE2DB785596EF509302446B030852, 0xE0F1575A4C633CC719DFEE5FDA862D764EFC96C3F30EE0055C42C23F184ED8C6),
    }
    acc = pts[priv]
    return acc, {"crv": "P-256", "kid": kid, "kty": "EC", "use": "sig", "x": _b64u_enc(acc[0].to_bytes(32, "big")), "y": _b64u_enc(acc[1].to_bytes(32, "big"))}


def _fixture(orig, host, kid, priv, jkt, purl, ls, lp, wn, ws, wp, ts):
    u = {"name": "HU Sentinel", "protocolVersion": "1.0.0", "purl": purl, "url": f"{orig}/a2a"}
    cj = _jcs(u)
    pr = _b64u_enc(_jcs({"alg": "ES256", "kid": kid, "typ": "JOSE"}))
    card = {**u, "signatures": [{"protected": pr, "signature": _b64u_enc(_m1.ecdsa_p256_sign_low_s(priv, f"{pr}.{_b64u_enc(cj)}".encode("ascii")))}]}
    eleaf = cj + b"|" + jkt.encode("ascii")
    lfs = [b"leaf-0", eleaf, b"leaf-2", b"leaf-3"]
    tr = _m1.build_rfc6962_sha384_tree(lfs)
    rt, paths = tr["root"], tr["audit_paths"]
    no = f"{host}/tlog/v1"
    bd = f"{no}\n4\n{base64.b64encode(rt).decode('ascii')}\n"
    ll = f"\u2014 {no} {base64.b64encode(hashlib.sha256(no.encode() + b'\n\x01' + lp).digest()[:4] + _m1.ed25519_sign_pure(ls, bd.encode())).decode('ascii')}"
    wsig = _m1.ed25519_sign_pure(ws, f"cosignature/v1\ntime {ts}\n{bd}".encode())
    wl = f"\u2014 {wn} {base64.b64encode(hashlib.sha256(wn.encode() + b'\n\x04' + wp).digest()[:4] + ts.to_bytes(8, 'big') + wsig).decode('ascii')}"
    note = f"{bd}\n{ll}\n{wl}\n"
    mtc = {"leaf_data": eleaf, "leaf_index": 1, "sub_start": 0, "sub_end": 4, "sub_root": rt, "sub_audit_path": list(paths[1]), "landmark_tree_size": 4, "landmark_root": rt, "landmark_bridge_proof": []}
    return card, note, mtc


def run_self_tests():
    """Execute deterministic Stage I + Stage II vectors across M1..M6 and kill 10/10 lethal mutants."""
    salt, hkey = b"HU_M7_SELFTEST_SALT_2026_V1_16BY", b"HU_M7_SELFTEST_HMAC_KEY_32BYTES_SOVEREIGN_01"
    ts, orig, purl, kid, wn = 1760000000, "https://homouniversalis.ai", "pkg:pypi/hu-agent@1.0.0", "hu-es256-1", "witness.homouniversalis.ai"
    ap, gp, bp, rp = 1, 2, 3, 4
    apt, ajwk = _p256_kp(ap, kid)
    gpt, _ = _p256_kp(gp, "gw")
    bpt, _ = _p256_kp(bp, "arb")
    _, rjwk = _p256_kp(rp, "rog")
    ajm, rjm = {"crv": "P-256", "kty": "EC", "x": ajwk["x"], "y": ajwk["y"]}, {"crv": "P-256", "kty": "EC", "x": rjwk["x"], "y": rjwk["y"]}
    ajkt = _m2.compute_jwk_sha256_thumbprint(ajm)
    ls = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    lp = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    ws = bytes.fromhex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
    wp = bytes.fromhex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")
    rs = bytes.fromhex("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7")
    rpub = bytes.fromhex("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025")

    card, note, mtc = _fixture(orig, "homouniversalis.ai", kid, ap, ajkt, purl, ls, lp, wn, ws, wp, ts)
    vex = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "metadata": {"component": {"name": "hu-agent", "type": "application", "purl": purl}}, "vulnerabilities": [{"id": "CVE-2026-0001", "analysis": {"state": "not_affected", "justification": "code_not_present"}, "affects": [{"ref": purl}]}]}
    epkt = _m4.build_enisa_srp_dossier_packet(vex, ts - 3600, now_unix_s=ts, remediated_unix_s=ts - 600, product_cpe_or_purl=purl, p256_priv_key=ap, p256_pub_key=b"\x04" + apt[0].to_bytes(32, "big") + apt[1].to_bytes(32, "big"), ed25519_priv_key=ls, ed25519_pub_key=lp)
    bkw = dict(agent_card=card, jwks={"keys": [ajwk]}, expected_origin=orig, c2sp_note=note, log_pub_key=lp, witness_keys={wn: wp}, mtc_inclusion=mtc, cra_vex_doc=vex, eval_unix_s=ts, salt=salt, hmac_key=hkey)
    post = attest_agent_runtime_posture(**bkw, mcp_server_card={"name": "viveka", "protocolVersion": "2026-07-28", "endpoint": f"{orig}/mcp"}, enisa_packet=epkt, enisa_p256_pub=b"\x04" + apt[0].to_bytes(32, "big") + apt[1].to_bytes(32, "big"), enisa_ed25519_pub=lp, product_cpe_or_purl=purl, awareness_unix_s=ts - 3600, remediated_unix_s=ts - 600, p256_ca_sunset_ts=ts + 86400, gateway_priv_p256=gp, gateway_pub_p256=gpt)

    sid = "e1"
    rcpt = _m5.issue_signed_tool_execution_receipt(session_id=sid, tool_name="oracle", call_id="c1", raw_input={"q": "1"}, raw_output={"s": "ok"}, issued_at_s=ts + 1, ttl_s=300, salt=salt, signer_key_id="rk1", signer_seed=rs, signer_pub=rpub)
    pok = f"Verified by [{rcpt['receipt_id']}]."
    tpubs, jlive, ereg = {"rk1": rpub}, {}, {}
    da2a = _m2.create_dpop_proof_jws(ap, ajm, htm="POST", htu=f"{orig}/a2a", jti="j1", iat=ts + 2)
    echal = _m6.negotiate_x402_conditional_escrow(escrow_id=sid, payer_id="p1", agent_id="a1", resource_uri=f"{orig}/a2a", amount_q="10/1", required_tools=["oracle"], dpop_proof_jws=_m2.create_dpop_proof_jws(ap, ajm, htm="POST", htu=f"{orig}/a2a", jti="jn", iat=ts), now_s=ts, arbiter_priv_p256=bp, arbiter_pub_p256=bpt, salt=salt, jti_cache=jlive)
    ra2a = authorize_a2a_or_mcp_exchange(posture=post, protocol="a2a/1.0", htm="POST", htu=f"{orig}/a2a", dpop_proof_jws=da2a, session_id=sid, now_s=ts + 5, salt=salt, hmac_key=hkey, jti_cache=jlive, prose_response=pok, receipts=[rcpt], trusted_receipt_pubkeys=tpubs, escrow_challenge=echal, escrow_registry=ereg, delivery_dpop_proof_jws=_m2.create_dpop_proof_jws(ap, ajm, htm="POST", htu=f"{orig}/a2a", jti="jd", iat=ts + 4), arbiter_priv_p256=bp, arbiter_pub_p256=bpt, erc8004_agent_id="a1", gateway_pub_p256=gpt)
    rmcp = authorize_a2a_or_mcp_exchange(posture=post, protocol="mcp/2026-07-28", htm="POST", htu=f"{orig}/mcp", dpop_proof_jws=_m2.create_dpop_proof_jws(ap, ajm, htm="POST", htu=f"{orig}/mcp", jti="jm", iat=ts + 9), session_id=sid, now_s=ts + 10, salt=salt, hmac_key=hkey, jti_cache=jlive, prose_response=pok, receipts=[rcpt], trusted_receipt_pubkeys=tpubs, gateway_pub_p256=gpt)

    pos = [post.get("posture_ok") is True, ra2a.get("authorized") is True and isinstance(ra2a.get("m6_erc8004_root"), str), rmcp.get("authorized") is True and len(jlive) == 4]
    dat = _m2.create_dpop_proof_jws(ap, ajm, htm="POST", htu=f"{orig}/a2a", jti="jat", iat=ts + 5)
    drog = _m2.create_dpop_proof_jws(rp, rjm, htm="POST", htu=f"{orig}/a2a", jti="jr", iat=ts + 5)
    snap = dict(jlive)
    ekw = dict(posture=post, protocol="a2a/1.0", htm="POST", htu=f"{orig}/a2a", session_id=sid, now_s=ts + 6, salt=salt, hmac_key=hkey, gateway_pub_p256=gpt)
    muts = [
        ("M01_card_tamper", lambda: attest_agent_runtime_posture(**{**bkw, "agent_card": {**card, "name": "X"}})),
        ("M02_dpop_replay", lambda: authorize_a2a_or_mcp_exchange(**ekw, dpop_proof_jws=da2a, jti_cache=jlive)),
        ("M03_dpop_unpinned", lambda: authorize_a2a_or_mcp_exchange(**ekw, dpop_proof_jws=drog)),
        ("M04_p256_sunset", lambda: attest_agent_runtime_posture(**bkw, p256_ca_sunset_ts=ts)),
        ("M05_mtc_swap", lambda: attest_agent_runtime_posture(**{**bkw, "mtc_inclusion": {**mtc, "leaf_data": b"\xff" * 32}})),
        ("M06_cra_dirty", lambda: attest_agent_runtime_posture(**{**bkw, "cra_vex_doc": {**vex, "vulnerabilities": [{"id": "CVE-2026-0001", "analysis": {"state": "exploitable"}, "affects": [{"ref": purl}]}]}})),
        ("M07_m5_hallucination", lambda: authorize_a2a_or_mcp_exchange(**ekw, dpop_proof_jws=dat, jti_cache=jlive, prose_response="Executed tool call returning 100% verified result of 42.", receipts=[], trusted_receipt_pubkeys=tpubs)),
        ("M08_hmac_tamper", lambda: authorize_a2a_or_mcp_exchange(**{**ekw, "posture": {**post, "expected_origin": "https://evil.example"}}, dpop_proof_jws=dat)),
        ("M09_float_ban", lambda: _loads('{"x":1.5}', salt)),
        ("M10_m6_dpop_reuse", lambda: authorize_a2a_or_mcp_exchange(**ekw, dpop_proof_jws=dat, prose_response=pok, receipts=[rcpt], trusted_receipt_pubkeys=tpubs, escrow_challenge=echal, escrow_registry={}, delivery_dpop_proof_jws=dat, arbiter_priv_p256=bp, arbiter_pub_p256=bpt)),
    ]
    killed = []
    for mid, fn in muts:
        try:
            fn()
        except CostZeroStopError:
            killed.append(mid)
    aok, mk = (jlive == snap), len(killed)
    ok = bool(all(pos) and len(pos) == 3 and aok and mk == len(muts) and mk >= 8)
    return {"protocol_id": AAIF_GATEWAY_PROTOCOL_ID, "positive_vectors": len(pos), "mutants_total": len(muts), "mutants_killed": mk, "killed_ids": killed, "cache_atomic_ok": aok, "all_passed": ok}


if __name__ == "__main__":
    r = run_self_tests()
    assert r["all_passed"] is True
    print(json.dumps(r))
