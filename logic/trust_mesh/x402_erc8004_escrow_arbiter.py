# SPDX-FileCopyrightText: 2026 David Porto Baraldés (Homo Universalis / Viveka)
# SPDX-License-Identifier: Apache-2.0
"""M6 — Cathedral 6: Conditional x402-Escrow State Machine, Exact-Q 50/25/25 Split & ERC-8004 Validation Proof."""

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
    jcs_p256_ed25519_merkle_kernel as _k,
    mcp_a2a_dpop_rfc8707_guard as _dpop,
    rule14_epistemic_receipt_sanctuary as _m5,
)

__all__ = [
    "X402_ESCROW_PROTOCOL_ID",
    "negotiate_x402_conditional_escrow",
    "settle_or_refund_escrow_with_receipts",
    "build_erc8004_validation_registry_record",
    "run_self_tests",
]

X402_ESCROW_PROTOCOL_ID = "HU-X402-ERC8004-ESCROW-ARBITER-v1.0"
_ID_RE = re.compile(r"\A[A-Za-z0-9._:-]{1,128}\Z", re.ASCII)
_Q_RE = re.compile(r"\A[0-9]{1,80}(?:/[0-9]{1,80})?\Z", re.ASCII)
_HEX96_RE = re.compile(r"\A[0-9a-f]{96}\Z", re.ASCII)
_B64U_RE = re.compile(r"\A[A-Za-z0-9_-]+\Z", re.ASCII)
_HOST_RE = re.compile(r"\A(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*|\[::1\])\Z", re.ASCII)
_P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
_MAX_TTL_S = 86400
_MAX_REG = 4096
_SPLIT_KEYS = ("total_q", "forge_q", "demeter_q", "persephone_q", "refund_q")
_ROLES = ("agent_dpop_binding", "epistemic_receipt_attestation", "exact_q_conservation", "erc8004_registry_verdict")


def _stop(msg: str) -> None:
    raise _m5.CostZeroStopError(msg)


def _b64u_enc(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64u_dec(s: object, cap: int = 16384) -> bytes:
    if type(s) is not str or not (1 <= len(s) <= cap) or len(s) % 4 == 1 or not _B64U_RE.fullmatch(s):
        _stop("ERR_B64U")
    raw = base64.urlsafe_b64decode(s + "=" * ((4 - len(s) % 4) % 4))
    if _b64u_enc(raw) != s:
        _stop("ERR_B64U_CANON")
    return raw


def _jcs(obj: object, cap: int = 65536) -> bytes:
    try:
        r = _k.canonicalize_jcs(obj, max_depth=64, max_nodes=cap)
    except Exception as exc:
        raise _m5.CostZeroStopError("ERR_JCS") from exc
    return r.encode("utf-8") if isinstance(r, str) else bytes(r)


def _sha384(dom: bytes, data: bytes) -> str:
    return hashlib.sha384(dom + data).hexdigest()


def _eq96(a: object, b: str) -> bool:
    return type(a) is str and bool(_HEX96_RE.fullmatch(a)) and hmac.compare_digest(a, b)


def _chk_id(v: object, err: str = "ERR_ID") -> str:
    if type(v) is not str or not _ID_RE.fullmatch(v):
        _stop(err)
    return v


def _chk_str(v: object, cap: int, err: str = "ERR_STR") -> str:
    if type(v) is not str or not v.strip() or len(v) > cap:
        _stop(err)
    return v


def _chk_salt(s: object) -> bytes:
    if not isinstance(s, (bytes, bytearray)) or not (16 <= len(s) <= 256):
        _stop("ERR_SALT")
    return bytes(s)


def _chk_int(v: object, lo: int = 0, hi: int = (1 << 255)) -> int:
    if type(v) is not int or not (lo <= v <= hi):
        _stop("ERR_INT")
    return v


def _chk_q(v: object, pos: bool = True, bits: int = 254) -> Fraction:
    if type(v) not in (int, str, Fraction) or (type(v) is str and not _Q_RE.fullmatch(v)):
        _stop("ERR_Q_TYPE")
    try:
        rq = _k.exact_fraction(v)
        q = rq if isinstance(rq, Fraction) else Fraction(_chk_int(rq, -(1 << bits), (1 << bits)), 1)
    except Exception as exc:
        raise _m5.CostZeroStopError("ERR_Q_PARSE") from exc
    if q.numerator.bit_length() > bits or q.denominator.bit_length() > bits or (q <= 0 if pos else q < 0):
        _stop("ERR_Q_BOUNDS")
    return q


def _fmt_q(q: Fraction) -> str:
    s = str(_k.format_rational(q))
    return s if "/" in s else f"{q.numerator}/{q.denominator}"


def _split_q(amt: Fraction, ok: bool) -> dict[str, str]:
    z = Fraction(0, 1)
    vals = (amt, amt * Fraction(1, 2), amt * Fraction(1, 4), amt * Fraction(1, 4), z) if ok else (amt, z, z, z, amt)
    return dict(zip(_SPLIT_KEYS, (_fmt_q(x) for x in vals)))


def _verify_split_q(sq: object, amt: Fraction, ok: bool) -> bool:
    if not isinstance(sq, Mapping) or len(sq) != 5 or any(type(sq.get(k)) is not str for k in _SPLIT_KEYS):
        return False
    try:
        t, f, d, p, r = [_chk_q(sq[k], i == 0, 256) for i, k in enumerate(_SPLIT_KEYS)]
    except _m5.CostZeroStopError:
        return False
    return t == amt and f + d + p + r == t and ((f * 2 == t and d * 4 == t and p * 4 == t and r == 0) if ok else (f == d == p == 0 and r == t))


def _canon_uri(uri: object, local_ok: bool) -> str:
    if type(uri) is not str or not (1 <= len(uri) <= 2048) or "://" not in uri or "#" in uri or "\\" in uri or any(ord(c) <= 32 or ord(c) == 127 for c in uri):
        _stop("ERR_URI")
    sch_r, rest = uri.split("://", 1)
    sch, base = sch_r.lower(), rest.split("?", 1)[0]
    auth, tail = base.split("/", 1) if "/" in base else (base, "")
    path = "/" + tail
    if sch not in ("https", "http") or not auth or "@" in auth:
        _stop("ERR_URI_AUTH")
    if auth.startswith("["):
        eb = auth.find("]")
        if eb < 0 or (auth[eb + 1 :] and not auth[eb + 1 :].startswith(":")):
            _stop("ERR_URI_V6")
        host, ps = auth[: eb + 1].lower(), auth[eb + 2 :]
    else:
        hr, _, ps = auth.rpartition(":") if ":" in auth else (auth, "", "")
        host = hr.lower()
    if not _HOST_RE.fullmatch(host):
        _stop("ERR_URI_HOST")
    np = ""
    if ps or auth.endswith(":"):
        if not (ps.isascii() and ps.isdigit()) or (len(ps) > 1 and ps[0] == "0") or not (1 <= int(ps) <= 65535):
            _stop("ERR_URI_PORT")
        if (sch, int(ps)) not in (("https", 443), ("http", 80)):
            np = f":{int(ps)}"
    pl = path.lower()
    if (sch == "http" and (not local_ok or host not in ("localhost", "127.0.0.1", "[::1]"))) or "//" in path or any(s in ("..", ".") for s in path.split("/")[1:]) or any(x in pl for x in ("%2f", "%2e", "%5c", "%00")):
        _stop("ERR_URI_PATH")
    return f"{sch}://{host}{np}{path}"


def _norm_pub(pub: object) -> bytes:
    if isinstance(pub, (bytes, bytearray)):
        b = bytes(pub)
        if (len(b) == 65 and b[0] == 4) or len(b) == 64:
            return b if len(b) == 65 else b"\x04" + b
    elif isinstance(pub, tuple) and len(pub) == 2 and all(type(c) is int and 0 < c < (1 << 256) for c in pub):
        return b"\x04" + pub[0].to_bytes(32, "big") + pub[1].to_bytes(32, "big")
    elif isinstance(pub, Mapping) and pub.get("kty") == "EC" and pub.get("crv") == "P-256":
        xb, yb = _b64u_dec(pub.get("x"), 64), _b64u_dec(pub.get("y"), 64)
        if len(xb) == 32 and len(yb) == 32:
            return b"\x04" + xb + yb
    _stop("ERR_PUB")
    return b""


def _p256_ver_raw(pb: bytes, msg: bytes, sig: bytes) -> bool:
    try:
        return bool(_k.ecdsa_p256_verify_low_s(pb, msg, sig))
    except Exception:
        return False


def _sign_p256(priv: object, pub: object, msg: bytes) -> str:
    pb = _norm_pub(pub)
    try:
        sig = bytes(_k.ecdsa_p256_sign_low_s(priv, msg))
    except Exception as exc:
        raise _m5.CostZeroStopError("ERR_SIGN") from exc
    if not _p256_ver_raw(pb, msg, sig):
        _stop("ERR_SIG")
    return _b64u_enc(sig)


def _ver_p256(pub: object, msg: bytes, sig_s: object) -> bool:
    try:
        return _p256_ver_raw(_norm_pub(pub), msg, _b64u_dec(sig_s, 128))
    except _m5.CostZeroStopError:
        return False


def _dpop_step(jws: object, htm: object, uri: str, now_i: int, tok: str | None, claims: Mapping[str, object] | None, nonce: str | None, jc: dict[str, int] | None, local_ok: bool) -> tuple[str, str]:
    if type(jws) is not str or not (1 <= len(jws) <= 16384) or type(htm) is not str or not (htm.isascii() and htm.isalpha() and len(htm) <= 16):
        _stop("ERR_DPOP_ARG")
    ec = dict(claims) if isinstance(claims, Mapping) else None
    try:
        res = _dpop.verify_dpop_and_rfc8707_binding(
            jws, expected_htm=htm.upper(), expected_htu=uri, expected_resource=uri if (ec and ("resource" in ec or "aud" in ec)) else None,
            access_token=tok, token_claims=ec, expected_nonce=nonce, now_ts=now_i, jti_cache=jc, max_cache_size=_MAX_REG, allow_http_local=local_ok,
        )
    except Exception as exc:
        raise _m5.CostZeroStopError("ERR_DPOP") from exc
    if not isinstance(res, Mapping) or res.get("valid") is not True:
        _stop("ERR_DPOP_INVALID")
    jkt, jti = res.get("jkt"), res.get("jti")
    if type(jti) is not str or not jti:
        pts = jws.split(".")
        pl = json.loads(_b64u_dec(pts[1] if len(pts) == 3 else "", 8192).decode("utf-8"))
        jti = pl.get("jti") if isinstance(pl, Mapping) else None
    if type(jkt) is not str or len(jkt) != 43 or type(jti) is not str or not (1 <= len(jti) <= 512):
        _stop("ERR_DPOP_CLAIMS")
    return jkt, _sha384(b"HU-X402-JTI-V1|", jti.encode("utf-8"))


def _norm_tools(tools: object) -> list[str]:
    if isinstance(tools, (str, bytes, bytearray)) or not isinstance(tools, Sequence) or not (1 <= len(tools) <= 32):
        _stop("ERR_TOOLS")
    out = sorted((_chk_id(t, "ERR_TOOL") for t in tools), key=lambda s: s.encode("utf-16-be"))
    if len(set(out)) != len(out):
        _stop("ERR_TOOL_DUP")
    return out


def _redact_party(val: str, role: str, salt: bytes) -> dict[str, object]:
    red = _m5.redact_pii_and_secrets_rule14({"role": role, "subject": val}, salt=salt)
    cnt = red.get("redaction_count", 0) if isinstance(red, Mapping) else 0
    return {
        "role": role,
        "subject_hmac_sha384": hmac.new(salt, f"HU-X402-PARTY-V1|{role}|{val}".encode("utf-8"), hashlib.sha384).hexdigest(),
        "rule14_redaction_count": cnt if (type(cnt) is int and cnt >= 0) else 0,
    }


def _unpack_merkle(tr: Mapping[str, object]) -> tuple[str, list[list[str]]]:
    rh = bytes(tr["root"]).hex()  # type: ignore[arg-type]
    paths = [[bytes(n).hex() for n in p] for p in tr["audit_paths"]]  # type: ignore[union-attr]
    return rh, paths


def _ver_merkle(lb: bytes, rh: str, idx: int, ph: Sequence[str]) -> bool:
    if len(ph) > 2 or any(type(h) is not str or not _HEX96_RE.fullmatch(h) for h in ph):
        return False
    try:
        return bool(_k.verify_rfc6962_sha384_inclusion(lb, bytes.fromhex(rh), idx, 4, [bytes.fromhex(h) for h in ph]))
    except Exception:
        return False


def negotiate_x402_conditional_escrow(
    *,
    escrow_id,
    payer_id,
    agent_id,
    resource_uri,
    amount_q,
    required_tools,
    dpop_proof_jws,
    now_s,
    arbiter_priv_p256,
    arbiter_pub_p256,
    salt,
    currency="USDC",
    ttl_s=300,
    expected_htm="POST",
    access_token=None,
    token_claims=None,
    expected_nonce=None,
    jti_cache=None,
    allow_http_local=False,
):
    """Issue a signed HTTP 402 conditional escrow challenge bound to a verified DPoP agent."""
    sb, eid, curr = _chk_salt(salt), _chk_id(escrow_id, "ERR_ESCROW_ID"), _chk_id(currency, "ERR_CURRENCY")
    ps, ags = _chk_str(payer_id, 512, "ERR_PAYER"), _chk_str(agent_id, 512, "ERR_AGENT")
    now_i, ttl_i = _chk_int(now_s, 1), _chk_int(ttl_s, 1, _MAX_TTL_S)
    amt, tools, curi = _chk_q(amount_q), _norm_tools(required_tools), _canon_uri(resource_uri, allow_http_local)
    jkt, njti = _dpop_step(dpop_proof_jws, expected_htm, curi, now_i, access_token, token_claims, expected_nonce, jti_cache, allow_http_local)
    terms: dict[str, object] = {
        "protocol": X402_ESCROW_PROTOCOL_ID, "escrow_id": eid, "currency": curr, "amount_q": _fmt_q(amt),
        "required_tools": tools, "bound_jkt": jkt, "negotiation_jti_sha384": njti, "canonical_resource_uri": curi,
        "resource_uri_sha384": _sha384(b"HU-X402-URI-V1|", curi.encode("utf-8")),
        "redacted_parties": {"payer": _redact_party(ps, "payer", sb), "agent": _redact_party(ags, "agent", sb)},
        "created_at_s": now_i, "expires_at_s": now_i + ttl_i, "ttl_s": ttl_i,
        "arbiter_pub_sha384": _sha384(b"HU-X402-PUB-V1|", _norm_pub(arbiter_pub_p256)),
    }
    tj = _jcs(terms)
    sig = _sign_p256(arbiter_priv_p256, arbiter_pub_p256, b"HU-X402-V1|" + tj)
    ok = _ver_p256(arbiter_pub_p256, b"HU-X402-V1|" + tj, sig)
    if not ok:
        _stop("ERR_SELF_VERIFY")
    return {
        "protocol": X402_ESCROW_PROTOCOL_ID, "http_status": 402, "state": "HELD",
        "valid": bool(ok and amt > 0 and len(tools) >= 1), "terms": terms,
        "challenge_digest_sha384": _sha384(b"HU-X402-V1|", tj), "arbiter_sig_p256_b64u": sig,
    }


def settle_or_refund_escrow_with_receipts(
    escrow_challenge,
    *,
    arbiter_priv_p256,
    arbiter_pub_p256,
    now_s,
    salt,
    trusted_receipt_pubkeys=None,
    receipts=None,
    prose_delivery=None,
    delivery_dpop_proof_jws=None,
    delivery_htm="POST",
    delivery_htu=None,
    access_token=None,
    token_claims=None,
    expected_nonce=None,
    jti_cache=None,
    escrow_registry=None,
    allow_http_local=False,
):
    """Settle held escrow (`50/25/25` Exact-Q) on verified M2+M5 receipts or refund `'0/1'` (`Cost-Zero-Stop`)."""
    sb, now_i = _chk_salt(salt), _chk_int(now_s, 1)
    terms = escrow_challenge.get("terms") if isinstance(escrow_challenge, Mapping) else None
    if not isinstance(escrow_challenge, Mapping) or escrow_challenge.get("protocol") != X402_ESCROW_PROTOCOL_ID or escrow_challenge.get("state") != "HELD" or not isinstance(terms, Mapping) or terms.get("protocol") != X402_ESCROW_PROTOCOL_ID:
        _stop("ERR_CHALLENGE")
    eid, curr = _chk_id(terms.get("escrow_id")), _chk_id(terms.get("currency"))
    amt, req_t = _chk_q(terms.get("amount_q")), _norm_tools(terms.get("required_tools"))
    jkt, njti = terms.get("bound_jkt"), terms.get("negotiation_jti_sha384")
    if list(terms.get("required_tools", ())) != req_t or type(jkt) is not str or len(jkt) != 43 or type(njti) is not str or not _HEX96_RE.fullmatch(njti):
        _stop("ERR_TERMS_BIND")
    curi = _canon_uri(terms.get("canonical_resource_uri"), allow_http_local)
    usha = _sha384(b"HU-X402-URI-V1|", curi.encode("utf-8"))
    cs, ttl_i, es = _chk_int(terms.get("created_at_s"), 1), _chk_int(terms.get("ttl_s"), 1, _MAX_TTL_S), _chk_int(terms.get("expires_at_s"), 1)
    if curi != terms.get("canonical_resource_uri") or not _eq96(terms.get("resource_uri_sha384"), usha) or es != cs + ttl_i or now_i < cs:
        _stop("ERR_TERMS_INV")
    if escrow_registry is not None and (not isinstance(escrow_registry, dict) or len(escrow_registry) >= _MAX_REG or eid in escrow_registry):
        _stop("ERR_REGISTRY")
    psha, tj = _sha384(b"HU-X402-PUB-V1|", _norm_pub(arbiter_pub_p256)), _jcs(terms)
    cdig = _sha384(b"HU-X402-V1|", tj)
    if not (_eq96(terms.get("arbiter_pub_sha384"), psha) and _eq96(escrow_challenge.get("challenge_digest_sha384"), cdig) and _ver_p256(arbiter_pub_p256, b"HU-X402-V1|" + tj, escrow_challenge.get("arbiter_sig_p256_b64u"))):
        _stop("ERR_CHAL_AUTH")

    djti = _sha384(b"HU-X402-JTI-NONE|", eid.encode("utf-8"))
    if not (now_i > es and delivery_dpop_proof_jws is None):
        if not hmac.compare_digest(_canon_uri(curi if delivery_htu is None else delivery_htu, allow_http_local), curi):
            _stop("ERR_HTU_MISMATCH")
        djkt, djti = _dpop_step(delivery_dpop_proof_jws, delivery_htm, curi, now_i, access_token, token_claims, expected_nonce, jti_cache, allow_http_local)
        if not hmac.compare_digest(djkt, jkt) or hmac.compare_digest(djti, njti):
            _stop("ERR_DPOP_REPLAY_OR_JKT")

    settled, reason, p_sha = False, "OK_SETTLED_50_25_25", _sha384(b"HU-X402-PROSE-NONE|", b"")
    v_digs: list[str] = []
    v_tools: list[str] = []
    if now_i > es:
        reason = "REFUND_ESCROW_EXPIRED"
    elif type(prose_delivery) is not str or not prose_delivery.strip() or len(prose_delivery.encode("utf-8")) > 16384:
        reason = "REFUND_INVALID_PROSE"
    elif not isinstance(receipts, Sequence) or isinstance(receipts, (str, bytes, bytearray)) or not (len(req_t) <= len(receipts) <= 64) or not isinstance(trusted_receipt_pubkeys, Mapping) or not (1 <= len(trusted_receipt_pubkeys) <= 256):
        reason = "REFUND_INVALID_RECEIPTS"
    else:
        _m5.redact_pii_and_secrets_rule14({"prose": prose_delivery}, salt=sb)
        p_sha = _sha384(b"HU-X402-PROSE-V1|", prose_delivery.encode("utf-8"))
        cids, ok_t, digs, fail = set(), set(), [], ""
        rkeys = ("session_id", "tool_name", "call_id", "status", "issued_at_s", "ttl_s", "signer_key_id")
        for rec in receipts:
            if not isinstance(rec, Mapping):
                fail = "REFUND_REC_TYPE"
                break
            try:
                _jcs(rec, 4096)
            except _m5.CostZeroStopError:
                fail = "REFUND_REC_JCS"
                break
            inn = rec.get("receipt")
            bd = inn if isinstance(inn, Mapping) else rec
            if isinstance(inn, Mapping) and any(k in rec and rec[k] != inn.get(k) for k in rkeys):
                fail = "REFUND_REC_ENV"
                break
            sess, tn, cid, st, ir, tr_s, kid = (bd.get(k, rec.get(k)) for k in rkeys)
            if type(sess) is not str or not hmac.compare_digest(sess, eid) or type(tn) is not str or not _ID_RE.fullmatch(tn) or type(cid) is not str or not _ID_RE.fullmatch(cid) or cid in cids:
                fail = "REFUND_REC_ID"
                break
            cids.add(cid)
            if type(ir) is not int or type(tr_s) is not int or not (cs <= ir <= now_i) or not (1 <= tr_s <= _MAX_TTL_S) or ir + tr_s < now_i or type(kid) is not str or kid not in trusted_receipt_pubkeys or st != "OK":
                fail = "REFUND_REC_META"
                break
            try:
                sc = _m5.verify_prose_claims_against_receipts(f"tool={tn} call_id={cid}", receipts=[rec], trusted_pubkeys=trusted_receipt_pubkeys, now_s=now_i, expected_session_id=eid, require_receipt_for_claims=False)
            except Exception:
                sc = None
            if not isinstance(sc, Mapping) or sc.get("valid") is not True:
                fail = "REFUND_REC_CRYPTO"
                break
            ok_t.add(tn)
            _m5.redact_pii_and_secrets_rule14({"tool_name": tn, "call_id": cid, "signer_key_id": kid}, salt=sb)
            digs.append(_sha384(b"HU-X402-REC-V1|", _jcs({"call_id": cid, "issued_at_s": ir, "signer_key_id": kid, "status": st, "tool_name": tn})))
        if fail or any(rt not in ok_t for rt in req_t):
            reason = fail or "REFUND_MISSING_TOOLS"
        else:
            try:
                mr = _m5.verify_prose_claims_against_receipts(prose_delivery, receipts=receipts, trusted_pubkeys=trusted_receipt_pubkeys, now_s=now_i, expected_session_id=eid, require_receipt_for_claims=True)
                m5_ok = isinstance(mr, Mapping) and (mr.get("valid") is True)
            except Exception:
                m5_ok = False
            if m5_ok:
                settled, v_digs, v_tools = True, sorted(digs), sorted(ok_t, key=lambda s: s.encode("utf-16-be"))
            else:
                reason = "REFUND_EPISTEMIC_MISMATCH"

    fst, sq = ("SETTLED" if settled else "REFUNDED_COST_ZERO_STOP"), _split_q(amt, settled)
    cok = _verify_split_q(sq, amt, settled)
    if not cok:
        _stop("ERR_SPLIT")
    stt: dict[str, object] = {
        "protocol": X402_ESCROW_PROTOCOL_ID, "escrow_id": eid, "state": fst, "reason_code": reason, "currency": curr,
        "split_q": sq, "required_tools": req_t, "verified_tools": v_tools, "verified_receipt_digests": v_digs,
        "bound_jkt": jkt, "negotiation_jti_sha384": njti, "delivery_jti_sha384": djti, "canonical_resource_uri": curi,
        "resource_uri_sha384": usha, "prose_sha384": p_sha, "challenge_digest_sha384": cdig,
        "created_at_s": cs, "expires_at_s": es, "settled_at_s": now_i, "arbiter_pub_sha384": psha,
    }
    sj = _jcs(stt)
    ssig = _sign_p256(arbiter_priv_p256, arbiter_pub_p256, b"HU-X402-SETTLE-V1|" + sj)
    sok = _ver_p256(arbiter_pub_p256, b"HU-X402-SETTLE-V1|" + sj, ssig)
    if not sok:
        _stop("ERR_SETTLE_SELF_VERIFY")
    if escrow_registry is not None:
        escrow_registry[eid] = fst
    return {
        "protocol": X402_ESCROW_PROTOCOL_ID, "http_status": 200 if settled else 402, "state": fst,
        "valid": bool(cok and sok), "settled": bool(settled and cok and sok), "reason_code": reason,
        "split_q": sq, "settlement": stt, "settlement_digest_sha384": _sha384(b"HU-X402-SETTLE-V1|", sj), "arbiter_sig_p256_b64u": ssig,
    }


def build_erc8004_validation_registry_record(
    settlement_envelope,
    *,
    erc8004_agent_id,
    chain_id,
    registry_contract,
    arbiter_priv_p256,
    arbiter_pub_p256,
    salt,
):
    """Emit an RFC 6962 4-leaf Merkle & P-256 low-S signed ERC-8004 Validation & Reputation Registry proof."""
    sb, ags, cid = _chk_salt(salt), _chk_str(erc8004_agent_id, 512, "ERR_AGENT_ID"), _chk_int(chain_id, 1, (1 << 64) - 1)
    rc = registry_contract.strip() if type(registry_contract) is str else ""
    eth = rc.startswith("0x") and len(rc) == 42 and all(c in "0123456789abcdefABCDEF" for c in rc[2:])
    if not (eth or _ID_RE.fullmatch(rc)):
        _stop("ERR_CONTRACT")
    reg_c = rc.lower() if eth else rc

    st = settlement_envelope.get("state") if isinstance(settlement_envelope, Mapping) else None
    stt = settlement_envelope.get("settlement") if isinstance(settlement_envelope, Mapping) else None
    if not isinstance(settlement_envelope, Mapping) or settlement_envelope.get("protocol") != X402_ESCROW_PROTOCOL_ID or st not in ("SETTLED", "REFUNDED_COST_ZERO_STOP") or not isinstance(stt, Mapping) or stt.get("state") != st:
        _stop("ERR_TERMINAL_STATE")

    eid, curr, rsn, sat = _chk_id(stt.get("escrow_id")), _chk_id(stt.get("currency")), _chk_id(stt.get("reason_code")), _chk_int(stt.get("settled_at_s"), 1)
    psha, sj = _sha384(b"HU-X402-PUB-V1|", _norm_pub(arbiter_pub_p256)), _jcs(stt)
    sdig = _sha384(b"HU-X402-SETTLE-V1|", sj)
    if not (_eq96(stt.get("arbiter_pub_sha384"), psha) and _eq96(settlement_envelope.get("settlement_digest_sha384"), sdig) and _ver_p256(arbiter_pub_p256, b"HU-X402-SETTLE-V1|" + sj, settlement_envelope.get("arbiter_sig_p256_b64u"))):
        _stop("ERR_ERC_AUTH")

    sq, is_set = stt.get("split_q"), (st == "SETTLED")
    if not isinstance(sq, Mapping) or sq != settlement_envelope.get("split_q"):
        _stop("ERR_ERC_SPLIT")
    cok = _verify_split_q(sq, _chk_q(sq.get("total_q")), is_set)
    if not cok:
        _stop("ERR_ERC_CONSERVATION")

    req_t, vt_r, rd_r = _norm_tools(stt.get("required_tools")), stt.get("verified_tools"), stt.get("verified_receipt_digests")
    if not isinstance(vt_r, Sequence) or isinstance(vt_r, (str, bytes)) or not isinstance(rd_r, Sequence) or isinstance(rd_r, (str, bytes)):
        _stop("ERR_ERC_LISTS")
    ver_t = [_chk_id(t) for t in vt_r]
    jkt, hs = stt.get("bound_jkt"), [stt.get(k) for k in ("negotiation_jti_sha384", "delivery_jti_sha384", "resource_uri_sha384", "prose_sha384", "challenge_digest_sha384")]
    if len(ver_t) > 32 or len(set(ver_t)) != len(ver_t) or len(rd_r) > 64 or any(type(d) is not str or not _HEX96_RE.fullmatch(d) for d in rd_r) or (is_set and (any(rt not in ver_t for rt in req_t) or len(rd_r) < len(req_t))) or type(jkt) is not str or len(jkt) != 43 or any(type(h) is not str or not _HEX96_RE.fullmatch(h) for h in hs):
        _stop("ERR_ERC_ITEMS")

    rag, vsc = _redact_party(ags, "erc8004_agent", sb), ("1/1" if is_set else "0/1")
    lvs = [
        {"leaf_index": 0, "leaf_role": _ROLES[0], "escrow_id": eid, "bound_jkt": jkt, "negotiation_jti_sha384": hs[0], "delivery_jti_sha384": hs[1], "resource_uri_sha384": hs[2], "erc8004_agent": rag},
        {"leaf_index": 1, "leaf_role": _ROLES[1], "escrow_id": eid, "required_tools": req_t, "verified_tools": ver_t, "verified_receipt_digests": list(rd_r), "prose_sha384": hs[3]},
        {"leaf_index": 2, "leaf_role": _ROLES[2], "escrow_id": eid, "state": st, "currency": curr, "split_q": dict(sq)},
        {"leaf_index": 3, "leaf_role": _ROLES[3], "escrow_id": eid, "chain_id": cid, "registry_contract": reg_c, "state": st, "reason_code": rsn, "validation_score_q": vsc, "challenge_digest_sha384": hs[4], "settlement_digest_sha384": sdig, "settled_at_s": sat},
    ]
    lbs = [b"HU-ERC8004-LEAF-V1|" + _jcs(lf) for lf in lvs]
    rh, phs = _unpack_merkle(_k.build_rfc6962_sha384_tree(lbs))
    iok = all(_ver_merkle(lbs[i], rh, i, phs[i]) for i in range(4))
    if not iok:
        _stop("ERR_MERKLE_SELF")
    proofs = [{"leaf_index": i, "leaf_role": _ROLES[i], "leaf_object": lvs[i], "audit_path_sha384": phs[i]} for i in range(4)]
    body: dict[str, object] = {
        "protocol": X402_ESCROW_PROTOCOL_ID, "erc8004_schema": "ERC-8004-VALIDATION-REPUTATION-v1",
        "chain_id": cid, "registry_contract": reg_c, "escrow_id": eid, "state": st, "reason_code": rsn,
        "validation_score_q": vsc, "currency": curr, "split_q": dict(sq), "erc8004_agent": rag,
        "merkle_tree_size": 4, "merkle_root_sha384": rh, "settlement_digest_sha384": sdig, "settled_at_s": sat, "arbiter_pub_sha384": psha,
    }
    bj = _jcs(body)
    rsig = _sign_p256(arbiter_priv_p256, arbiter_pub_p256, b"HU-ERC8004-REC-V1|" + bj)
    sok = _ver_p256(arbiter_pub_p256, b"HU-ERC8004-REC-V1|" + bj, rsig)
    if not sok:
        _stop("ERR_REC_SELF")
    return {
        "protocol": X402_ESCROW_PROTOCOL_ID, "valid": bool(cok and iok and sok), "conservation_verified": cok,
        "inclusion_verified": iok, "signature_verified": sok, "record_body": body, "merkle_proofs": proofs,
        "record_digest_sha384": _sha384(b"HU-ERC8004-REC-V1|", bj), "arbiter_sig_p256_b64u": rsig,
    }


def _ver_erc(rec: Mapping[str, object], pub: object) -> bool:
    bd, prs = (rec.get("record_body"), rec.get("merkle_proofs")) if isinstance(rec, Mapping) else (None, None)
    if not isinstance(rec, Mapping) or rec.get("protocol") != X402_ESCROW_PROTOCOL_ID or not isinstance(bd, Mapping) or not isinstance(prs, Sequence) or isinstance(prs, (str, bytes)) or len(prs) != 4:
        return False
    st, sq, rh = bd.get("state"), bd.get("split_q"), bd.get("merkle_root_sha384")
    if st not in ("SETTLED", "REFUNDED_COST_ZERO_STOP") or not isinstance(sq, Mapping) or type(rh) is not str or not _HEX96_RE.fullmatch(rh) or bd.get("merkle_tree_size") != 4:
        return False
    try:
        amt, pb, bj = _chk_q(sq.get("total_q")), _norm_pub(pub), _jcs(bd)
    except _m5.CostZeroStopError:
        return False
    if not (_eq96(bd.get("arbiter_pub_sha384"), _sha384(b"HU-X402-PUB-V1|", pb)) and _verify_split_q(sq, amt, st == "SETTLED")):
        return False
    for i, e in enumerate(prs):
        lf, ph = (e.get("leaf_object"), e.get("audit_path_sha384")) if isinstance(e, Mapping) else (None, None)
        if not isinstance(e, Mapping) or e.get("leaf_index") != i or e.get("leaf_role") != _ROLES[i] or not isinstance(lf, Mapping) or lf.get("leaf_index") != i or lf.get("leaf_role") != _ROLES[i] or lf.get("escrow_id") != bd.get("escrow_id") or not isinstance(ph, Sequence) or isinstance(ph, (str, bytes)) or not _ver_merkle(b"HU-ERC8004-LEAF-V1|" + _jcs(lf), rh, i, ph):  # type: ignore[arg-type]
            return False
    return _eq96(rec.get("record_digest_sha384"), _sha384(b"HU-ERC8004-REC-V1|", bj)) and _ver_p256(pub, b"HU-ERC8004-REC-V1|" + bj, rec.get("arbiter_sig_p256_b64u"))


def _test_keys():
    pts = (
        (1, 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296, 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5),
        (2, 0x7CF27B188D034F7E8A52380304B51AC3C08969E277F21B35A60B48FC47669978, 0x07775510DB8ED040293D9AC69F7430DBBA7DADE63CE982299E04B79D227873D1),
        (3, 0x5ECBE4D1A6330A44C8F7EF951D4BF165E6C6B721EFADA985FB41661BC6E7FD6C, 0x8734640C4998FF7E374B06CE1A64A2ECD82AB036384FB83D9A79B127A27D5032),
    )
    ec = [(k, b"\x04" + x.to_bytes(32, "big") + y.to_bytes(32, "big"), {"kty": "EC", "crv": "P-256", "x": _b64u_enc(x.to_bytes(32, "big")), "y": _b64u_enc(y.to_bytes(32, "big"))}) for k, x, y in pts]
    return ec[0], ec[1], ec[2], bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"), bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")


def run_self_tests():
    """Execute deterministic positive Exact-Q/DPoP/M5/ERC-8004 vectors and kill 8/8 lethal mutants (M01..M08)."""
    (arb_priv, arb_pub, arb_jwk), (ag_priv, _, ag_jwk), (atk_priv, _, atk_jwk), ed_seed, ed_pub = _test_keys()
    tpubs, salt = {"oracle-ed-1": ed_pub}, hashlib.sha256(b"HU-M6-SALT-24B").digest()[:24]
    t0, uq, uc, tok, r_addr = 1_760_000_000, "https://homouniversalis.ai/api/x402/ephemeris?quote=1", "https://homouniversalis.ai/api/x402/ephemeris", "tok_m6", "0x" + "0" * 36 + "8004"
    jc, ereg = {}, {}

    def _prf(jti, dt=0, pk=ag_priv, jwk=ag_jwk, at=None):
        return _dpop.create_dpop_proof_jws(pk, jwk, htm="POST", htu=uc, jti=jti, iat=t0 + dt, access_token=at)

    def _chal(eid, jti, tools=("calc_bazi", "calc_ephemeris"), uri=uc, payer="p1", agent="a1", at=None, cache=None):
        return negotiate_x402_conditional_escrow(escrow_id=eid, payer_id=payer, agent_id=agent, resource_uri=uri, amount_q="13/17", required_tools=tools, dpop_proof_jws=_prf(jti, 0, at=at), now_s=t0, arbiter_priv_p256=arb_priv, arbiter_pub_p256=arb_pub, salt=salt, access_token=at, jti_cache=({} if cache is None else cache))

    def _rec(eid, tool, cid, out, dt=5):
        return _m5.issue_signed_tool_execution_receipt(session_id=eid, tool_name=tool, call_id=cid, raw_input={"q": "1/1"}, raw_output=dict(out), status="OK", issued_at_s=t0 + dt, ttl_s=300, salt=salt, signer_key_id="oracle-ed-1", signer_seed=ed_seed, signer_pub=ed_pub)

    def _stl(ch, dt, **kw):
        kw.setdefault("jti_cache", {})
        return settle_or_refund_escrow_with_receipts(ch, arbiter_priv_p256=arb_priv, arbiter_pub_p256=arb_pub, now_s=t0 + dt, salt=salt, **kw)

    def _erc(st_env, ag="eip155:8453:ag77"):
        return build_erc8004_validation_registry_record(st_env, erc8004_agent_id=ag, chain_id=8453, registry_contract=r_addr, arbiter_priv_p256=arb_priv, arbiter_pub_p256=arb_pub, salt=salt)

    def _stops(fn):
        try:
            fn()
            return False
        except _m5.CostZeroStopError:
            return True

    ch1 = _chal("esc-1", "jti-n1", uri=uq, at=tok, cache=jc)
    r1, r2, dp1 = _rec("esc-1", "calc_ephemeris", "c1", {"sun": 241}, 4), _rec("esc-1", "calc_bazi", "c2", {"bazi": "Bing-Wu"}, 6), _prf("jti-d1", 10, at=tok)
    st1 = _stl(ch1, 12, trusted_receipt_pubkeys=tpubs, receipts=[r1, r2], prose_delivery=f"sun=241 [{r1['receipt_id']}] and bazi=Bing-Wu [{r2['receipt_id']}].", delivery_dpop_proof_jws=dp1, delivery_htu=uq, access_token=tok, jti_cache=jc, escrow_registry=ereg)
    erc1 = _erc(st1)
    exp_sp = {"total_q": "13/17", "forge_q": "13/34", "demeter_q": "13/68", "persephone_q": "13/68", "refund_q": "0/1"}
    pos = [
        ch1.get("http_status") == 402 and ch1.get("state") == "HELD" and (ch1.get("valid") is True),
        st1.get("state") == "SETTLED" and st1.get("http_status") == 200 and st1.get("split_q") == exp_sp,
        (erc1.get("valid") is True) and _ver_erc(erc1, arb_pub) and _ver_erc(erc1, arb_jwk),
    ]

    isub = type("ISub", (int,), {})
    k01 = all(_stops(f) for f in (lambda: _chk_q(True), lambda: _chk_q(isub(3)), lambda: _chk_q("-1/3"), lambda: _chk_q("1/0"), lambda: _chk_q(f"1/{(1 << 254) + 1}"), lambda: _chk_int(86401, 1, _MAX_TTL_S), lambda: _erc(dict(st1, split_q=dict(exp_sp, forge_q="13/33"))))) and not _verify_split_q(dict(exp_sp, x="0/1"), Fraction(13, 17), True)
    rf2 = _stl(_chal("esc-2", "jti-n2"), 6, trusted_receipt_pubkeys=tpubs, receipts=[_rec("esc-2", "calc_ephemeris", "dup", {"v": 1}, 2), _rec("esc-2", "calc_bazi", "dup", {"v": 2}, 3)], prose_delivery="v=1 v=2", delivery_dpop_proof_jws=_prf("jti-d2", 4))
    k02 = _stops(lambda: _norm_tools([])) and rf2.get("state") == "REFUNDED_COST_ZERO_STOP" and rf2.get("split_q", {}).get("refund_q") == "13/17" and rf2.get("split_q", {}).get("forge_q") == "0/1"  # type: ignore[union-attr]
    ch3, reg3 = _chal("esc-3", "jti-same", tools=["calc_ephemeris"]), {}
    k03 = _stops(lambda: _stl(ch3, 2, delivery_dpop_proof_jws=_prf("jti-atk", 1, atk_priv, atk_jwk), escrow_registry=reg3)) and _stops(lambda: _stl(ch3, 2, delivery_dpop_proof_jws=_prf("jti-same", 1), escrow_registry=reg3)) and ("esc-3" not in reg3)
    ch4 = _chal("esc-4", "jti-n4", tools=["calc_ephemeris"])
    rf_unb = _stl(ch4, 3, trusted_receipt_pubkeys=tpubs, receipts=[_rec("esc-4", "calc_ephemeris", "c4", {"deg": 12}, 1)], prose_delivery="Score 999999 unverified!", delivery_dpop_proof_jws=_prf("jti-d4", 2))
    k04 = _stl(ch3, 301, delivery_dpop_proof_jws=None).get("reason_code") == "REFUND_ESCROW_EXPIRED" and rf_unb.get("state") == "REFUND_COST_ZERO_STOP".replace("REFUND_", "REFUNDED_")
    bad_u = [("https://u:p@h.ai/a", False), ("https://h.ai/a/../b", False), ("https://h.ai/a#f", False), ("http://h.ai/a", False), ("http://[::1]x80/a", True), ("https://h.ai/a%5cb", False), ("https://h.ai/a%00b", False)]
    k05 = _stl(ch4, 3, trusted_receipt_pubkeys=tpubs, receipts=[r1], prose_delivery="sun=241 via c1", delivery_dpop_proof_jws=_prf("jti-d5", 2)).get("state") == "REFUNDED_COST_ZERO_STOP" and all(_stops(lambda u=u, lc=lc: _canon_uri(u, lc)) for u, lc in bad_u)
    od = str(ch4["challenge_digest_sha384"])
    t_ch, f_reg = dict(ch4, challenge_digest_sha384=("0" if od[0] != "0" else "1") + od[1:]), {f"e{i}": "S" for i in range(_MAX_REG)}
    k06 = all(_stops(f) for f in (lambda: _stl(ch1, 15, delivery_dpop_proof_jws=dp1, escrow_registry=ereg), lambda: _stl(ch4, 2, delivery_dpop_proof_jws=_prf("j-cap", 1), escrow_registry=f_reg), lambda: _stl(t_ch, 2, delivery_dpop_proof_jws=_prf("j-dig", 1)), lambda: _erc(ch1)))
    prs, rsig = list(erc1["merkle_proofs"]), _b64u_dec(erc1["arbiter_sig_p256_b64u"])  # type: ignore[arg-type]
    hs = (_P256_N - int.from_bytes(rsig[32:], "big")).to_bytes(32, "big")
    k07 = not _ver_erc(dict(erc1, merkle_proofs=[prs[2], prs[1], prs[0], prs[3]]), arb_pub) and not _ver_erc(dict(erc1, merkle_proofs=[dict(prs[0], audit_path_sha384=["a" * 96] * 3)] + prs[1:]), arb_pub) and not _ver_erc(dict(erc1, arbiter_sig_p256_b64u=_b64u_enc(rsig[:32] + hs)), arb_pub)
    sec_t, pii_m = "sk_" + "live_9988776655443322", "traveler" + "@example.org"
    ch8 = _chal("esc-8", "jti-n8", tools=["calc_ephemeris"], payer=pii_m, agent=sec_t)
    r8 = _rec("esc-8", "calc_ephemeris", "c8", {"deg": 77, "owner": pii_m}, 1)
    r8_clean = _m5.redact_pii_and_secrets_rule14({"prose": f"deg=77 [{r8['receipt_id']}] for {pii_m}"}, salt=salt)["sanitized"]["prose"]
    st8 = _stl(ch8, 4, trusted_receipt_pubkeys=tpubs, receipts=[r8], prose_delivery=r8_clean, delivery_dpop_proof_jws=_prf("jti-d8", 2))
    er8 = _erc(st8, f"{pii_m}:{sec_t}")
    dump = json.dumps([ch8, st8, er8])
    k08 = _stops(lambda: _chk_salt(b"short_15_bytes!")) and (pii_m not in dump) and (sec_t not in dump) and _ver_erc(er8, arb_pub) and st8.get("state") == "SETTLED"

    m_res = {"M01": k01, "M02": k02, "M03": k03, "M04": k04, "M05": k05, "M06": k06, "M07": k07, "M08": k08}
    killed = sum(1 for v in m_res.values() if v is True)
    pos_ok = len(pos) == 3 and all(v is True for v in pos)
    return {"protocol": X402_ESCROW_PROTOCOL_ID, "positive_passed": pos_ok, "mutants_killed": killed, "mutant_results": m_res, "all_passed": bool(pos_ok and killed == 8)}


if __name__ == "__main__":
    out = run_self_tests()
    assert out["all_passed"] is True
    print(json.dumps(out))
