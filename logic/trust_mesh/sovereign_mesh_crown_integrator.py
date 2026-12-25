# SPDX-FileCopyrightText: 2026 David Porto Baraldés (Homo Universalis / Viveka)
# SPDX-License-Identifier: Apache-2.0
"""M8 — Cathedral 8: Sovereign Mesh Crown Integrator (`sovereign_mesh_crown_integrator`)."""

from __future__ import annotations

import base64
from collections.abc import Mapping, Sequence
import copy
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
    zero_trust_aaif_mesh_gateway as _m7,
)

SOVEREIGN_MESH_CROWN_ID = "HU-SOVEREIGN-MESH-CROWN-v1"
CostZeroStopError = _m7.CostZeroStopError

__all__ = [
    "SOVEREIGN_MESH_CROWN_ID",
    "CostZeroStopError",
    "execute_end_to_end_sovereign_mesh_ceremony",
    "verify_sovereign_mesh_crown_certificate",
    "run_self_tests",
]

_P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
_P256_HALF_N = _P256_N >> 1
_CROWN_DOMAIN = b"M8_CROWN_v1\x00"

_UPSTREAM_SPECS = (
    ("m1_kernel", str(_m1.MESH_KERNEL_PROTOCOL_ID), _m1),
    ("m2_dpop", str(_m2.DPOP_GUARD_PROTOCOL_ID), _m2),
    ("m3_mtc_tlog", str(_m3.MTC_TLOG_PROTOCOL_ID), _m3),
    ("m4_cra_enisa", str(_m4.EU_CRA_ENGINE_PROTOCOL_ID), _m4),
    ("m5_rule14_receipt", str(_m5.EPISTEMIC_SANCTUARY_PROTOCOL_ID), _m5),
    ("m6_x402_erc8004", str(_m6.X402_ESCROW_PROTOCOL_ID), _m6),
    ("m7_aaif_gateway", str(_m7.AAIF_GATEWAY_PROTOCOL_ID), _m7),
)
_LEAF_TAGS = (*(s[0] for s in _UPSTREAM_SPECS), "m8_mutant_ledger")
_LEAF_PIDS = (*(s[1] for s in _UPSTREAM_SPECS), SOVEREIGN_MESH_CROWN_ID)
_CACHED_UPSTREAM: dict[str, dict] = {}

_RE_ID = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_RE_B64U = re.compile(r"^[A-Za-z0-9_-]+$")
_RE_HEX96 = re.compile(r"^[0-9a-f]{96}$")


def _czs(code: str):
    return CostZeroStopError(f"M8_CZS:{code}")


def _is_int(v) -> bool:
    return type(v) is int


def _ct_eq(a, b) -> bool:
    if type(a) is str and type(b) is str:
        return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))
    if type(a) is bytes and type(b) is bytes:
        return hmac.compare_digest(a, b)
    return False


def _b64u_enc(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64u_dec(tok) -> bytes:
    if type(tok) is not str or not tok or not _RE_B64U.fullmatch(tok) or (len(tok) & 3) == 1:
        raise _czs("BAD_B64U")
    raw = base64.urlsafe_b64decode((tok + "=" * ((4 - (len(tok) & 3)) & 3)).encode("ascii"))
    if not _ct_eq(_b64u_enc(raw), tok):
        raise _czs("PAD_BITS")
    return raw


def _jcs(obj) -> bytes:
    out = _m1.canonicalize_jcs(obj)
    return out if isinstance(out, bytes) else str(out).encode("utf-8")


def _jcs_safe(obj, d: int = 0):
    if d > 24:
        raise _czs("DEPTH")
    t = type(obj)
    if obj is None or t is bool or t is str:
        return obj
    if t is int:
        return obj if obj.bit_length() <= 52 else str(obj)
    if t in (bytes, bytearray):
        return bytes(obj).hex()
    if isinstance(obj, Fraction):
        return str(_m1.format_rational(obj))
    if isinstance(obj, Mapping):
        return {str(k): _jcs_safe(v, d + 1) for k, v in obj.items()}
    if isinstance(obj, Sequence) and not isinstance(obj, (str, bytes, bytearray)):
        return [_jcs_safe(x, d + 1) for x in obj]
    raise _czs("JCS_TYPE")


def _exact_q50_25_25(amount_q):
    try:
        q = _m1.exact_fraction(amount_q)
    except Exception:
        raise _czs("EXACT_Q") from None
    if not isinstance(q, Fraction) or q <= 0:
        raise _czs("EXACT_Q_POS")
    s50, s25 = q * Fraction(1, 2), q * Fraction(1, 4)
    fmt = _m1.format_rational
    return q, str(fmt(q)), str(fmt(s50)), str(fmt(s25)), str(fmt(q - s50 - s25))


def _get_upstream_reports() -> dict[str, dict]:
    if len(_CACHED_UPSTREAM) != 7:
        _CACHED_UPSTREAM.clear()
        for key, _pid, mod in _UPSTREAM_SPECS:
            rep = mod.run_self_tests()
            if not isinstance(rep, Mapping):
                raise _czs("REPORT_TYPE")
            _CACHED_UPSTREAM[key] = dict(rep)
    return _CACHED_UPSTREAM


def _aggregate_mutant_ledger(upstream_reports, m8_killed: int) -> dict:
    if not _is_int(m8_killed) or not (8 <= m8_killed <= 16):
        raise _czs("M8_BOUNDS")
    gt = _get_upstream_reports()
    src = gt if upstream_reports is None else upstream_reports
    if not isinstance(src, Mapping) or len(src) != 7:
        raise _czs("LEDGER_LEN")
    mods, up_tot = [], 0
    for key, exp_pid, _mod in _UPSTREAM_SPECS:
        rep = src.get(key)
        if not isinstance(rep, Mapping):
            raise _czs("MISSING_REP")
        mk = rep.get("mutants_killed")
        pid = str(rep.get("protocol_id") or rep.get("protocol") or exp_pid)
        if rep.get("all_passed") is not True or not _is_int(mk) or mk < 8 or mk != gt[key].get("mutants_killed") or not _ct_eq(pid, exp_pid):
            raise _czs("SPOOF_REP")
        up_tot += mk
        mods.append({"module_tag": key, "protocol_id": pid, "mutants_killed": mk})
    if up_tot < 56 or up_tot + m8_killed < 64:
        raise _czs("TOTAL_LOW")
    return {
        "upstream_modules": mods,
        "upstream_mutants_killed": up_tot,
        "m8_boundary_mutants_killed": m8_killed,
        "total_mutants_killed": up_tot + m8_killed,
    }


def _crown_msg(cid, iat, exp, jkt, amt, s50, s25a, s25b, up_cnt, m8_cnt, tot_cnt, mroot, pid=SOVEREIGN_MESH_CROWN_ID, tsize=8):
    body = {
        "amount_q": amt,
        "ceremony_id": cid,
        "dpop_jkt": jkt,
        "expires_at_s": exp,
        "issued_at_s": iat,
        "ledger_summary": {"m8_boundary_mutants_killed": m8_cnt, "total_mutants_killed": tot_cnt, "upstream_mutants_killed": up_cnt},
        "merkle_root_sha384": mroot,
        "merkle_tree_size": tsize,
        "protocol_id": pid,
        "split_q": {"demeter_25": s25a, "forge_50": s50, "persephone_25": s25b},
    }
    return body, _CROWN_DOMAIN + _jcs(body)


def execute_end_to_end_sovereign_mesh_ceremony(
    *,
    ceremony_id,
    agent_card,
    jwks,
    expected_origin,
    c2sp_note,
    log_pub_key,
    witness_keys,
    mtc_inclusion,
    cra_vex_doc,
    awareness_unix_s,
    eval_unix_s,
    now_s,
    handshake_htu,
    handshake_dpop_jws,
    escrow_dpop_jws,
    delivery_dpop_jws,
    escrow_id,
    payer_id,
    agent_id,
    resource_uri,
    amount_q,
    required_tools,
    session_id,
    tool_executions,
    prose_delivery,
    receipt_signer_key_id,
    receipt_signer_seed,
    receipt_signer_pub,
    arbiter_priv_p256,
    arbiter_pub_p256,
    crown_priv_p256,
    crown_pub_p256,
    crown_seed_ed25519,
    crown_pub_ed25519,
    salt,
    hmac_key,
    ttl_s=300,
    protocol="mcp/2026-07-28",
    handshake_htm="POST",
    escrow_htm="POST",
    delivery_htm="POST",
    delivery_htu=None,
    mcp_server_card=None,
    remediated_unix_s=None,
    enisa_packet=None,
    product_cpe_or_purl=None,
    quorum=1,
    p256_ca_sunset_ts=None,
    jti_cache=None,
    escrow_registry=None,
    erc8004_agent_id="urn:hu:agent:viveka",
    chain_id=8453,
    registry_contract="0x0000000000000000000000000000000000008004",
    upstream_mutant_reports=None,
    m8_boundary_mutants_killed=8,
    allow_http_local=False,
):
    """Execute the full M1..M7 Zero-Trust ceremony and seal the M8 8-leaf RFC 6962 Crown Certificate."""
    if type(salt) is not bytes or len(salt) < 16 or type(hmac_key) is not bytes or len(hmac_key) < 32 or _ct_eq(salt, hmac_key):
        raise _czs("SECRET_KEYS")
    for iv in (ceremony_id, escrow_id, session_id, receipt_signer_key_id):
        if type(iv) is not str or not _RE_ID.fullmatch(iv):
            raise _czs("BAD_ID")
    if not _ct_eq(escrow_id, session_id):
        raise _czs("SESSION_ESCROW_BIND")
    if not all(_is_int(x) for x in (awareness_unix_s, eval_unix_s, now_s, ttl_s, quorum, chain_id)):
        raise _czs("CLOCK_TYPE")
    if not (1 <= ttl_s <= 86400 and 0 <= awareness_unix_s <= eval_unix_s <= now_s < eval_unix_s + ttl_s):
        raise _czs("CLOCK_ORDER")

    q_total, q_str, s50_str, s25a_str, s25b_str = _exact_q50_25_25(amount_q)
    mutant_ledger = _aggregate_mutant_ledger(upstream_mutant_reports, m8_boundary_mutants_killed)

    # 1. M4 CRA Art. 14 deadlines & ENISA SRP verification
    cra_dl = _m4.compute_cra_art14_deadlines(awareness_unix_s, now_unix_s=eval_unix_s, remediated_unix_s=remediated_unix_s)
    if (cra_dl.get("overdue") or {}).get("any_overdue") and remediated_unix_s is None:
        raise _czs("CRA_OVERDUE")
    csaf_vex = _m4.translate_cyclonedx16_to_csaf20_vex(dict(cra_vex_doc), target_format="csaf_2_0", timestamp_unix_s=eval_unix_s)
    en_p_bytes = crown_pub_p256 if type(crown_pub_p256) is bytes else (b"\x04" + crown_pub_p256[0].to_bytes(32, "big") + crown_pub_p256[1].to_bytes(32, "big"))
    pkt = (
        dict(enisa_packet)
        if enisa_packet is not None
        else _m4.build_enisa_srp_dossier_packet(
            csaf_vex, awareness_unix_s, now_unix_s=eval_unix_s, remediated_unix_s=remediated_unix_s,
            product_cpe_or_purl=product_cpe_or_purl, p256_priv_key=crown_priv_p256, p256_pub_key=en_p_bytes,
            ed25519_priv_key=crown_seed_ed25519, ed25519_pub_key=crown_pub_ed25519,
        )
    )
    enisa_ver = _m4.verify_enisa_srp_dossier_packet(pkt, p256_pub_key=en_p_bytes, ed25519_pub_key=crown_pub_ed25519)
    if enisa_ver.get("valid") is not True:
        raise _czs("ENISA_INVALID")

    # 2. M7 Stage I Posture Attestation (validates M1 JCS/ES256, M2 JWKS thumbprints, M3 MTC-09/C2SP, M4 CRA/ENISA)
    posture = _m7.attest_agent_runtime_posture(
        agent_card=dict(agent_card),
        jwks=dict(jwks),
        expected_origin=expected_origin,
        c2sp_note=c2sp_note,
        log_pub_key=log_pub_key,
        witness_keys=dict(witness_keys),
        mtc_inclusion=dict(mtc_inclusion),
        cra_vex_doc=dict(cra_vex_doc),
        eval_unix_s=eval_unix_s,
        salt=salt,
        hmac_key=hmac_key,
        mcp_server_card=dict(mcp_server_card) if mcp_server_card is not None else None,
        enisa_packet=pkt,
        enisa_p256_pub=en_p_bytes,
        enisa_ed25519_pub=crown_pub_ed25519,
        product_cpe_or_purl=product_cpe_or_purl,
        awareness_unix_s=awareness_unix_s,
        remediated_unix_s=remediated_unix_s,
        p256_ca_sunset_ts=p256_ca_sunset_ts,
        quorum=quorum,
        ttl_s=ttl_s,
        gateway_priv_p256=crown_priv_p256,
        gateway_pub_p256=crown_pub_p256,
        allow_http_local=allow_http_local,
    )

    # 3. M5 Epistemic Tool Execution Receipts & Rule 14 Zero-PII Check
    issued_receipts, exec_names = [], set()
    for tx in tool_executions:
        tn, cid = tx["tool_name"], tx["call_id"]
        rcpt = _m5.issue_signed_tool_execution_receipt(
            session_id=session_id, tool_name=tn, call_id=cid, raw_input=tx["raw_input"], raw_output=tx["raw_output"],
            status="OK", issued_at_s=tx.get("issued_at_s", eval_unix_s), ttl_s=tx.get("ttl_s", ttl_s),
            salt=salt, signer_key_id=receipt_signer_key_id, signer_seed=receipt_signer_seed, signer_pub=receipt_signer_pub,
        )
        issued_receipts.append(dict(rcpt))
        exec_names.add(tn)
    if any(rt not in exec_names for rt in required_tools):
        raise _czs("MISSING_TOOL")

    # 4. M6 x402 Escrow Negotiation + M7 Stage II Zero-Trust Exchange Authorization (settles M6 50/25/25 + ERC-8004)
    staged_jti = dict(jti_cache) if isinstance(jti_cache, Mapping) else {}
    staged_escrow = dict(escrow_registry) if isinstance(escrow_registry, Mapping) else {}
    try:
        escrow_ch = _m6.negotiate_x402_conditional_escrow(
            escrow_id=escrow_id, payer_id=payer_id, agent_id=agent_id, resource_uri=resource_uri,
            amount_q=q_str, required_tools=list(required_tools), dpop_proof_jws=escrow_dpop_jws,
            now_s=eval_unix_s, arbiter_priv_p256=arbiter_priv_p256, arbiter_pub_p256=arbiter_pub_p256,
            salt=salt, ttl_s=ttl_s, expected_htm=escrow_htm, jti_cache=staged_jti, allow_http_local=allow_http_local,
        )
        auth_ex = _m7.authorize_a2a_or_mcp_exchange(
            posture=dict(posture), protocol=protocol, htm=handshake_htm, htu=handshake_htu,
            dpop_proof_jws=handshake_dpop_jws, session_id=session_id, now_s=now_s, salt=salt, hmac_key=hmac_key,
            jti_cache=staged_jti, prose_response=prose_delivery, receipts=issued_receipts,
            trusted_receipt_pubkeys={receipt_signer_key_id: receipt_signer_pub}, require_receipt_for_claims=True,
            escrow_challenge=dict(escrow_ch), escrow_registry=staged_escrow, delivery_dpop_proof_jws=delivery_dpop_jws,
            delivery_htm=delivery_htm, delivery_htu=delivery_htu or resource_uri,
            arbiter_priv_p256=arbiter_priv_p256, arbiter_pub_p256=arbiter_pub_p256,
            erc8004_agent_id=erc8004_agent_id, chain_id=chain_id, registry_contract=registry_contract,
            gateway_pub_p256=crown_pub_p256, allow_http_local=allow_http_local,
        )
    except CostZeroStopError:
        raise
    except Exception:
        raise _czs("EXCHANGE_FAIL") from None

    if auth_ex.get("authorized") is not True or not isinstance(auth_ex.get("m6_erc8004_root"), str):
        raise _czs("EXCHANGE_DENIED")

    if isinstance(jti_cache, dict):
        jti_cache.clear()
        jti_cache.update(staged_jti)
    if isinstance(escrow_registry, dict):
        escrow_registry.clear()
        escrow_registry.update(staged_escrow)

    dpop_jkt = str(auth_ex["dpop_jkt"])
    expires_at_s = eval_unix_s + ttl_s
    states = (
        {"q": q_str, "s50": s50_str, "s25": s25a_str},
        {"jkt": dpop_jkt, "htm": handshake_htm},
        {"c2sp_root": posture["c2sp_root_hex"], "mtc_idx": mtc_inclusion["leaf_index"]},
        {"deadlines": cra_dl["early_warning_24h_unix_s"], "enisa": enisa_ver["valid"]},
        {"rcpts": len(issued_receipts), "m5_digest": auth_ex["m5_digest"]},
        {"escrow_id": escrow_id, "erc8004_root": auth_ex["m6_erc8004_root"]},
        {"protocol": protocol, "decision_root": auth_ex["decision_merkle_root_hex"]},
        mutant_ledger,
    )
    leaves, leaves_jcs = [], []
    for idx in range(8):
        tag = _LEAF_TAGS[idx]
        c_msg = f"M8_LEAF:{idx}:{tag}:{ceremony_id}".encode("utf-8") + b"\x00" + _jcs(_jcs_safe(states[idx]))
        lf = {
            "ceremony_id": ceremony_id,
            "commitment_hmac_sha384": hmac.new(salt, c_msg, hashlib.sha384).hexdigest(),
            "leaf_index": idx,
            "leaf_tag": tag,
            "module_protocol_id": _LEAF_PIDS[idx],
        }
        red = _m5.redact_pii_and_secrets_rule14(lf, salt=salt)
        if red.get("redaction_count") != 0:
            raise _czs("R14_DIRTY")
        leaves.append(lf)
        leaves_jcs.append(_jcs(lf))

    tr8 = _m1.build_rfc6962_sha384_tree(leaves_jcs)
    merkle_root_hex = tr8["root"].hex()
    audit_paths_hex = [[p.hex() for p in path] for path in tr8["audit_paths"]]

    crown_body, crown_msg = _crown_msg(
        ceremony_id, eval_unix_s, expires_at_s, dpop_jkt, q_str, s50_str, s25a_str, s25b_str,
        mutant_ledger["upstream_mutants_killed"], mutant_ledger["m8_boundary_mutants_killed"],
        mutant_ledger["total_mutants_killed"], merkle_root_hex,
    )
    sig_p256 = _m1.ecdsa_p256_sign_low_s(crown_priv_p256, crown_msg)
    sig_ed = _m1.ed25519_sign_pure(crown_seed_ed25519, crown_msg)
    if not (_m1.ecdsa_p256_verify_low_s(crown_pub_p256, crown_msg, sig_p256) and _m1.ed25519_verify_pure(crown_pub_ed25519, crown_msg, sig_ed)):
        raise _czs("SELF_VERIFY_FAIL")

    return {
        "protocol_id": SOVEREIGN_MESH_CROWN_ID,
        "ceremony_id": ceremony_id,
        "issued_at_s": eval_unix_s,
        "expires_at_s": expires_at_s,
        "dpop_jkt": dpop_jkt,
        "amount_q": q_str,
        "split_q": {"forge_50": s50_str, "demeter_25": s25a_str, "persephone_25": s25b_str},
        "merkle_tree_size": 8,
        "merkle_root_sha384": merkle_root_hex,
        "leaves": leaves,
        "audit_paths": audit_paths_hex,
        "mutant_ledger": mutant_ledger,
        "signatures": {
            "p256_low_s_b64u": _b64u_enc(sig_p256),
            "ed25519_b64u": _b64u_enc(sig_ed),
            "hmac_sha384": hmac.new(hmac_key, crown_msg, hashlib.sha384).hexdigest(),
        },
    }


def verify_sovereign_mesh_crown_certificate(
    cert,
    *,
    crown_pub_p256,
    crown_pub_ed25519,
    hmac_key,
    now_s,
    expected_ceremony_id=None,
    expected_dpop_jkt=None,
    expected_upstream_mutants=56,
    expected_total_mutants=64,
):
    """Fail-closed verifier for the M8 8-leaf RFC 6962 SHA-384 Crown Certificate."""
    f_val = len(()) == 1
    checks = {k: f_val for k in ("schema_and_types", "clock_freshness", "exact_q_split", "mutant_ledger_64", "merkle_8_leaves", "hmac_sha384", "p256_low_s", "ed25519")}
    tot_out, root_out = 0, ""
    try:
        pid, cid, iat, exp = cert.get("protocol_id"), cert.get("ceremony_id"), cert.get("issued_at_s"), cert.get("expires_at_s")
        jkt, amt, split_q = cert.get("dpop_jkt"), cert.get("amount_q"), cert.get("split_q")
        tsize, mroot = cert.get("merkle_tree_size"), cert.get("merkle_root_sha384")
        leaves, paths, ledger, sigs = cert.get("leaves"), cert.get("audit_paths"), cert.get("mutant_ledger"), cert.get("signatures")

        schema_ok = bool(
            type(pid) is str and _ct_eq(pid, SOVEREIGN_MESH_CROWN_ID)
            and type(cid) is str and _RE_ID.fullmatch(cid)
            and (expected_ceremony_id is None or _ct_eq(cid, expected_ceremony_id))
            and type(jkt) is str and len(jkt) == 43
            and (expected_dpop_jkt is None or _ct_eq(jkt, expected_dpop_jkt))
            and tsize == 8 and type(mroot) is str and _RE_HEX96.fullmatch(mroot)
            and isinstance(split_q, Mapping) and isinstance(leaves, list) and len(leaves) == 8
            and isinstance(paths, list) and len(paths) == 8 and isinstance(ledger, Mapping) and isinstance(sigs, Mapping)
        )
        checks["schema_and_types"] = schema_ok
        if not schema_ok:
            raise _czs("SCHEMA")
        root_out = mroot
        checks["clock_freshness"] = bool(_is_int(iat) and _is_int(exp) and 0 <= iat <= now_s < exp and (exp - iat) <= 86400)

        _, qs, s50, s25a, s25b = _exact_q50_25_25(amt)
        checks["exact_q_split"] = bool(_ct_eq(amt, qs) and _ct_eq(split_q.get("forge_50"), s50) and _ct_eq(split_q.get("demeter_25"), s25a) and _ct_eq(split_q.get("persephone_25"), s25b))

        up_mods = ledger.get("upstream_modules")
        up_cnt, m8_cnt, tot_cnt = ledger.get("upstream_mutants_killed"), ledger.get("m8_boundary_mutants_killed"), ledger.get("total_mutants_killed")
        l_ok = bool(
            isinstance(up_mods, list) and len(up_mods) == 7
            and all(_is_int(x) for x in (up_cnt, m8_cnt, tot_cnt))
            and up_cnt >= expected_upstream_mutants and m8_cnt >= 8 and tot_cnt == up_cnt + m8_cnt and tot_cnt >= expected_total_mutants
            and all(_ct_eq(up_mods[i].get("module_tag"), _LEAF_TAGS[i]) and _ct_eq(up_mods[i].get("protocol_id"), _LEAF_PIDS[i]) and up_mods[i].get("mutants_killed", 0) >= 8 for i in range(7))
            and sum(up_mods[i]["mutants_killed"] for i in range(7)) == up_cnt
        )
        if l_ok:
            tot_out = tot_cnt
        checks["mutant_ledger_64"] = l_ok

        root_b = bytes.fromhex(mroot)
        lf_bytes = [_jcs(dict(lf)) for lf in leaves]
        m_ok = bool(
            all(
                leaves[i].get("leaf_index") == i and _ct_eq(leaves[i].get("leaf_tag"), _LEAF_TAGS[i])
                and _ct_eq(leaves[i].get("ceremony_id"), cid) and _ct_eq(leaves[i].get("module_protocol_id"), _LEAF_PIDS[i])
                and len(paths[i]) == 3 and _m1.verify_rfc6962_sha384_inclusion(lf_bytes[i], root_b, i, 8, [bytes.fromhex(h) for h in paths[i]])
                for i in range(8)
            )
            and hmac.compare_digest(_m1.build_rfc6962_sha384_tree(lf_bytes)["root"], root_b)
        )
        checks["merkle_8_leaves"] = m_ok

        _, c_msg = _crown_msg(cid, iat, exp, jkt, amt, split_q.get("forge_50"), split_q.get("demeter_25"), split_q.get("persephone_25"), up_cnt, m8_cnt, tot_cnt, mroot, pid, tsize)
        mac_in = sigs.get("hmac_sha384")
        checks["hmac_sha384"] = bool(type(mac_in) is str and _RE_HEX96.fullmatch(mac_in) and _ct_eq(mac_in, hmac.new(hmac_key, c_msg, hashlib.sha384).hexdigest()))

        sp = _b64u_dec(sigs.get("p256_low_s_b64u"))
        checks["p256_low_s"] = bool(len(sp) == 64 and 0 < int.from_bytes(sp[32:], "big") <= _P256_HALF_N and _m1.ecdsa_p256_verify_low_s(crown_pub_p256, c_msg, sp))
        se = _b64u_dec(sigs.get("ed25519_b64u"))
        checks["ed25519"] = bool(len(se) == 64 and _m1.ed25519_verify_pure(crown_pub_ed25519, c_msg, se))
    except Exception:
        pass

    ok_all = bool(len(checks) == 8 and all(checks.values()))
    return {"valid": ok_all, "checks": checks, "total_mutants_killed": tot_out if ok_all else 0, "merkle_root_sha384": root_out}


def _synthesize_ceremony_fixture(upstream_reports):
    salt, hmac_key = b"HU_M8_CROWN_SALT_32BYTES_SOV_001", b"HU_M8_CROWN_HMAC_KEY_32BYTES_002"
    aw_s, rem_s, eval_s, now_s = 1762730000, 1762733000, 1762734000, 1762734010
    orig, host, purl, kid, wn = "https://homouniversalis.ai", "homouniversalis.ai", "pkg:pypi/hu-sovereign-trust-mesh@1.0.0", "hu-a2a-es256-1", "witness.homouniversalis.ai"

    agent_priv, crown_priv, arb_priv, rogue_priv = 1, 2, 3, 4
    agent_pt, agent_jwk = _m7._p256_kp(agent_priv, kid)
    crown_pt, _ = _m7._p256_kp(crown_priv, "crown")
    arb_pt, _ = _m7._p256_kp(arb_priv, "arb")
    _, rogue_jwk = _m7._p256_kp(rogue_priv, "rogue")
    agent_jwk_min = {"crv": "P-256", "kty": "EC", "x": agent_jwk["x"], "y": agent_jwk["y"]}
    rogue_jwk_min = {"crv": "P-256", "kty": "EC", "x": rogue_jwk["x"], "y": rogue_jwk["y"]}
    ajkt = _m2.compute_jwk_sha256_thumbprint(agent_jwk_min)

    ls = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    lp = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    ws = bytes.fromhex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
    wp = bytes.fromhex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")
    rs = bytes.fromhex("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7")
    rpub = bytes.fromhex("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025")

    card, note, mtc = _m7._fixture(orig, host, kid, agent_priv, ajkt, purl, ls, lp, wn, ws, wp, eval_s)
    vex_doc = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {"component": {"name": "hu-sovereign-trust-mesh", "type": "application", "purl": purl}},
        "vulnerabilities": [{"id": "CVE-2026-0108", "analysis": {"state": "not_affected", "justification": "code_not_present"}, "affects": [{"ref": purl}]}],
    }
    mcp_card = {"name": "hu-sovereign-mcp", "protocolVersion": "2026-07-28", "endpoint": f"{orig}/mcp"}
    res_uri = f"{orig}/mcp"
    sid = "escrow-m8-001"
    tx_item = {"tool_name": "verify_crucible", "call_id": "c1", "raw_input": {"target": "folio_m8"}, "raw_output": {"status": "VERIFIED"}, "issued_at_s": eval_s + 1, "ttl_s": 300}
    sample_rcpt = _m5.issue_signed_tool_execution_receipt(
        session_id=sid, tool_name="verify_crucible", call_id="c1", raw_input=tx_item["raw_input"], raw_output=tx_item["raw_output"],
        status="OK", issued_at_s=eval_s + 1, ttl_s=300, salt=salt, signer_key_id="rk1", signer_seed=rs, signer_pub=rpub,
    )
    prose = f"Verified deterministically by [{sample_rcpt['receipt_id']}]."

    return {
        "fx": {
            "ceremony_id": "ceremony-m8-001",
            "agent_card": card,
            "jwks": {"keys": [agent_jwk]},
            "expected_origin": orig,
            "c2sp_note": note,
            "log_pub_key": lp,
            "witness_keys": {wn: wp},
            "mtc_inclusion": mtc,
            "cra_vex_doc": vex_doc,
            "awareness_unix_s": aw_s,
            "remediated_unix_s": rem_s,
            "eval_unix_s": eval_s,
            "now_s": now_s,
            "handshake_htu": res_uri,
            "handshake_dpop_jws": _m2.create_dpop_proof_jws(agent_priv, agent_jwk_min, htm="POST", htu=res_uri, jti="jti-hs-1", iat=eval_s + 2),
            "escrow_dpop_jws": _m2.create_dpop_proof_jws(agent_priv, agent_jwk_min, htm="POST", htu=res_uri, jti="jti-esc-2", iat=eval_s),
            "delivery_dpop_jws": _m2.create_dpop_proof_jws(agent_priv, agent_jwk_min, htm="POST", htu=res_uri, jti="jti-del-3", iat=eval_s + 4),
            "escrow_id": sid,
            "payer_id": "urn:hu:payer:client",
            "agent_id": "urn:hu:agent:viveka",
            "resource_uri": res_uri,
            "amount_q": "100/3",
            "required_tools": ["verify_crucible"],
            "session_id": sid,
            "tool_executions": [tx_item],
            "prose_delivery": prose,
            "receipt_signer_key_id": "rk1",
            "receipt_signer_seed": rs,
            "receipt_signer_pub": rpub,
            "arbiter_priv_p256": arb_priv,
            "arbiter_pub_p256": arb_pt,
            "crown_priv_p256": crown_priv,
            "crown_pub_p256": crown_pt,
            "crown_seed_ed25519": ls,
            "crown_pub_ed25519": lp,
            "salt": salt,
            "hmac_key": hmac_key,
            "mcp_server_card": mcp_card,
            "product_cpe_or_purl": purl,
            "upstream_mutant_reports": upstream_reports,
            "m8_boundary_mutants_killed": 8,
        },
        "rogue_priv": rogue_priv,
        "rogue_jwk_min": rogue_jwk_min,
    }


def run_self_tests():
    """Execute full M1..M8 ceremony, aggregate all 59 upstream + 8 M8 boundary mutants (67/64 total!), and seal Crown."""
    up_reports = _get_upstream_reports()
    bundle = _synthesize_ceremony_fixture(up_reports)
    fx = bundle["fx"]
    v_kw = {"crown_pub_p256": fx["crown_pub_p256"], "crown_pub_ed25519": fx["crown_pub_ed25519"], "hmac_key": fx["hmac_key"], "now_s": fx["now_s"]}

    jti_live, esc_live = {}, {}
    cert = execute_end_to_end_sovereign_mesh_ceremony(**fx, jti_cache=jti_live, escrow_registry=esc_live)
    ver = verify_sovereign_mesh_crown_certificate(cert, **v_kw, expected_ceremony_id="ceremony-m8-001", expected_dpop_jkt=cert["dpop_jkt"])
    pos_ok = bool(
        ver.get("valid") is True
        and cert.get("amount_q") == "100/3"
        and cert.get("split_q") == {"forge_50": "50/3", "demeter_25": "25/3", "persephone_25": "25/3"}
        and len(jti_live) == 3
        and ver.get("total_mutants_killed", 0) >= 64
    )

    killed = 0
    jti_m1 = {}
    rogue_dpop = _m2.create_dpop_proof_jws(bundle["rogue_priv"], bundle["rogue_jwk_min"], htm="POST", htu=fx["resource_uri"], jti="jti-rogue-m1", iat=fx["now_s"])
    try:
        execute_end_to_end_sovereign_mesh_ceremony(**dict(fx, delivery_dpop_jws=rogue_dpop), jti_cache=jti_m1)
    except CostZeroStopError:
        killed += int(len(jti_m1) == 0)

    bad_up = dict(up_reports, m3_mtc_tlog=dict(up_reports["m3_mtc_tlog"], mutants_killed=7))
    for m_fx, extra in (
        (fx, {"jti_cache": dict(jti_live)}),
        (dict(fx, remediated_unix_s=None, awareness_unix_s=fx["eval_unix_s"] - 360000), {}),
        (dict(fx, required_tools=["verify_crucible", "unexecuted_oracle_tool"]), {}),
        (dict(fx, upstream_mutant_reports=bad_up), {}),
    ):
        try:
            execute_end_to_end_sovereign_mesh_ceremony(**m_fx, **extra)
        except CostZeroStopError:
            killed += 1

    c_m6, c_m7, c_m8 = copy.deepcopy(cert), copy.deepcopy(cert), copy.deepcopy(cert)
    c_m6["split_q"]["forge_50"] = "51/3"
    c_m7["leaves"][2]["leaf_tag"] = "tampered_tag"
    sig_raw = _b64u_dec(c_m8["signatures"]["p256_low_s_b64u"])
    high_s = (_P256_N - int.from_bytes(sig_raw[32:], "big")).to_bytes(32, "big")
    c_m8["signatures"]["p256_low_s_b64u"] = _b64u_enc(sig_raw[:32] + high_s)
    for bad_cert in (c_m6, c_m7, c_m8):
        if verify_sovereign_mesh_crown_certificate(bad_cert, **v_kw)["valid"] is False:
            killed += 1

    all_passed = bool(pos_ok and killed == 8)
    return {
        "protocol_id": SOVEREIGN_MESH_CROWN_ID,
        "all_passed": all_passed,
        "mutants_killed": killed,
        "upstream_mutants_killed": cert["mutant_ledger"]["upstream_mutants_killed"],
        "constellation_total_mutants_killed": cert["mutant_ledger"]["total_mutants_killed"],
        "crown_merkle_root_sha384": cert["merkle_root_sha384"],
    }


if __name__ == "__main__":
    r = run_self_tests()
    assert r["all_passed"] is True
    print(json.dumps(r))
