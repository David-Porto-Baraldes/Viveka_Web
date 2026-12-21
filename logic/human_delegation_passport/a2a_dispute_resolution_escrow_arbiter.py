# SPDX-FileCopyrightText: 2026 David Porto Baraldés (Homo Universalis / Viveka)
# SPDX-License-Identifier: Apache-2.0
"""M6 — Cathedral 6: Agent Card `dispute-resolution` Extension & Deterministic Escrow Arbiter."""

from __future__ import annotations

import copy
import hashlib
import hmac
import re
import unicodedata
from fractions import Fraction

from logic.human_delegation_passport import (
    a2a_skill_outcome_metering_receipt as m5,
    jcs_p256_merkle_delegation_kernel as m1,
    merkle_step_reasoning_blackbox_ledger as m4,
)

DISPUTE_RESOLUTION_PROTOCOL_ID = "https://a2a-protocol.org/extensions/dispute-resolution/v1"

__all__ = [
    "DISPUTE_RESOLUTION_PROTOCOL_ID",
    "build_agent_card_dispute_extension",
    "build_consumer_dispute_acceptance",
    "build_dual_signed_escrow_contract",
    "build_signed_dispute_claim",
    "build_signed_actor_revocation",
    "adjudicate_a2a_task_dispute",
    "run_self_tests",
]

_MODES = frozenset("ALL_OR_NOTHING PRO_RATA automated_merkle_escrow deterministic_merkle_escrow".split())
_BASE_ATT = frozenset("M4_MERKLE_STEP_LEDGER M5_SKILL_OUTCOME_RECEIPT".split())
_RE_H64, _RE_H96, _RE_H128 = re.compile(r"^[0-9a-f]{64}$"), re.compile(r"^[0-9a-f]{96}$"), re.compile(r"^[0-9a-f]{128}$")
_RE_RAT, _RE_DID, _RE_ID = re.compile(r"^(0|[1-9][0-9]*)(/[1-9][0-9]*)?$"), re.compile(r"^did:[a-z0-9]+:[A-Za-z0-9._:-]{2,120}$"), re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_RE_HTTPS = re.compile(r"^https://([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+)(?::([1-9][0-9]{0,4}))?(/[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]*)?$")
_BAD_KEYS = frozenset("seed seed32 secret private_key token access_token refresh_token auth_token api_token bearer_token password passphrase mnemonic authorization api_key bearer ssn email phone tax_id dob pii_salt voice_readback_transcript".split())
_BAD_SUF = tuple("_seed _seed32 _secret _private_key _password _passphrase _mnemonic _api_key _auth_token _access_token _refresh_token _bearer_token secret_key".split())
_SHADOW = frozenset("dispute-resolution dispute_resolution disputeResolution".split())
_EXT_KEYS = frozenset("protocol_id provider_did card_jcs_sha384 providers accepts outcome attestations issued_at_s r14_redacted r14_salt_commitment transcript_sha384".split())
_ACC_KEYS = frozenset("protocol_id consumer_did provider_did card_jcs_sha384 extension_jcs_sha384 selected_provider_id arbiter_did arbiter_public_key selected_mode fee_bps accepted_attestations accepted_at_s r14_redacted r14_salt_commitment transcript_sha384".split())
_ESC_KEYS = frozenset("protocol_id escrow_id task_id consumer_did provider_did arbiter_did provider_id arbiter_public_key consumer_public_key provider_public_key settlement_mode fee_bps escrow_amount currency sla_max_spend skill_weights funded_at_s delivery_deadline_s dispute_window_s passport_jcs_sha384 extension_jcs_sha384 acceptance_jcs_sha384 r14_redacted r14_salt_commitment transcript_sha384".split())
_CLM_KEYS = frozenset("protocol_id claim_id escrow_id task_id escrow_jcs_sha384 claimant_did reason_code claimed_at_s r14_redacted r14_salt_commitment transcript_sha384".split())
_REV_KEYS = frozenset("protocol_id revocation_id subject_did subject_public_key revoked_at_s reason_code r14_redacted r14_salt_commitment transcript_sha384".split())
_PK_FIELDS = tuple("delegate_public_key agent_public_key delegatee_public_key subject_public_key public_key provider_public_key".split())
_DID_FIELDS = tuple("delegate_did agent_did delegatee_did subject_did".split())


def _stop(msg):
    raise m1.CostZeroStopError(msg)


def _req(cond, msg):
    if not cond:
        _stop(msg)


def _ct(a, b):
    return type(a) is str and type(b) is str and hmac.compare_digest(a.encode(), b.encode())


def _ct_eq(a, b):
    _req(_ct(a, b), "mismatch")


def _clean_s(s):
    _req(not any(0xD800 <= ord(c) <= 0xDFFF for c in s), "surrogate")


def _guard(obj, allow_tuples=False, _seen=None, _d=0):
    seen, t = (set() if _seen is None else _seen), type(obj)
    _req(_d <= 32, "depth")
    if obj is None or t is bool or (t is int and obj.bit_length() <= 4096):
        return
    if t is str:
        return _clean_s(obj) if len(obj) <= 0x20_0000 else _stop("str")
    _req((t in (list, dict) or (allow_tuples and t is tuple)) and id(obj) not in seen and len(obj) <= 256, "container")
    seen.add(id(obj))
    for k, v in (obj.items() if t is dict else ((None, it) for it in obj)):
        if t is dict:
            _req(type(k) is str and 1 <= len(k) <= 256, "key")
            _clean_s(k)
            nk = unicodedata.normalize("NFKC", k).casefold().strip()
            _req(not any(unicodedata.category(c) == "Cf" for c in k) and nk not in _BAD_KEYS and not nk.startswith(("secret_", "password_", "private_key_", "seed_")) and not nk.endswith(_BAD_SUF), "bad key")
        _guard(v, allow_tuples, seen, _d + 1)
    seen.remove(id(obj))


def _i(v, lo=0):
    _req(type(v) is int and v.bit_length() <= 256 and v >= lo, "int")
    return v


def _nq(q, max_den=2048):
    _req(type(q) is Fraction and q.numerator.bit_length() <= 4096 and q.denominator.bit_length() <= max_den, "q")
    return q


def _q(v, pos=False):
    t = type(v)
    _req(t in (int, Fraction, str) and (t is not str or (len(v) <= 128 and bool(_RE_RAT.match(v)))), "q")
    q = _nq(m1.parse_exact_rational(v), 64)
    _req((t is not str or v == m1.format_rational(q)) and q >= 0 and (not pos or q > 0), "q")
    return q


def _fq(q):
    return m1.format_rational(_nq(q))


def _rx(v, pat):
    _req(type(v) is str and bool(pat.match(v)), "rx")
    return v


def _curi(v):
    _req(type(v) is str and len(v) <= 512 and "@" not in v and "\\" not in v and ".." not in v, "uri")
    _clean_s(v)
    m = _RE_HTTPS.match(v)
    _req(bool(m) and (not m.group(2) or 1 <= int(m.group(2)) <= 65535) and m.group(1) != "localhost" and not m.group(1).split(".")[-1].isdigit() and not m.group(1).endswith(tuple(".localhost .local .internal .home.arpa .lan .corp .nip.io .sslip.io".split())), "https")
    return v


def _r14(redact, tr, salt):
    _req((redact is None or type(redact) is bool) and not (redact is False and salt is not None) and (tr is None or (type(tr) is str and len(tr) <= 65536 and bool(tr.strip()) and not any(ord(c) < 0x20 and c not in "\t\n\r" for c in tr))), "r14")
    _clean_s(tr) if tr is not None else None
    if not (redact or salt is not None):
        return (False, None, None)
    _req(type(salt) is bytes and 16 <= len(salt) <= 128 and len(set(salt)) >= 4, "salt")
    return (True, hashlib.sha384(b"HDP-R14-SALT-V1:" + salt).hexdigest(), None if tr is None else hmac.new(salt, b"HDP-R14-TRANSCRIPT-V1:" + unicodedata.normalize("NFC", tr.strip()).encode(), hashlib.sha384).hexdigest())


def _jcs_h(obj, r14_on=False, salt=None):
    _guard(obj)
    return hashlib.sha384(m1.canonicalize_jcs(obj, redact_pii=r14_on, pii_salt=salt)).hexdigest()


def _sign_env(payload, seed, kind, r14_on, salt):
    _guard(payload)
    _req((type(seed) is bytes and len(seed) == 32) or (type(seed) is str and _RE_H64.match(seed)), "seed")
    dom = f"HDP-A2A-DISPUTE-V1:{kind}"
    info = m1.sign_ed25519_jcs(payload, seed, domain=dom, redact_pii=r14_on, pii_salt=salt)
    pk, sig = _rx(info.get("public_key"), _RE_H64), _rx(info.get("signature"), _RE_H128)
    return {"payload": copy.deepcopy(payload), "signature": {"alg": "Ed25519-JCS", "domain": dom, "public_key": pk, "sig": sig}}


def _ver_sig(payload, sb, kind, exp_pk, r14_on, salt):
    _req(type(sb) is dict and set(sb) == {"alg", "domain", "public_key", "sig"} and sb["alg"] == "Ed25519-JCS" and _ct(sb["domain"], f"HDP-A2A-DISPUTE-V1:{kind}"), "sig")
    pk, sig = _rx(sb["public_key"], _RE_H64), _rx(sb["sig"], _RE_H128)
    _req((exp_pk is None or _ct(pk, exp_pk)) and m1.verify_ed25519_jcs(payload, pk, sig, domain=sb["domain"], redact_pii=r14_on, pii_salt=salt) is True, "verify")
    return pk


def _ver_r14(p, r14_on, sc, td):
    psc, ptr = p.get("r14_salt_commitment"), p.get("transcript_sha384")
    _req(_ct(p["protocol_id"], DISPUTE_RESOLUTION_PROTOCOL_ID) and p.get("r14_redacted") is r14_on and ((psc is None and ptr is None) if not r14_on else (_ct(_rx(psc, _RE_H96), sc) and (ptr is None if td is None else _ct(_rx(ptr, _RE_H96), td)))), "r14")


def _ver_env(doc, kind, keys, exp_pk, r14_on, salt, sc, td):
    _guard(doc)
    _req(type(doc) is dict and set(doc) == {"payload", "signature"} and type(doc["payload"]) is dict and set(doc["payload"]) == keys, "env")
    _ver_r14(doc["payload"], r14_on, sc, td)
    return (doc["payload"], _ver_sig(doc["payload"], doc["signature"], kind, exp_pk, r14_on, salt))


def _pin(docs, keys, pat):
    vals = []
    for d in docs:
        _req(d.get("payload") is None or type(d["payload"]) is dict, "pin")
        srcs, found = [d] + [d[k] for k in ("payload", "hdp_delegation") if type(d.get(k)) is dict], None
        for k in keys:
            hits = [_rx(s[k], pat) for s in srcs if s.get(k) is not None]
            if hits:
                _req(all(_ct(h, hits[0]) for h in hits[1:]), "pin")
                vals.append(hits[0])
                break
    _req(all(_ct(v, vals[0]) for v in vals[1:]), "pin")
    return vals[0] if vals else None


def _strip_card(card, req_ext):
    _guard(card)
    caps_in = card.get("capabilities")
    _req(type(card) is dict and "extensions" not in card and not (_SHADOW & set(card)) and (caps_in is None or (type(caps_in) is dict and not (_SHADOW & set(caps_in)))), "card")
    cc = copy.deepcopy(card)
    caps, found = cc.get("capabilities"), None
    if type(caps) is dict and "extensions" in caps:
        exts = caps.pop("extensions")
        _req(type(exts) is list and all(type(e) is dict and type(e.get("uri")) is str and e["uri"] for e in exts) and len({e["uri"] for e in exts}) == len(exts), "exts")
        kept = [e for e in exts if e["uri"] != DISPUTE_RESOLUTION_PROTOCOL_ID]
        found = next((e for e in exts if e["uri"] == DISPUTE_RESOLUTION_PROTOCOL_ID), None)
        if kept:
            caps["extensions"] = kept
        elif not caps:
            cc.pop("capabilities", None)
    _req(not req_ext or found is not None, "no ext")
    return (cc, found)


def _uniq_toks(seq, lo, hi, allowed=None):
    _req(type(seq) in (list, tuple) and lo <= len(seq) <= hi and len(set(seq)) == len(seq) and all(type(x) is str and _RE_ID.match(x) and (allowed is None or x in allowed) for x in seq), "toks")
    return list(seq)


def _val_ext(provs, accepts, route, atts, r14_on):
    _req(type(provs) in (list, tuple) and 1 <= len(provs) <= 32, "providers")
    np, seen_p = [], set()
    for p in provs:
        _req(type(p) is dict and set(p) <= frozenset("provider_id id arbiter_did did arbiter_public_key public_key endpoint modes supported_modes accepts fee_bps".split()), "providers")
        pid, fb = _rx(p.get("provider_id", p.get("id")), _RE_ID), _i(p.get("fee_bps", 0))
        _req(pid not in seen_p and fb <= 10000, "providers")
        seen_p.add(pid)
        np.append({"provider_id": pid, "arbiter_did": _rx(p.get("arbiter_did", p.get("did")), _RE_DID), "arbiter_public_key": _rx(p.get("arbiter_public_key", p.get("public_key")), _RE_H64), "endpoint": _curi(p.get("endpoint", "https://arbiter.aaif.example/v1/adjudicate")), "modes": _uniq_toks(p.get("modes", p.get("supported_modes")), 1, 4, _MODES), "fee_bps": fb})
    na, nt, meth = _uniq_toks(accepts, 1, 16), _uniq_toks(atts, 1, 32), (route.get("method", "POST") if type(route) is dict else "")
    am = _MODES & set(na)
    _req(bool(am) and am <= {m for p in np for m in p["modes"]} and type(route) is dict and set(route) <= frozenset("verification_uri receipt_protocol_id step_ledger_protocol_id method type route_id currency settlement_mode".split()) and meth in ("POST", "GET") and not (_BASE_ATT <= set(nt) and r14_on and "R14_ZERO_PII_REDACTION" not in nt) and _ct(route.get("receipt_protocol_id", m5.SKILL_OUTCOME_PROTOCOL_ID), m5.SKILL_OUTCOME_PROTOCOL_ID) and _ct(route.get("step_ledger_protocol_id", m4.STEP_LEDGER_PROTOCOL_ID), m4.STEP_LEDGER_PROTOCOL_ID), "ext")
    return (np, na, {"verification_uri": _curi(route.get("verification_uri", "https://provider.aaif.example/v1/verify")), "receipt_protocol_id": m5.SKILL_OUTCOME_PROTOCOL_ID, "step_ledger_protocol_id": m4.STEP_LEDGER_PROTOCOL_ID, "method": meth}, nt)


def build_agent_card_dispute_extension(
    agent_card, *, provider_did, providers, accepts, outcome_route, attestations, issued_at_s, provider_seed32,
    redact_pii=None, voice_readback_transcript=None, pii_salt=None,
):
    _guard((providers, accepts, attestations, outcome_route), True)
    r14_on, sc, td = _r14(redact_pii, voice_readback_transcript, pii_salt)
    stripped, ex = _strip_card(agent_card, False)
    pdid, ts = _rx(provider_did, _RE_DID), _i(issued_at_s, 1)
    np, na, nr, nt = _val_ext(providers, accepts, outcome_route, attestations, r14_on)
    s_ext = _mk_env("extension", {"provider_did": pdid, "card_jcs_sha384": _jcs_h(stripped, r14_on, pii_salt), "providers": np, "accepts": na, "outcome": nr, "attestations": nt, "issued_at_s": ts}, provider_seed32, r14_on, sc, td, pii_salt, _pin([stripped], ("public_key", "provider_public_key", "agent_public_key"), _RE_H64))
    _req(ex is None and not any(_ct(p["arbiter_did"], pdid) or _ct(p["arbiter_public_key"], s_ext["signature"]["public_key"]) for p in np), "card")
    upd = copy.deepcopy(stripped)
    upd.setdefault("capabilities", {}).setdefault("extensions", []).append({"uri": DISPUTE_RESOLUTION_PROTOCOL_ID, "description": "A2A #2530 Dispute Resolution", "required": True, "params": copy.deepcopy(s_ext)})
    return (upd, s_ext)


def _ver_card_ext(card, exp_pk, r14_on, salt, sc, td):
    stripped, entry = _strip_card(card, True)
    _req(set(entry) <= {"uri", "description", "required", "params"} and entry.get("required") is True, "ext")
    ep, epk = _ver_env(entry.get("params"), "extension", _EXT_KEYS, exp_pk or _pin([stripped], ("public_key", "provider_public_key", "agent_public_key"), _RE_H64), r14_on, salt, sc, td)
    _i(ep["issued_at_s"], 1)
    np, _, _, _ = _val_ext(ep["providers"], ep["accepts"], ep["outcome"], ep["attestations"], r14_on)
    _req(not any(_ct(p["arbiter_did"], _rx(ep["provider_did"], _RE_DID)) or _ct(p["arbiter_public_key"], epk) for p in np) and _ct(_rx(ep["card_jcs_sha384"], _RE_H96), _jcs_h(stripped, r14_on, salt)), "arbiter")
    return (ep, epk, _jcs_h(entry["params"], r14_on, salt))


def _mk_env(kind, keys_vals, seed, r14_on, sc, td, salt, exp_pk=None):
    env = _sign_env({"protocol_id": DISPUTE_RESOLUTION_PROTOCOL_ID, **keys_vals, "r14_redacted": r14_on, "r14_salt_commitment": sc, "transcript_sha384": td}, seed, kind, r14_on, salt)
    if exp_pk is not None:
        _ct_eq(env["signature"]["public_key"], exp_pk)
    return env


def _find_prov(ep, pid):
    return next((p for p in ep["providers"] if p["provider_id"] == pid), None) or _stop("pid")


def build_consumer_dispute_acceptance(
    agent_card, *, consumer_did, selected_provider_id, selected_mode, accepted_at_s, consumer_seed32,
    redact_pii=None, voice_readback_transcript=None, pii_salt=None,
):
    r14_on, sc, td = _r14(redact_pii, voice_readback_transcript, pii_salt)
    ep, epk, eh = _ver_card_ext(agent_card, None, r14_on, pii_salt, sc, td)
    cdid, pid = _rx(consumer_did, _RE_DID), _rx(selected_provider_id, _RE_ID)
    prov, ats = _find_prov(ep, pid), _i(accepted_at_s, 1)
    _req(cdid not in (ep["provider_did"], prov["arbiter_did"]) and selected_mode in (_MODES & set(ep["accepts"]) & set(prov["modes"])) and ats >= ep["issued_at_s"], "bad acc")
    env = _mk_env("acceptance", {"consumer_did": cdid, "provider_did": ep["provider_did"], "card_jcs_sha384": ep["card_jcs_sha384"], "extension_jcs_sha384": eh, "selected_provider_id": pid, "arbiter_did": prov["arbiter_did"], "arbiter_public_key": prov["arbiter_public_key"], "selected_mode": selected_mode, "fee_bps": prov["fee_bps"], "accepted_attestations": list(ep["attestations"]), "accepted_at_s": ats}, consumer_seed32, r14_on, sc, td, pii_salt)
    _req(env["signature"]["public_key"] not in (epk, prov["arbiter_public_key"]), "key collision")
    return env


def _norm_w(sw):
    _req(type(sw) is dict and 1 <= len(sw) <= 64, "weights")
    out = {_rx(k, _RE_ID): _q(v, True) for k, v in sw.items()}
    _req(sum(out.values(), Fraction(0)) == 1, "weights")
    return {k: _fq(v) for k, v in out.items()}


def _ver_parties(passport, card, acc, r14_on, salt, sc, td):
    ep, epk, eh = _ver_card_ext(card, _pin([passport, card], _PK_FIELDS, _RE_H64), r14_on, salt, sc, td)
    ap, cpk = _ver_env(acc, "acceptance", _ACC_KEYS, None, r14_on, salt, sc, td)
    prov = _find_prov(ep, ap["selected_provider_id"])
    p_did = _pin([passport], _DID_FIELDS, _RE_DID) if "hdp_delegation" not in passport else None
    _req(all(_ct(a, b) for a, b in ((ap["extension_jcs_sha384"], eh), (ap["card_jcs_sha384"], ep["card_jcs_sha384"]), (ap["provider_did"], ep["provider_did"]), (ap["arbiter_did"], prov["arbiter_did"]), (ap["arbiter_public_key"], prov["arbiter_public_key"]))) and (p_did is None or _ct(ep["provider_did"], p_did)) and _i(ap["fee_bps"]) == prov["fee_bps"] and ap["selected_mode"] in (set(prov["modes"]) & set(ep["accepts"])) and len({_rx(ap["consumer_did"], _RE_DID), ep["provider_did"], prov["arbiter_did"]}) == 3 and len({cpk, epk, prov["arbiter_public_key"]}) == 3, "parties")
    return ep, epk, eh, ap, cpk, prov


def build_dual_signed_escrow_contract(
    passport, agent_card, acceptance, *, escrow_id, task_id, escrow_amount, currency, sla_max_spend, skill_weights,
    funded_at_s, delivery_deadline_s, dispute_window_s, consumer_seed32, provider_seed32,
    redact_pii=None, voice_readback_transcript=None, pii_salt=None,
):
    _guard(passport)
    r14_on, sc, td = _r14(redact_pii, voice_readback_transcript, pii_salt)
    ep, epk, eh, ap, cpk, prov = _ver_parties(passport, agent_card, acceptance, r14_on, pii_salt, sc, td)
    ta, tf, tdl, tw = _i(ap["accepted_at_s"], 1), _i(funded_at_s, 1), _i(delivery_deadline_s, 1), _i(dispute_window_s, 1)
    _req(ta <= tf <= tdl, "timeline")
    ce = _mk_env("escrow", {"escrow_id": _rx(escrow_id, _RE_ID), "task_id": _rx(task_id, _RE_ID), "consumer_did": ap["consumer_did"], "provider_did": ep["provider_did"], "arbiter_did": prov["arbiter_did"], "provider_id": prov["provider_id"], "arbiter_public_key": prov["arbiter_public_key"], "consumer_public_key": cpk, "provider_public_key": epk, "settlement_mode": ap["selected_mode"], "fee_bps": prov["fee_bps"], "escrow_amount": _fq(_q(escrow_amount, True)), "currency": _rx(currency, _RE_ID), "sla_max_spend": _fq(_q(sla_max_spend)), "skill_weights": _norm_w(skill_weights), "funded_at_s": tf, "delivery_deadline_s": tdl, "dispute_window_s": tw, "passport_jcs_sha384": _jcs_h(passport, r14_on, pii_salt), "extension_jcs_sha384": eh, "acceptance_jcs_sha384": _jcs_h(acceptance, r14_on, pii_salt)}, consumer_seed32, r14_on, sc, td, pii_salt, cpk)
    return {"payload": ce["payload"], "signatures": {"consumer": ce["signature"], "provider": _mk_env("escrow", ce["payload"], provider_seed32, r14_on, sc, td, pii_salt, epk)["signature"]}}


def _ver_escrow(esc, exp_cpk, exp_ppk, r14_on, salt, sc, td):
    _guard(esc)
    _req(type(esc) is dict and set(esc) == {"payload", "signatures"} and type(esc["payload"]) is dict and type(esc["signatures"]) is dict and set(esc["signatures"]) == {"consumer", "provider"} and set(esc["payload"]) == _ESC_KEYS, "esc")
    ep, sigs = esc["payload"], esc["signatures"]
    _ver_r14(ep, r14_on, sc, td)
    cpk, ppk, apk = (_rx(ep[k], _RE_H64) for k in ("consumer_public_key", "provider_public_key", "arbiter_public_key"))
    _req(all(_rx(ep[k], _RE_ID) for k in ("escrow_id", "task_id", "provider_id", "currency")) and all(_rx(ep[k], _RE_H96) for k in ("passport_jcs_sha384", "extension_jcs_sha384", "acceptance_jcs_sha384")) and _i(ep["fee_bps"]) <= 10000 and ep["settlement_mode"] in _MODES and _q(ep["escrow_amount"], True) > 0 and _q(ep["sla_max_spend"]) >= 0 and bool(_norm_w(ep["skill_weights"])) and len({_rx(ep[k], _RE_DID) for k in ("consumer_did", "provider_did", "arbiter_did")}) == 3 and len({cpk, ppk, apk}) == 3, "esc")
    _ver_sig(ep, sigs["consumer"], "escrow", exp_cpk or cpk, r14_on, salt)
    _ver_sig(ep, sigs["provider"], "escrow", exp_ppk or ppk, r14_on, salt)
    return (ep, _jcs_h(esc, r14_on, salt))


def build_signed_dispute_claim(
    escrow_contract, *, claim_id, claimant_did, reason_code, claimed_at_s, claimant_seed32,
    redact_pii=None, voice_readback_transcript=None, pii_salt=None,
):
    r14_on, sc, td = _r14(redact_pii, voice_readback_transcript, pii_salt)
    ep, eh = _ver_escrow(escrow_contract, None, None, r14_on, pii_salt, sc, td)
    cdid, cts = _rx(claimant_did, _RE_DID), _i(claimed_at_s, 1)
    exp_pk = ep["consumer_public_key"] if _ct(cdid, ep["consumer_did"]) else (ep["provider_public_key"] if _ct(cdid, ep["provider_did"]) else "")
    _req(bool(exp_pk) and _i(ep["funded_at_s"], 1) <= cts <= _i(ep["delivery_deadline_s"], 1) + _i(ep["dispute_window_s"], 1), "claim")
    return _mk_env("claim", {"claim_id": _rx(claim_id, _RE_ID), "escrow_id": ep["escrow_id"], "task_id": ep["task_id"], "escrow_jcs_sha384": eh, "claimant_did": cdid, "reason_code": _rx(reason_code, _RE_ID), "claimed_at_s": cts}, claimant_seed32, r14_on, sc, td, pii_salt, exp_pk)


def build_signed_actor_revocation(
    *, revocation_id, subject_did, subject_public_key, revoked_at_s, reason_code, signer_seed32,
    redact_pii=None, voice_readback_transcript=None, pii_salt=None,
):
    r14_on, sc, td = _r14(redact_pii, voice_readback_transcript, pii_salt)
    return _mk_env("revocation", {"revocation_id": _rx(revocation_id, _RE_ID), "subject_did": _rx(subject_did, _RE_DID), "subject_public_key": _rx(subject_public_key, _RE_H64), "revoked_at_s": _i(revoked_at_s, 1), "reason_code": _rx(reason_code, _RE_ID)}, signer_seed32, r14_on, sc, td, pii_salt)


def _unw(doc, keys):
    _req(type(doc) is dict, "unw")
    return next((doc[k] if type(doc[k]) is dict else _stop("unw") for k in keys if doc.get(k) is not None), doc)


def adjudicate_a2a_task_dispute(
    passport, agent_card, acceptance, escrow_contract, dispute_claim, task_status, steps, sth_bundle, receipt,
    *, adjudicated_at_s, arbiter_seed32, deliverables_by_skill_id=None, step_inclusion_proofs=None,
    outcome_inclusion_proofs=None, revocations=(), actor_revocations=(), voice_readback_transcript=None, pii_salt=None,
):
    _guard((passport, task_status, sth_bundle, receipt, steps, revocations, actor_revocations, step_inclusion_proofs, outcome_inclusion_proofs, deliverables_by_skill_id), True)
    _req(deliverables_by_skill_id is None or type(deliverables_by_skill_id) is dict, "deliverables")

    r14_on, sc, td = _r14(True if pii_salt is not None else None, voice_readback_transcript, pii_salt)
    t_adj = _i(adjudicated_at_s, 1)
    ext_p, ext_pk, eh, acc_p, cons_pk, sp = _ver_parties(passport, agent_card, acceptance, r14_on, pii_salt, sc, td)
    ep, esc_h = _ver_escrow(escrow_contract, cons_pk, ext_pk, r14_on, pii_salt, sc, td)
    cp, cl_pk = _ver_env(dispute_claim, "claim", _CLM_KEYS, None, r14_on, pii_salt, sc, td)
    exp_cl_pk = cons_pk if _ct(cp["claimant_did"], ep["consumer_did"]) else (ext_pk if _ct(cp["claimant_did"], ep["provider_did"]) else "")
    ti, ta, tf, tdl, tw, tc = (_i(v, 1) for v in (ext_p["issued_at_s"], acc_p["accepted_at_s"], ep["funded_at_s"], ep["delivery_deadline_s"], ep["dispute_window_s"], cp["claimed_at_s"]))
    _req(_rx(cp["claim_id"], _RE_ID) and _rx(cp["reason_code"], _RE_ID) and all(_ct(a, b) for a, b in (
        (ep["passport_jcs_sha384"], _jcs_h(passport, r14_on, pii_salt)), (ep["extension_jcs_sha384"], eh),
        (ep["acceptance_jcs_sha384"], _jcs_h(acceptance, r14_on, pii_salt)), (ep["consumer_did"], acc_p["consumer_did"]),
        (ep["provider_did"], ext_p["provider_did"]), (ep["provider_id"], acc_p["selected_provider_id"]),
        (ep["settlement_mode"], acc_p["selected_mode"]), (ep["arbiter_did"], sp["arbiter_did"]), (ep["arbiter_public_key"], sp["arbiter_public_key"]),
        (cp["escrow_jcs_sha384"], esc_h), (cp["escrow_id"], ep["escrow_id"]), (cp["task_id"], ep["task_id"]),
        (_pin([task_status], ("task_id", "id", "taskId"), _RE_ID), ep["task_id"]), (cl_pk, exp_cl_pk),
    )) and ep["fee_bps"] == sp["fee_bps"] and ti <= ta <= tf <= tdl and tf <= tc <= tdl + tw and t_adj >= tc and type(actor_revocations) in (list, tuple) and len(actor_revocations) <= 64 and type(steps) in (list, tuple) and 1 <= len(steps) <= 256 and (step_inclusion_proofs is None or (type(step_inclusion_proofs) in (list, tuple) and len(step_inclusion_proofs) == len(steps))), "bind/time")
    amap = {ep["consumer_did"]: cons_pk, ep["provider_did"]: ext_pk, ep["arbiter_did"]: ep["arbiter_public_key"]}
    for rp, _ in (_ver_env(rev, "revocation", _REV_KEYS, None, r14_on, pii_salt, sc, td) for rev in actor_revocations):
        sdid, spk, rts = _rx(rp["subject_did"], _RE_DID), _rx(rp["subject_public_key"], _RE_H64), _i(rp["revoked_at_s"], 1)
        _req(all((_ct(spk, ak) and rts > t_adj) for ad, ak in amap.items() if _ct(sdid, ad) or _ct(spk, ak)), "revoked")

    m4_sp, max_ts, prev_ts = Fraction(0), 0, tf
    for idx, step in enumerate(steps):
        r4 = m4.verify_step_inclusion_and_attribution(passport, step, sth_bundle, inclusion_proof=step_inclusion_proofs[idx] if step_inclusion_proofs is not None else None, now_s=t_adj, revocations=revocations, voice_readback_transcript=voice_readback_transcript, pii_salt=pii_salt)
        sb = _unw(step, ("step_body", "payload", "step"))
        sts = _i(sb.get("timestamp_s"), 1)
        _req(type(r4) is dict and r4.get("valid") is True and _i(sb.get("step_index")) == idx and sts >= prev_ts and sb.get("step_spend") is not None, "step")
        prev_ts, max_ts, m4_sp = sts, max(max_ts, sts), _nq(m4_sp + _q(sb["step_spend"]))

    r5 = m5.verify_skill_outcome_against_advertised_card(passport, agent_card, task_status, steps, sth_bundle, receipt, now_s=t_adj, deliverables_by_skill_id=deliverables_by_skill_id, step_inclusion_proofs=step_inclusion_proofs, outcome_inclusion_proofs=outcome_inclusion_proofs, revocations=revocations, voice_readback_transcript=voice_readback_transcript, pii_salt=pii_salt)
    sth_b, rec_b = _unw(sth_bundle, ("sth", "payload")), _unw(receipt, ("payload",))
    t_seal, t_rec, sth_r, m4_s = _i(sth_b.get("sealed_at_s"), 1), _i(rec_b.get("issued_at_s"), 1), _pin([sth_b], tuple("merkle_root root_hash sth_root tree_root_sha384 merkle_root_sha384".split()), _RE_H96), _fq(m4_sp)
    outs, wq, omap = rec_b.get("outcomes"), {sid: _q(w, True) for sid, w in ep["skill_weights"].items()}, {}
    _req(type(r5) is dict and r5.get("verified", r5.get("valid")) is True and max_ts <= t_seal <= t_rec <= t_adj and sth_r is not None and _ct(_pin([rec_b], tuple("sth_merkle_root sth_root step_merkle_root merkle_root sth_root_sha384".split()), _RE_H96), sth_r) and _ct(_pin([rec_b], ("task_id", "id", "taskId"), _RE_ID), ep["task_id"]) and all(_ct(_fq(_q(rec_b[k])), m4_s) for k in "total_cost_q total_spend cumulative_spend total_step_spend billed_spend".split() if rec_b.get(k) is not None) and type(outs) is list and 1 <= len(outs) <= 64, "m5/seal")

    for o in outs:
        _req(type(o) is dict, "outcome")
        sid, pv, si = _rx(o.get("skill_id"), _RE_ID), o.get("passed", o.get("succeeded", (o.get("status") == "delivered") if "status" in o else None)), o.get("step_indices")
        _req(sid not in omap and type(pv) is bool and (not pv if si is None else (type(si) is list and len({_i(x) for x in si}) == len(si) and (not pv or bool(si)))) and not (pv and deliverables_by_skill_id and sid not in deliverables_by_skill_id), "si/deliv")
        omap[sid] = pv
    _req(set(omap) == set(wq), "skill set")

    amt, smax = _q(ep["escrow_amount"], True), _q(ep["sla_max_spend"])
    ps, fs = sorted(k for k, v in omap.items() if v), sorted(k for k, v in omap.items() if not v)
    pw = sum((wq[sid] for sid in ps), Fraction(0))
    br = (["SLA_MAX_SPEND_EXCEEDED"] if m4_sp > smax else []) + (["SLA_DELIVERY_DEADLINE_EXCEEDED"] if max(max_ts, t_seal, t_rec) > tdl else [])
    gross = Fraction(0) if br else ((amt if pw == 1 else Fraction(0)) if ep["settlement_mode"] == "ALL_OR_NOTHING" else _nq(amt * pw))
    fee = _nq(gross * Fraction(_i(ep["fee_bps"]), 10000))
    pay, ref = _nq(gross - fee), _nq(amt - gross)

    return _mk_env("ruling", {
        **{k: ep[k] for k in "escrow_id task_id consumer_did provider_did arbiter_did provider_id settlement_mode fee_bps currency escrow_amount sla_max_spend".split()},
        "claim_id": cp["claim_id"], "verdict": "RELEASE" if ref == 0 else ("REFUND" if gross == 0 else "SPLIT"),
        "gross_provider_share": _fq(gross), "provider_payout": _fq(pay), "consumer_refund": _fq(ref), "arbiter_fee": _fq(fee),
        "passed_skills": ps, "failed_skills": fs, "passed_weight": _fq(pw), "m4_total_spend": m4_s, "breach_reasons": br,
        "sth_merkle_root": sth_r, "escrow_jcs_sha384": esc_h, "claim_jcs_sha384": _jcs_h(dispute_claim, r14_on, pii_salt),
        "receipt_jcs_sha384": _jcs_h(receipt, r14_on, pii_salt), "adjudicated_at_s": t_adj,
    }, arbiter_seed32, r14_on, sc, td, pii_salt, ep["arbiter_public_key"])


def _mk_fx(mode="PRO_RATA", flags=(True, False), spends=("5", "5"), ts=(1300, 1350), fbps=100, smax="20", red=False):
    sd, sp, sc, sa = (bytes([b]) * 32 for b in (0x11, 0x22, 0x33, 0x44))
    pkd, pkp, pka = (m1.sign_ed25519_jcs({"p": 1}, s)["public_key"] for s in (sd, sp, sa))
    dp, dc, da, sk, sat = "did:web:prov.example", "did:web:cons.example", "did:web:arb.example", ["s.a", "s.b"], max(ts) + 20
    salt, tr = (b"Sovereign-Cathedral-M6-Salt-2026!" if red else None), ("Approve 90 USDC" if red else None)
    rkw, deliv, steps = {"redact_pii": (True if red else None), "voice_readback_transcript": tr, "pii_salt": salt}, {"s.a": {}, "s.b": {}}, []
    pp = {"passport_id": "p1", "issuer_did": "did:key:zD01", "issuer_public_key": pkd, "delegate_did": dp, "delegate_public_key": pkp, "allowed_tools": sk, "max_spend": "50", "issued_at_s": 900, "expires_at_s": 9000, "r14_redacted": red}
    passport = {**pp, "payload": copy.deepcopy(pp), **m1.sign_ed25519_jcs(pp, sd, redact_pii=red, pii_salt=salt)}
    card, _ = build_agent_card_dispute_extension({"provider_did": dp, "public_key": pkp, "skills": [{"id": s} for s in sk]}, provider_did=dp, providers=[{"id": "p1", "did": da, "public_key": pka, "modes": ["ALL_OR_NOTHING", "PRO_RATA"], "fee_bps": fbps}], accepts=["ALL_OR_NOTHING", "PRO_RATA"], outcome_route={}, attestations=list(_BASE_ATT) + (["R14_ZERO_PII_REDACTION"] if red else []), issued_at_s=1000, provider_seed32=sp, **rkw)
    acc = build_consumer_dispute_acceptance(card, consumer_did=dc, selected_provider_id="p1", selected_mode=mode, accepted_at_s=1100, consumer_seed32=sc, **rkw)
    esc = build_dual_signed_escrow_contract(passport, card, acc, escrow_id="e1", task_id="t1", escrow_amount="90", currency="USDC", sla_max_spend=smax, skill_weights={"s.a": "1/3", "s.b": "2/3"}, funded_at_s=1200, delivery_deadline_s=2000, dispute_window_s=600, consumer_seed32=sc, provider_seed32=sp, **rkw)
    clm = build_signed_dispute_claim(esc, claim_id="c1", claimant_did=dc, reason_code="DISPUTE", claimed_at_s=2100, claimant_seed32=sc, **rkw)
    for i in (0, 1):
        steps.append(m4.append_verified_agent_action_step(passport, steps, tool_or_skill_id=sk[i], step_spend=spends[i], timestamp_s=ts[i], agent_seed32=sp, input_payload={}, output_payload=deliv[sk[i]], attribution_sources=[{"source_id": "s", "uri": "https://kb.example/x"}], voice_readback_transcript=tr, pii_salt=salt))
    sth = m4.seal_step_provenance_sth(passport, steps, sealed_at_s=sat, sealer_did=dp, sealer_seed32=sp, voice_readback_transcript=tr, pii_salt=salt)
    tstat = {"task_id": "t1", "state": "completed" if all(flags) else "partially_completed", "timestamp_s": sat + 5}
    rec = m5.issue_signed_skill_outcome_receipt(passport, card, tstat, steps, sth, [{"skill_id": sk[i], "passed": flags[i], "step_indices": [i]} for i in (0, 1)], receipt_id="r1", issued_at_s=sat + 10, issuer_did=dp, issuer_seed32=sp, deliverables_by_skill_id=deliv, voice_readback_transcript=tr, pii_salt=salt)
    return (sp, sc, sa, pka, dp, dc, da, (passport, card, acc, esc, clm, tstat, steps, sth, rec), deliv, tr, salt, max(2200, sat + 20))


def _adj(fx, revs=(), seed=None):
    return adjudicate_a2a_task_dispute(*fx[7], adjudicated_at_s=fx[11], arbiter_seed32=seed or fx[2], deliverables_by_skill_id=fx[8], actor_revocations=revs, voice_readback_transcript=fx[9], pii_salt=fx[10])


def _dies(fn):
    try:
        fn()
    except m1.CostZeroStopError:
        return True
    return False


def run_self_tests():
    fx, fx_r14 = _mk_fx(), _mk_fx(red=True)
    sp, sc, sa, pka, dp, dc, da, args, _, _, _, t_adj = fx
    rs, rr, rb, rr14 = _adj(fx)["payload"], _adj(_mk_fx("ALL_OR_NOTHING", (True, True), fbps=250))["payload"], _adj(_mk_fx(flags=(True, True), spends=("12", "12"), ts=(1300, 2050), smax="20"))["payload"], _adj(fx_r14)["payload"]
    ok_base = (rs["verdict"], rs["provider_payout"], rr["verdict"], rr["provider_payout"], len(rb["breach_reasons"]), rb["verdict"], rr14["r14_redacted"]) == ("SPLIT", "297/10", "RELEASE", "351/4", 2, "REFUND", bool(1))
    _mut = lambda src, fn: _dies(lambda: (b := list(copy.deepcopy(src)), fn(b), _adj(b))[2])
    kills = {f"M0{i}": v for i, v in enumerate((
        _mut(fx, lambda b: b[7][1].__setitem__("version", "9")),
        _dies(lambda: build_agent_card_dispute_extension({"name": "X"}, provider_did=dp, providers=[{"provider_id": "p1", "arbiter_did": da, "arbiter_public_key": pka, "endpoint": "https://127.0.0.1/x", "modes": ["PRO_RATA"]}], accepts=["PRO_RATA"], outcome_route={}, attestations=["M4_MERKLE_STEP_LEDGER"], issued_at_s=1000, provider_seed32=sp)),
        _mut(fx, lambda b: b[7][3]["payload"].__setitem__("escrow_amount", "900")),
        _dies(lambda: build_signed_dispute_claim(args[3], claim_id="c2", claimant_did=dc, reason_code="LATE", claimed_at_s=9999, claimant_seed32=sc)),
        _mut(fx, lambda b: _unw(b[7][6][0], ("step_body", "payload", "step")).__setitem__("step_spend", "0")),
        _mut(fx, lambda b: _unw(b[7][8], ("payload",))["outcomes"][1].__setitem__("status", "delivered")),
        _dies(lambda: _adj(fx, seed=bytes([0x99]) * 32)),
        _dies(lambda: _adj(fx, [build_signed_actor_revocation(revocation_id="r1", subject_did=da, subject_public_key=pka, revoked_at_s=t_adj, reason_code="BAD", signer_seed32=sa)])) and _mut(fx_r14, lambda b: b.__setitem__(10, b"Wrong-Cathedral-M6-Salt-Attack!!")),
    ), 1)}
    return {"protocol_id": DISPUTE_RESOLUTION_PROTOCOL_ID, "all_passed": bool(ok_base and sum(kills.values()) == 8), "mutants_killed": sum(kills.values()), "mutant_results": kills}
