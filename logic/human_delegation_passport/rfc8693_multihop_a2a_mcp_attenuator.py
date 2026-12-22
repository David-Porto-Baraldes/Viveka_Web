# SPDX-FileCopyrightText: 2026 David Porto Baraldés (Homo Universalis / Viveka)
# SPDX-License-Identifier: Apache-2.0
"""M3 — Cathedral 3: Multi-Hop A2A & MCP RFC 8693 Delegation Chain & Capability Attenuation Engine."""

from __future__ import annotations

from collections.abc import Mapping
import copy
from fractions import Fraction
import hashlib
import hmac
import re
import unicodedata

from logic.human_delegation_passport import jcs_p256_merkle_delegation_kernel as m1
from logic.human_delegation_passport import voice_accessibility_human_passport_vc as m2

MULTIHOP_ATTENUATOR_PROTOCOL_ID = "HDP-M3-RFC8693-A2A-MCP-ATTENUATOR-V1"

__all__ = [
    "MULTIHOP_ATTENUATOR_PROTOCOL_ID",
    "bind_oauth_protected_resource_card",
    "mint_attenuated_hop_delegation_token",
    "verify_multihop_delegation_chain",
    "run_self_tests",
]

_DOM_CARD = "HDP-M3-RFC9728-RESOURCE-CARD-ED25519-V1"
_DOM_HOP = "HDP-M3-RFC8693-HOP-TOKEN-ED25519-V1"
_DOM_PK = "HDP-M3-PK-DERIVE-PROBE-V1"
_L0_TAG = b"HDP-M3-RFC6962-L0-ROOT-PASSPORT-V1:"
_LH_TAG = b"HDP-M3-RFC6962-LH-HOP-CORE-V1:"

_MAX_HOPS = 16
_MAX_SEQ = 64
_MAX_REV = 128
_MAX_TIME_S = 253402300799
_MAX_LEAF = 131072

_HOST_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_ID_RE = re.compile(r"^[A-Za-z0-9._:/-]{3,256}$")
_CAMEL_RE = re.compile(r"([a-z0-9])([A-Z])")

_PII_OK = frozenset("tokenid cardid passportid voicereadbacktranscript voicecommandtranscript rule14hmacsha384".split())
_PII_STEMS = tuple("email phone mobile taxid iban birthdate street postal cardpan voiceprint biometric rawaudio seed32 privatekey secret".split())
_PII_TOKS = frozenset("ssn bic dob zip pan cvv".split())

_CARD_TOP = frozenset(("protocol_id", "core", "proof"))
_CARD_KEYS = frozenset("card_id agent_id agent_public_key_hex resource authorization_servers scopes_supported mcp_tool_names issued_at_s expires_at_s".split())
_HOP_TOP = frozenset(("protocol_id", "core", "proof", "merkle"))
_HOP_KEYS = frozenset("token_id issuer_did issuer_public_key_hex subject_did subject_public_key_hex resource_card_id resource_card_sha384 target_resource allowed_resources mcp_tool_name scopes max_spend max_actions issued_at_s expires_at_s hop_depth max_hops act".split())
_ACT_KEYS = frozenset("actor_did actor_public_key_hex human_principal_did parent_leaf_sha384 prior".split())
_MERKLE_KEYS = frozenset(("merkle_root_sha384", "ancestry_leaves_hex", "inclusion_proofs"))


def _need(cond, msg):
    if not cond:
        raise m1.CostZeroStopError(msg)


def _clean_str(val, max_len=1024, non_empty=True):
    _need(type(val) is str and len(val) <= max_len, "invalid str")
    if non_empty:
        _need(bool(val) and val == val.strip(), "empty/padded str")
    _need(all(0x20 <= ord(c) and not (0x7F <= ord(c) <= 0x9F) and not (0xD800 <= ord(c) <= 0xDFFF) for c in val), "bad char")
    return val


def _id_str(val, label="id"):
    s = _clean_str(val, 256)
    _need(_ID_RE.fullmatch(s) is not None, label)
    return s


def _ct_eq(a, b):
    if type(a) is not type(b):
        return False
    return hmac.compare_digest(a.encode(), b.encode()) if type(a) is str else (hmac.compare_digest(a, b) if type(a) is bytes else False)


def _ct_in(item, seq):
    acc = 0
    for elem in seq:
        acc |= int(_ct_eq(item, elem))
    return acc == 1


def _chk_int(val, lo=0, hi=_MAX_TIME_S):
    _need(type(val) is int and val.bit_length() <= 4096 and lo <= val <= hi, "bad int")
    return val


def _parse_q(val, *, wire_strict=False):
    _need(type(val) is str if wire_strict else type(val) in (int, Fraction, str), "bad rational type")
    if type(val) is str:
        _need(not _clean_str(val, 320).startswith("+"), "plus sign")
    try:
        q = m1.parse_exact_rational(val)
    except (ValueError, ZeroDivisionError, TypeError) as exc:
        raise m1.CostZeroStopError("bad rational") from exc
    _need(type(q) is Fraction and q >= 0 and max(q.numerator.bit_length(), q.denominator.bit_length()) <= 256, "rational range")
    canon = m1.format_rational(q)
    _need(len(canon) <= 320 and (not wire_strict or _ct_eq(val, canon)), "non-canonical rational")
    return q


def _hex_fixed(val, nbytes, *, allow_bytes=True):
    if allow_bytes and type(val) is bytes:
        _need(len(val) == nbytes, "bad bytes len")
        return val.hex()
    _need(type(val) is str and len(val) == nbytes * 2, "bad hex len")
    try:
        raw = bytes.fromhex(val)
    except ValueError as exc:
        raise m1.CostZeroStopError("bad hex") from exc
    _need(len(raw) == nbytes and _ct_eq(val, raw.hex()), "non-canonical hex")
    return val


def _chk_salt(redact, salt):
    _need(type(redact) is bool, "bad redact_pii")
    if not redact:
        _need(salt is None, "unexpected salt")
        return None
    _need(type(salt) is bytes and 16 <= len(salt) <= 128 and any(salt), "bad pii_salt")
    return salt


def _chk_salts(hop_s, root_s, card_s):
    present = [s for s in (hop_s, root_s, card_s) if s is not None]
    for i, s in enumerate(present):
        _chk_salt(bool(1), s)
        _need(all(not _ct_eq(s, o) for o in present[:i]), "salt collision")


def _scan_r14(obj, depth=0, _st=None):
    st = [set(), 4096] if _st is None else _st
    st[1] -= 1
    _need(depth < 64 and st[1] >= 0, "depth/node cap")
    t = type(obj)
    if obj is None or t is bool or (t is int and obj.bit_length() <= 4096):
        return
    if t is str:
        _clean_str(obj, 4096, non_empty=bool(0))
        return
    _need(t in (list, tuple, dict) and id(obj) not in st[0] and len(obj) <= _MAX_REV, "bad container")
    st[0].add(id(obj))
    if t is dict:
        for k, v in obj.items():
            toks = [w for w in re.split(r"[^a-z0-9]+", _CAMEL_RE.sub(r"\1_\2", unicodedata.normalize("NFKC", _clean_str(k, 256))).casefold()) if w]
            nk = "".join(toks)
            _need(nk in _PII_OK or (all(s not in nk for s in _PII_STEMS) and not (_PII_TOKS & set(toks))), "Rule 14 PII key")
            _scan_r14(v, depth + 1, st)
    else:
        for x in obj:
            _scan_r14(x, depth + 1, st)


def _norm_strs(seq, *, wire_sorted=False, fn=None):
    _need(type(seq) in (list, tuple) and 1 <= len(seq) <= _MAX_SEQ, "bad seq")
    items = [fn(s) if fn else s for s in (_clean_str(x, 512) for x in seq)]
    out = items if wire_sorted else sorted(items, key=lambda x: x.encode("utf-16-be"))
    _need(all(out[i].encode("utf-16-be") < out[i + 1].encode("utf-16-be") for i in range(len(out) - 1)), "order/dup")
    return out


def _chk_uri(uri):
    s = _clean_str(uri, 512)
    _need(s.startswith("https://") and not any(c in s for c in "?#@%\\ []") and len(s) > 8 and s[8] != "/", "bad URI")
    auth, sep, tail = s[8:].partition("/")
    _need(not sep or (not s.endswith("/") and "//" not in tail and all(seg not in ("", ".", "..") for seg in tail.split("/"))), "bad path")
    host, csep, ps = auth.partition(":")
    _need(not csep or (ps.isascii() and ps.isdigit() and not ps.startswith("0") and 1 <= int(ps) <= 65535 and int(ps) != 443), "bad port")
    lbls = host.split(".")
    _need(1 <= len(host) <= 253 and host.isascii() and len(lbls) >= 2 and all(_HOST_RE.fullmatch(l) for l in lbls) and not lbls[-1].isdigit(), "bad host")
    return s


def _uri_under(child, parent):
    pfx = parent + "/"
    return _ct_eq(child, parent) or (len(child) > len(pfx) and _ct_eq(child[: len(pfx)], pfx))


def _pool_under(children, parents):
    return all(any(_uri_under(c, p) for p in parents) for c in children)


def _proof_fields(proof, dom):
    _need(type(proof) is dict and 1 <= len(proof) <= 6, "bad proof")
    _scan_r14(proof)
    pk = next((proof[k] for k in ("public_key", "public_key_hex", "publicKeyHex", "pk") if k in proof), None)
    sg = next((proof[k] for k in ("signature", "signature_hex", "signature64", "sig") if k in proof), None)
    _need(pk is not None and sg is not None and ("domain" not in proof or _ct_eq(_clean_str(proof["domain"], 128), dom)), "bad proof fields")
    return _hex_fixed(pk, 32), _hex_fixed(sg, 64)


def _pub_from_seed(seed32):
    _hex_fixed(seed32, 32)
    probe = {"_pk_probe": 1}
    pk, sg = _proof_fields(m1.sign_ed25519_jcs(probe, seed32, domain=_DOM_PK), _DOM_PK)
    _need(m1.verify_ed25519_jcs(probe, pk, sg, domain=_DOM_PK) is True, "seed probe failed")
    return pk


def _r14_mac(body, salt):
    return hmac.new(salt, m1.canonicalize_jcs(body, redact_pii=bool(1), pii_salt=salt), hashlib.sha384).hexdigest()


def _seal_r14(core, redact, salt):
    _scan_r14(core)
    out = dict(core)
    if redact and salt is not None:
        out["rule14_hmac_sha384"] = _r14_mac(out, salt)
    return out


def _verify_r14(core, base_keys, salt):
    _scan_r14(core)
    has_r14 = "rule14_hmac_sha384" in core
    if has_r14:
        s = _chk_salt(has_r14, salt)
        _need(set(core) == (base_keys | {"rule14_hmac_sha384"}) and s is not None, "R14 keys")
        claimed = _hex_fixed(core["rule14_hmac_sha384"], 48, allow_bytes=bool(0))
        _need(_ct_eq(claimed, _r14_mac({k: v for k, v in core.items() if k != "rule14_hmac_sha384"}, s)), "bad R14 HMAC")
        return has_r14
    _need(set(core) == base_keys and salt is None, "keys/salt mismatch")
    return has_r14


def _verify_card(card, card_salt, now_s, trusted):
    _need(type(card) is dict and set(card) == _CARD_TOP and _ct_eq(_clean_str(card["protocol_id"], 128), MULTIHOP_ATTENUATOR_PROTOCOL_ID) and type(card["core"]) is dict, "bad card")
    core, wf = card["core"], bool(1)
    r14 = _verify_r14(core, _CARD_KEYS, card_salt)
    _, aid, apk = _id_str(core["card_id"]), _id_str(core["agent_id"]), _hex_fixed(core["agent_public_key_hex"], 32, allow_bytes=bool(0))
    _chk_uri(core["resource"])
    for sq, fn in ((core["authorization_servers"], _chk_uri), (core["scopes_supported"], None), (core["mcp_tool_names"], None)):
        _norm_strs(sq, wire_sorted=wf, fn=fn)
    iat, eat = _chk_int(core["issued_at_s"]), _chk_int(core["expires_at_s"], 1)
    _need(iat < eat and (now_s is None or (iat <= now_s < eat)) and (trusted is None or (aid in trusted and _ct_eq(apk, trusted[aid]))), "card window/trust")
    ppk, psig = _proof_fields(card["proof"], _DOM_CARD)
    _need(_ct_eq(ppk, apk) and m1.verify_ed25519_jcs({"protocol_id": MULTIHOP_ATTENUATOR_PROTOCOL_ID, "core": core}, apk, psig, domain=_DOM_CARD, redact_pii=r14, pii_salt=card_salt) is True, "bad card sig")
    return core, hashlib.sha384(m1.canonicalize_jcs(card, redact_pii=r14, pii_salt=card_salt)).hexdigest()


def _bind_card_hop(cc, sdid, spk, tgt, ares, tool, scopes, iat, eat):
    _need(_ct_eq(cc["agent_id"], sdid) and _ct_eq(cc["agent_public_key_hex"], spk), "card subject")
    _need(_uri_under(tgt, cc["resource"]) and _pool_under(ares, (cc["resource"],)), "resource outside card")
    _need(_ct_in(tool, cc["mcp_tool_names"]) and all(_ct_in(s, cc["scopes_supported"]) for s in scopes), "tool/scope outside card")
    _need(cc["issued_at_s"] <= iat and eat <= cc["expires_at_s"], "window outside card")


def _m2_meta(root_vc, vres):
    _need(type(root_vc) is dict, "root_passport")
    _scan_r14(root_vc)
    srcs = [vres] + [root_vc[k] for k in ("hdp_delegation", "credentialSubject", "core", "payload", "claims") if type(root_vc.get(k)) is dict] + [root_vc]
    pick = lambda *ks: next((s[k] for s in srcs for k in ks if s.get(k) is not None), None)
    h_raw, a_raw = pick("human_principal_did", "humanPrincipalDid", "holder_did"), pick("certified_assistive_agent_did", "certifiedAssistiveAgentDid", "agent_did", "delegate_did")
    _need(h_raw is not None and a_raw is not None, "missing M2 DIDs")
    out = {"human_principal_did": _id_str(h_raw), "agent_did": _id_str(a_raw)}
    for ok, ks, fn in (
        ("valid_from_s", ("valid_from_s", "issued_at_s"), _chk_int),
        ("valid_until_s", ("valid_until_s", "expires_at_s"), lambda x: _chk_int(x, 1)),
        ("max_actions", ("max_actions",), lambda x: _chk_int(x, 1, 1_000_000_000)),
        ("max_spend", ("max_spend",), _parse_q),
    ):
        v = pick(*ks)
        if v is not None:
            out[ok] = fn(v)
    aa = pick("allowed_actions", "scopes")
    if type(aa) in (list, tuple):
        _need(len(aa) <= _MAX_SEQ, "M2 actions cap")
        out["allowed_actions"] = [_clean_str(x, 512) for x in aa]
    return out


def _mk_leaf(tag, obj, r14, salt):
    lf = tag + m1.canonicalize_jcs(obj, redact_pii=r14, pii_salt=salt)
    _need(len(lf) <= _MAX_LEAF, "leaf cap")
    return lf


def _l0_leaf(root_vc, root_salt):
    _scan_r14(root_vc)
    if root_salt is not None:
        _chk_salt(bool(1), root_salt)
    return _mk_leaf(_L0_TAG, root_vc, root_salt is not None, root_salt)


def _leaf_sha(pre):
    return hashlib.sha384(b"\x00" + pre).hexdigest()


def _verify_m2_hop0(root_vc, iss_did, iss_pk, scopes, mspend, mact, iat, eat, now_s, p_spend, c_spend, used, revs, transcript, root_salt):
    _need(type(revs) in (list, tuple) and len(revs) <= _MAX_REV, "bad revocations")
    for rv in revs:
        _scan_r14(rv)
    if root_salt is not None:
        _chk_salt(bool(1), root_salt)
    if transcript is not None:
        _clean_str(transcript, 4096)

    def _call(nv, act_s, ps, cs, us, rvs):
        r = m2.verify_voice_accessible_delegation_passport(
            root_vc, now_s=nv, requested_action=act_s, proposed_spend=ps, cumulative_spend=cs, actions_used=us,
            revocations=rvs, agent_public_key32=iss_pk, voice_readback_transcript=transcript, pii_salt=root_salt,
        )
        _need(type(r) is dict and r.get("valid") is True, "M2 invalid")
        return r

    rlive = _call(now_s, scopes[0], p_spend, c_spend, used, revs)
    _call(iat, scopes[0], mspend, 0, mact - 1, ())
    _call(eat - 1, scopes[0], mspend, 0, mact - 1, ())
    meta = _m2_meta(root_vc, rlive)
    exp_agt = f"did:redacted:{hmac.new(root_salt, b'HDP-RULE14-DID-v1:' + iss_did.encode(), hashlib.sha384).hexdigest()[:32]}" if root_salt is not None and meta["agent_did"].startswith("did:redacted:") else iss_did
    _need(_ct_eq(exp_agt, meta["agent_did"]) and meta.get("valid_from_s", 0) <= iat and eat <= meta.get("valid_until_s", _MAX_TIME_S), "Hop-1 agent/window")
    _need(mact <= meta.get("max_actions", mact) and mspend <= meta.get("max_spend", mspend), "Hop-1 budget")
    if "allowed_actions" in meta:
        _need(all(_ct_in(s, meta["allowed_actions"]) for s in scopes), "Hop-1 scopes")
    else:
        for sc in scopes[1:]:
            _call(iat, sc, 0, 0, 0, ())
    return meta


def _tree_root(t):
    return _hex_fixed(t.get("root_sha384", t.get("merkle_root_sha384", t.get("root"))), 48)


def _verify_merkle(merkle, exp_cnt, last_pre, prev_anc, check_all):
    _need(type(merkle) is dict and set(merkle) == _MERKLE_KEYS, "bad merkle")
    rhex, anc, prfs = _hex_fixed(merkle["merkle_root_sha384"], 48, allow_bytes=bool(0)), merkle["ancestry_leaves_hex"], merkle["inclusion_proofs"]
    _need(type(anc) is list and type(prfs) is list and len(anc) == exp_cnt == len(prfs), "merkle count")
    leaves = []
    for i, h in enumerate(anc):
        _need(type(h) is str and 2 <= len(h) <= _MAX_LEAF * 2 and len(h) % 2 == 0, "bad leaf hex")
        b = bytes.fromhex(h) if all(c in "0123456789abcdef" for c in h) else b""
        _need(bool(b) and b.startswith(_L0_TAG if i == 0 else _LH_TAG), "bad leaf tag")
        leaves.append(b)
    _need((prev_anc is None or (len(prev_anc) == exp_cnt - 1 and all(_ct_eq(anc[i], x) for i, x in enumerate(prev_anc)))) and _ct_eq(anc[-1], last_pre.hex()) and _ct_eq(rhex, _tree_root(m1.build_rfc6962_sha384_tree(leaves))), "ancestry/root")
    for i, prf in enumerate(prfs):
        _need(type(prf) is list and len(prf) <= 8, "bad proof list")
        for st in prf:
            _need(type(st) is dict and len(st) <= 4, "bad step")
            if "hash" in st:
                _hex_fixed(st["hash"], 48, allow_bytes=bool(0))
        if check_all or i in (0, exp_cnt - 1):
            _need(m1.verify_rfc6962_sha384_inclusion(leaves[i], i, exp_cnt, prf, rhex) is True, "inclusion failed")
    return rhex, list(anc)


def bind_oauth_protected_resource_card(
    *, card_id, agent_id, agent_seed32, resource, authorization_servers, scopes_supported, mcp_tool_names,
    issued_at_s, expires_at_s, redact_pii=False, pii_salt=None,
):
    cid, aid, salt, pk = _id_str(card_id), _id_str(agent_id), _chk_salt(redact_pii, pii_salt), _pub_from_seed(agent_seed32)
    iat, eat = _chk_int(issued_at_s), _chk_int(expires_at_s, 1)
    _need(iat < eat, "iat >= eat")
    core = _seal_r14({
        "card_id": cid, "agent_id": aid, "agent_public_key_hex": pk, "resource": _chk_uri(resource),
        "authorization_servers": _norm_strs(authorization_servers, fn=_chk_uri),
        "scopes_supported": _norm_strs(scopes_supported), "mcp_tool_names": _norm_strs(mcp_tool_names),
        "issued_at_s": iat, "expires_at_s": eat,
    }, redact_pii, salt)
    env = {"protocol_id": MULTIHOP_ATTENUATOR_PROTOCOL_ID, "core": core}
    proof = m1.sign_ed25519_jcs(env, agent_seed32, domain=_DOM_CARD, redact_pii=redact_pii, pii_salt=salt)
    _need(_ct_eq(_proof_fields(proof, _DOM_CARD)[0], pk), "card signer")
    return {**env, "proof": proof}


def _verify_hop_env(hop, pii_salt):
    _need(type(hop) is dict and set(hop) == _HOP_TOP and _ct_eq(_clean_str(hop["protocol_id"], 128), MULTIHOP_ATTENUATOR_PROTOCOL_ID) and type(hop["core"]) is dict, "bad hop")
    core, wf, nb = hop["core"], bool(1), bool(0)
    r14 = _verify_r14(core, _HOP_KEYS, pii_salt)
    act = core["act"]
    _need(type(act) is dict and set(act) == _ACT_KEYS, "act keys")
    for v in (core["token_id"], core["subject_did"], core["resource_card_id"], core["issuer_did"], act["actor_did"], act["human_principal_did"]):
        _id_str(v)
    for v, n in ((core["issuer_public_key_hex"], 32), (core["subject_public_key_hex"], 32), (act["actor_public_key_hex"], 32), (core["resource_card_sha384"], 48), (act["parent_leaf_sha384"], 48)):
        _hex_fixed(v, n, allow_bytes=nb)
    idid, ipk = core["issuer_did"], core["issuer_public_key_hex"]
    _need(_pool_under((_chk_uri(core["target_resource"]),), _norm_strs(core["allowed_resources"], wire_sorted=wf, fn=_chk_uri)), "target outside allowed")
    _clean_str(core["mcp_tool_name"], 256)
    _norm_strs(core["scopes"], wire_sorted=wf)
    _parse_q(core["max_spend"], wire_strict=wf)
    _chk_int(core["max_actions"], 1, 1_000_000_000)
    _need(_chk_int(core["issued_at_s"]) < _chk_int(core["expires_at_s"], 1) and _chk_int(core["hop_depth"], 1, _MAX_HOPS) <= _chk_int(core["max_hops"], 1, _MAX_HOPS), "hop bounds")
    _need(_ct_eq(act["actor_did"], idid) and _ct_eq(act["actor_public_key_hex"], ipk), "act != issuer")
    ppk, psig = _proof_fields(hop["proof"], _DOM_HOP)
    _need(_ct_eq(ppk, ipk) and m1.verify_ed25519_jcs({"protocol_id": MULTIHOP_ATTENUATOR_PROTOCOL_ID, "core": core}, ipk, psig, domain=_DOM_HOP, redact_pii=r14, pii_salt=pii_salt) is True, "bad hop sig")
    return core, r14


def _chk_act_depth(act, depth):
    cur, seen, nb = act, set(), bool(0)
    for rem in range(depth, 0, -1):
        _need(type(cur) is dict and id(cur) not in seen and set(cur) == _ACT_KEYS and (cur["prior"] is None if rem == 1 else type(cur["prior"]) is dict), "bad act chain")
        seen.add(id(cur))
        _id_str(cur["actor_did"])
        _id_str(cur["human_principal_did"])
        _hex_fixed(cur["actor_public_key_hex"], 32, allow_bytes=nb)
        _hex_fixed(cur["parent_leaf_sha384"], 48, allow_bytes=nb)
        cur = cur["prior"]


def _chk_attenuation(pc, idid, ipk, mh, iat, eat, qsp, mact, scopes, tool, ares, tgt):
    _need(_ct_eq(idid, pc["subject_did"]) and _ct_eq(ipk, pc["subject_public_key_hex"]), "delegation link")
    _need(mh <= pc["max_hops"] and pc["issued_at_s"] <= iat and eat <= pc["expires_at_s"], "hops/expiry widened")
    _need(qsp <= _parse_q(pc["max_spend"], wire_strict=bool(1)) and mact <= pc["max_actions"], "budget widened")
    _need(all(_ct_in(s, pc["scopes"]) for s in scopes) and _ct_eq(tool, pc["mcp_tool_name"]), "scope/tool widened")
    _need(_pool_under(ares, pc["allowed_resources"]) and _uri_under(tgt, pc["target_resource"]), "resource widened")


def mint_attenuated_hop_delegation_token(
    *, token_id, issuer_did, issuer_seed32, subject_did, subject_public_key32, resource_card, target_resource,
    allowed_resources, mcp_tool_name, scopes, max_spend, max_actions, issued_at_s, expires_at_s, max_hops,
    root_passport=None, parent_token=None, pii_salt=None, redact_pii=False, root_pii_salt=None,
    card_pii_salt=None, now_s=None, revocations=(), voice_readback_transcript=None,
):
    _need((root_passport is None) ^ (parent_token is None), "root XOR parent")
    tid, idid, ipk = _id_str(token_id), _id_str(issuer_did), _pub_from_seed(issuer_seed32)
    sdid, spk, salt = _id_str(subject_did), _hex_fixed(subject_public_key32, 32), _chk_salt(redact_pii, pii_salt)
    _chk_salts(salt, root_pii_salt, card_pii_salt)
    iat, eat = _chk_int(issued_at_s), _chk_int(expires_at_s, 1)
    chk_s = iat if now_s is None else _chk_int(now_s)
    _need(iat <= chk_s < eat, "bad window")
    mh, mact, qsp = _chk_int(max_hops, 1, _MAX_HOPS), _chk_int(max_actions, 1, 1_000_000_000), _parse_q(max_spend)
    tgt, ares, tool, nscopes = _chk_uri(target_resource), _norm_strs(allowed_resources, fn=_chk_uri), _clean_str(mcp_tool_name, 256), _norm_strs(scopes)
    _need(_pool_under((tgt,), ares), "target outside allowed")
    cc, csha = _verify_card(resource_card, card_pii_salt, chk_s, None)
    _bind_card_hop(cc, sdid, spk, tgt, ares, tool, nscopes, iat, eat)

    if root_passport is not None:
        hdepth = 1
        _need(hdepth <= mh, "hop_depth > max_hops")
        meta = _verify_m2_hop0(root_passport, idid, ipk, nscopes, qsp, mact, iat, eat, chk_s, qsp, Fraction(0, 1), 0, revocations, voice_readback_transcript, root_pii_salt)
        hdid, l0 = meta["human_principal_did"], _l0_leaf(root_passport, root_pii_salt)
        psha, pact, pleaves = _leaf_sha(l0), None, [l0]
    else:
        _need(type(parent_token) is dict, "parent_token")
        pr14 = type(parent_token.get("core")) is dict and "rule14_hmac_sha384" in parent_token["core"]
        _need(redact_pii is pr14, "redaction parity")
        psalt = salt if pr14 else None
        pc, _ = _verify_hop_env(parent_token, psalt)
        pd = pc["hop_depth"]
        _chk_act_depth(pc["act"], pd)
        plh = _mk_leaf(_LH_TAG, pc, pr14, psalt)
        _, panc = _verify_merkle(parent_token["merkle"], pd + 1, plh, None, bool(1))
        hdepth = pd + 1
        _need(not _ct_eq(tid, pc["token_id"]) and hdepth <= mh, "dup token_id or max_hops")
        _chk_attenuation(pc, idid, ipk, mh, iat, eat, qsp, mact, nscopes, tool, ares, tgt)
        hdid, psha, pact, pleaves = pc["act"]["human_principal_did"], _leaf_sha(plh), copy.deepcopy(pc["act"]), [bytes.fromhex(h) for h in panc]

    sealed = _seal_r14({
        "token_id": tid, "issuer_did": idid, "issuer_public_key_hex": ipk, "subject_did": sdid, "subject_public_key_hex": spk,
        "resource_card_id": cc["card_id"], "resource_card_sha384": csha, "target_resource": tgt, "allowed_resources": ares,
        "mcp_tool_name": tool, "scopes": nscopes, "max_spend": m1.format_rational(qsp), "max_actions": mact,
        "issued_at_s": iat, "expires_at_s": eat, "hop_depth": hdepth, "max_hops": mh,
        "act": {"actor_did": idid, "actor_public_key_hex": ipk, "human_principal_did": hdid, "parent_leaf_sha384": psha, "prior": pact},
    }, redact_pii, salt)
    env = {"protocol_id": MULTIHOP_ATTENUATOR_PROTOCOL_ID, "core": sealed}
    proof = m1.sign_ed25519_jcs(env, issuer_seed32, domain=_DOM_HOP, redact_pii=redact_pii, pii_salt=salt)
    _need(_ct_eq(_proof_fields(proof, _DOM_HOP)[0], ipk), "hop signer")
    leaves = pleaves + [_mk_leaf(_LH_TAG, sealed, redact_pii, salt)]
    tree = m1.build_rfc6962_sha384_tree(leaves)
    tprfs = tree.get("proofs", tree.get("inclusion_proofs"))
    _need(type(tprfs) is list and len(tprfs) == len(leaves), "tree proofs")
    return {**env, "proof": proof, "merkle": {"merkle_root_sha384": _tree_root(tree), "ancestry_leaves_hex": [x.hex() for x in leaves], "inclusion_proofs": tprfs}}


def _norm_trusted(trusted, cards):
    if isinstance(trusted, Mapping):
        _need(1 <= len(trusted) <= _MAX_SEQ, "trusted size")
        return {_id_str(k): _hex_fixed(v, 32) for k, v in trusted.items()}
    _need(type(trusted) in (list, tuple) and 1 <= len(trusted) <= _MAX_SEQ, "trusted seq")
    out, pks = {}, [_hex_fixed(e, 32) for e in trusted if not (type(e) is tuple and len(e) == 2)]
    for aid, v in (e for e in trusted if type(e) is tuple and len(e) == 2):
        out[_id_str(aid)] = _hex_fixed(v, 32)
    for c in cards if pks else ():
        _need(type(c) is dict and type(c.get("core")) is dict, "bad card")
        caid, cpk = _id_str(c["core"].get("agent_id")), _hex_fixed(c["core"].get("agent_public_key_hex"), 32, allow_bytes=bool(0))
        _need(_ct_eq(out[caid], cpk) if caid in out else _ct_in(cpk, pks), "pin/trust")
        out[caid] = cpk
    return out


def verify_multihop_delegation_chain(
    *, root_passport, hop_tokens, resource_cards, expected_resource, expected_mcp_tool, requested_scope,
    proposed_spend=0, cumulative_spend=0, actions_used=0, now_s, presenter_public_key32, trusted_card_issuers,
    revocations=(), voice_readback_transcript=None, pii_salt=None, root_pii_salt=None, card_pii_salt=None,
):
    _need(type(hop_tokens) in (list, tuple) and type(resource_cards) in (list, tuple), "chains not seq")
    n = len(hop_tokens)
    _need(1 <= n <= _MAX_HOPS and len(resource_cards) == n, "chain len")
    cnow, eres, etool, rscope = _chk_int(now_s), _chk_uri(expected_resource), _clean_str(expected_mcp_tool, 256), _clean_str(requested_scope, 512)
    ppk, qprop, qcum, aused = _hex_fixed(presenter_public_key32, 32), _parse_q(proposed_spend), _parse_q(cumulative_spend), _chk_int(actions_used, 0, 1_000_000_000)
    _chk_salts(pii_salt, root_pii_salt, card_pii_salt)
    tmap = _norm_trusted(trusted_card_issuers, resource_cards)

    l0 = _l0_leaf(root_passport, root_pii_salt)
    l0_hex, l0_sha = l0.hex(), _leaf_sha(l0)
    tids, p_core, p_cc, p_r14, p_anc, p_sha, h_anchor, m_root = [], None, None, None, [l0_hex], l0_sha, "", ""

    for idx in range(n):
        hop, card = hop_tokens[idx], resource_cards[idx]
        cr14 = type(card) is dict and type(card.get("core")) is dict and "rule14_hmac_sha384" in card["core"]
        _need(cr14 is (card_pii_salt is not None), "card R14 parity")
        cc, csha = _verify_card(card, card_pii_salt if cr14 else None, cnow, tmap)

        hr14 = type(hop) is dict and type(hop.get("core")) is dict and "rule14_hmac_sha384" in hop["core"]
        _need(hr14 is (pii_salt is not None) and (p_r14 is None or hr14 is p_r14), "hop R14 parity")
        core, has_r14 = _verify_hop_env(hop, pii_salt if hr14 else None)

        _need(not _ct_in(core["token_id"], tids) and core["hop_depth"] == idx + 1 and n <= core["max_hops"], "replay/depth")
        tids.append(core["token_id"])
        _chk_act_depth(core["act"], idx + 1)
        _need(core["issued_at_s"] <= cnow < core["expires_at_s"] and _ct_eq(core["resource_card_id"], cc["card_id"]) and _ct_eq(core["resource_card_sha384"], csha), "window/card hash")
        _bind_card_hop(cc, core["subject_did"], core["subject_public_key_hex"], core["target_resource"], core["allowed_resources"], core["mcp_tool_name"], core["scopes"], core["issued_at_s"], core["expires_at_s"])

        qcur = _parse_q(core["max_spend"], wire_strict=bool(1))
        if idx == 0:
            meta = _verify_m2_hop0(root_passport, core["issuer_did"], core["issuer_public_key_hex"], core["scopes"], qcur, core["max_actions"], core["issued_at_s"], core["expires_at_s"], cnow, qprop, qcum, aused, revocations, voice_readback_transcript, root_pii_salt)
            h_anchor = meta["human_principal_did"]
            _need(core["act"]["prior"] is None and _ct_eq(core["act"]["human_principal_did"], h_anchor) and _ct_eq(core["act"]["parent_leaf_sha384"], l0_sha), "Hop-1 act")
        else:
            _chk_attenuation(p_core, core["issuer_did"], core["issuer_public_key_hex"], core["max_hops"], core["issued_at_s"], core["expires_at_s"], qcur, core["max_actions"], core["scopes"], core["mcp_tool_name"], core["allowed_resources"], core["target_resource"])
            _need(_uri_under(cc["resource"], p_cc["resource"]) and _ct_eq(core["act"]["human_principal_did"], h_anchor) and _ct_eq(core["act"]["parent_leaf_sha384"], p_sha) and _ct_eq(m1.canonicalize_jcs(core["act"]["prior"]), m1.canonicalize_jcs(p_core["act"])), "child card/act link")

        clh = _mk_leaf(_LH_TAG, core, has_r14, pii_salt if has_r14 else None)
        m_root, c_anc = _verify_merkle(hop["merkle"], idx + 2, clh, p_anc, idx == n - 1)
        _need(_ct_eq(c_anc[0], l0_hex), "L0 mismatch")
        p_core, p_cc, p_r14, p_anc, p_sha = core, cc, has_r14, c_anc, _leaf_sha(clh)

    qmax, qtot = _parse_q(p_core["max_spend"], wire_strict=bool(1)), qprop + qcum
    ok_flag = bool(
        _ct_eq(ppk, p_core["subject_public_key_hex"]) and _uri_under(eres, p_core["target_resource"])
        and _pool_under((eres,), p_core["allowed_resources"]) and _ct_eq(etool, p_core["mcp_tool_name"])
        and _ct_in(rscope, p_core["scopes"]) and qtot <= qmax and aused < p_core["max_actions"]
    )
    _need(ok_flag, "terminal check failed")
    return {
        "protocol_id": MULTIHOP_ATTENUATOR_PROTOCOL_ID, "valid": ok_flag, "hop_count": n,
        "merkle_root_sha384": m_root, "terminal_subject_did": p_core["subject_did"],
        "effective_resource": eres, "effective_mcp_tool": etool,
        "remaining_spend": m1.format_rational(qmax - qtot), "remaining_actions": p_core["max_actions"] - aused,
    }


def _expect_stop(fn):
    try:
        fn()
    except m1.CostZeroStopError:
        return bool(1)
    return bool(0)


def run_self_tests():
    """Execute 8/8 adversarial mutant kills and M1<->M2<->M3 cross-boundary checks."""
    h384 = lambda p, t, n: hashlib.sha384((p + t).encode()).digest()[:n]
    iss_s, hum_s, a_s, b_s, m_s, r_s = (h384("hdp:m3:seed:", k, 32) for k in ("iss", "hum", "a", "b", "mcp", "rogue"))
    a_pk, b_pk, m_pk, r_pk = (_pub_from_seed(x) for x in (a_s, b_s, m_s, r_s))
    r14_on, rail, book, t0 = len(a_pk) == 64, "https://api.travel.example/v1/rail", "book_accessible_rail", 1_700_000_000
    tr = "Authorize assistive travel assistant up to ten thirds EUR for three actions"
    vc_base = {
        "issuer_did": "did:web:accessibility.gov.example", "human_principal_did": "did:key:zHumanPrincipal001",
        "certified_assistive_agent_did": "did:web:agent-a.example", "issuer_seed32": iss_s, "human_seed32": hum_s,
        "agent_public_key32": a_pk, "voice_readback_transcript": tr, "eyes_free_accessibility_mode": "voice_only",
        "acknowledged_at_s": t0, "valid_from_s": t0, "valid_until_s": t0 + 3600,
    }
    root_vc = m2.issue_voice_accessible_delegation_passport(passport_id="urn:uuid:passport-m3-001", allowed_actions=["mcp:calendar:read", "mcp:travel:book"], max_spend="5", max_actions=4, **vc_base)
    cb = {"authorization_servers": ["https://auth.travel.example"], "mcp_tool_names": [book], "issued_at_s": t0, "expires_at_s": t0 + 3600}
    card_b = bind_oauth_protected_resource_card(card_id="card-b-01", agent_id="did:web:agent-b.example", agent_seed32=b_s, resource="https://api.travel.example/v1", scopes_supported=["mcp:calendar:read", "mcp:travel:book"], **cb)
    card_mcp = bind_oauth_protected_resource_card(card_id="card-mcp-02", agent_id="did:web:mcp-rail.example", agent_seed32=m_s, resource=rail, scopes_supported=["mcp:calendar:read", "mcp:travel:book"], **cb)
    hop1 = mint_attenuated_hop_delegation_token(
        token_id="hop-01", issuer_did="did:web:agent-a.example", issuer_seed32=a_s, subject_did="did:web:agent-b.example",
        subject_public_key32=b_pk, resource_card=card_b, target_resource=rail, allowed_resources=["https://api.travel.example/v1"],
        mcp_tool_name=book, scopes=["mcp:calendar:read", "mcp:travel:book"], max_spend="10/3", max_actions=3,
        issued_at_s=t0 + 100, expires_at_s=t0 + 2500, max_hops=3, root_passport=root_vc, now_s=t0 + 100, voice_readback_transcript=tr,
    )
    h2_kw = {
        "token_id": "hop-02", "issuer_did": "did:web:agent-b.example", "issuer_seed32": b_s,
        "subject_did": "did:web:mcp-rail.example", "subject_public_key32": m_pk, "resource_card": card_mcp,
        "target_resource": rail, "allowed_resources": [rail], "mcp_tool_name": book, "scopes": ["mcp:travel:book"],
        "max_spend": "5/2", "max_actions": 2, "issued_at_s": t0 + 120, "expires_at_s": t0 + 2000, "max_hops": 3, "parent_token": hop1, "now_s": t0 + 120,
    }
    hop2 = mint_attenuated_hop_delegation_token(**h2_kw)
    v_kw = {
        "root_passport": root_vc, "hop_tokens": [hop1, hop2], "resource_cards": [card_b, card_mcp],
        "expected_resource": rail, "expected_mcp_tool": book, "requested_scope": "mcp:travel:book", "now_s": t0 + 200,
        "presenter_public_key32": m_pk, "trusted_card_issuers": {"did:web:agent-b.example": b_pk, "did:web:mcp-rail.example": m_pk}, "voice_readback_transcript": tr,
    }
    rp = verify_multihop_delegation_chain(**v_kw, proposed_spend="3/2", cumulative_spend="1/2", actions_used=1)
    pos_ok = rp.get("valid") is True and rp.get("remaining_spend") == "1/2"

    s_root, s_hop, s_card = (h384("hdp:m3:salt:", k, 24) for k in ("root", "hop", "card"))
    root_r14 = m2.issue_voice_accessible_delegation_passport(passport_id="urn:uuid:passport-m3-r14", allowed_actions=["mcp:travel:book"], max_spend="3", max_actions=2, redact_pii=r14_on, pii_salt=s_root, **vc_base)
    card_r14 = bind_oauth_protected_resource_card(card_id="card-r14", agent_id="did:web:mcp-rail.example", agent_seed32=m_s, resource=rail, scopes_supported=["mcp:travel:book"], redact_pii=r14_on, pii_salt=s_card, **cb)
    hop_r14 = mint_attenuated_hop_delegation_token(
        token_id="hop-r14", issuer_did="did:web:agent-a.example", issuer_seed32=a_s, subject_did="did:web:mcp-rail.example",
        subject_public_key32=m_pk, resource_card=card_r14, target_resource=rail, allowed_resources=[rail],
        mcp_tool_name=book, scopes=["mcp:travel:book"], max_spend="2", max_actions=2, issued_at_s=t0 + 100, expires_at_s=t0 + 2000,
        max_hops=2, root_passport=root_r14, redact_pii=r14_on, pii_salt=s_hop, root_pii_salt=s_root, card_pii_salt=s_card, now_s=t0 + 100, voice_readback_transcript=tr,
    )
    r14_kw = {
        "root_passport": root_r14, "hop_tokens": [hop_r14], "resource_cards": [card_r14], "expected_resource": rail,
        "expected_mcp_tool": book, "requested_scope": "mcp:travel:book", "proposed_spend": "1", "now_s": t0 + 150,
        "presenter_public_key32": m_pk, "trusted_card_issuers": [m_pk], "voice_readback_transcript": tr,
        "pii_salt": s_hop, "root_pii_salt": s_root, "card_pii_salt": s_card,
    }
    r14_ok = verify_multihop_delegation_chain(**r14_kw).get("valid") is True

    hotel = "https://api.travel.example/v1/hotel"
    card_hotel = bind_oauth_protected_resource_card(card_id="card-hotel", agent_id="did:web:mcp-rail.example", agent_seed32=m_s, resource=hotel, scopes_supported=["mcp:travel:book"], **cb)
    rev_cert = m2.revoke_delegation_passport_instant(root_vc, human_seed32=hum_s, revoked_at_s=t0 + 150, voice_command_transcript="Emergency stop all travel delegations immediately")
    bad_m = copy.deepcopy(hop2)
    bad_m["merkle"]["ancestry_leaves_hex"][0] = _L0_TAG.hex() + "00"

    mutants = (
        ("M01_target_pivot", lambda: mint_attenuated_hop_delegation_token(**{**h2_kw, "token_id": "m01", "resource_card": card_hotel, "target_resource": hotel, "allowed_resources": [hotel]})),
        ("M02_budget_widen", lambda: mint_attenuated_hop_delegation_token(**{**h2_kw, "token_id": "m02", "max_spend": "4"})),
        ("M03_expiry_widen", lambda: mint_attenuated_hop_delegation_token(**{**h2_kw, "token_id": "m03", "expires_at_s": t0 + 2900})),
        ("M04_confused_deputy", lambda: verify_multihop_delegation_chain(**{**v_kw, "expected_resource": "https://api.travel.example/v1/other", "presenter_public_key32": r_pk})),
        ("M05_untrusted_card", lambda: verify_multihop_delegation_chain(**{**v_kw, "trusted_card_issuers": {"did:web:agent-b.example": b_pk, "did:web:mcp-rail.example": r_pk}})),
        ("M06_merkle_tamper", lambda: verify_multihop_delegation_chain(**{**v_kw, "hop_tokens": [hop1, bad_m]})),
        ("M07_voice_revocation", lambda: verify_multihop_delegation_chain(**{**v_kw, "revocations": [rev_cert]})),
        ("M08_salt_collision", lambda: verify_multihop_delegation_chain(**{**r14_kw, "pii_salt": s_root})),
    )
    mres = {name: _expect_stop(fn) for name, fn in mutants}
    mk = sum(mres.values())
    return {"protocol_id": MULTIHOP_ATTENUATOR_PROTOCOL_ID, "all_passed": bool(pos_ok and r14_ok and mk == 8), "mutants_killed": mk, "total_mutants": 8, "mutants": mres}
