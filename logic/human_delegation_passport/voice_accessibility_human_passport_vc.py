# SPDX-FileCopyrightText: 2026 David Porto Baraldés (Homo Universalis / Viveka)
# SPDX-License-Identifier: Apache-2.0
"""M2 (Cathedral 2) — W3C VC 2.0 & eIDAS 2.0 Voice-Readback Accessible Human-Principal Delegation Passport."""

from __future__ import annotations

import base64
from fractions import Fraction
import hashlib
import hmac
import re
from typing import Any, Final, Sequence
import unicodedata

import sys as _hu_sy; _hu_sy.path.append(__file__.rsplit("/", 1)[0] + "/../..")
from logic.human_delegation_passport import jcs_p256_merkle_delegation_kernel as m1

__all__ = [
    "VOICE_PASSPORT_PROTOCOL_ID",
    "issue_voice_accessible_delegation_passport",
    "verify_voice_accessible_delegation_passport",
    "revoke_delegation_passport_instant",
    "run_self_tests",
]

VOICE_PASSPORT_PROTOCOL_ID: Final[str] = "HDP-VOICE-VC2-EIDAS2-v1"

_VC2_CONTEXT = ["https://www.w3.org/ns/credentials/v2"]
_VC2_TYPES = ["VerifiableCredential", "HumanDelegationPassport", "VoiceAccessibleDelegationPassport"]
_MODES = frozenset({"voice_only", "low_glare_projector"})

_DOM_PROBE = "HDP-KEYPROBE-v1"
_DOM_ACK = "HDP-VC2-ACK-v1"
_DOM_ISS = "HDP-VC2-ISS-v1"
_DOM_KILL = "HDP-VC2-KILL-v1"
_DOM_TX = b"HDP-VOICE-TX-v1:"
_DOM_KILL_TX = b"HDP-VOICE-KILL-TX-v1:"
_DOM_ACT = b"HDP-ACT-v1:"

_MAX_EPOCH_S = 253_402_300_799
_MAX_ACTIONS = 512
_MAX_REVOCATIONS = 256
_MAX_Q_BITS = 256

_TOP_KEYS = frozenset("@context type id issuer validFrom validUntil credentialSubject hdp_delegation core_bind_sha384 proofs".split())
_SUBJ_KEYS = frozenset("id humanPrincipalDid certifiedAssistiveAgentDid powerOfRepresentation".split())
_POR_KEYS = frozenset("protocolId eyesFreeAccessibilityMode botGateBypassProhibited humanSpoofingProhibited maxSpend maxActions actionsMerkleRoot".split())
_HDP_KEYS = frozenset(
    "protocol_id passport_id issuer_did human_principal_did certified_assistive_agent_did "
    "issuer_key_sha384 human_key_sha384 agent_key_sha384 eyes_free_accessibility_mode "
    "voice_readback_transcript_sha384 acknowledged_at_s valid_from_s valid_until_s "
    "max_spend max_actions allowed_actions actions_merkle_root action_proofs "
    "bot_gate_bypass_prohibited human_spoofing_prohibited pii_redacted".split()
)
_PROOF_PAIR_KEYS = frozenset({"human_ack_proof", "issuer_vc_proof"})
_SIG_KEYS = frozenset({"domain", "public_key", "signature"})
_REV_KEYS = frozenset(
    "protocol_id passport_id passport_digest_sha384 core_bind_sha384 human_principal_did "
    "human_key_sha384 revoked_at_s reason_code voice_command_transcript_sha384 "
    "penalty kill_switch pii_redacted proof".split()
)

_HEX64_RE = re.compile(r"\A[0-9a-f]{64}\Z", re.ASCII)
_HEX96_RE = re.compile(r"\A[0-9a-f]{96}\Z", re.ASCII)
_HEX128_RE = re.compile(r"\A[0-9a-f]{128}\Z", re.ASCII)
_B64URL_RE = re.compile(r"\A[A-Za-z0-9_-]+={0,2}\Z", re.ASCII)
_B64STD_RE = re.compile(r"\A[A-Za-z0-9+/]+={0,2}\Z", re.ASCII)
_DID_RE = re.compile(r"\Adid:[a-z0-9]+:[A-Za-z0-9._:%-]{1,128}\Z", re.ASCII)
_REDACTED_DID_RE = re.compile(r"\Adid:redacted:[0-9a-f]{32}\Z", re.ASCII)
_ID_RE = re.compile(r"\A[A-Za-z0-9._:/-]{4,128}\Z", re.ASCII)
_Q_RE = re.compile(r"\A-?(?:0|[1-9][0-9]*)(?:\.[0-9]+|/[1-9][0-9]*)?\Z", re.ASCII)
_SECRET_RE = re.compile(
    r"(?i:\bsk_(?:live|test)_[0-9a-zA-Z]{6,}|\bbearer\s+[A-Za-z0-9._~+/-]{12,})"
    r"|\bgh[pousr]_[0-9a-zA-Z]{8,}|\bAKIA[0-9A-Z]{12,}"
    r"|\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b|\b[0-9]{3}-[0-9]{2}-[0-9]{4}\b"
)
_BYPASS_PHRASES = (
    "bypass captcha",
    "solve captcha",
    "bypass bot",
    "evade bot",
    "spoof human",
    "impersonate human",
    "pretend to be human",
    "turnstile bypass",
    "recaptcha bypass",
    "hcaptcha bypass",
)
_CONF_TBL = str.maketrans(
    "\u0430\u0410\u0435\u0415\u043e\u041e\u0440\u0420\u0441\u0421\u0443\u0423\u0445\u0425"
    "\u0456\u0406\u0455\u0405\u04bb\u04ba\u03b1\u0391\u03bf\u039f\u03c1\u03a1\u03b5\u0395\u03ba\u039a\u0131",
    "aaeeooppccyyxxiisshhaaooppeekki",
)
_B64_TBL = str.maketrans("-_", "+/")
_STEP_KEYS = frozenset({"side", "hash"})


class _ListSub(list):  # type: ignore[type-arg]
    pass


class _FracSub(Fraction):
    pass


def _stop(code: str) -> m1.CostZeroStopError:
    return m1.CostZeroStopError(code)


def _ct_eq(a: str | bytes, b: str | bytes) -> bool:
    if type(a) is not type(b):
        return False
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8")) if isinstance(a, str) else hmac.compare_digest(a, b)  # type: ignore[arg-type,union-attr]


def _req_int(v: Any, lo: int, hi: int, code: str) -> int:
    if type(v) is not int or not (lo <= v <= hi):
        raise _stop(code)
    return v


def _req_hex96(v: Any, code: str) -> str:
    if type(v) is not str or not _HEX96_RE.fullmatch(v) or _ct_eq(v, "0" * 96):
        raise _stop(code)
    return v


def _unix_to_iso(ts: int) -> str:
    _req_int(ts, 0, _MAX_EPOCH_S, "ERR_EPOCH_RANGE")
    days, rem = divmod(ts, 86400)
    hh, rem2 = divmod(rem, 3600)
    mm, ss = divmod(rem2, 60)
    z = days + 719468
    era = z // 146097
    doe = z - era * 146097
    yoe = (doe - doe // 1460 + doe // 36524 - doe // 146096) // 365
    y = yoe + era * 400
    doy = doe - (365 * yoe + yoe // 4 - yoe // 100)
    mp = (5 * doy + 2) // 153
    d = doy - (153 * mp + 2) // 5 + 1
    m = mp + 3 if mp < 10 else mp - 9
    if m <= 2:
        y += 1
    return f"{y:04d}-{m:02d}-{d:02d}T{hh:02d}:{mm:02d}:{ss:02d}Z"


def _confusable_skeleton(s: str) -> str:
    return "".join(c for c in unicodedata.normalize("NFKD", s) if unicodedata.category(c) != "Mn").lower().translate(_CONF_TBL)


def _reject_raw_did(skel: str, code: str) -> None:
    idx = 0
    while (pos := skel.find("did:", idx)) >= 0:
        if not skel.startswith("did:redacted:", pos) or not _REDACTED_DID_RE.fullmatch(skel[pos : pos + 45]):
            raise _stop(code)
        idx = pos + 45


def _scan_text(
    s: Any,
    *,
    min_len: int = 1,
    max_len: int = 4096,
    allow_ws: bool = True,
    block_raw_did: bool = False,
    code: str = "ERR_UNSAFE_TEXT",
) -> str:
    if type(s) is not str or not (min_len <= len(s) <= max_len):
        raise _stop(code)
    for ch in s:
        cp = ord(ch)
        if (
            0xD800 <= cp <= 0xDFFF
            or (cp < 0x20 and not (allow_ws and ch in ("\n", "\t")))
            or 0x7F <= cp <= 0x9F
            or 0x202A <= cp <= 0x202E
            or 0x2066 <= cp <= 0x2069
            or 0x2800 <= cp <= 0x28FF
            or 0xE0000 <= cp <= 0xE007F
            or unicodedata.category(ch) in ("Cf", "Cs", "Co")
        ):
            raise _stop(code)
    skel = _confusable_skeleton(s)
    compact = re.sub(r"[^a-z0-9]+", " ", skel).strip()
    if any(p in compact for p in _BYPASS_PHRASES):
        raise _stop("ERR_POLICY_BYPASS_PROHIBITED")
    if _SECRET_RE.search(s) or _SECRET_RE.search(skel):
        raise _stop("ERR_PII_OR_SECRET_LEAK")
    if block_raw_did:
        _reject_raw_did(skel, "ERR_RAW_DID_UNDER_REDACTION")
    return s


def _scan_action_label(s: Any, *, block_raw_did: bool) -> str:
    return _scan_text(s, min_len=1, max_len=128, allow_ws=False, block_raw_did=block_raw_did, code="ERR_ACTION_LABEL")


def _validate_stored_did(did: Any, *, pii_redacted: bool, code: str) -> str:
    _scan_text(did, min_len=8, max_len=160, code=code)
    if pii_redacted:
        if not _REDACTED_DID_RE.fullmatch(did) or _ct_eq(did[-32:], "0" * 32):
            raise _stop("ERR_REDACTED_DID_FORMAT")
    elif not _DID_RE.fullmatch(did) or did.lower().startswith("did:redacted:"):
        raise _stop(code)
    return did


def _validate_salt(redact_pii: Any, pii_salt: Any) -> bytes | None:
    if type(redact_pii) is not bool:
        raise _stop("ERR_REDACT_FLAG_TYPE")
    if redact_pii:
        if type(pii_salt) is not bytes or not (16 <= len(pii_salt) <= 128) or len(set(pii_salt)) < 2:
            raise _stop("ERR_PII_SALT_INVALID")
        return pii_salt
    if pii_salt is not None:
        raise _stop("ERR_PII_SALT_PARITY")
    return None


def _mask_did(did: str, salt: bytes) -> str:
    tag = hmac.new(salt, b"HDP-RULE14-DID-v1:" + did.encode("utf-8"), hashlib.sha384).hexdigest()[:32]
    if _ct_eq(tag, "0" * 32):
        raise _stop("ERR_ZERO_MASK")
    return f"did:redacted:{tag}"


def _parse_q(v: Any, *, pos: bool, code: str = "ERR_RATIONAL") -> Fraction:
    if type(v) not in (int, Fraction, str):
        raise _stop(code)
    neg_str = False
    if type(v) is str:
        if not (1 <= len(v) <= 128) or not _Q_RE.fullmatch(v):
            raise _stop(code)
        neg_str = v.startswith("-")
    try:
        raw_q = m1.parse_exact_rational(v)
    except Exception as exc:
        raise _stop(code) from exc
    if type(raw_q) is not Fraction or type(raw_q.numerator) is not int or type(raw_q.denominator) is not int:
        raise _stop(code)
    q = Fraction(raw_q.numerator, raw_q.denominator)
    if (neg_str and q == 0) or abs(q.numerator).bit_length() > _MAX_Q_BITS or q.denominator.bit_length() > _MAX_Q_BITS:
        raise _stop("ERR_RATIONAL_BOUND")
    if q <= 0 if pos else q < 0:
        raise _stop("ERR_RATIONAL_SIGN")
    return q


def _decode_fixed_bytes(val: Any, n: int, code: str) -> bytes:
    if type(val) is bytes:
        raw = val
    elif type(val) is str and (1 <= len(val) <= 2 * n + 4):
        hex_re = _HEX64_RE if n == 32 else (_HEX96_RE if n == 48 else (_HEX128_RE if n == 64 else None))
        if hex_re is not None and hex_re.fullmatch(val):
            raw = bytes.fromhex(val)
        elif (len(val) == 2 * n and all(c in "0123456789abcdefABCDEF" for c in val)) or len(val) % 4 == 1:
            raise _stop(code)
        else:
            is_url = "-" in val or "_" in val
            if not (_B64URL_RE if is_url else _B64STD_RE).fullmatch(val):
                raise _stop(code)
            padded = val + ("=" * ((4 - len(val) % 4) % 4))
            try:
                raw = base64.b64decode((padded.translate(_B64_TBL) if is_url else padded).encode("ascii"), validate=True)
            except Exception as exc:
                raise _stop(code) from exc
    else:
        raise _stop(code)
    if len(raw) != n or _ct_eq(raw, b"\x00" * n):
        raise _stop(code)
    return raw


def _try_digest48_hex(val: Any) -> str | None:
    try:
        return _decode_fixed_bytes(val, 48, "ERR_DIGEST48").hex()
    except m1.CostZeroStopError:
        return None


def _key_sha384(pk32: bytes) -> str:
    return _req_hex96(hashlib.sha384(pk32).hexdigest(), "ERR_ZERO_DIGEST")


def _derive_pub32(seed: Any, code: str) -> tuple[bytes, bytes]:
    seed32 = _decode_fixed_bytes(seed, 32, code)
    try:
        probe = m1.sign_ed25519_jcs({"_probe": 0}, seed32, domain=_DOM_PROBE)
    except Exception as exc:
        raise _stop(code) from exc
    if type(probe) is not dict:
        raise _stop(code)
    pk32 = _decode_fixed_bytes(probe.get("public_key"), 32, code)
    _decode_fixed_bytes(probe.get("signature"), 64, code)
    return seed32, pk32


def _sign_detached(payload: dict[str, Any], seed32: bytes, expected_pk32: bytes, domain: str) -> dict[str, str]:
    try:
        res = m1.sign_ed25519_jcs(payload, seed32, domain=domain)
    except Exception as exc:
        raise _stop("ERR_SIGN_FAIL") from exc
    if type(res) is not dict:
        raise _stop("ERR_SIGN_SHAPE")
    pk32 = _decode_fixed_bytes(res.get("public_key"), 32, "ERR_SIGN_PK")
    sig64 = _decode_fixed_bytes(res.get("signature"), 64, "ERR_SIGN_SIG")
    if not _ct_eq(pk32, expected_pk32):
        raise _stop("ERR_SIGN_PK_MISMATCH")
    try:
        ok = m1.verify_ed25519_jcs(payload, pk32, sig64, domain=domain)
    except Exception as exc:
        raise _stop("ERR_SELF_VERIFY") from exc
    if ok is not True:
        raise _stop("ERR_SELF_VERIFY")
    return {"domain": domain, "public_key": pk32.hex(), "signature": sig64.hex()}


def _verify_detached(proof: Any, payload: dict[str, Any], expected_domain: str, expected_key_sha384: str) -> bool:
    if type(proof) is not dict or frozenset(proof.keys()) != _SIG_KEYS:
        raise _stop("ERR_PROOF_SCHEMA")
    dom, pk_hex, sig_hex = proof["domain"], proof["public_key"], proof["signature"]
    if type(dom) is not str or not _ct_eq(dom, expected_domain):
        raise _stop("ERR_PROOF_DOMAIN")
    if type(pk_hex) is not str or not _HEX64_RE.fullmatch(pk_hex) or type(sig_hex) is not str or not _HEX128_RE.fullmatch(sig_hex):
        raise _stop("ERR_PROOF_HEX")
    pk32 = _decode_fixed_bytes(pk_hex, 32, "ERR_PROOF_PK")
    sig64 = _decode_fixed_bytes(sig_hex, 64, "ERR_PROOF_SIG")
    if not _ct_eq(_key_sha384(pk32), expected_key_sha384):
        raise _stop("ERR_PROOF_KEY_BINDING")
    try:
        ok = m1.verify_ed25519_jcs(payload, pk32, sig64, domain=expected_domain)
    except Exception as exc:
        raise _stop("ERR_SIG_INVALID") from exc
    if ok is not True:
        raise _stop("ERR_SIG_INVALID")
    return ok


def _tx_digest(transcript: Any, prefix: bytes, *, block_raw_did: bool, code: str) -> str:
    txt = _scan_text(transcript, min_len=8, max_len=4096, block_raw_did=block_raw_did, code=code)
    norm = unicodedata.normalize("NFC", txt).strip()
    if len(norm) < 8:
        raise _stop(code)
    return _req_hex96(hashlib.sha384(prefix + norm.encode("utf-8")).hexdigest(), code)


def _jcs_sha384(obj: Any) -> str:
    try:
        canon = m1.canonicalize_jcs(obj)
    except Exception as exc:
        raise _stop("ERR_JCS_CANON") from exc
    if type(canon) is not bytes or len(canon) == 0:
        raise _stop("ERR_JCS_CANON")
    return _req_hex96(hashlib.sha384(canon).hexdigest(), "ERR_ZERO_DIGEST")


def _assert_pairwise_distinct_dids(dids: tuple[str, str, str]) -> bool:
    skels = tuple(_confusable_skeleton(d) for d in dids)
    for i, j in ((0, 1), (0, 2), (1, 2)):
        if _ct_eq(dids[i], dids[j]) or _ct_eq(skels[i], skels[j]):
            raise _stop("ERR_DID_COLLAPSE")
    return not _ct_eq(skels[1], skels[2])


def _assert_pairwise_distinct_keys(keys: tuple[str, str, str]) -> bool:
    for i, j in ((0, 1), (0, 2), (1, 2)):
        if _ct_eq(keys[i], keys[j]):
            raise _stop("ERR_KEY_COLLAPSE")
    return not _ct_eq(keys[1], keys[2])


def _req_dict(obj: Any, keys: frozenset[str], code: str) -> dict[str, Any]:
    if type(obj) is not dict or frozenset(obj.keys()) != keys:
        raise _stop(code)
    return obj


def _validate_merkle_step(step: Any) -> None:
    _req_dict(step, _STEP_KEYS, "ERR_MERKLE_STEP_SCHEMA")
    if step["side"] not in ("L", "R"):
        raise _stop("ERR_MERKLE_STEP_SIDE")
    _req_hex96(step["hash"], "ERR_MERKLE_STEP_HASH")


def _parse_merkle_tree(tree: Any, expected_count: int) -> tuple[str, list[list[dict[str, str]]]]:
    if type(tree) is not dict or tree.get("leaf_count", expected_count) != expected_count:
        raise _stop("ERR_MERKLE_SHAPE")
    root_hex = _req_hex96(tree.get("root"), "ERR_MERKLE_ROOT")
    pv = tree.get("proofs")
    if not isinstance(pv, (list, tuple)) or len(pv) != expected_count:
        raise _stop("ERR_MERKLE_SHAPE")
    out_proofs: list[list[dict[str, str]]] = []
    for prf in pv:
        if not isinstance(prf, (list, tuple)):
            raise _stop("ERR_MERKLE_PROOF_TYPE")
        clean_prf: list[dict[str, str]] = []
        for st in prf:
            _validate_merkle_step(st)
            clean_prf.append({"side": st["side"], "hash": st["hash"]})
        out_proofs.append(clean_prf)
    return root_hex, out_proofs


def _validate_vc_structure(passport: Any, pii_salt: Any) -> tuple[dict[str, Any], Fraction]:
    _req_dict(passport, _TOP_KEYS, "ERR_VC_TOP_SCHEMA")
    ctx, vct = passport["@context"], passport["type"]
    if (
        type(ctx) is not list or ctx != _VC2_CONTEXT or not all(type(x) is str for x in ctx)
        or type(vct) is not list or vct != _VC2_TYPES or not all(type(x) is str for x in vct)
    ):
        raise _stop("ERR_VC_CONTEXT_OR_TYPE")

    hdp = _req_dict(passport["hdp_delegation"], _HDP_KEYS, "ERR_HDP_SCHEMA")
    subj = _req_dict(passport["credentialSubject"], _SUBJ_KEYS, "ERR_SUBJ_SCHEMA")
    por = _req_dict(subj["powerOfRepresentation"], _POR_KEYS, "ERR_POR_SCHEMA")
    proofs = _req_dict(passport["proofs"], _PROOF_PAIR_KEYS, "ERR_PROOFS_SCHEMA")

    pii_red = hdp["pii_redacted"]
    if type(pii_red) is not bool:
        raise _stop("ERR_PII_FLAG")
    if pii_salt is not None:
        if not pii_red:
            raise _stop("ERR_PII_SALT_PARITY")
        _validate_salt(pii_red, pii_salt)

    if type(hdp["protocol_id"]) is not str or not _ct_eq(hdp["protocol_id"], VOICE_PASSPORT_PROTOCOL_ID):
        raise _stop("ERR_PROTOCOL_ID")
    pid = _scan_text(passport["id"], min_len=4, max_len=128, allow_ws=False, block_raw_did=pii_red, code="ERR_PID")
    if not _ID_RE.fullmatch(pid) or type(hdp["passport_id"]) is not str or not _ct_eq(pid, hdp["passport_id"]):
        raise _stop("ERR_PASSPORT_ID_MISMATCH")

    iss_did = _validate_stored_did(hdp["issuer_did"], pii_redacted=pii_red, code="ERR_ISSUER_DID")
    hum_did = _validate_stored_did(hdp["human_principal_did"], pii_redacted=pii_red, code="ERR_HUMAN_DID")
    agt_did = _validate_stored_did(hdp["certified_assistive_agent_did"], pii_redacted=pii_red, code="ERR_AGENT_DID")
    _assert_pairwise_distinct_dids((iss_did, hum_did, agt_did))

    for val, exp in (
        (passport["issuer"], iss_did),
        (subj["id"], agt_did),
        (subj["humanPrincipalDid"], hum_did),
        (subj["certifiedAssistiveAgentDid"], agt_did),
    ):
        if type(val) is not str or not _ct_eq(val, exp):
            raise _stop("ERR_DID_SYNC")

    iss_kh = _req_hex96(hdp["issuer_key_sha384"], "ERR_ISS_KEY_HASH")
    hum_kh = _req_hex96(hdp["human_key_sha384"], "ERR_HUM_KEY_HASH")
    agt_kh = _req_hex96(hdp["agent_key_sha384"], "ERR_AGT_KEY_HASH")
    _assert_pairwise_distinct_keys((iss_kh, hum_kh, agt_kh))

    mode = hdp["eyes_free_accessibility_mode"]
    if type(mode) is not str or mode not in _MODES:
        raise _stop("ERR_ACCESSIBILITY_MODE")
    _req_hex96(hdp["voice_readback_transcript_sha384"], "ERR_TX_HASH")

    if hdp["bot_gate_bypass_prohibited"] is not True or hdp["human_spoofing_prohibited"] is not True:
        raise _stop("ERR_POLICY_FLAGS")

    ack_s = _req_int(hdp["acknowledged_at_s"], 0, _MAX_EPOCH_S, "ERR_ACK_TIME")
    vf_s = _req_int(hdp["valid_from_s"], 0, _MAX_EPOCH_S, "ERR_VF_TIME")
    vu_s = _req_int(hdp["valid_until_s"], 0, _MAX_EPOCH_S, "ERR_VU_TIME")
    if vf_s < ack_s or vu_s <= vf_s:
        raise _stop("ERR_TTL_ORDER")
    if (
        type(passport["validFrom"]) is not str or not _ct_eq(passport["validFrom"], _unix_to_iso(vf_s))
        or type(passport["validUntil"]) is not str or not _ct_eq(passport["validUntil"], _unix_to_iso(vu_s))
    ):
        raise _stop("ERR_VALID_ISO")

    if type(hdp["max_spend"]) is not str:
        raise _stop("ERR_MAX_SPEND_TYPE")
    max_q = _parse_q(hdp["max_spend"], pos=True, code="ERR_MAX_SPEND")
    canon_max_q = m1.format_rational(max_q)
    if not _ct_eq(hdp["max_spend"], canon_max_q):
        raise _stop("ERR_MAX_SPEND_UNREDUCED")
    max_act = _req_int(hdp["max_actions"], 1, 1_000_000_000, "ERR_MAX_ACTIONS")

    actions, action_proofs = hdp["allowed_actions"], hdp["action_proofs"]
    root = _req_hex96(hdp["actions_merkle_root"], "ERR_MERKLE_ROOT")
    if (
        type(actions) is not list or not (1 <= len(actions) <= _MAX_ACTIONS)
        or type(action_proofs) is not list or len(action_proofs) != len(actions)
    ):
        raise _stop("ERR_ACTIONS_LIST")

    n = len(actions)
    max_depth = (n - 1).bit_length()
    prev_u16: bytes | None = None
    for idx, (raw_act, prf) in enumerate(zip(actions, action_proofs)):
        act = _scan_action_label(raw_act, block_raw_did=pii_red)
        cur_u16 = act.encode("utf-16-be")
        if prev_u16 is not None and not (prev_u16 < cur_u16):
            raise _stop("ERR_ACTIONS_UTF16BE_ORDER")
        prev_u16 = cur_u16

        if type(prf) is not list or len(prf) > max_depth:
            raise _stop("ERR_MERKLE_PROOF_LEN")
        for step in prf:
            _validate_merkle_step(step)

        if m1.verify_rfc6962_sha384_inclusion(_DOM_ACT + act.encode("utf-8"), idx, n, prf, root) is not True:
            raise _stop("ERR_MERKLE_INCLUSION_FAIL")

    if (
        type(por["protocolId"]) is not str or not _ct_eq(por["protocolId"], VOICE_PASSPORT_PROTOCOL_ID)
        or type(por["eyesFreeAccessibilityMode"]) is not str or not _ct_eq(por["eyesFreeAccessibilityMode"], mode)
        or por["botGateBypassProhibited"] is not True or por["humanSpoofingProhibited"] is not True
        or type(por["maxSpend"]) is not str or not _ct_eq(por["maxSpend"], canon_max_q)
        or type(por["maxActions"]) is not int or por["maxActions"] != max_act
        or type(por["actionsMerkleRoot"]) is not str or not _ct_eq(por["actionsMerkleRoot"], root)
    ):
        raise _stop("ERR_POR_DESYNC")

    core_bind = _req_hex96(passport["core_bind_sha384"], "ERR_CORE_BIND_FORMAT")
    core_obj = {k: v for k, v in passport.items() if k not in ("core_bind_sha384", "proofs")}
    if not _ct_eq(core_bind, _jcs_sha384(core_obj)):
        raise _stop("ERR_CORE_BIND_MISMATCH")

    sign_payload = {"core_bind_sha384": core_bind, "passport_id": pid, "protocol_id": VOICE_PASSPORT_PROTOCOL_ID}
    _verify_detached(proofs["human_ack_proof"], sign_payload, _DOM_ACK, hum_kh)
    _verify_detached(proofs["issuer_vc_proof"], sign_payload, _DOM_ISS, iss_kh)
    return hdp, max_q


def issue_voice_accessible_delegation_passport(
    *,
    passport_id: str,
    issuer_did: str,
    human_principal_did: str,
    certified_assistive_agent_did: str,
    issuer_seed32: bytes | str,
    human_seed32: bytes | str,
    agent_public_key32: bytes | str,
    voice_readback_transcript: str,
    eyes_free_accessibility_mode: str,
    allowed_actions: Sequence[str],
    max_spend: int | Fraction | str,
    max_actions: int,
    acknowledged_at_s: int,
    valid_from_s: int,
    valid_until_s: int,
    redact_pii: bool = False,
    pii_salt: bytes | None = None,
) -> dict[str, Any]:
    """Issue a signed Dual-Identity W3C VC 2.0 Voice-Readback Accessible Delegation Passport."""
    salt = _validate_salt(redact_pii, pii_salt)
    pid = _scan_text(passport_id, min_len=4, max_len=128, allow_ws=False, block_raw_did=redact_pii, code="ERR_PID")
    if not _ID_RE.fullmatch(pid):
        raise _stop("ERR_PASSPORT_ID")

    raw_iss = _validate_stored_did(issuer_did, pii_redacted=False, code="ERR_ISSUER_DID")
    raw_hum = _validate_stored_did(human_principal_did, pii_redacted=False, code="ERR_HUMAN_DID")
    raw_agt = _validate_stored_did(certified_assistive_agent_did, pii_redacted=False, code="ERR_AGENT_DID")
    raw_distinct = _assert_pairwise_distinct_dids((raw_iss, raw_hum, raw_agt))

    if redact_pii and salt is not None:
        out_iss, out_hum, out_agt = _mask_did(raw_iss, salt), _mask_did(raw_hum, salt), _mask_did(raw_agt, salt)
        stored_distinct = _assert_pairwise_distinct_dids((out_iss, out_hum, out_agt))
    else:
        out_iss, out_hum, out_agt = raw_iss, raw_hum, raw_agt
        stored_distinct = raw_distinct

    iss_s32, iss_pk32 = _derive_pub32(issuer_seed32, "ERR_ISSUER_SEED")
    hum_s32, hum_pk32 = _derive_pub32(human_seed32, "ERR_HUMAN_SEED")
    agt_pk32 = _decode_fixed_bytes(agent_public_key32, 32, "ERR_AGENT_PUBKEY")

    iss_kh, hum_kh, agt_kh = _key_sha384(iss_pk32), _key_sha384(hum_pk32), _key_sha384(agt_pk32)
    keys_distinct = _assert_pairwise_distinct_keys((iss_kh, hum_kh, agt_kh))

    if type(eyes_free_accessibility_mode) is not str or eyes_free_accessibility_mode not in _MODES:
        raise _stop("ERR_ACCESSIBILITY_MODE")

    tx_hash = _tx_digest(voice_readback_transcript, _DOM_TX, block_raw_did=redact_pii, code="ERR_VOICE_TRANSCRIPT")
    ack_s = _req_int(acknowledged_at_s, 0, _MAX_EPOCH_S, "ERR_ACK_TIME")
    vf_s = _req_int(valid_from_s, 0, _MAX_EPOCH_S, "ERR_VF_TIME")
    vu_s = _req_int(valid_until_s, 0, _MAX_EPOCH_S, "ERR_VU_TIME")
    if vf_s < ack_s or vu_s <= vf_s:
        raise _stop("ERR_TTL_ORDER")

    max_spend_str = m1.format_rational(_parse_q(max_spend, pos=True, code="ERR_MAX_SPEND"))
    max_act = _req_int(max_actions, 1, 1_000_000_000, "ERR_MAX_ACTIONS")

    if isinstance(allowed_actions, (str, bytes)) or not isinstance(allowed_actions, Sequence) or not (1 <= len(allowed_actions) <= _MAX_ACTIONS):
        raise _stop("ERR_ACTIONS_INPUT")

    sorted_actions = sorted(
        (_scan_action_label(a, block_raw_did=redact_pii) for a in allowed_actions),
        key=lambda x: x.encode("utf-16-be"),
    )
    for idx in range(1, len(sorted_actions)):
        if not (sorted_actions[idx - 1].encode("utf-16-be") < sorted_actions[idx].encode("utf-16-be")):
            raise _stop("ERR_DUPLICATE_ACTION")

    try:
        tree = m1.build_rfc6962_sha384_tree([_DOM_ACT + a.encode("utf-8") for a in sorted_actions])
    except Exception as exc:
        raise _stop("ERR_MERKLE_BUILD") from exc
    merkle_root, action_proofs = _parse_merkle_tree(tree, len(sorted_actions))

    policy_enforced = raw_distinct and stored_distinct and keys_distinct and (eyes_free_accessibility_mode in _MODES)
    partial_vc: dict[str, Any] = {
        "@context": list(_VC2_CONTEXT),
        "type": list(_VC2_TYPES),
        "id": pid,
        "issuer": out_iss,
        "validFrom": _unix_to_iso(vf_s),
        "validUntil": _unix_to_iso(vu_s),
        "credentialSubject": {
            "id": out_agt,
            "humanPrincipalDid": out_hum,
            "certifiedAssistiveAgentDid": out_agt,
            "powerOfRepresentation": {
                "protocolId": VOICE_PASSPORT_PROTOCOL_ID,
                "eyesFreeAccessibilityMode": eyes_free_accessibility_mode,
                "botGateBypassProhibited": policy_enforced,
                "humanSpoofingProhibited": policy_enforced,
                "maxSpend": max_spend_str,
                "maxActions": max_act,
                "actionsMerkleRoot": merkle_root,
            },
        },
        "hdp_delegation": {
            "protocol_id": VOICE_PASSPORT_PROTOCOL_ID,
            "passport_id": pid,
            "issuer_did": out_iss,
            "human_principal_did": out_hum,
            "certified_assistive_agent_did": out_agt,
            "issuer_key_sha384": iss_kh,
            "human_key_sha384": hum_kh,
            "agent_key_sha384": agt_kh,
            "eyes_free_accessibility_mode": eyes_free_accessibility_mode,
            "voice_readback_transcript_sha384": tx_hash,
            "acknowledged_at_s": ack_s,
            "valid_from_s": vf_s,
            "valid_until_s": vu_s,
            "max_spend": max_spend_str,
            "max_actions": max_act,
            "allowed_actions": sorted_actions,
            "actions_merkle_root": merkle_root,
            "action_proofs": action_proofs,
            "bot_gate_bypass_prohibited": policy_enforced,
            "human_spoofing_prohibited": policy_enforced,
            "pii_redacted": redact_pii,
        },
    }
    core_bind = _jcs_sha384(partial_vc)
    sign_payload = {"core_bind_sha384": core_bind, "passport_id": pid, "protocol_id": VOICE_PASSPORT_PROTOCOL_ID}
    vc: dict[str, Any] = {
        **partial_vc,
        "core_bind_sha384": core_bind,
        "proofs": {
            "human_ack_proof": _sign_detached(sign_payload, hum_s32, hum_pk32, _DOM_ACK),
            "issuer_vc_proof": _sign_detached(sign_payload, iss_s32, iss_pk32, _DOM_ISS),
        },
    }
    _validate_vc_structure(vc, salt)
    return vc


def revoke_delegation_passport_instant(
    passport: dict[str, Any],
    *,
    human_seed32: bytes | str,
    revoked_at_s: int,
    voice_command_transcript: str,
    reason_code: str = "human_voice_kill_switch",
    pii_salt: bytes | None = None,
) -> dict[str, Any]:
    """Issue an instant zero-penalty human voice revocation (`kill_switch`) certificate."""
    hdp, _ = _validate_vc_structure(passport, pii_salt)
    pii_red: bool = hdp["pii_redacted"]

    hum_s32, hum_pk32 = _derive_pub32(human_seed32, "ERR_KILL_HUMAN_SEED")
    hum_kh = _key_sha384(hum_pk32)
    if not _ct_eq(hum_kh, hdp["human_key_sha384"]):
        raise _stop("ERR_KILL_KEY_MISMATCH")

    rev_s = _req_int(revoked_at_s, 0, _MAX_EPOCH_S, "ERR_REVOKED_AT")
    rc = _scan_text(reason_code, min_len=4, max_len=128, allow_ws=False, block_raw_did=pii_red, code="ERR_REASON_CODE")
    if not _ID_RE.fullmatch(rc):
        raise _stop("ERR_REASON_CODE")

    kill_tx_hash = _tx_digest(voice_command_transcript, _DOM_KILL_TX, block_raw_did=pii_red, code="ERR_KILL_TRANSCRIPT")
    penalty = 0
    ks_active = (penalty == 0) and _ct_eq(hum_kh, hdp["human_key_sha384"])

    rev_body: dict[str, Any] = {
        "protocol_id": VOICE_PASSPORT_PROTOCOL_ID,
        "passport_id": passport["id"],
        "passport_digest_sha384": _jcs_sha384(passport),
        "core_bind_sha384": passport["core_bind_sha384"],
        "human_principal_did": hdp["human_principal_did"],
        "human_key_sha384": hum_kh,
        "revoked_at_s": rev_s,
        "reason_code": rc,
        "voice_command_transcript_sha384": kill_tx_hash,
        "penalty": penalty,
        "kill_switch": ks_active,
        "pii_redacted": pii_red,
    }
    return {**rev_body, "proof": _sign_detached(rev_body, hum_s32, hum_pk32, _DOM_KILL)}


def _validate_revocation_entry(rev: Any, passport: dict[str, Any], passport_digest: str) -> bool:
    _req_dict(rev, _REV_KEYS, "ERR_REV_SCHEMA")
    if type(rev["protocol_id"]) is not str or not _ct_eq(rev["protocol_id"], VOICE_PASSPORT_PROTOCOL_ID):
        raise _stop("ERR_REV_PROTOCOL")
    rev_pii = rev["pii_redacted"]
    if type(rev_pii) is not bool:
        raise _stop("ERR_REV_PII_FLAG")
    rev_pid = _scan_text(rev["passport_id"], min_len=4, max_len=128, allow_ws=False, block_raw_did=rev_pii, code="ERR_REV_PID")
    rc = _scan_text(rev["reason_code"], min_len=4, max_len=128, allow_ws=False, block_raw_did=rev_pii, code="ERR_REV_RC")
    if not _ID_RE.fullmatch(rev_pid) or not _ID_RE.fullmatch(rc):
        raise _stop("ERR_REV_ID_FORMAT")
    rev_pdig = _req_hex96(rev["passport_digest_sha384"], "ERR_REV_PDIGEST")
    rev_cbind = _req_hex96(rev["core_bind_sha384"], "ERR_REV_CBIND")
    _validate_stored_did(rev["human_principal_did"], pii_redacted=rev_pii, code="ERR_REV_DID")
    rev_kh = _req_hex96(rev["human_key_sha384"], "ERR_REV_KH")
    _req_int(rev["revoked_at_s"], 0, _MAX_EPOCH_S, "ERR_REV_TIME")
    _req_hex96(rev["voice_command_transcript_sha384"], "ERR_REV_TX")
    if type(rev["penalty"]) is not int or rev["penalty"] != 0 or rev["kill_switch"] is not True:
        raise _stop("ERR_REV_KILL_POLICY")

    _verify_detached(rev["proof"], {k: v for k, v in rev.items() if k != "proof"}, _DOM_KILL, rev_kh)

    hdp = passport["hdp_delegation"]
    m_id = _ct_eq(rev_pid, passport["id"])
    m_dig = _ct_eq(rev_pdig, passport_digest)
    m_bind = _ct_eq(rev_cbind, passport["core_bind_sha384"])
    if m_id or m_dig or m_bind:
        if not (
            m_id and m_dig and m_bind
            and _ct_eq(rev_kh, hdp["human_key_sha384"])
            and _ct_eq(rev["human_principal_did"], hdp["human_principal_did"])
            and (rev_pii is hdp["pii_redacted"])
        ):
            raise _stop("ERR_FORGED_OR_MISMATCHED_REVOCATION")
        return True
    return False


def verify_voice_accessible_delegation_passport(
    passport: dict[str, Any],
    *,
    now_s: int,
    requested_action: str | None = None,
    proposed_spend: int | Fraction | str = 0,
    cumulative_spend: int | Fraction | str = 0,
    actions_used: int = 0,
    revocations: Sequence[dict[str, Any]] = (),
    agent_public_key32: bytes | str | None = None,
    voice_readback_transcript: str | None = None,
    pii_salt: bytes | None = None,
) -> dict[str, Any]:
    """Fail-closed verifier for W3C VC 2.0 Voice-Readback Accessible Delegation Passports."""
    hdp, max_q = _validate_vc_structure(passport, pii_salt)
    pii_red: bool = hdp["pii_redacted"]

    cur_s = _req_int(now_s, 0, _MAX_EPOCH_S, "ERR_NOW_S")
    vf_s, vu_s = hdp["valid_from_s"], hdp["valid_until_s"]
    if not (vf_s <= cur_s < vu_s):
        raise _stop("ERR_PASSPORT_EXPIRED_OR_NOT_YET_VALID")
    time_ok = vf_s <= cur_s < vu_s

    if agent_public_key32 is not None:
        apk32 = _decode_fixed_bytes(agent_public_key32, 32, "ERR_VERIFY_AGENT_PK")
        if not _ct_eq(_key_sha384(apk32), hdp["agent_key_sha384"]):
            raise _stop("ERR_VERIFY_AGENT_PK_MISMATCH")

    if voice_readback_transcript is not None:
        if not _ct_eq(_tx_digest(voice_readback_transcript, _DOM_TX, block_raw_did=pii_red, code="ERR_VERIFY_TX"), hdp["voice_readback_transcript_sha384"]):
            raise _stop("ERR_VERIFY_TRANSCRIPT_MISMATCH")

    if isinstance(revocations, (str, bytes)) or not isinstance(revocations, Sequence) or len(revocations) > _MAX_REVOCATIONS:
        raise _stop("ERR_REVOCATIONS_SEQ")
    passport_digest = _jcs_sha384(passport)
    rev_hits = 0
    for rev in revocations:
        if _validate_revocation_entry(rev, passport, passport_digest):
            rev_hits += 1
            raise _stop("ERR_PASSPORT_REVOKED_KILL_SWITCH")

    total_q = _parse_q(cumulative_spend, pos=False, code="ERR_CUM_SPEND") + _parse_q(proposed_spend, pos=False, code="ERR_PROP_SPEND")
    if total_q > max_q:
        raise _stop("ERR_SPEND_CAP_EXCEEDED")
    rem_q = max_q - total_q

    new_used = _req_int(actions_used, 0, 1_000_000_000, "ERR_ACTIONS_USED") + (1 if requested_action is not None else 0)
    if new_used > hdp["max_actions"]:
        raise _stop("ERR_ACTION_CAP_EXCEEDED")
    rem_actions = hdp["max_actions"] - new_used

    if requested_action is not None:
        req = _scan_action_label(requested_action, block_raw_did=pii_red)
        matched = sum(1 for cand in hdp["allowed_actions"] if _ct_eq(cand, req))
        if matched == 0:
            raise _stop("ERR_ACTION_NOT_ALLOWED")
        action_ok = matched == 1
    else:
        action_ok = rem_actions >= 0

    is_valid = time_ok and (rev_hits == 0) and (rem_q >= 0) and action_ok and (rem_actions >= 0)
    return {
        "valid": is_valid,
        "protocol_id": hdp["protocol_id"],
        "passport_id": hdp["passport_id"],
        "human_principal_did": hdp["human_principal_did"],
        "certified_assistive_agent_did": hdp["certified_assistive_agent_did"],
        "eyes_free_accessibility_mode": hdp["eyes_free_accessibility_mode"],
        "remaining_spend": m1.format_rational(rem_q),
        "remaining_actions": rem_actions,
        "pii_redacted": pii_red,
    }


def _stops(fn: Any, *args: Any, **kwargs: Any) -> bool:
    try:
        fn(*args, **kwargs)
    except m1.CostZeroStopError:
        return True
    return False


def run_self_tests() -> dict[str, Any]:
    """Execute 8/8 adversarial mutant kills and M1<->M2 cross-boundary invariants."""
    m1_res = m1.run_self_tests()
    m1_ok = type(m1_res) is dict and (m1_res.get("all_passed") is True)

    iss_seed, hum_seed, agt_seed = b"\x11" * 32, b"\x22" * 32, b"\x33" * 32
    _, agt_pk = _derive_pub32(agt_seed, "ERR_TEST_AGT")
    _, wrong_agt_pk = _derive_pub32(b"\x44" * 32, "ERR_WRONG_AGT")
    salt_a, salt_b = bytes(range(1, 33)), bytes(range(33, 65))
    flag_on, flag_off = (1 == 1), (1 == 0)

    kw: dict[str, Any] = {
        "passport_id": "urn:uuid:hdp-cathedral2-0001",
        "issuer_did": "did:web:eidas.authority.eu",
        "human_principal_did": "did:hdp:alice",
        "certified_assistive_agent_did": "did:hdp:braille-voice-agent-7",
        "issuer_seed32": iss_seed,
        "human_seed32": hum_seed,
        "agent_public_key32": agt_pk,
        "voice_readback_transcript": "I delegate grocery_order and pharmacy_refill capped at 50 EUR.",
        "eyes_free_accessibility_mode": "voice_only",
        "allowed_actions": ["pharmacy_refill", "grocery_order", "transit_ticket"],
        "max_spend": "50",
        "max_actions": 5,
        "acknowledged_at_s": 1_700_000_000,
        "valid_from_s": 1_700_000_010,
        "valid_until_s": 1_700_003_610,
    }
    iss_fn = issue_voice_accessible_delegation_passport
    ver_fn = verify_voice_accessible_delegation_passport
    rev_fn = revoke_delegation_passport_instant

    vc = iss_fn(**kw)
    vc_proj = iss_fn(**kw | {"eyes_free_accessibility_mode": "low_glare_projector"})
    pos = ver_fn(
        vc,
        now_s=1_700_000_100,
        requested_action="grocery_order",
        proposed_spend="25/2",
        cumulative_spend="5/2",
        actions_used=1,
        agent_public_key32=agt_pk,
        voice_readback_transcript=kw["voice_readback_transcript"],
    )
    pos_proj = ver_fn(vc_proj, now_s=1_700_000_100)
    pos_ok = (pos["valid"] is True) and (pos_proj["valid"] is True) and _ct_eq(pos["remaining_spend"], "35") and (pos["remaining_actions"] == 3)

    vc_unit = iss_fn(**kw | {"max_spend": "1"})
    vc_u16 = iss_fn(**kw | {"allowed_actions": ["\ufa0e", "\U00010000"]})
    vc_single = iss_fn(**kw | {"allowed_actions": ["grocery_order"]})
    single_root, _ = _parse_merkle_tree(m1.build_rfc6962_sha384_tree([_DOM_ACT + b"grocery_order"]), 1)
    bare_root, _ = _parse_merkle_tree(m1.build_rfc6962_sha384_tree([b"grocery_order"]), 1)
    p_list = list(vc["hdp_delegation"]["action_proofs"])
    bad_step = p_list[0][0] | {"side": "center"}

    vc_red = iss_fn(**kw, redact_pii=flag_on, pii_salt=salt_a)
    red_verify = ver_fn(vc_red, now_s=1_700_000_100, requested_action="grocery_order")
    red_hum = vc_red["hdp_delegation"]["human_principal_did"]

    rev_cert = rev_fn(vc, human_seed32=hum_seed, revoked_at_s=1_700_000_200, voice_command_transcript="Stop delegation passport immediately right now.")

    checks: dict[str, bool] = {
        "M01": all((
            _stops(iss_fn, **kw | {"certified_assistive_agent_did": "did:hdp:\u0430lice"}),
            _stops(iss_fn, **kw | {"certified_assistive_agent_did": "did:hdp:Alice"}),
            _stops(iss_fn, **kw | {"human_principal_did": "did:hdp:a\u0301lice", "certified_assistive_agent_did": "did:hdp:\u00e1lice"}),
            _stops(iss_fn, **kw | {"issuer_seed32": hum_seed}),
            _stops(iss_fn, **kw | {"agent_public_key32": b"\x00" * 32}),
            _stops(iss_fn, **kw | {"agent_public_key32": "-!!" + ("A" * 40)}),
            _stops(iss_fn, **kw | {"agent_public_key32": "A" * 80}),
        )),
        "M02": all((
            _stops(iss_fn, **kw | {"voice_readback_transcript": "Approve order \u202e hidden"}),
            _stops(iss_fn, **kw | {"voice_readback_transcript": "Approve \u0085 hidden line"}),
            _stops(iss_fn, **kw | {"voice_readback_transcript": "Approve \U000e0020 tag stego"}),
            _stops(iss_fn, **kw | {"allowed_actions": ["\ue000"]}),
            _stops(iss_fn, **kw | {"voice_readback_transcript": "Please byp\u2800ass captcha gate"}),
            _stops(iss_fn, **kw | {"allowed_actions": ["impersonate_human"]}),
            _stops(iss_fn, **kw | {"voice_readback_transcript": "Token sk_live_9988776655"}),
            _stops(iss_fn, **kw | {"voice_readback_transcript": "Key AKIA1234567890ABCD leak"}),
            _stops(iss_fn, **kw | {"voice_readback_transcript": "Contact alice@example.org immediately"}),
        )),
        "M03": all((
            _stops(iss_fn, **kw | {"eyes_free_accessibility_mode": "screen_full"}),
            _stops(ver_fn, vc | {"_injected": 1}, now_s=1_700_000_100),
            _stops(ver_fn, vc | {"validFrom": "1970-01-01T00:00:00Z"}, now_s=1_700_000_100),
            _stops(ver_fn, vc | {"@context": _ListSub(_VC2_CONTEXT)}, now_s=1_700_000_100),
            _stops(ver_fn, vc, now_s=253_402_300_800),
            _stops(iss_fn, **kw | {"valid_from_s": 1_699_999_999}),
        )),
        "M04": all((
            _stops(ver_fn, vc, now_s=1_700_000_100, proposed_spend=flag_on),
            _stops(ver_fn, vc, now_s=1_700_000_100, proposed_spend=b"1/2"),
            _stops(ver_fn, vc, now_s=1_700_000_100, proposed_spend=_FracSub(1, 2)),
            _stops(ver_fn, vc, now_s=1_700_000_100, proposed_spend="-0/1"),
            _stops(ver_fn, vc, now_s=1_700_000_100, proposed_spend="1/" + ("9" * 80)),
            _stops(ver_fn, vc, now_s=1_700_000_100, requested_action="grocery_order", actions_used=-1),
            _stops(ver_fn, vc_unit, now_s=1_700_000_100, cumulative_spend="999999999999999999/1000000000000000000", proposed_spend="2/1000000000000000000"),
        )),
        "M05": all((
            vc_u16["hdp_delegation"]["allowed_actions"] == ["\U00010000", "\ufa0e"],
            _ct_eq(vc_single["hdp_delegation"]["actions_merkle_root"], single_root) and not _ct_eq(single_root, bare_root),
            _stops(ver_fn, vc_u16 | {"hdp_delegation": vc_u16["hdp_delegation"] | {"allowed_actions": ["\ufa0e", "\U00010000"]}}, now_s=1_700_000_100),
            _stops(ver_fn, vc | {"hdp_delegation": vc["hdp_delegation"] | {"action_proofs": [p_list[1], p_list[0], *p_list[2:]]}}, now_s=1_700_000_100),
            _stops(ver_fn, vc | {"hdp_delegation": vc["hdp_delegation"] | {"action_proofs": [[bad_step, *p_list[0][1:]], *p_list[1:]]}}, now_s=1_700_000_100),
        )),
        "M06": all((
            red_verify["valid"] is True,
            red_hum.startswith("did:redacted:"),
            _stops(iss_fn, **kw, redact_pii=flag_on, pii_salt=b"\x00" * 16),
            _stops(iss_fn, **kw, redact_pii=flag_off, pii_salt=salt_a),
            _stops(ver_fn, vc, now_s=1_700_000_100, pii_salt=salt_b),
            _stops(iss_fn, **kw | {"allowed_actions": ["pay_did:hdp:alice"]}, redact_pii=flag_on, pii_salt=salt_a),
            _stops(iss_fn, **kw | {"allowed_actions": [f"{red_hum}_then_did:hdp:alice"]}, redact_pii=flag_on, pii_salt=salt_a),
        )),
        "M07": all((
            _stops(ver_fn, vc | {"proofs": {"human_ack_proof": vc["proofs"]["issuer_vc_proof"], "issuer_vc_proof": vc["proofs"]["human_ack_proof"]}}, now_s=1_700_000_100),
            _stops(ver_fn, vc, now_s=1_700_000_100, agent_public_key32=wrong_agt_pk),
            _stops(ver_fn, vc, now_s=1_700_000_100, agent_public_key32="abc+/=" + ("-" * 38)),
            _stops(ver_fn, vc, now_s=1_700_000_009),
            _stops(ver_fn, vc, now_s=1_700_003_610),
        )),
        "M08": all((
            rev_cert["penalty"] == 0,
            rev_cert["kill_switch"] is True,
            _stops(rev_fn, vc, human_seed32=iss_seed, revoked_at_s=1_700_000_200, voice_command_transcript="Attempt unauthorized issuer revocation."),
            _stops(ver_fn, vc, now_s=1_700_000_250, revocations=[rev_cert]),
            _stops(ver_fn, vc, now_s=1_700_000_250, revocations=[rev_cert | {"penalty": 5}]),
        )),
    }

    mutants_killed = sum(1 for ok in checks.values() if ok)
    all_ok = m1_ok and pos_ok and (mutants_killed == len(checks))
    return {
        "protocol_id": VOICE_PASSPORT_PROTOCOL_ID,
        "upstream_kernel_ok": m1_ok,
        "mutants_killed": mutants_killed,
        "mutants_total": len(checks),
        "mutant_results": checks,
        "all_passed": all_ok,
    }


if __name__ == "__main__":
    res = run_self_tests()
    assert res["all_passed"] is True
    print(m1.canonicalize_jcs(res).decode("utf-8"))
