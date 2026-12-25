# SPDX-FileCopyrightText: 2026 David Porto Baraldés (Homo Universalis / Viveka)
# SPDX-License-Identifier: Apache-2.0
"""Cathedral 2 (M2): Zero-Knowledge KYA Principal Sanctuary & W3C VC 2.0 Agent Passport."""

from __future__ import annotations

import base64, hashlib, hmac, json, re, sys, time, unicodedata
sys.path.append(__file__.rsplit("/", 1)[0] + "/../..")
from typing import Iterable

from logic.kya_mandate_charter import kya_jcs_crypto_rational_kernel as m1

__all__ = [
    "ZK_KYA_PROTOCOL_ID",
    "sanitize_kya_payload_rule14",
    "mint_zk_principal_commitment",
    "issue_kya_agent_passport",
    "verify_kya_agent_passport",
    "run_self_tests",
]

ZK_KYA_PROTOCOL_ID = "HU-ZK-KYA-SANCTUARY-v1.0"

_MAX_DEPTH, _MAX_NODES, _MAX_CHARS, _MAX_INT_BITS, _MAX_TS = 24, 4096, 65536, 4096, 4102444800

_P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
_P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
_P256_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
_P256_HALF_N = _P256_N >> 1

_ED_P = (1 << 255) - 19
_ED_L = (1 << 252) + 0x14DEF9DEA2F79CD65812631A5CF5D3ED
_ED_D = (-0x1DB41 * pow(0x1DB42, _ED_P - 2, _ED_P)) % _ED_P
_ED25519_WEAK_PUBS = frozenset(
    bytes.fromhex(h)
    for h in (
        "0000000000000000000000000000000000000000000000000000000000000000 "
        "0100000000000000000000000000000000000000000000000000000000000000 "
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f "
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a "
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa "
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05 "
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85 "
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"
    ).split()
)

_ALLOWED_SCA = frozenset(("SCA_L2", "SCA_L3_PQC", "PSD3_SCA_L2", "PSD3-SCA-L2", "PSD3-SCA-HIGH"))
_B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_B58_MAP = {ch: idx for idx, ch in enumerate(_B58_ALPHABET)}

_RE_VVK_EXACT = re.compile(r"\AVVK-[A-Z0-9]{4}-[A-Z0-9]{4}\Z")
_RE_VVK_SPAN = re.compile(r"\bVVK-[A-Z0-9]{4}-[A-Z0-9]{4}\b")
_RE_JURISDICTION = re.compile(r"\A[A-Z]{2}(?:-[A-Z0-9]{1,3})?\Z")
_RE_KEY_ASCII = re.compile(r"\A[A-Za-z0-9_@.-]{1,128}\Z")
_RE_B64U_STR = re.compile(r"\A[A-Za-z0-9_-]+\Z")
_RE_SHA384_HEX = re.compile(r"\A[0-9a-f]{96}\Z")
_RE_PASSPORT_ID = re.compile(r"\Akya-[0-9a-f]{32}\Z")
_RE_DID_SEG = re.compile(r"\A[A-Za-z0-9_-]{1,64}\Z")
_RE_DNS_LABEL = re.compile(r"\A(?!xn--)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
_RE_ISO_UTC = re.compile(r"\A\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z\Z")
_RE_CAMEL = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
_RE_KEY_SPLIT = re.compile(r"[^a-z0-9]+")

_RE_PII_FAST = re.compile(
    r"(?:-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"
    r"|\b(?:sk_live|sk_test|rk_live|pk_live|AKIA|ASIA)[0-9A-Za-z_]{10,}\b"
    r"|\b(?:ghp|gho|ghu|ghs|ghr)_[0-9A-Za-z]{20,}\b"
    r"|\bxox[baprs]-[0-9A-Za-z-]{16,}\b"
    r"|\bBearer\s+[A-Za-z0-9._~+/=-]{16,}"
    r"|\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"
    r"|(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24}\b"
    r"|\b(?!000|666|9\d\d)\d{3}[- ](?!00)\d{2}[- ](?!0000)\d{4}\b"
    r"|\b(?:[XYZxyz])?\d{7,8}[- ]?[TRWAGMYFPDXBNJZSQVHLCKEtrwagmyfpdxbnjzsqvhlcke]\b"
    r"|\b(?i:passport(?:\s*(?:no|num|number|#))?|travel\s*doc(?:ument)?)\s*[:=#-]?\s*[A-Za-z0-9]{6,12}\b"
    r"|\b(?:(?:19|20)\d{2}[-/.](?:0[1-9]|1[0-2])[-/.](?:0[1-9]|[12]\d|3[01])"
    r"|(?:0[1-9]|[12]\d|3[01])[-/.](?:0[1-9]|1[0-2])[-/.](?:19|20)\d{2})\b"
    r"|\b(?i:\d{1,5}\s+[A-Za-z0-9.'-]+\s+"
    r"(?:Street|St|Avenue|Ave|Road|Rd|Boulevard|Blvd|Lane|Ln|Drive|Dr|Court|Ct|Way|Place|Pl)"
    r"|(?:Carrer|Calle|Avinguda|Avenida|Passeig|Paseo|Rue|Strasse)\s+[A-Za-z0-9.' -]{2,40}\s*,?\s*\d{1,4})\b)"
)
_RE_IBAN_CAND = re.compile(
    r"\b[A-Za-z]{2}\d{2}(?:[ -]?[A-Za-z0-9]{4}){3,7}(?:[ -]?[A-Za-z0-9]{1,3})?\b"
)
_RE_DIGIT_RUN = re.compile(r"(?<!\d)(?:\+?\d[\d (). -]{7,24}\d)(?!\d)")
_RE_B64_TOKEN = re.compile(r"[A-Za-z0-9+/_-]{8,}={0,2}")
_RE_HEX_TOKEN = re.compile(r"\b(?:[0-9a-fA-F]{2}){8,}\b")
_RE_ID_WORD = re.compile(r"\w+")

# Never ban bare "passport" because W3C KYA schemas legitimately carry "passport_id".
_FORBIDDEN_SINGLE_WORDS = frozenset(
    "email mail phone tel telephone mobile msisdn iban bic swift pan card cvv cvc ssn sin "
    "nino dni nie nif tin birthdate birthday dob birth born street address addr postal "
    "postcode zipcode zip secret password passwd pwd apikey bearer privkey priv seed mnemonic surname".split()
)
_FORBIDDEN_BIGRAMS = frozenset(
    tuple(p.split(":"))
    for p in (
        "e:mail card:number card:no tax:id passport:number passport:no passport:num "
        "travel:doc travel:document birth:date api:key access:token refresh:token "
        "auth:token secret:token private:key blinding:salt full:name first:name last:name"
    ).split()
)

_EXEMPT_B64U_LENS = {
    **dict.fromkeys(("commitment_b64u", "principal_commitment_b64u", "principal_commitment_sha384_b64u", "pinned_mtl1_root_b64u", "observed_mtl1_root_b64u", "mtl1_root_b64u", "charter_digest_sha384_b64u", "merkle_root_b64u", "sth_merkle_root_b64u", "root_b64u", "kya_merkle_root_b64u", "jcs_sha384_b64u", "mpp_hmac_sha384_b64u", "fp"), (48,)),
    **dict.fromkeys(("agent_ed25519_pubkey_b64u", "human_principal_ed25519_pubkey_b64u", "ed25519_pub_b64u", "issuer_pub_b64u", "signer_pub_b64u"), (32,)),
    **dict.fromkeys(("p256_pub_b64u", "es256_pub_b64u"), (33, 64, 65)),
    **dict.fromkeys(("es256_sig_b64u", "p256_sig_b64u", "ed25519_sig_b64u", "rail_sig_ed25519_b64u", "signature_b64u", "domain_sig_b64u", "es256_b64u", "ed25519_b64u", "human_principal_ed25519_sig_b64u"), (64,)),
}

_TROJAN_CPS = frozenset((0x061C, 0x200E, 0x200F, 0x200B, 0x200C, 0x200D, 0xFEFF, 0x2060))
_EXPECTED_TOP_KEYS = frozenset(
    "@context type id issuer validFrom validUntil credentialSubject hu_kya_meta proof".split()
)
_EXPECTED_SUBJ_KEYS = frozenset(
    "id agent_ed25519_pubkey_b64u principal_commitment_b64u jurisdiction_code sca_assurance_level maat_vc_digest_sha384".split()
)
_EXPECTED_META_KEYS = frozenset(
    "protocol_id passport_id issued_at_s expires_at_s kya_merkle_root_b64u".split()
)
_EXPECTED_PROOF_KEYS = frozenset(
    "type created proofPurpose verificationMethod es256_sig_b64u ed25519_sig_b64u".split()
)
_EXPECTED_COMM_KEYS = frozenset(
    "protocol_id commitment_b64u jurisdiction_code sca_assurance_level".split()
)


def _eq_ct(a: bytes | str, b: bytes | str) -> bool:
    if type(a) is str and type(b) is str:
        return hmac.compare_digest(a.encode(), b.encode())
    if type(a) is bytes and type(b) is bytes:
        return hmac.compare_digest(a, b)
    raise m1.CostZeroStopError("RULE14_CT_TYPE_MISMATCH")


def _b64u_exact(s: object, allowed_lens: tuple[int, ...]) -> bytes:
    if type(s) is not str or not _RE_B64U_STR.match(s):
        raise m1.CostZeroStopError("ERR_B64U_FORMAT")
    try:
        raw = m1.b64url_decode(s)
    except Exception as exc:
        raise m1.CostZeroStopError("ERR_B64U_DECODE") from exc
    if type(raw) is not bytes or len(raw) not in allowed_lens or not _eq_ct(m1.b64url_encode(raw), s):
        raise m1.CostZeroStopError("ERR_B64U_LEN_OR_CANON")
    return raw


def _format_utc_iso(ts: int) -> str:
    if type(ts) is not int or not (0 <= ts <= _MAX_TS):
        raise m1.CostZeroStopError("ERR_TIMESTAMP_RANGE")
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts))


def _guard_unicode_trojans(s: str) -> None:
    mn_run = 0
    for ch in s:
        cp, cat = ord(ch), unicodedata.category(ch)
        if (
            (0x202A <= cp <= 0x202E)
            or (0x2066 <= cp <= 0x2069)
            or cp in _TROJAN_CPS
            or (0xE0000 <= cp <= 0xE007F)
            or cat in ("Cf", "Cs", "Co", "Cn")
            or (cat == "Cc" and ch not in ("\n", "\t"))
        ):
            raise m1.CostZeroStopError("RULE14_UNICODE_TROJAN")
        mn_run = (mn_run + 1) if cat == "Mn" else 0
        if mn_run > 2:
            raise m1.CostZeroStopError("RULE14_COMBINING_FLOOD")
    for token in _RE_ID_WORD.findall(s):
        if not token.isascii():
            names = [unicodedata.name(c, "") for c in token if c.isalpha()]
            if any("LATIN" in u for u in names) and any("CYRILLIC" in u or "GREEK" in u for u in names):
                raise m1.CostZeroStopError("RULE14_HOMOGLYPH_MIXED_SCRIPT")


def _percent_decode_strict(s: str) -> str:
    cur = s
    for _ in range(2):
        if "%" not in cur:
            break
        out, i, n = bytearray(), 0, len(cur)
        while i < n:
            if cur[i] == "%":
                hx = cur[i + 1 : i + 3]
                if len(hx) != 2 or any(c not in "0123456789abcdefABCDEF" for c in hx):
                    raise m1.CostZeroStopError("RULE14_MALFORMED_PCT_ENCODING")
                out.append(int(hx, 16))
                i += 3
            else:
                out.extend(cur[i].encode())
                i += 1
        try:
            cur = out.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise m1.CostZeroStopError("RULE14_PCT_INVALID_UTF8") from exc
    if "%" in cur:
        raise m1.CostZeroStopError("RULE14_DOUBLE_PCT_SMUGGLING")
    return cur


def _is_luhn_pan(digits: str) -> bool:
    if not (13 <= len(digits) <= 19) or len(set(digits)) == 1:
        return False
    total = 0
    for idx, ch in enumerate(reversed(digits)):
        d = (ord(ch) - 48) * (2 if (idx & 1) else 1)
        total += (d - 9) if d > 9 else d
    return (total % 10) == 0


def _is_valid_iban(cand: str) -> bool:
    c = cand.replace(" ", "").replace("-", "").upper()
    if not (15 <= len(c) <= 34) or not c.isalnum():
        return False
    rem = 0
    for ch in c[4:] + c[:4]:
        o = ord(ch)
        rem = ((rem * 10 + o - 48) if o <= 57 else (rem * 100 + o - 55)) % 97
    return rem == 1


def _b58_decode_strict(s: str) -> bytes:
    if not (1 <= len(s) <= 128) or s[0] == "1":
        raise m1.CostZeroStopError("ERR_DID_KEY_B58")
    acc = 0
    for ch in s:
        d = _B58_MAP.get(ch)
        if d is None:
            raise m1.CostZeroStopError("ERR_DID_KEY_B58")
        acc = acc * 58 + d
    return acc.to_bytes((acc.bit_length() + 7) >> 3, "big")


def _validate_ed25519_pub_bytes(pub32: bytes) -> None:
    if type(pub32) is not bytes or len(pub32) != 32 or pub32 in _ED25519_WEAK_PUBS:
        raise m1.CostZeroStopError("ERR_ED25519_PUB_INVALID")
    y_int = int.from_bytes(pub32, "little")
    x_sign, y = (y_int >> 255) & 1, y_int & ((1 << 255) - 1)
    if y >= _ED_P:
        raise m1.CostZeroStopError("ERR_ED25519_PUB_RANGE")
    y2 = (y * y) % _ED_P
    v = (_ED_D * y2 + 1) % _ED_P
    if v == 0:
        raise m1.CostZeroStopError("ERR_ED25519_PUB_CURVE")
    x2 = ((y2 - 1) * pow(v, _ED_P - 2, _ED_P)) % _ED_P
    if (x2 == 0 and x_sign == 1) or (x2 != 0 and pow(x2, (_ED_P - 1) >> 1, _ED_P) != 1):
        raise m1.CostZeroStopError("ERR_ED25519_PUB_NOT_ON_CURVE")


def _validate_and_extract_did(did: str) -> bytes | None:
    if type(did) is not str or not (9 <= len(did) <= 256) or not did.isascii():
        raise m1.CostZeroStopError("ERR_DID_FORMAT")
    if did.startswith("did:key:"):
        mb = did[8:]
        if not mb.startswith("z") or not (40 <= len(mb) <= 60):
            raise m1.CostZeroStopError("ERR_DID_KEY_MULTIBASE")
        raw = _b58_decode_strict(mb[1:])
        if len(raw) != 34 or raw[:2] != b"\xed\x01":
            raise m1.CostZeroStopError("ERR_DID_KEY_CODEC")
        _validate_ed25519_pub_bytes(raw[2:])
        return raw[2:]
    if did.startswith("did:web:"):
        rest = did[8:]
        if not rest or any(c in rest for c in "@?#%/\\[]") or ".." in rest:
            raise m1.CostZeroStopError("ERR_DID_WEB_SYNTAX")
        segs = rest.split(":")
        labels = segs[0].split(".")
        if (
            len(labels) < 2
            or any(not _RE_DNS_LABEL.match(lbl) for lbl in labels)
            or labels[-1] in ("local", "internal", "localhost", "onion")
            or len(labels[-1]) < 2
            or labels[-1].isdigit()
            or any(not _RE_DID_SEG.match(seg) for seg in segs[1:])
        ):
            raise m1.CostZeroStopError("ERR_DID_WEB_HOST_OR_PATH")
        return None
    raise m1.CostZeroStopError("ERR_DID_METHOD")


def _scan_text_pii(text: str) -> None:
    if _RE_PII_FAST.search(text) or any(_is_valid_iban(m.group(0)) for m in _RE_IBAN_CAND.finditer(text)):
        raise m1.CostZeroStopError("RULE14_PII_OR_IBAN_DETECTED")
    for m_num in _RE_DIGIT_RUN.finditer(text):
        raw_num = m_num.group(0)
        digits = "".join(ch for ch in raw_num if ch.isdigit())
        if _is_luhn_pan(digits) or (
            (raw_num.lstrip().startswith("+") and 8 <= len(digits) <= 15)
            or (9 <= len(digits) <= 15 and any(sep in raw_num for sep in " -()."))
            or (10 <= len(digits) <= 15)
        ):
            raise m1.CostZeroStopError("RULE14_PAN_OR_PHONE_PII_DETECTED")


def _scan_decoded_bytes(raw: bytes) -> None:
    try:
        txt = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        txt = ""
    if txt:
        _guard_unicode_trojans(txt)
        nfkc_txt = unicodedata.normalize("NFKC", txt)
        _guard_unicode_trojans(nfkc_txt)
        _scan_text_pii(_RE_VVK_SPAN.sub("VVK_TOKEN", nfkc_txt))
    runs = re.findall(rb"[\t\n -~]{6,}", raw)
    if runs:
        _scan_text_pii(_RE_VVK_SPAN.sub("VVK_TOKEN", b" ".join(runs).decode("ascii")))


def _scan_encoded_tokens(masked: str) -> None:
    for m_b64 in _RE_B64_TOKEN.finditer(masked):
        tok = m_b64.group(0)
        core = tok.rstrip("=")
        if tok != "VVK_TOKEN" and len(core) >= 8 and (len(core) % 4) != 1:
            pad = "=" * ((4 - (len(core) % 4)) % 4)
            try:
                dec = base64.b64decode(core.replace("-", "+").replace("_", "/") + pad, validate=True)
            except Exception:
                dec = None
            if dec is not None:
                _scan_decoded_bytes(dec)
    for m_hex in _RE_HEX_TOKEN.finditer(masked):
        _scan_decoded_bytes(bytes.fromhex(m_hex.group(0)))


def _check_dict_key_rule14(raw_key: object) -> str:
    if type(raw_key) is not str:
        raise m1.CostZeroStopError("RULE14_NON_STRING_KEY")
    _guard_unicode_trojans(raw_key)
    key_nfkc = unicodedata.normalize("NFKC", raw_key)
    _guard_unicode_trojans(key_nfkc)
    if not key_nfkc.isascii() or not _RE_KEY_ASCII.match(key_nfkc):
        raise m1.CostZeroStopError("RULE14_INVALID_KEY_SYNTAX")
    _scan_text_pii(_RE_VVK_SPAN.sub("VVK_TOKEN", _percent_decode_strict(key_nfkc)))
    words = [w for w in _RE_KEY_SPLIT.sub("_", _RE_CAMEL.sub("_", key_nfkc).lower()).split("_") if w]
    if any(w in _FORBIDDEN_SINGLE_WORDS for w in words) or any(
        (words[i], words[i + 1]) in _FORBIDDEN_BIGRAMS for i in range(len(words) - 1)
    ):
        raise m1.CostZeroStopError("RULE14_FORBIDDEN_PII_KEY")
    return key_nfkc


def _sanitize_string_value(raw_val: str, parent_key: str | None, budget: list[int]) -> str:
    val_nfkc = unicodedata.normalize("NFKC", raw_val)
    budget[1] += max(len(raw_val), len(val_nfkc))
    if budget[1] > _MAX_CHARS:
        raise m1.CostZeroStopError("RULE14_CHAR_BUDGET_EXCEEDED")
    _guard_unicode_trojans(raw_val)
    _guard_unicode_trojans(_percent_decode_strict(raw_val))
    _guard_unicode_trojans(val_nfkc)

    if parent_key in _EXEMPT_B64U_LENS:
        if raw_val != val_nfkc:
            raise m1.CostZeroStopError("RULE14_NON_ASCII_CRYPTO_FIELD")
        _b64u_exact(val_nfkc, _EXEMPT_B64U_LENS[parent_key])
        return val_nfkc
    if parent_key and parent_key.endswith("_sha384"):
        if raw_val != val_nfkc or not _RE_SHA384_HEX.match(val_nfkc):
            raise m1.CostZeroStopError("ERR_INVALID_SHA384_DIGEST")
        return val_nfkc
    if _RE_PASSPORT_ID.match(val_nfkc):
        if raw_val != val_nfkc:
            raise m1.CostZeroStopError("RULE14_NON_ASCII_ID")
        return val_nfkc
    if parent_key in ("validFrom", "validUntil", "created"):
        if raw_val != val_nfkc or not _RE_ISO_UTC.match(val_nfkc):
            raise m1.CostZeroStopError("ERR_INVALID_VALIDITY_TIMESTAMP")
        return val_nfkc

    if val_nfkc.startswith("did:"):
        if raw_val != val_nfkc:
            raise m1.CostZeroStopError("RULE14_NON_ASCII_DID")
        base_did = val_nfkc
        if parent_key == "verificationMethod" and "#" in val_nfkc:
            base_did, frag = val_nfkc.split("#", 1)
            if not _RE_DID_SEG.match(frag):
                raise m1.CostZeroStopError("ERR_DID_FRAGMENT_SYNTAX")
            _scan_text_pii(_RE_VVK_SPAN.sub("VVK_TOKEN", frag))
        _validate_and_extract_did(base_did)
        if base_did.startswith("did:web:"):
            segs = base_did[8:].split(":")[1:]
            if segs:
                tail = _RE_VVK_SPAN.sub("VVK_TOKEN", " ".join(segs))
                _scan_text_pii(tail)
                _scan_encoded_tokens(tail)
        return val_nfkc

    if _RE_VVK_EXACT.match(val_nfkc):
        if raw_val != val_nfkc:
            raise m1.CostZeroStopError("RULE14_HOMOGLYPH_VVK_ID")
        return val_nfkc

    pct_decoded = _percent_decode_strict(val_nfkc)
    _guard_unicode_trojans(pct_decoded)
    pct_nfkc = unicodedata.normalize("NFKC", pct_decoded)
    _guard_unicode_trojans(pct_nfkc)
    if pct_nfkc != val_nfkc and pct_nfkc.startswith("did:"):
        raise m1.CostZeroStopError("RULE14_PCT_ENCODED_DID_SMUGGLING")

    for surface in (val_nfkc, pct_nfkc):
        if "VVK-" in surface and any(not _RE_VVK_EXACT.match(c) for c in re.findall(r"VVK-[^\s,;:]*", surface)):
            raise m1.CostZeroStopError("RULE14_MALFORMED_VVK_TOKEN")
        masked = _RE_VVK_SPAN.sub("VVK_TOKEN", surface)
        _scan_text_pii(masked)
        _scan_encoded_tokens(masked)
    return val_nfkc


def _sanitize_walk(
    node: object, depth: int, parent_key: str | None, budget: list[int], active_ids: set[int]
) -> object:
    budget[0] += 1
    if depth > _MAX_DEPTH or budget[0] > _MAX_NODES:
        raise m1.CostZeroStopError("RULE14_STRUCTURAL_BUDGET_EXCEEDED")
    t = type(node)
    if node is None or t is bool:
        return node
    if t is int:
        if isinstance(node, int) and node.bit_length() > _MAX_INT_BITS:
            raise m1.CostZeroStopError("RULE14_INT_BIT_LIMIT")
        return node
    if t is str and isinstance(node, str):
        return _sanitize_string_value(node, parent_key, budget)
    if t in (list, tuple, dict):
        obj_id = id(node)
        if obj_id in active_ids:
            raise m1.CostZeroStopError("RULE14_CYCLE_DETECTED")
        active_ids.add(obj_id)
        try:
            if isinstance(node, (list, tuple)):
                ik = "root_b64u" if parent_key in ("proof_b64u", "inclusion_proof_b64u", "audit_path_b64u") else None
                return [_sanitize_walk(item, depth + 1, ik, budget, active_ids) for item in node]
            if isinstance(node, dict):
                out: dict[str, object] = {}
                for k, v in node.items():
                    budget[0] += 1
                    budget[1] += len(k) if type(k) is str else 0
                    if budget[0] > _MAX_NODES or budget[1] > _MAX_CHARS:
                        raise m1.CostZeroStopError("RULE14_BUDGET_EXCEEDED")
                    clean_k = _check_dict_key_rule14(k)
                    if clean_k in out:
                        raise m1.CostZeroStopError("RULE14_DUPLICATE_NFKC_KEY")
                    out[clean_k] = _sanitize_walk(v, depth + 1, clean_k, budget, active_ids)
                return out
        finally:
            active_ids.discard(obj_id)
    raise m1.CostZeroStopError("RULE14_UNSUPPORTED_TYPE")


def sanitize_kya_payload_rule14(payload: object) -> object:
    """Deep-copy and validate a KYA payload under Rule 14 Zero-Knowledge Sanctuary laws."""
    return _sanitize_walk(payload, 0, None, [0, 0], set())


def mint_zk_principal_commitment(
    vvk_id: str,
    jurisdiction_code: str,
    sca_assurance_level: str,
    blinding_salt_b64u: str,
) -> dict[str, str]:
    """Mint a blinded HMAC-SHA-384 Zero-Knowledge Principal Commitment without leaking PII."""
    if type(vvk_id) is not str or not vvk_id.isascii() or not _RE_VVK_EXACT.match(vvk_id):
        raise m1.CostZeroStopError("ERR_INVALID_VVK_ID")
    if (
        type(jurisdiction_code) is not str
        or not jurisdiction_code.isascii()
        or not _RE_JURISDICTION.match(jurisdiction_code)
    ):
        raise m1.CostZeroStopError("ERR_INVALID_JURISDICTION")
    if type(sca_assurance_level) is not str or sca_assurance_level not in _ALLOWED_SCA:
        raise m1.CostZeroStopError("ERR_INVALID_SCA_ASSURANCE")
    salt = _b64u_exact(blinding_salt_b64u, (32, 48, 64))
    if len(set(salt)) < 8:
        raise m1.CostZeroStopError("ERR_WEAK_BLINDING_SALT")

    msg = m1.canonicalize_jcs(
        {
            "domain": ZK_KYA_PROTOCOL_ID,
            "jurisdiction_code": jurisdiction_code,
            "sca_assurance_level": sca_assurance_level,
            "vvk_id": vvk_id,
        }
    )
    mac48 = hmac.new(salt, b"HU-ZK-PRINCIPAL-V1\x00" + msg, hashlib.sha384).digest()
    return {
        "protocol_id": ZK_KYA_PROTOCOL_ID,
        "commitment_b64u": m1.b64url_encode(mac48),
        "jurisdiction_code": jurisdiction_code,
        "sca_assurance_level": sca_assurance_level,
    }


def _normalize_p256_priv(priv: int | bytes) -> int | bytes:
    d = priv if type(priv) is int else (
        int.from_bytes(priv, "big") if (type(priv) is bytes and len(priv) == 32) else 0
    )
    if type(d) is not int or not (1 <= d < _P256_N):
        raise m1.CostZeroStopError("ERR_P256_PRIV_INVALID")
    return priv


def _normalize_p256_pub(pub: bytes | tuple[int, int]) -> tuple[int, int]:
    if type(pub) is tuple and len(pub) == 2 and type(pub[0]) is int and type(pub[1]) is int:
        qx, qy = pub
    elif type(pub) is bytes and len(pub) == 65 and pub[0] == 0x04:
        qx, qy = int.from_bytes(pub[1:33], "big"), int.from_bytes(pub[33:65], "big")
    elif type(pub) is bytes and len(pub) == 64:
        qx, qy = int.from_bytes(pub[:32], "big"), int.from_bytes(pub[32:], "big")
    elif type(pub) is bytes and len(pub) == 33 and pub[0] in (0x02, 0x03):
        qx = int.from_bytes(pub[1:], "big")
        rhs = (pow(qx, 3, _P256_P) - 3 * qx + _P256_B) % _P256_P
        qy = pow(rhs, (_P256_P + 1) >> 2, _P256_P)
        qy = (_P256_P - qy) if (qy & 1) != (pub[0] & 1) else qy
    else:
        raise m1.CostZeroStopError("ERR_P256_PUB_ENCODING")
    if not (0 < qx < _P256_P and 0 < qy < _P256_P) or (qy * qy) % _P256_P != (
        pow(qx, 3, _P256_P) - 3 * qx + _P256_B
    ) % _P256_P:
        raise m1.CostZeroStopError("ERR_P256_PUB_NOT_ON_CURVE")
    return (qx, qy)


def _kya_leaves(comm48: bytes, maat48: bytes, agent_did: str, agent_pub32: bytes) -> list[bytes]:
    did_b = agent_did.encode()
    return [b"P\x00" + comm48, b"M\x00" + maat48, b"A\x00" + len(did_b).to_bytes(4, "big") + did_b + agent_pub32]


def _compute_passport_id(
    agent_did: str,
    agent_pub_b64u: str,
    comm_b64u: str,
    jur: str,
    sca: str,
    maat_hex: str,
    merkle_b64u: str,
    iat: int,
    exp: int,
) -> str:
    core = {
        "agent_did": agent_did,
        "agent_ed25519_pubkey_b64u": agent_pub_b64u,
        "expires_at_s": exp,
        "issued_at_s": iat,
        "jurisdiction_code": jur,
        "kya_merkle_root_b64u": merkle_b64u,
        "maat_vc_digest_sha384": maat_hex,
        "principal_commitment_b64u": comm_b64u,
        "protocol_id": ZK_KYA_PROTOCOL_ID,
        "sca_assurance_level": sca,
    }
    return "kya-" + hashlib.sha384(m1.canonicalize_jcs(core)).hexdigest()[:32]


def _signing_input(unsigned_vc: dict[str, object]) -> bytes:
    return b"HU-ZK-KYA-VC20-SIG-V1\x00" + m1.canonicalize_jcs(unsigned_vc)


def issue_kya_agent_passport(
    agent_did: str,
    agent_ed25519_pubkey_b64u: str,
    principal_commitment: dict[str, object],
    maat_vc_digest_sha384: str,
    issued_at_s: int,
    expires_at_s: int,
    issuer_p256_priv: int | bytes,
    issuer_ed25519_seed32: bytes,
) -> dict[str, object]:
    """Issue a dual-signed (ES256 low-S + Ed25519) W3C VC 2.0 Know-Your-Agent Passport."""
    did_pub = _validate_and_extract_did(agent_did)
    agent_pub32 = _b64u_exact(agent_ed25519_pubkey_b64u, (32,))
    _validate_ed25519_pub_bytes(agent_pub32)
    if did_pub is not None and not _eq_ct(did_pub, agent_pub32):
        raise m1.CostZeroStopError("ERR_DID_KEY_PUBKEY_MISMATCH")

    if type(principal_commitment) is not dict or frozenset(principal_commitment) != _EXPECTED_COMM_KEYS:
        raise m1.CostZeroStopError("ERR_COMMITMENT_SCHEMA")
    proto, jur, sca = (
        principal_commitment["protocol_id"],
        principal_commitment["jurisdiction_code"],
        principal_commitment["sca_assurance_level"],
    )
    if type(proto) is not str or not _eq_ct(proto, ZK_KYA_PROTOCOL_ID):
        raise m1.CostZeroStopError("ERR_COMMITMENT_PROTOCOL")
    comm48 = _b64u_exact(principal_commitment["commitment_b64u"], (48,))
    comm_b64u = m1.b64url_encode(comm48)
    if type(jur) is not str or not jur.isascii() or not _RE_JURISDICTION.match(jur):
        raise m1.CostZeroStopError("ERR_COMMITMENT_JURISDICTION")
    if type(sca) is not str or sca not in _ALLOWED_SCA:
        raise m1.CostZeroStopError("ERR_COMMITMENT_SCA")

    if (
        type(maat_vc_digest_sha384) is not str
        or not maat_vc_digest_sha384.isascii()
        or not _RE_SHA384_HEX.match(maat_vc_digest_sha384)
    ):
        raise m1.CostZeroStopError("ERR_MAAT_DIGEST_FORMAT")
    maat48 = bytes.fromhex(maat_vc_digest_sha384)
    if len(set(maat48)) < 4:
        raise m1.CostZeroStopError("ERR_MAAT_DIGEST_DEGENERATE")

    iat, exp = m1.require_exact_int(issued_at_s), m1.require_exact_int(expires_at_s)
    if iat < 0 or exp <= iat or exp > _MAX_TS or (exp - iat) > 31622400:
        raise m1.CostZeroStopError("ERR_PASSPORT_VALIDITY_WINDOW")

    p256_priv = _normalize_p256_priv(issuer_p256_priv)
    if type(issuer_ed25519_seed32) is not bytes or len(issuer_ed25519_seed32) != 32:
        raise m1.CostZeroStopError("ERR_ED25519_SEED_LEN")

    merkle_b64u = m1.b64url_encode(
        m1.rfc6962_merkle_root_sha384(_kya_leaves(comm48, maat48, agent_did, agent_pub32))
    )
    pid = _compute_passport_id(
        agent_did, agent_ed25519_pubkey_b64u, comm_b64u, jur, sca, maat_vc_digest_sha384, merkle_b64u, iat, exp
    )
    iat_iso = _format_utc_iso(iat)
    unsigned_vc: dict[str, object] = {
        "@context": ["https://www.w3.org/ns/credentials/v2", "https://homouniversalis.ai/ns/zk-kya/v1"],
        "type": ["VerifiableCredential", "KnowYourAgentPassport"],
        "id": pid,
        "issuer": "did:web:homouniversalis.ai",
        "validFrom": iat_iso,
        "validUntil": _format_utc_iso(exp),
        "credentialSubject": {
            "id": agent_did,
            "agent_ed25519_pubkey_b64u": agent_ed25519_pubkey_b64u,
            "principal_commitment_b64u": comm_b64u,
            "jurisdiction_code": jur,
            "sca_assurance_level": sca,
            "maat_vc_digest_sha384": maat_vc_digest_sha384,
        },
        "hu_kya_meta": {
            "protocol_id": ZK_KYA_PROTOCOL_ID,
            "passport_id": pid,
            "issued_at_s": iat,
            "expires_at_s": exp,
            "kya_merkle_root_b64u": merkle_b64u,
        },
    }

    sig_msg = _signing_input(unsigned_vc)
    es256_sig = m1.p256_sign_es256_low_s(p256_priv, sig_msg)
    ed_sig = m1.ed25519_sign(issuer_ed25519_seed32, sig_msg)
    if type(es256_sig) is not bytes or len(es256_sig) != 64 or type(ed_sig) is not bytes or len(ed_sig) != 64:
        raise m1.CostZeroStopError("ERR_SIGN_OUTPUT_LEN")
    r_val, s_val = int.from_bytes(es256_sig[:32], "big"), int.from_bytes(es256_sig[32:], "big")
    if not (1 <= r_val < _P256_N and 1 <= s_val <= _P256_HALF_N):
        raise m1.CostZeroStopError("ERR_ES256_SIGN_NOT_LOW_S")

    clean_passport = sanitize_kya_payload_rule14(
        dict(
            unsigned_vc,
            proof={
                "type": "DualSovereignSignature2026",
                "created": iat_iso,
                "proofPurpose": "assertionMethod",
                "verificationMethod": "did:web:homouniversalis.ai#kya-dual-2026",
                "es256_sig_b64u": m1.b64url_encode(es256_sig),
                "ed25519_sig_b64u": m1.b64url_encode(ed_sig),
            },
        )
    )
    if not isinstance(clean_passport, dict):
        raise m1.CostZeroStopError("ERR_PASSPORT_TYPE")
    return clean_passport


def _validate_crl(revoked_passport_ids: Iterable[str] | None) -> list[str]:
    if revoked_passport_ids is None:
        return []
    if type(revoked_passport_ids) not in (list, tuple, set, frozenset):
        raise m1.CostZeroStopError("ERR_CRL_CONTAINER_TYPE")
    items = list(revoked_passport_ids)
    if len(items) > 4096 or any(
        type(x) is not str or not x.isascii() or not _RE_PASSPORT_ID.match(x) for x in items
    ):
        raise m1.CostZeroStopError("ERR_CRL_INVALID")
    return items


def verify_kya_agent_passport(
    passport: dict[str, object],
    issuer_p256_pub: bytes | tuple[int, int],
    issuer_ed25519_pub: bytes,
    now_s: int,
    revoked_passport_ids: Iterable[str] | None = None,
) -> dict[str, object]:
    """Verify a dual-signed W3C VC 2.0 Know-Your-Agent Passport fail-closed."""
    now_int = m1.require_exact_int(now_s)
    if not (0 <= now_int <= _MAX_TS):
        raise m1.CostZeroStopError("ERR_NOW_S_RANGE")
    norm_p256_pub = _normalize_p256_pub(issuer_p256_pub)
    _validate_ed25519_pub_bytes(issuer_ed25519_pub)
    crl_list = _validate_crl(revoked_passport_ids)
    if type(passport) is not dict:
        raise m1.CostZeroStopError("ERR_PASSPORT_NOT_DICT")

    pre_id = passport.get("id")
    pid_out = pre_id if (type(pre_id) is str and pre_id.isascii() and _RE_PASSPORT_ID.match(pre_id)) else ""

    def _reject(reason_code: str) -> dict[str, object]:
        return {"valid": len(reason_code) == 0, "reason": reason_code, "passport_id": pid_out}

    try:
        sanitized = sanitize_kya_payload_rule14(passport)
    except m1.CostZeroStopError as exc:
        if str(exc).startswith("ERR_"):
            return _reject("CRYPTO_ENCODING_INVALID")
        raise
    if not isinstance(sanitized, dict):
        return _reject("SCHEMA_NOT_DICT")

    raw_id = sanitized.get("id")
    pid_out = raw_id if (type(raw_id) is str and _RE_PASSPORT_ID.match(raw_id)) else ""
    if frozenset(sanitized) != _EXPECTED_TOP_KEYS:
        return _reject("SCHEMA_TOP_KEYS_MISMATCH")

    subj, meta, proof = sanitized["credentialSubject"], sanitized["hu_kya_meta"], sanitized["proof"]
    if (
        sanitized["@context"] != ["https://www.w3.org/ns/credentials/v2", "https://homouniversalis.ai/ns/zk-kya/v1"]
        or sanitized["type"] != ["VerifiableCredential", "KnowYourAgentPassport"]
        or type(sanitized["issuer"]) is not str
        or not _eq_ct(sanitized["issuer"], "did:web:homouniversalis.ai")
        or type(raw_id) is not str
        or not _RE_PASSPORT_ID.match(raw_id)
        or not isinstance(subj, dict)
        or not isinstance(meta, dict)
        or not isinstance(proof, dict)
        or frozenset(subj) != _EXPECTED_SUBJ_KEYS
        or frozenset(meta) != _EXPECTED_META_KEYS
        or frozenset(proof) != _EXPECTED_PROOF_KEYS
    ):
        return _reject("SCHEMA_STRUCTURE_MISMATCH")

    proto, meta_pid = meta["protocol_id"], meta["passport_id"]
    iat, exp, merkle_b64u = meta["issued_at_s"], meta["expires_at_s"], meta["kya_merkle_root_b64u"]
    if type(proto) is not str or not _eq_ct(proto, ZK_KYA_PROTOCOL_ID):
        return _reject("PROTOCOL_ID_MISMATCH")
    if type(meta_pid) is not str or not _eq_ct(meta_pid, raw_id):
        return _reject("META_PASSPORT_ID_MISMATCH")
    if type(iat) is not int or type(exp) is not int or iat < 0 or exp <= iat or exp > _MAX_TS or (exp - iat) > 31622400:
        return _reject("VALIDITY_WINDOW_INVALID")

    expected_from, expected_until = _format_utc_iso(iat), _format_utc_iso(exp)
    vf, vu = sanitized["validFrom"], sanitized["validUntil"]
    if type(vf) is not str or type(vu) is not str or not _eq_ct(vf, expected_from) or not _eq_ct(vu, expected_until):
        return _reject("ISO_TIMESTAMP_DESYNC")

    agent_did, agent_pub_b64u, comm_b64u, jur, sca, maat_hex = (
        subj["id"],
        subj["agent_ed25519_pubkey_b64u"],
        subj["principal_commitment_b64u"],
        subj["jurisdiction_code"],
        subj["sca_assurance_level"],
        subj["maat_vc_digest_sha384"],
    )
    if (
        not isinstance(agent_did, str)
        or not isinstance(agent_pub_b64u, str)
        or not isinstance(comm_b64u, str)
        or not isinstance(jur, str)
        or not isinstance(sca, str)
        or not isinstance(maat_hex, str)
        or not isinstance(merkle_b64u, str)
    ):
        return _reject("SUBJECT_FIELD_TYPES")
    if not jur.isascii() or not _RE_JURISDICTION.match(jur):
        return _reject("JURISDICTION_INVALID")
    if sca not in _ALLOWED_SCA:
        return _reject("SCA_ASSURANCE_INVALID")
    if not _RE_SHA384_HEX.match(maat_hex):
        return _reject("MAAT_DIGEST_INVALID")

    try:
        did_pub = _validate_and_extract_did(agent_did)
        agent_pub32 = _b64u_exact(agent_pub_b64u, (32,))
        _validate_ed25519_pub_bytes(agent_pub32)
        comm48 = _b64u_exact(comm_b64u, (48,))
        claimed_merkle = _b64u_exact(merkle_b64u, (48,))
        es256_sig = _b64u_exact(proof["es256_sig_b64u"], (64,))
        ed25519_sig = _b64u_exact(proof["ed25519_sig_b64u"], (64,))
    except m1.CostZeroStopError:
        return _reject("CRYPTO_ENCODING_INVALID")

    if did_pub is not None and not _eq_ct(did_pub, agent_pub32):
        return _reject("DID_KEY_BINDING_MISMATCH")
    if _eq_ct(agent_pub32, issuer_ed25519_pub):
        return _reject("SELF_ISSUED_KEY_COLLISION")

    maat48 = bytes.fromhex(maat_hex)
    if len(set(maat48)) < 4:
        return _reject("MAAT_DIGEST_DEGENERATE")
    if not _eq_ct(claimed_merkle, m1.rfc6962_merkle_root_sha384(_kya_leaves(comm48, maat48, agent_did, agent_pub32))):
        return _reject("MERKLE_ROOT_MISMATCH")

    expected_pid = _compute_passport_id(
        agent_did, agent_pub_b64u, comm_b64u, jur, sca, maat_hex, merkle_b64u, iat, exp
    )
    if not _eq_ct(raw_id, expected_pid):
        return _reject("PASSPORT_ID_BINDING_MISMATCH")

    if (
        proof["type"] != "DualSovereignSignature2026"
        or proof["proofPurpose"] != "assertionMethod"
        or proof["verificationMethod"] != "did:web:homouniversalis.ai#kya-dual-2026"
        or type(proof["created"]) is not str
        or not _eq_ct(str(proof["created"]), expected_from)
    ):
        return _reject("PROOF_METADATA_MISMATCH")

    revoked_hit = any(_eq_ct(rev_id, raw_id) for rev_id in crl_list)
    if revoked_hit:
        return _reject("PASSPORT_REVOKED")
    if now_int < iat:
        return _reject("PASSPORT_NOT_YET_VALID")
    if now_int >= exp:
        return _reject("PASSPORT_EXPIRED")

    r_val, s_val = int.from_bytes(es256_sig[:32], "big"), int.from_bytes(es256_sig[32:], "big")
    if not (1 <= r_val < _P256_N and 1 <= s_val <= _P256_HALF_N):
        return _reject("ES256_HIGH_S_OR_RANGE")
    if int.from_bytes(ed25519_sig[32:], "little") >= _ED_L:
        return _reject("ED25519_NONCANONICAL_S")

    sig_msg = _signing_input({k: v for k, v in sanitized.items() if k != "proof"})
    try:
        es256_ok = bool(m1.p256_verify_es256_low_s(norm_p256_pub, sig_msg, es256_sig))
        ed25519_ok = bool(m1.ed25519_verify(issuer_ed25519_pub, sig_msg, ed25519_sig))
    except Exception:
        return _reject("CRYPTO_VERIFY_EXCEPTION")

    if not es256_ok:
        return _reject("ES256_SIGNATURE_INVALID")
    if not ed25519_ok:
        return _reject("ED25519_SIGNATURE_INVALID")

    verified_ok = es256_ok and ed25519_ok and (not revoked_hit) and (iat <= now_int < exp) and _eq_ct(raw_id, expected_pid)
    return {
        "valid": verified_ok,
        "reason": "OK" if verified_ok else "VERIFICATION_FAILED",
        "passport_id": raw_id,
    }


def _b58_encode(raw: bytes) -> str:
    acc, chars = int.from_bytes(raw, "big"), []
    while acc > 0:
        acc, rem = divmod(acc, 58)
        chars.append(_B58_ALPHABET[rem])
    lead = len(raw) - len(raw.lstrip(b"\x00"))
    return ("1" * lead) + "".join(reversed(chars))


def _expect_cost_zero(fn: object, *args: object) -> bool:
    if not callable(fn):
        return bool(0)
    try:
        fn(*args)
    except m1.CostZeroStopError:
        return bool(1)
    return bool(0)


def run_self_tests() -> dict[str, object]:
    """Execute deterministic M1<->M2 boundary checks and kill 8/8 adversarial mutants (M01..M08)."""
    p256_priv = 0xC9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721
    p256_pub = (
        0x60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6,
        0x7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299,
    )
    p256_comp = bytes([0x02 | (p256_pub[1] & 1)]) + p256_pub[0].to_bytes(32, "big")
    ed_seed = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    ed_pub = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    ag_pub = bytes.fromhex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")
    ag_pub_b64u = m1.b64url_encode(ag_pub)
    ag_did = "did:key:z" + _b58_encode(b"\xed\x01" + ag_pub)

    salt_b64u = m1.b64url_encode(hashlib.sha384(b"HU-M2-SELFTEST-BLINDING-SALT-2026").digest()[:32])
    maat_hex = hashlib.sha384(b"HU-MAAT-W3C-VC-DIGNITY-ANCHOR-2026").hexdigest()

    jcs_p = m1.canonicalize_jcs({"\ue000": 1, "\U00010000": 2})
    jcs_ok = jcs_p.find("\U00010000".encode()) < jcs_p.find("\ue000".encode())

    clean_ok = sanitize_kya_payload_rule14(
        {
            "vvk_ref": "VVK-7F9A-4C2D",
            "agent_did": "did:web:homouniversalis.ai:agents:viveka",
            "passport_id": "kya-" + ("a1" * 16),
            "tier": 2,
            "active": bool(1),
        }
    )
    comm = mint_zk_principal_commitment("VVK-7F9A-4C2D", "ES-CT", "SCA_L3_PQC", salt_b64u)
    iat_s, exp_s = 1790000000, 1790086400
    passport = issue_kya_agent_passport(ag_did, ag_pub_b64u, comm, maat_hex, iat_s, exp_s, p256_priv, ed_seed)
    res_t = verify_kya_agent_passport(passport, p256_pub, ed_pub, iat_s + 60, [])
    res_c = verify_kya_agent_passport(passport, p256_comp, ed_pub, iat_s + 60, ())

    leaves = _kya_leaves(_b64u_exact(comm["commitment_b64u"], (48,)), bytes.fromhex(maat_hex), ag_did, ag_pub)
    lh = [hashlib.sha384(b"\x00" + lf).digest() for lf in leaves]
    m_root = hashlib.sha384(b"\x01" + hashlib.sha384(b"\x01" + lh[0] + lh[1]).digest() + lh[2]).digest()
    proof_ok = all(
        m1.verify_rfc6962_inclusion_proof_sha384(
            leaves[i], i, 3, m1.rfc6962_inclusion_proof_sha384(leaves, i), m_root
        )
        for i in range(3)
    )
    baseline_ok = (
        jcs_ok
        and isinstance(clean_ok, dict)
        and bool(res_t["valid"])
        and bool(res_c["valid"])
        and _eq_ct(m_root, m1.rfc6962_merkle_root_sha384(leaves))
        and proof_ok
    )

    dyn_tok = "sk_live_" + "9xKmPqR7vT2wYz4A8bCd"
    pii_cases = (
        {"note": "alice@example.org"},
        {"note": "a\uff20b.io"},
        {"pct": "%61%40%62%2e%63%6f"},
        {"smuggled": m1.b64url_encode(b"bob@a.co")},
        {"auth": dyn_tok},
        {"splice": "bobVVK-7F9A-4C2D@evil.co"},
        {"iban": "de89370400440532013000"},
        {"tel_ref": "555.123.4567"},
        {"pay_ref": "4111.1111.1111.1111"},
        {"did": "did:web:homouniversalis.ai:agents:" + dyn_tok},
        {"did_pct": "did%3Aweb%3Ahomouniversalis.ai"},
        {"email": "VVK-7F9A-4C2D"},
    )
    cyc: list[object] = []
    cyc.append(cyc)
    trojan_cases = (
        {"did": "did:web:a.ai/\u202e"},
        {"v": "VVK-AB\u200bCD-1234"},
        {"\uff41": 1, "a": 2},
        {"bomb": "\ufdfa" * 4000},
        cyc,
    )

    exp_exact = verify_kya_agent_passport(passport, p256_pub, ed_pub, exp_s)
    pre_iat = verify_kya_agent_passport(passport, p256_pub, ed_pub, iat_s - 1)
    pid = str(passport["id"])
    rev_res = verify_kya_agent_passport(passport, p256_pub, ed_pub, iat_s + 60, [pid])

    proof_orig = passport["proof"]
    subj_orig = passport["credentialSubject"]
    assert isinstance(proof_orig, dict) and isinstance(subj_orig, dict)

    raw_es = _b64u_exact(proof_orig["es256_sig_b64u"], (64,))
    high_s = raw_es[:32] + (_P256_N - int.from_bytes(raw_es[32:], "big")).to_bytes(32, "big")
    res_hi = verify_kya_agent_passport(
        dict(passport, proof=dict(proof_orig, es256_sig_b64u=m1.b64url_encode(high_s))), p256_pub, ed_pub, iat_s + 60
    )
    res_b64 = verify_kya_agent_passport(
        dict(passport, proof=dict(proof_orig, es256_sig_b64u="bad_b64u")), p256_pub, ed_pub, iat_s + 60
    )

    raw_ed = bytearray(_b64u_exact(proof_orig["ed25519_sig_b64u"], (64,)))
    raw_ed[0] ^= 1
    res_ed = verify_kya_agent_passport(
        dict(passport, proof=dict(proof_orig, ed25519_sig_b64u=m1.b64url_encode(bytes(raw_ed)))),
        p256_pub,
        ed_pub,
        iat_s + 60,
    )
    flip_maat = ("0" if maat_hex[0] != "0" else "1") + maat_hex[1:]
    res_maat = verify_kya_agent_passport(
        dict(passport, credentialSubject=dict(subj_orig, maat_vc_digest_sha384=flip_maat)),
        p256_pub,
        ed_pub,
        iat_s + 60,
    )

    weak_salt = m1.b64url_encode(b"\x01" * 32)
    comm_no_sca = {k: v for k, v in comm.items() if k != "sca_assurance_level"}
    res_sca = verify_kya_agent_passport(
        dict(passport, credentialSubject=dict(subj_orig, sca_assurance_level="SCA_L1_NONE")),
        p256_pub,
        ed_pub,
        iat_s + 60,
    )

    checks: dict[str, bool] = {
        "M01_raw_pii_leak": all(_expect_cost_zero(sanitize_kya_payload_rule14, c) for c in pii_cases),
        "M02_unicode_bidi_trojan": all(_expect_cost_zero(sanitize_kya_payload_rule14, c) for c in trojan_cases),
        "M03_expired_passport": (
            not bool(exp_exact["valid"])
            and exp_exact["reason"] == "PASSPORT_EXPIRED"
            and not bool(pre_iat["valid"])
            and pre_iat["reason"] == "PASSPORT_NOT_YET_VALID"
            and _expect_cost_zero(verify_kya_agent_passport, passport, p256_pub, ed_pub, bool(1))
        ),
        "M04_revoked_passport_id": (
            not bool(rev_res["valid"])
            and rev_res["reason"] == "PASSPORT_REVOKED"
            and _expect_cost_zero(verify_kya_agent_passport, passport, p256_pub, ed_pub, iat_s + 60, pid)
            and _expect_cost_zero(verify_kya_agent_passport, passport, p256_pub, ed_pub, iat_s + 60, ["bad-id"])
        ),
        "M05_high_s_es256": (
            not bool(res_hi["valid"])
            and res_hi["reason"] == "ES256_HIGH_S_OR_RANGE"
            and not bool(res_b64["valid"])
            and res_b64["reason"] == "CRYPTO_ENCODING_INVALID"
        ),
        "M06_forged_ed25519_sig": (not bool(res_ed["valid"])) and (not bool(res_maat["valid"])),
        "M07_malformed_vvk_id": (
            _expect_cost_zero(mint_zk_principal_commitment, "VVK-123-4567", "ES", "SCA_L2", salt_b64u)
            and _expect_cost_zero(mint_zk_principal_commitment, "VVK-\u0410BCD-1234", "ES", "SCA_L2", salt_b64u)
            and _expect_cost_zero(mint_zk_principal_commitment, "VVK-7F9A-4C2D", "ES", "SCA_L2", weak_salt)
        ),
        "M08_missing_sca_assurance": (
            _expect_cost_zero(mint_zk_principal_commitment, "VVK-7F9A-4C2D", "ES", "", salt_b64u)
            and _expect_cost_zero(mint_zk_principal_commitment, "VVK-7F9A-4C2D", "ES", "SCA_L1", salt_b64u)
            and _expect_cost_zero(
                issue_kya_agent_passport, ag_did, ag_pub_b64u, comm_no_sca, maat_hex, iat_s, exp_s, p256_priv, ed_seed
            )
            and not bool(res_sca["valid"])
        ),
    }

    mutants_killed = sum(1 for passed in checks.values() if passed)
    all_passed = baseline_ok and (mutants_killed == len(checks)) and (len(checks) == 8)
    return {
        "protocol_id": ZK_KYA_PROTOCOL_ID,
        "baseline_ok": baseline_ok,
        "mutants_killed": mutants_killed,
        "total_mutants": len(checks),
        "checks": checks,
        "all_passed": all_passed,
    }


if __name__ == "__main__":
    res = run_self_tests()
    assert res["all_passed"] is bool(1)
    print(json.dumps(res, indent=2))
