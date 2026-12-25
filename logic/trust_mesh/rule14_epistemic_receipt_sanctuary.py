# SPDX-FileCopyrightText: 2026 David Porto Baraldés (Homo Universalis / Viveka)
# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import base64, hashlib, hmac, json, re, sys, unicodedata
sys.path.append(__file__.rsplit("/", 1)[0] + "/../..")
from collections.abc import Mapping, Sequence
from fractions import Fraction

from logic.trust_mesh import jcs_p256_ed25519_merkle_kernel as kernel

__all__ = "EPISTEMIC_SANCTUARY_PROTOCOL_ID redact_pii_and_secrets_rule14 issue_signed_tool_execution_receipt verify_prose_claims_against_receipts run_self_tests".split()

EPISTEMIC_SANCTUARY_PROTOCOL_ID = "HU-RULE14-EPISTEMIC-SANCTUARY-v1.0"

_MAX_SAFE_JCS_INT, _MAX_DEPTH, _MAX_NODES, _MAX_STR_LEN, _MAX_TOTAL_BYTES, _MAX_B64_SPANS, _MAX_B64_PROBES, _MAX_B64_BYTES, _MAX_EMITTED_TOKENS, _MAX_RECEIPTS, _MAX_TRUSTED_KEYS = (
    9007199254740991, 48, 8192, 131072, 262144, 256, 2048, 65536, 512, 256, 256
)
_DOMAIN_IN, _DOMAIN_OUT, _DOMAIN_SIG, _DOMAIN_SALT_FP, _DOMAIN_PUB_FP, _DOMAIN_RCPT_ID = (
    b"HU-TOOL-IN-v1|", b"HU-TOOL-OUT-v1|", b"HU-EPISTEMIC-RECEIPT-SIG-v1|",
    b"HU-RULE14-SALT-FP-v1|", b"HU-RULE14-PUB-FP-v1|", b"HU-RULE14-RCPT-ID-v1|",
)
_ED_P = (1 << 255) - 19
_ED_D = (-121_665 * pow(121_666, _ED_P - 2, _ED_P)) % _ED_P
_ED_BY = (4 * pow(5, _ED_P - 2, _ED_P)) % _ED_P
_ED_BX = 15112221349535400772501151409588531511454012693041857206046113283949847762202

(_RE_TOK, _RE_TOK_EXACT, _RE_TOK_CAND, _RE_RCPT_EXACT, _RE_RCPT_CAND,
 _RE_HEX96, _RE_ID, _RE_ESC, _RE_B64, _RE_PAN, _RE_IBAN) = map(re.compile, (
    r"sha384:[0-9a-f]{16}(?![0-9a-fA-F])", r"\Asha384:[0-9a-f]{16}\Z", r"(?i)sha384:[0-9a-z_]{1,48}",
    r"\Arcpt_[0-9a-f]{24}\Z", r"(?i)rcpt_[0-9a-z_]+", r"\A[0-9a-f]{96}\Z", r"\A[A-Za-z0-9._:/-]{1,128}\Z",
    r"%([0-9A-Fa-f]{2})|\\u([0-9A-Fa-f]{4})",
    r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{16,16384}={0,2}(?![A-Za-z0-9+/_=-])",
    r"(?<!\d)\d(?:[ -]?\d){12,18}(?!\d)", r"\b[A-Za-z]{2}\d{2}(?: ?[A-Za-z0-9]){11,30}\b",
))

_SECRET_CATS = frozenset("SECRET BEARER URI_CRED".split())
_SECRET_KEY_NORMS = frozenset("apikey secret token password passwd pwd authorization auth authtoken bearer privatekey privkey clientsecret accesskey accesstoken refreshtoken sessionkey sessiontoken cookie setcookie xapikey credential credentials ssn taxid pin cvv cvc seed mnemonic signingkey".split())
_SECRET_KEY_SUBS = tuple("secret password passwd apikey privatekey privkey accesstoken refreshtoken authtoken clientsecret bearer authorization credential signingkey mnemonic".split())

_PATTERNS = tuple((cat, pr, re.compile(rx)) for pr, (cat, rx) in enumerate((
    ("PRIVATE_KEY", r"-----BEGIN [A-Z0-9 ]{0,32}PRIVATE KEY-----[\s\S]{1,16384}?-----END [A-Z0-9 ]{0,32}PRIVATE KEY-----"),
    ("URI_CRED", r"[A-Za-z][A-Za-z0-9+.-]{1,15}://[^\s:@/?#]{1,128}:[^\s/?#]{1,256}@[^\s@/?#]{1,256}"),
    ("BEARER", r"(?i)\b(?:bearer|basic)\s+[A-Za-z0-9:._~+/=-]{8,2048}"),
    ("SECRET", r"\b(?:[srp]k_(?:live|test)_[A-Za-z0-9]{16,128}|gh[pousr]_[A-Za-z0-9]{20,128}|github_pat_[A-Za-z0-9_]{20,128}|A[KS]IA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|xox[baprs]-[0-9A-Za-z-]{16,128}|eyJ[A-Za-z0-9_-]{10,1024}\.eyJ[A-Za-z0-9_-]{10,2048}\.[A-Za-z0-9_-]{10,1024})"),
    ("SECRET", r"(?i)\b(?:api[_-]?key|secret|password|passwd|pwd|access[_-]?token|refresh[_-]?token|client[_-]?secret|auth[_-]?token)['\"]?\s*[:=]\s*(?:\"[^\"\r\n]{1,512}\"|'[^'\r\n]{1,512}'|[^\s'\",;&]{4,512})"),
    ("EMAIL", r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,128}\.[A-Za-z]{2,24}(?![A-Za-z0-9_%+-]|\.[A-Za-z0-9])"),
    ("SSN", r"\b(?!000|666|9\d\d)\d{3}[- ](?!00)\d{2}[- ](?!0000)\d{4}\b"),
    ("IPV4", r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b"),
    ("PHONE", r"(?<!\w)\+\d{1,3}[ -]?(?:\(\d{1,4}\)[ -]?)?\d{2,4}[ -]?\d{3,4}[ -]?\d{3,4}\b"),
)))

_BODY_FIELDS = tuple("protocol_id receipt_id session_id tool_name call_id status issued_at_s ttl_s expires_at_s salt_fp signer_key_id signer_pub_b64 signer_pub_fp input_sanitized output_sanitized emitted_tokens merkle_tree_size merkle_root_hex merkle_audit_paths_hex".split())
_RECEIPT_BODY_KEYS = frozenset(_BODY_FIELDS)
_RECEIPT_ALL_KEYS = _RECEIPT_BODY_KEYS | {"signature_b64"}


class CostZeroStopError(ValueError):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def _chk(cond, code):
    if not cond:
        raise CostZeroStopError(code)


def _exact_int(v, code="E_TYPE", lo=-_MAX_SAFE_JCS_INT, hi=_MAX_SAFE_JCS_INT):
    _chk(type(v) is int and lo <= v <= hi, code)
    return v


def _ct_eq_str(a, b):
    return type(a) is str and type(b) is str and a.isascii() and b.isascii() and hmac.compare_digest(a.encode(), b.encode())


def _has_surr(s):
    return any(0xD800 <= ord(c) <= 0xDFFF for c in s)


def _vstr(v, code="E_STR", max_len=_MAX_STR_LEN):
    _chk(type(v) is str and len(v) <= max_len and not _has_surr(v), code)
    return v


def _vid(v, code="E_BAD_ID"):
    _chk(_RE_ID.match(_vstr(v, code, 128)), code)
    return v


def _vsalt(salt):
    _chk(type(salt) is bytes and 16 <= len(salt) <= 1024 and len(set(salt)) >= 2, "E_BAD_SALT")
    return salt


def _tok(salt, cat, piece):
    _chk(not _has_surr(piece), "E_SURROGATE")
    return "sha384:" + hmac.new(salt, f"{cat}|{piece}".encode(), hashlib.sha384).hexdigest()[:16]


def _fp16(domain, data):
    return "sha384:" + hashlib.sha384(domain + data).hexdigest()[:16]


def _b64e(raw):
    return base64.b64encode(raw).decode()


def _b64d(s, exp_len, code):
    _chk(type(s) is str and s.isascii() and not (len(s) & 3), code)
    try:
        raw = base64.b64decode(s, validate=True)
    except Exception:
        raise CostZeroStopError(code)
    _chk(len(raw) == exp_len and _ct_eq_str(_b64e(raw), s), code)
    return raw


def _ed_add(p1, p2):
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a, b, c, d = (y1 - x1) * (y2 - x2), (y1 + x1) * (y2 + x2), 2 * _ED_D * t1 * t2, 2 * z1 * z2
    e, f, g, h = b - a, d - c, d + c, b + a
    return (e * f) % _ED_P, (g * h) % _ED_P, (f * g) % _ED_P, (e * h) % _ED_P


def _ed25519_pub(seed32):
    dg = bytearray(hashlib.sha512(seed32).digest()[:32])
    dg[0] &= 248
    dg[31] = (dg[31] & 63) | 64
    sc, acc, cur = int.from_bytes(dg, "little"), (0, 1, 1, 0), (_ED_BX, _ED_BY, 1, (_ED_BX * _ED_BY) % _ED_P)
    while sc:
        if sc & 1:
            acc = _ed_add(acc, cur)
        cur, sc = _ed_add(cur, cur), sc >> 1
    x, y, z, _ = acc
    iz = pow(z, _ED_P - 2, _ED_P)
    return (((y * iz) % _ED_P) | ((((x * iz) % _ED_P) & 1) << 255)).to_bytes(32, "little")


def _luhn_ok(cand):
    ds = [ord(c) - 48 for c in cand if "0" <= c <= "9"]
    return 13 <= len(ds) <= 19 and len(set(ds)) > 1 and sum(d * 2 - 9 * (d > 4) if (i ^ len(ds)) & 1 == 0 else d for i, d in enumerate(ds)) % 10 == 0


def _iban_ok(cand):
    s = cand.replace(" ", "").upper()
    if not (15 <= len(s) <= 34 and s.isalnum()):
        return False
    rem = 0
    for ch in s[4:] + s[:4]:
        o = ord(ch)
        rem = (rem * 10 + o - 48 if o <= 57 else rem * 100 + o - 55) % 97
    return rem == 1


def _nfkc_strip(chars, spans):
    oc, os_ = [], []
    for ch, sp in zip(chars, spans):
        if unicodedata.category(ch) not in ("Cf", "Mn"):
            for nch in unicodedata.normalize("NFKC", ch):
                if unicodedata.category(nch) not in ("Cf", "Mn"):
                    oc.append(nch)
                    os_.append(sp)
            _chk(len(oc) <= _MAX_STR_LEN * 2, "E_SIZE_LIMIT")
    return oc, os_


def _fold(s):
    if s.isascii() and "%" not in s and "\\u" not in s and all(32 <= ord(c) < 127 for c in s):
        return s, None
    chars, spans = _nfkc_strip(list(s), [(i, i + 1) for i in range(len(s))])
    for _ in range(3):
        cur = "".join(chars)
        if "%" not in cur and "\\u" not in cur:
            break
        nc, ns, pos, chg = [], [], 0, False
        for m in _RE_ESC.finditer(cur):
            ms, me = m.span()
            nc.extend(chars[pos:ms])
            ns.extend(spans[pos:ms])
            g2, cp = m.group(1), int(m.group(1) or m.group(2), 16)
            if 0xD800 <= cp <= 0xDFFF or (g2 is not None and cp > 0x7F):
                nc.extend(chars[ms:me])
                ns.extend(spans[ms:me])
            else:
                nc.append(chr(cp))
                ns.append((spans[ms][0], spans[me - 1][1]))
                chg = True
            pos = me
        if not chg:
            break
        chars, spans = _nfkc_strip(nc + chars[pos:], ns + spans[pos:])
    return "".join(chars), spans


def _knorm(k):
    return "".join(c for c in _fold(k)[0].lower() if "a" <= c <= "z" or "0" <= c <= "9")


def _dec_b64_cand(tok):
    st = tok.rstrip("=")
    rem = len(st) & 3
    if rem == 1:
        return None
    try:
        txt = base64.b64decode((st.replace("-", "+").replace("_", "/") + "=" * ((4 - rem) & 3)).encode(), validate=True).decode()
    except Exception:
        return None
    return txt if txt and not _has_surr(txt) and sum(c.isprintable() or c in "\r\n\t" for c in txt) * 5 >= len(txt) * 4 else None


def _folded_hits(folded, inc_b64, b64_b, exempt):
    hits = [(m.start(), m.end(), pr, cat) for cat, pr, pat in _PATTERNS for m in pat.finditer(folded) if m.start() < m.end()]
    hits += [(m.start(), m.end(), 9, "PAN") for m in _RE_PAN.finditer(folded) if _luhn_ok(m.group(0))]
    hits += [(m.start(), m.end(), 10, "IBAN") for m in _RE_IBAN.finditer(folded) if _iban_ok(m.group(0))]
    if inc_b64:
        probes = 0
        for m in _RE_B64.finditer(folded):
            ms, me = m.span()
            cand = m.group(0)
            if any(es <= ms and me <= ee for es, ee in exempt if ee > ms) or (cand.isalpha() and cand.islower()) or ("-" in cand and "_" in cand):
                continue
            probes += 1
            _chk(probes <= _MAX_B64_PROBES and b64_b[1] + ((len(cand) * 3) >> 2) <= _MAX_B64_BYTES, "E_B64_LIMIT")
            dec = _dec_b64_cand(cand)
            if dec is not None:
                b64_b[0] += 1
                b64_b[1] += len(dec.encode())
                _chk(b64_b[0] <= _MAX_B64_SPANS and b64_b[1] <= _MAX_B64_BYTES, "E_B64_LIMIT")
                if _folded_hits(_fold(dec)[0], False, b64_b, ()):
                    hits.append((ms, me, 1, "B64_SECRET"))
    return hits


def _emit(emitted, tok):
    if emitted is not None:
        _chk(len(emitted) < _MAX_EMITTED_TOKENS, "E_TOKEN_LIMIT")
        emitted.append(tok)
    return tok


def _scan_text(raw, salt, emitted, b64_b):
    _vstr(raw)
    folded, spans = _fold(raw)
    exempt = []
    for m in _RE_TOK.finditer(folded):
        es, ee = m.span()
        if exempt and es <= exempt[-1][1]:
            exempt[-1] = (exempt[-1][0], max(exempt[-1][1], ee))
        else:
            exempt.append((es, ee))
    hits = _folded_hits(folded, True, b64_b, exempt)
    if not hits:
        return raw, []
    kf = lambda h: (h[0], h[0] - h[1], h[2])
    hits.sort(key=kf)
    rhits, ei = [], 0
    for hs, he, pr, cat in hits:
        while ei < len(exempt) and exempt[ei][1] <= hs:
            ei += 1
        if ei < len(exempt) and exempt[ei][0] <= hs and he <= exempt[ei][1] and cat not in _SECRET_CATS:
            continue
        rs, re_p = (hs, he) if spans is None else (spans[hs][0], spans[he - 1][1])
        if rs < re_p:
            rhits.append((rs, re_p, pr, cat))
    if not rhits:
        return raw, []
    rhits.sort(key=kf)
    chosen, last = [], 0
    for rs, re_p, _, cat in rhits:
        if rs >= last:
            chosen.append((cat, rs, re_p))
            last = re_p
    if salt is None:
        return raw, chosen
    parts, cur = [], 0
    for cat, rs, re_p in chosen:
        parts.extend((raw[cur:rs], _emit(emitted, _tok(salt, cat, raw[rs:re_p]))))
        cur = re_p
    parts.append(raw[cur:])
    return "".join(parts), chosen


def _is_fbox(v):
    return isinstance(v, Mapping) and len(v) == 1 and "__fraction__" in v and type(v["__fraction__"]) is str


def _prep_jcs(obj, allow_fbox, depth, st, seen, md=_MAX_DEPTH, mn=_MAX_NODES, mb=_MAX_TOTAL_BYTES):
    _chk(depth <= md, "E_DEPTH_LIMIT")
    st[0] += 1
    _chk(st[0] <= mn, "E_NODE_LIMIT")
    def bump(n):
        st[1] += n
        _chk(st[1] <= mb, "E_SIZE_LIMIT")
    t = type(obj)
    if obj is None or t is bool:
        return obj
    if t is int:
        return _exact_int(obj, "E_INT_RANGE")
    if t is Fraction:
        _chk(type(obj.numerator) is int and type(obj.denominator) is int, "E_TYPE")
        f = kernel.exact_fraction(Fraction(obj.numerator, obj.denominator))
        _chk(f.numerator.bit_length() <= 1024 and f.denominator.bit_length() <= 1024, "E_FRACTION_RANGE")
        if f.denominator == 1:
            return _exact_int(f.numerator, "E_INT_RANGE")
        rat = kernel.format_rational(f)
        bump(len(rat))
        return {"__fraction__": rat}
    if t is str:
        bump(len(_vstr(obj).encode()))
        return obj
    _chk(not isinstance(obj, (str, Fraction, int, bytes, bytearray, memoryview, range)), "E_TYPE")
    oid = id(obj)
    _chk(oid not in seen, "E_CYCLE")
    if isinstance(obj, Mapping):
        if allow_fbox and _is_fbox(obj):
            rr = _vstr(obj["__fraction__"], "E_STR", 1024)
            try:
                f = kernel.exact_fraction(rr)
            except Exception:
                raise CostZeroStopError("E_FRACTION_BOX")
            _chk(f.denominator != 1 and f.numerator.bit_length() <= 1024 and f.denominator.bit_length() <= 1024 and kernel.format_rational(f) == rr, "E_FRACTION_BOX")
            bump(len(rr))
            return {"__fraction__": rr}
        seen.add(oid)
        try:
            items = []
            for k, v in obj.items():
                _vstr(k, "E_KEY_TYPE" if type(k) is not str else "E_KEY_STR", 4096)
                _chk(k != "__fraction__", "E_RESERVED_KEY")
                bump(len(k.encode()))
                items.append((k.encode("utf-16-be"), k, v))
            items.sort(key=lambda x: x[0])
            return {k: _prep_jcs(v, allow_fbox, depth + 1, st, seen, md, mn, mb) for _, k, v in items}
        finally:
            seen.remove(oid)
    if isinstance(obj, Sequence):
        seen.add(oid)
        try:
            return [_prep_jcs(it, allow_fbox, depth + 1, st, seen, md, mn, mb) for it in obj]
        finally:
            seen.remove(oid)
    raise CostZeroStopError("E_TYPE")


def _jcs_bytes(obj, allow_fbox=True, big=False):
    md, mn, mb = (_MAX_DEPTH + 4, _MAX_NODES * 2 + 1024, _MAX_TOTAL_BYTES * 2 + 65536) if big else (_MAX_DEPTH, _MAX_NODES, _MAX_TOTAL_BYTES)
    raw = kernel.canonicalize_jcs(_prep_jcs(obj, allow_fbox, 0, [0, 0], set(), md, mn, mb), max_depth=md + 4, max_nodes=mn * 2)
    return raw if type(raw) is bytes else raw.encode()


def _walk_io(node, salt, sctx, emitted, found, b64_b, depth):
    _chk(depth <= _MAX_DEPTH, "E_DEPTH_LIMIT")
    fbox = type(node) is dict and _is_fbox(node)
    if type(node) is dict and not fbox:
        fseen, kseen, out = set(), set(), {}
        for k, v in sorted(node.items(), key=lambda kv: kv[0].encode("utf-16-be")):
            fk = _knorm(k)
            if fk:
                _chk(fk not in fseen, "E_KEY_COLLISION")
                fseen.add(fk)
            sk, kh = _scan_text(k, salt, emitted, b64_b)
            if salt is None:
                _chk(not kh, "E_SMUGGLED_PII")
                if found is not None:
                    found.update(m.group(0) for m in _RE_TOK.finditer(k))
            else:
                _chk(sk not in kseen, "E_KEY_COLLISION")
            kseen.add(sk)
            out[sk] = _walk_io(v, salt, sctx or fk in _SECRET_KEY_NORMS or any(u in fk for u in _SECRET_KEY_SUBS), emitted, found, b64_b, depth + 1)
        return out
    if type(node) is list:
        return [_walk_io(it, salt, sctx, emitted, found, b64_b, depth + 1) for it in node]
    if sctx:
        if salt is None:
            _chk(type(node) is str and _RE_TOK_EXACT.match(node), "E_SMUGGLED_PII")
            if found is not None:
                found.add(node)
            return node
        return _emit(emitted, _tok(salt, "SECRET_KEY", node["__fraction__"] if fbox else (node if type(node) is str else _jcs_bytes(node).decode())))
    if fbox:
        return {"__fraction__": node["__fraction__"]}
    if type(node) is str:
        ss, sh = _scan_text(node, salt, emitted, b64_b)
        if salt is None:
            _chk(not sh, "E_SMUGGLED_PII")
            if found is not None:
                found.update(m.group(0) for m in _RE_TOK.finditer(node))
        return ss
    return node


def redact_pii_and_secrets_rule14(payload: object, *, salt: bytes) -> dict[str, object]:
    vs, emitted = _vsalt(salt), []
    san = _walk_io(_prep_jcs(payload, False, 0, [0, 0], set()), vs, False, emitted, None, [0, 0], 0)
    return dict(zip(
        ("protocol_id", "sanitized", "emitted_tokens", "redaction_count", "salt_fp"),
        (EPISTEMIC_SANCTUARY_PROTOCOL_ID, san, list(dict.fromkeys(emitted)), len(emitted), _fp16(_DOMAIN_SALT_FP, vs)),
    ))


def _b48(v):
    if type(v) is bytes and len(v) == 48:
        return v
    if type(v) is str and _RE_HEX96.match(v):
        return bytes.fromhex(v)
    raise CostZeroStopError("E_MERKLE_BUILD")


def _merkle2(d0, d1):
    tree = kernel.build_rfc6962_sha384_tree([d0, d1])
    h0, h1 = hashlib.sha384(b"\x00" + d0).digest(), hashlib.sha384(b"\x00" + d1).digest()
    exp_r = hashlib.sha384(b"\x01" + h0 + h1).digest()
    rb = _b48(tree) if type(tree) in (bytes, str) else (
        next((_b48(tree[k]) for k in ("root", "merkle_root", "root_hash", "root_hex") if k in tree), None)
        if isinstance(tree, Mapping) else (_b48(tree[0]) if isinstance(tree, Sequence) and tree else None)
    )
    _chk(rb is not None and hmac.compare_digest(rb, exp_r) and kernel.verify_rfc6962_sha384_inclusion(d0, rb, 0, 2, [h1]) and kernel.verify_rfc6962_sha384_inclusion(d1, rb, 1, 2, [h0]), "E_MERKLE_BUILD")
    return rb.hex(), [[h1.hex()], [h0.hex()]]


def _rcpt_id(*parts):
    return "rcpt_" + hashlib.sha384(_DOMAIN_RCPT_ID + "|".join(map(str, parts)).encode()).hexdigest()[:24]


def issue_signed_tool_execution_receipt(
    *,
    session_id: str,
    tool_name: str,
    call_id: str,
    raw_input: object,
    raw_output: object,
    status: str = "OK",
    issued_at_s: int,
    ttl_s: int = 300,
    salt: bytes,
    signer_key_id: str,
    signer_seed: bytes,
    signer_pub: bytes | None = None,
) -> dict[str, object]:
    sid, tname, cid, kid = _vid(session_id, "E_BAD_SESSION_ID"), _vid(tool_name, "E_BAD_TOOL_NAME"), _vid(call_id, "E_BAD_CALL_ID"), _vid(signer_key_id, "E_BAD_KEY_ID")
    _chk(_vstr(status, "E_BAD_STATUS", 32) == "OK", "E_BAD_STATUS")
    iat, ttl = _exact_int(issued_at_s, "E_BAD_TIMESTAMP", 0), _exact_int(ttl_s, "E_BAD_TTL", 1)
    _chk(ttl <= _MAX_SAFE_JCS_INT - iat, "E_TTL_OVERFLOW")
    exp, vs = iat + ttl, _vsalt(salt)
    _chk(type(signer_seed) is bytes and len(signer_seed) in (32, 64), "E_BAD_KEY")
    seed32 = signer_seed[:32]
    pub32 = _ed25519_pub(seed32)
    _chk(len(signer_seed) == 32 or hmac.compare_digest(signer_seed[32:], pub32), "E_KEY_MISMATCH")
    if signer_pub is not None:
        _chk(type(signer_pub) is bytes and len(signer_pub) == 32, "E_BAD_KEY")
        _chk(hmac.compare_digest(signer_pub, pub32), "E_KEY_MISMATCH")
    ir, or_ = redact_pii_and_secrets_rule14(raw_input, salt=vs), redact_pii_and_secrets_rule14(raw_output, salt=vs)
    comb = list(dict.fromkeys([*ir["emitted_tokens"], *or_["emitted_tokens"]]))
    _chk(len(comb) <= _MAX_EMITTED_TOKENS, "E_TOKEN_LIMIT")
    in_s, out_s = ir["sanitized"], or_["sanitized"]
    rhex, apaths = _merkle2(_DOMAIN_IN + _jcs_bytes(in_s), _DOMAIN_OUT + _jcs_bytes(out_s))
    sfp, pfp = _fp16(_DOMAIN_SALT_FP, vs), _fp16(_DOMAIN_PUB_FP, pub32)
    body = dict(zip(_BODY_FIELDS, (
        EPISTEMIC_SANCTUARY_PROTOCOL_ID, _rcpt_id(sid, tname, cid, iat, exp, rhex, pfp, sfp),
        sid, tname, cid, "OK", iat, ttl, exp, sfp, kid, _b64e(pub32), pfp, in_s, out_s, comb, 2, rhex, apaths,
    )))
    smsg = _DOMAIN_SIG + _jcs_bytes(body, True, True)
    sig64 = kernel.ed25519_sign_pure(seed32, smsg)
    _chk(type(sig64) is bytes and len(sig64) == 64 and kernel.ed25519_verify_pure(pub32, smsg, sig64), "E_SIGN_FAIL")
    return {**body, "signature_b64": _b64e(sig64)}


def _is_seq(v):
    return isinstance(v, Sequence) and not isinstance(v, (str, bytes, bytearray))


def _verify_rcpt(rcpt, tmap, now_s, exp_sid, errs):
    if not isinstance(rcpt, Mapping) or set(rcpt.keys()) != _RECEIPT_ALL_KEYS:
        errs.add("E_BAD_RECEIPT")
        return None
    try:
        if not _ct_eq_str(_vstr(rcpt["protocol_id"], "E_BAD_RECEIPT", 128), EPISTEMIC_SANCTUARY_PROTOCOL_ID):
            errs.add("E_BAD_PROTOCOL")
            return None
        rid = _vstr(rcpt["receipt_id"], "E_BAD_RECEIPT", 64)
        sid, tname, cid, kid = (_vid(rcpt[k], "E_BAD_RECEIPT") for k in ("session_id", "tool_name", "call_id", "signer_key_id"))
        st, sfp, pfp = (_vstr(rcpt[k], "E_BAD_RECEIPT", 32) for k in ("status", "salt_fp", "signer_pub_fp"))
        _chk(_RE_RCPT_EXACT.match(rid) and _RE_TOK_EXACT.match(sfp) and _RE_TOK_EXACT.match(pfp), "E_BAD_RECEIPT")
        iat, ttl, exp = _exact_int(rcpt["issued_at_s"], "E_BAD_TTL", 0), _exact_int(rcpt["ttl_s"], "E_BAD_TTL", 1), _exact_int(rcpt["expires_at_s"], "E_BAD_TTL", 1)
        _chk(ttl <= _MAX_SAFE_JCS_INT - iat and exp == iat + ttl, "E_BAD_TTL")
        pub32, sig64 = _b64d(rcpt["signer_pub_b64"], 32, "E_BAD_RECEIPT"), _b64d(rcpt["signature_b64"], 64, "E_BAD_SIG")
        _chk(_ct_eq_str(pfp, _fp16(_DOMAIN_PUB_FP, pub32)), "E_BAD_RECEIPT")
        eraw = rcpt["emitted_tokens"]
        _chk(_is_seq(eraw) and len(eraw) <= _MAX_EMITTED_TOKENS, "E_BAD_RECEIPT")
        elist = list(eraw)
        _chk(len(set(elist)) == len(elist) and all(type(t) is str and _RE_TOK_EXACT.match(t) for t in elist), "E_BAD_RECEIPT")
        tsize, rhex, ap = _exact_int(rcpt["merkle_tree_size"], "E_BAD_MERKLE", 0, 16), _vstr(rcpt["merkle_root_hex"], "E_BAD_MERKLE", 128), rcpt["merkle_audit_paths_hex"]
        _chk(tsize == 2 and _RE_HEX96.match(rhex) and _is_seq(ap) and len(ap) == 2 and all(_is_seq(p) and len(p) == 1 and type(p[0]) is str and _RE_HEX96.match(p[0]) for p in ap), "E_BAD_MERKLE")
        pp = [[bytes.fromhex(ap[0][0])], [bytes.fromhex(ap[1][0])]]
        in_p, out_p = _prep_jcs(rcpt["input_sanitized"], True, 0, [0, 0], set()), _prep_jcs(rcpt["output_sanitized"], True, 0, [0, 0], set())
        _chk(_ct_eq_str(rid, _rcpt_id(sid, tname, cid, iat, exp, rhex, pfp, sfp)), "E_BAD_RECEIPT")
        bjcs, d0, d1 = _jcs_bytes({k: rcpt[k] for k in _RECEIPT_BODY_KEYS}, True, True), _DOMAIN_IN + _jcs_bytes(in_p), _DOMAIN_OUT + _jcs_bytes(out_p)
    except CostZeroStopError as exc:
        errs.add(exc.code if exc.code in {"E_BAD_TTL", "E_BAD_MERKLE", "E_BAD_SIG"} else "E_BAD_RECEIPT")
        return None
    pre, rb = len(errs), bytes.fromhex(rhex)
    errs.update(code for bad_c, code in (
        (kid not in tmap or not hmac.compare_digest(tmap[kid], pub32), "E_UNTRUSTED_KEY"),
        (not kernel.ed25519_verify_pure(pub32, _DOMAIN_SIG + bjcs, sig64), "E_BAD_SIG"),
        (not (kernel.verify_rfc6962_sha384_inclusion(d0, rb, 0, 2, pp[0]) and kernel.verify_rfc6962_sha384_inclusion(d1, rb, 1, 2, pp[1])), "E_BAD_MERKLE"),
        (st != "OK", "E_BAD_STATUS"),
        (exp_sid is not None and not _ct_eq_str(sid, exp_sid), "E_SESSION_MISMATCH"),
        (now_s < iat, "E_NOT_YET_VALID"),
        (now_s >= iat and now_s >= exp, "E_EXPIRED"),
    ) if bad_c)
    scanned, bad = set(), len(errs) > pre
    try:
        _walk_io(in_p, None, False, None, scanned, [0, 0], 0)
        _walk_io(out_p, None, False, None, scanned, [0, 0], 0)
    except CostZeroStopError as exc:
        errs.add("E_SMUGGLED_PII" if exc.code == "E_SMUGGLED_PII" else "E_BAD_RECEIPT")
        bad = True
    if any(t not in scanned for t in elist):
        errs.add("E_TOKEN_SET_MISMATCH")
        bad = True
    return None if (bad or len(errs) > pre) else (rid, sid, elist)


def verify_prose_claims_against_receipts(
    prose: str,
    *,
    receipts: Sequence[Mapping[str, object]],
    trusted_pubkeys: Mapping[str, bytes],
    now_s: int,
    expected_session_id: str | None = None,
    require_receipt_for_claims: bool = True,
) -> dict[str, object]:
    cp, cn = _vstr(prose, "E_BAD_PROSE", _MAX_STR_LEN), _exact_int(now_s, "E_BAD_TIMESTAMP", 0)
    _chk(type(require_receipt_for_claims) is bool, "E_TYPE")
    esid = _vid(expected_session_id, "E_BAD_SESSION_ID") if expected_session_id is not None else None
    _chk(_is_seq(receipts) and len(receipts) <= _MAX_RECEIPTS, "E_RECEIPT_LIMIT")
    _chk(isinstance(trusted_pubkeys, Mapping) and len(trusted_pubkeys) <= _MAX_TRUSTED_KEYS, "E_KEY_LIMIT")
    tmap = {}
    for k, v in trusted_pubkeys.items():
        _chk(type(v) is bytes and len(v) == 32, "E_BAD_KEY")
        tmap[_vid(k, "E_BAD_KEY_ID")] = v
    errs, seen_rids, vrids, vsess, toks_by_rid = set(), set(), [], set(), {}
    for rcpt in receipts:
        if isinstance(rcpt, Mapping) and type(rcpt.get("receipt_id")) is str:
            rrid = rcpt["receipt_id"]
            if rrid in seen_rids:
                errs.add("E_DUP_RECEIPT")
                continue
            seen_rids.add(rrid)
        res = _verify_rcpt(rcpt, tmap, cn, esid, errs)
        if res is not None:
            vrids.append(res[0])
            vsess.add(res[1])
            toks_by_rid[res[0]] = res[2]
    if esid is None and len(vsess) > 1:
        errs.add("E_SESSION_MISMATCH")
    pfindings = []
    try:
        pfindings = [dict(zip(("category", "start", "end"), t)) for t in _scan_text(cp, None, None, [0, 0])[1]]
        if pfindings:
            errs.add("E_PROSE_PII")
    except CostZeroStopError as exc:
        errs.add(exc.code)
    vset, crids = set(vrids), []
    for m in _RE_RCPT_CAND.finditer(cp):
        cand, ms = m.group(0), m.start()
        if (ms > 0 and (cp[ms - 1].isalnum() or cp[ms - 1] == "_")) or not _RE_RCPT_EXACT.match(cand):
            errs.add("E_UNVERIFIED_RECEIPT")
            continue
        if cand not in crids:
            crids.append(cand)
        if cand not in vset:
            errs.add("E_UNVERIFIED_RECEIPT")
    if require_receipt_for_claims and not crids:
        errs.add("E_MISSING_RECEIPT_CITATION")
    allowed, rtoks = {t for c in crids if c in vset for t in toks_by_rid.get(c, ())}, []
    for m in _RE_TOK_CAND.finditer(cp):
        cand = m.group(0)
        if not _RE_TOK_EXACT.match(cand):
            errs.add("E_UNBOUND_TOKEN")
            continue
        if cand not in rtoks:
            if len(rtoks) >= _MAX_EMITTED_TOKENS:
                errs.add("E_TOKEN_LIMIT")
                break
            rtoks.append(cand)
        if cand not in allowed:
            errs.add("E_UNBOUND_TOKEN")
    serrs = sorted(errs)
    return dict(zip(
        ("protocol_id", "valid", "error_codes", "verified_receipt_ids", "cited_receipt_ids", "referenced_tokens", "prose_pii_findings"),
        (EPISTEMIC_SANCTUARY_PROTOCOL_ID, not serrs, serrs, vrids, crids, rtoks, pfindings),
    ))


def _exp_stop(fn, code):
    try:
        fn()
    except CostZeroStopError as exc:
        return exc.code == code
    except Exception:
        return False
    return False


class _StrSub(str):
    pass


class _FracSub(Fraction):
    pass


def run_self_tests() -> dict[str, object]:
    h256 = lambda b: hashlib.sha256(b).digest()
    sa, salt = h256(b"hu-m5-seed-a"), h256(b"hu-m5-salt")
    pa, pb = _ed25519_pub(sa), _ed25519_pub(h256(b"hu-m5-seed-b"))
    sk, gh, mail, pan, iban = "sk_live_" + "A1b2" * 6, "ghp_" + "Z9y8X7" * 5, "alice.test@example.org", "4532015112830366", "GB82WEST12345698765432"
    red = lambda p, s=salt: redact_pii_and_secrets_rule14(p, salt=s)
    mk = lambda tn, cid, ri, ro, seed=sa, pub=None, iat=1000, ttl=300: issue_signed_tool_execution_receipt(
        session_id="sess-01", tool_name=tn, call_id=cid, raw_input=ri, raw_output=ro,
        issued_at_s=iat, ttl_s=ttl, salt=salt, signer_key_id="k1", signer_seed=seed, signer_pub=pub,
    )
    base = mk("mcp.ledger.audit", "c1", {"email": mail, "card": pan, "iban": iban, "uri": "https://svc:p%40ss@a1.example.com/v1", "ratio": Fraction(1, 3), "whole": Fraction(6, 2)}, {"result": "cleared", "trace_secret": sk}, seed=sa + pa, pub=pa)
    rid0, tok0, tr = base["receipt_id"], base["emitted_tokens"][0], {"k1": pa}
    gp = f"Verified {rid0} for {tok0}."
    vp = lambda p, rs, tk=tr, t=1150, sid=None: verify_prose_claims_against_receipts(p, receipts=rs, trusted_pubkeys=tk, now_s=t, expected_session_id=sid)
    ec = lambda *a, **kw: vp(*a, **kw)["error_codes"]
    gv = vp(gp, [base], sid="sess-01")
    checks = (bool(gv["valid"]) and not gv["error_codes"], base["input_sanitized"]["whole"] == 3 and base["input_sanitized"]["ratio"] == {"__fraction__": "1/3"}, all(x not in str(base) for x in (mail, sk, pan)))
    sstr = base["signature_b64"]
    sraw = bytearray(base64.b64decode(sstr))
    sraw[0] ^= 1
    al = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    same, oth, ft = mk("mcp.echo", "c2", {"x": 7}, {"x": 7}), mk("mcp.vault", "c9", {"secret": gh}, {"ok": 1}), "sha384:0123456789abcdef"
    ps = same["merkle_audit_paths_hex"]
    r3 = red({"apiKey": ft, "hdr": "Bearer " + ft, "jkv": '"api_key": "my spaced secret"', "q": "q=" + _b64e(sk.encode()), "note": ft})
    s3, fw = r3["sanitized"], "\uff53\uff4b_live_" + "Q9w8" * 6
    m4s = red({"msg": f"keep%ZZ {fw} bob%\u200b40example.org."})["sanitized"]["msg"]
    s5 = red({"b": base64.urlsafe_b64encode((("pad-" * 20) + gh).encode()).decode().rstrip("="), "p": f"c {pan} ok", "i": iban.lower(), "bp": "4532015112830367", "bi": "GB83WEST12345698765432"})["sanitized"]
    cyc = []
    cyc.append(cyc)
    muts = (
        _exp_stop(lambda: mk("t", "c", {}, {}, seed=sa + pb), "E_KEY_MISMATCH") and "E_BAD_SIG" in ec(gp, [{**base, "signature_b64": _b64e(bytes(sraw))}]) and "E_BAD_SIG" in ec(gp, [{**base, "signature_b64": sstr[:-3] + al[al.index(sstr[-3]) ^ 1] + "=="}]) and "E_UNTRUSTED_KEY" in ec(gp, [base], tk={"k1": pb}),
        ps[0] != ps[1] and "E_BAD_MERKLE" in ec(f"Echo {same['receipt_id']}", [{**same, "merkle_audit_paths_hex": [ps[1], ps[0]]}]),
        s3["apiKey"] != ft and ft not in s3["hdr"] and "spaced" not in s3["jkv"] and s3["q"].startswith("q=sha384:") and s3["note"] == ft and ft not in r3["emitted_tokens"] and _exp_stop(lambda: red("ok", b"x" * 16), "E_BAD_SALT"),
        _exp_stop(lambda: red({"\u200bapiKey": "1", "api_key": "2"}), "E_KEY_COLLISION") and m4s.startswith("keep%ZZ sha384:") and m4s.endswith(".") and "bob" not in m4s and fw not in m4s,
        s5["b"].startswith("sha384:") and s5["p"].endswith(" ok") and s5["i"].startswith("sha384:") and s5["bp"].isdigit() and s5["bi"].startswith("GB83"),
        all(_exp_stop(f, c) for f, c in ((lambda: red({"__fraction__": "1/3"}), "E_RESERVED_KEY"), (lambda: mk("t", "c", {}, {}, ttl=1 == 1), "E_BAD_TTL"), (lambda: red(_StrSub("hi")), "E_TYPE"), (lambda: red(_FracSub(1, 3)), "E_TYPE"), (lambda: red(cyc), "E_CYCLE"))),
        "E_EXPIRED" in ec(gp, [base], t=1300) and "E_NOT_YET_VALID" in ec(gp, [base], t=999) and _exp_stop(lambda: mk("t", "c", {}, {}, iat=_MAX_SAFE_JCS_INT, ttl=1), "E_TTL_OVERFLOW"),
        "E_UNBOUND_TOKEN" in ec(f"Cited {rid0} tok {oth['emitted_tokens'][0]}", [base, oth]) and "E_UNVERIFIED_RECEIPT" in ec(f"Cited x{rid0} and {rid0}.", [base]) and "E_PROSE_PII" in ec(f"Cited {rid0} leak {sk}.", [base]) and "E_DUP_RECEIPT" in ec(gp, [base, base]),
    )
    killed, passed = sum(map(bool, muts)), sum(map(bool, checks))
    return dict(zip(
        ("protocol_id", "kernel_protocol_id", "all_passed", "checks_passed", "checks_total", "mutants_killed", "mutants_total"),
        (EPISTEMIC_SANCTUARY_PROTOCOL_ID, kernel.MESH_KERNEL_PROTOCOL_ID, passed == len(checks) and killed == 8, passed, len(checks), killed, 8),
    ))


if __name__ == "__main__":
    res = run_self_tests()
    assert res["all_passed"] is True
    print(json.dumps(res))
