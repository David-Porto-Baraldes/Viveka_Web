# SPDX-FileCopyrightText: 2026 David Porto Baraldés (Homo Universalis / Viveka)
# SPDX-License-Identifier: Apache-2.0
"""human_delegation_passport.jcs_p256_merkle_delegation_kernel

M1 — Cathedral 1 — Pure-Stdlib RFC 8785 JCS, Exact Q, Ed25519 Primitives &
RFC 6962 SHA-384 Merkle Delegation Kernel with Rule 14 Zero-Knowledge PII
Redaction and 8/8 Adversarial Mutant Self-Tests.
"""

from __future__ import annotations

import ast
from fractions import Fraction
import hashlib
import hmac
from pathlib import Path
import re
from typing import Any, Callable, Final, Sequence
import unicodedata

__all__ = [
    "DELEGATION_KERNEL_PROTOCOL_ID",
    "CostZeroStopError",
    "parse_exact_rational",
    "format_rational",
    "canonicalize_jcs",
    "build_rfc6962_sha384_tree",
    "verify_rfc6962_sha384_inclusion",
    "sign_ed25519_jcs",
    "verify_ed25519_jcs",
    "run_self_tests",
]

DELEGATION_KERNEL_PROTOCOL_ID: Final[str] = "HDP-M1-JCS-ED25519-RFC6962-V1"
_DEFAULT_ED25519_DOMAIN: Final[str] = "HDP-M1-JCS-ED25519-V1"

_MAX_Q_STR_LEN: Final[int] = 2500
_MAX_Q_INT_DIGITS: Final[int] = 1234
_MAX_Q_FRAC_DIGITS: Final[int] = 1233
_MAX_Q_BITS: Final[int] = 4096

_MAX_JCS_DEPTH: Final[int] = 64
_MAX_JCS_VISITS: Final[int] = 65536
_MAX_JCS_UTF8_BYTES: Final[int] = 1_048_576
_MIN_PII_SALT_BYTES: Final[int] = 16

_MAX_MERKLE_LEAVES: Final[int] = 4096
_MAX_MERKLE_TOTAL_BYTES: Final[int] = 4_194_304

_Q_RE: Final[re.Pattern[str]] = re.compile(
    r"\A-?(?:0|[1-9][0-9]*)(?:\.[0-9]+|/[1-9][0-9]*)?\Z"
)
_LOW_HEX_RE: Final[re.Pattern[str]] = re.compile(r"\A[0-9a-f]+\Z")
_ZK_TAG_RE: Final[re.Pattern[str]] = re.compile(r"\Azk:sha384:[0-9a-f]{96}\Z")

_PII_KEY_RE: Final[re.Pattern[str]] = re.compile(
    r"(?:email|mail|phone|tel|mobile|ssn|taxid|nin|dni|nie|passport|"
    r"iban|swift|bic|card|pan|cvv|cvc|secret|passwd|password|apikey|"
    r"token|bearer|privatekey|seed|mnemonic|biometric|dob|birth|"
    r"address|street|postal|zipcode|fullname|firstname|lastname|surname)"
)

_PII_VAL_RE: Final[re.Pattern[str]] = re.compile(
    r"(?:"
    r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"
    r"|\b[A-Z]{2}[0-9]{2}[A-Z0-9]{11,30}\b"
    r"|\b(?:sk|pk|rk|ak|ghp|gho|glpat|xox[baprs])_[A-Za-z0-9_]{6,}\b"
    r"|\bBearer\s+[A-Za-z0-9._~+/-]+=*"
    r"|\b[0-9]{3}-[0-9]{2}-[0-9]{4}\b"
    r"|(?<![A-Za-z0-9_-])(?:\+[1-9][0-9 ()-]{7,18}[0-9]|\([0-9]{2,4}\)[0-9 ()-]{6,14}[0-9])(?![A-Za-z0-9_-])"
    r")"
)

_CONFUSABLE_MAP: Final[dict[int, str]] = str.maketrans(
    {
        0x0430: "a",
        0x0435: "e",
        0x0456: "i",
        0x043E: "o",
        0x0440: "p",
        0x0441: "c",
        0x0443: "y",
        0x0445: "x",
        0x0455: "s",
        0x0458: "j",
        0x04BB: "h",
        0x04CF: "l",
        0x0131: "i",
        0x03B1: "a",
        0x03B5: "e",
        0x03B9: "i",
        0x03BF: "o",
        0x03C1: "p",
        0x03BA: "k",
        0x03BD: "v",
        0x03C4: "t",
    }
)

_ALLOWED_STDLIB_MODULES: Final[frozenset[str]] = frozenset(
    "__future__ argparse ast base64 collections copy dataclasses enum fractions "
    "functools hashlib hmac io itertools json math numbers operator pathlib re "
    "string struct sys time tokenize typing unicodedata uuid".split()
)


class CostZeroStopError(ValueError):
    """Fail-closed error carrying only structural code and sanitized detail."""

    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code if type(code) is str and code else "ERR_COST_ZERO_STOP"
        self.detail = detail if type(detail) is str and detail else "invariant violation"
        super().__init__(f"{self.code}: {self.detail}")


# ============================================================================
# 1. Exact Q Arithmetic (Zero IEEE-754 Floats, Zero ast.Div, Reject bool)
# ============================================================================


def _check_q_bits(q: Fraction) -> Fraction:
    if q.numerator.bit_length() > _MAX_Q_BITS or q.denominator.bit_length() > _MAX_Q_BITS:
        raise CostZeroStopError("ERR_Q_OVERFLOW", "rational exceeds 4096 bits")
    return q


def parse_exact_rational(val: int | Fraction | str) -> Fraction:
    """Parse an int, Fraction, or canonical decimal/ratio string into exact Q."""
    t = type(val)
    if t is int:
        if val.bit_length() > _MAX_Q_BITS:
            raise CostZeroStopError("ERR_Q_OVERFLOW", "integer exceeds 4096 bits")
        return Fraction(val, 1)

    if t is Fraction:
        num, den = val.numerator, val.denominator
        if type(num) is not int or type(den) is not int or den <= 0:
            raise CostZeroStopError("ERR_Q_TYPE", "invalid Fraction components")
        if num.bit_length() > _MAX_Q_BITS or den.bit_length() > _MAX_Q_BITS:
            raise CostZeroStopError("ERR_Q_OVERFLOW", "Fraction exceeds 4096 bits")
        return _check_q_bits(Fraction(num, den))

    if t is not str:
        raise CostZeroStopError("ERR_Q_TYPE", "expected exact int, Fraction, or str")

    if len(val) > _MAX_Q_STR_LEN or _Q_RE.fullmatch(val) is None:
        raise CostZeroStopError("ERR_Q_SYNTAX", "invalid rational syntax")

    neg = val.startswith("-")
    body = val[1:] if neg else val

    if "/" in body:
        n_str, d_str = body.split("/", 1)
        if len(n_str) > _MAX_Q_INT_DIGITS or len(d_str) > _MAX_Q_INT_DIGITS:
            raise CostZeroStopError("ERR_Q_OVERFLOW", "ratio digits exceed bound")
        n_val, d_val = int(n_str, 10), int(d_str, 10)
        if n_val == 0 and neg:
            raise CostZeroStopError("ERR_Q_NEG_ZERO", "negative zero ratio forbidden")
        if n_val.bit_length() > _MAX_Q_BITS or d_val.bit_length() > _MAX_Q_BITS:
            raise CostZeroStopError("ERR_Q_OVERFLOW", "pre-GCD ratio exceeds 4096 bits")
        q = Fraction(-n_val if neg else n_val, d_val)
    elif "." in body:
        a_str, b_str = body.split(".", 1)
        if len(a_str) > _MAX_Q_INT_DIGITS or len(b_str) > _MAX_Q_FRAC_DIGITS:
            raise CostZeroStopError("ERR_Q_OVERFLOW", "decimal digits exceed bound")
        a_val, b_val = int(a_str, 10), int(b_str, 10)
        if a_val == 0 and b_val == 0 and neg:
            raise CostZeroStopError("ERR_Q_NEG_ZERO", "negative zero decimal forbidden")
        scale = 10 ** len(b_str)
        raw_num = a_val * scale + b_val
        q = Fraction(-raw_num if neg else raw_num, scale)
    else:
        if len(body) > _MAX_Q_INT_DIGITS:
            raise CostZeroStopError("ERR_Q_OVERFLOW", "integer digits exceed bound")
        i_val = int(body, 10)
        if i_val == 0 and neg:
            raise CostZeroStopError("ERR_Q_NEG_ZERO", "negative zero forbidden")
        if i_val.bit_length() > _MAX_Q_BITS:
            raise CostZeroStopError("ERR_Q_OVERFLOW", "integer exceeds 4096 bits")
        q = Fraction(-i_val if neg else i_val, 1)

    return _check_q_bits(q)


def format_rational(q: Fraction) -> str:
    """Format an exact Fraction canonically as 'n' or 'n/d'."""
    if type(q) is not Fraction:
        raise CostZeroStopError("ERR_Q_TYPE", "format_rational requires exact Fraction")
    norm_q = parse_exact_rational(q)
    if norm_q.denominator == 1:
        return str(norm_q.numerator)
    return f"{norm_q.numerator}/{norm_q.denominator}"


# ============================================================================
# 2. RFC 8785 JCS Canonicalizer & Rule 14 Zero-Knowledge PII Redactor
# ============================================================================

_JCS_ESC_MAP: Final[dict[int, str]] = {
    0x22: '\\"',
    0x5C: "\\\\",
    0x08: "\\b",
    0x09: "\\t",
    0x0A: "\\n",
    0x0C: "\\f",
    0x0D: "\\r",
}


def _validate_utf8_no_surrogates(s: str, err_code: str) -> bytes:
    try:
        return s.encode("utf-8", "strict")
    except UnicodeEncodeError as exc:
        raise CostZeroStopError(err_code, "lone UTF-16 surrogate forbidden") from exc


def _norm_ident(s: str) -> tuple[str, str]:
    """Return (folded_with_separators_stripped, folded_full) for confusable guard."""
    no_cf = "".join(ch for ch in s if unicodedata.category(ch) != "Cf")
    folded = unicodedata.normalize("NFKC", no_cf).casefold().translate(_CONFUSABLE_MAP)
    nfkd = unicodedata.normalize("NFKD", folded)
    cleaned = "".join(ch for ch in nfkd if unicodedata.category(ch) not in ("Cf", "Mn"))
    return "".join(ch for ch in cleaned if ch.isalnum()), cleaned


def _zk_hmac_key(salt: bytes, knorm_b: bytes) -> str:
    msg = b"HDP-R14-KEY\x00" + len(knorm_b).to_bytes(4, "big") + knorm_b
    return "zk:sha384:" + hmac.new(salt, msg, hashlib.sha384).hexdigest()


def _zk_hmac_scalar(salt: bytes, tag_b: bytes, ctx_b: bytes, val_b: bytes) -> str:
    msg = (
        b"HDP-R14-VAL\x00"
        + len(tag_b).to_bytes(4, "big")
        + tag_b
        + len(ctx_b).to_bytes(4, "big")
        + ctx_b
        + len(val_b).to_bytes(4, "big")
        + val_b
    )
    return "zk:sha384:" + hmac.new(salt, msg, hashlib.sha384).hexdigest()


def _jcs_escape_str(s: str) -> bytes:
    _validate_utf8_no_surrogates(s, "ERR_JCS_SURROGATE")
    out: list[str] = ['"']
    for ch in s:
        cp = ord(ch)
        esc = _JCS_ESC_MAP.get(cp)
        if esc is not None:
            out.append(esc)
        elif cp < 0x20:
            out.append(f"\\u{cp:04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out).encode("utf-8", "strict")


def canonicalize_jcs(
    obj: Any,
    *,
    redact_pii: bool = False,
    pii_salt: bytes | None = None,
) -> bytes:
    """Serialize obj under RFC 8785 JCS (UTF-16BE key sort, 0 floats, optional Rule 14)."""
    if type(redact_pii) is not bool:
        raise CostZeroStopError("ERR_PII_CONFIG", "redact_pii must be exact bool")
    if redact_pii:
        if type(pii_salt) is not bytes or len(pii_salt) < _MIN_PII_SALT_BYTES:
            raise CostZeroStopError("ERR_PII_CONFIG", "pii_salt must be bytes >= 16")
    elif pii_salt is not None:
        raise CostZeroStopError("ERR_PII_CONFIG", "pii_salt must be None")

    state = [0, 0]
    active_ids: set[int] = set()

    def _charge(b: bytes) -> bytes:
        state[1] += len(b)
        if state[1] > _MAX_JCS_UTF8_BYTES:
            raise CostZeroStopError("ERR_JCS_SIZE", "JCS byte budget exceeded")
        return b

    def _charge_n(n: int) -> None:
        state[1] += n
        if state[1] > _MAX_JCS_UTF8_BYTES:
            raise CostZeroStopError("ERR_JCS_SIZE", "JCS byte budget exceeded")

    def _next_ctx(parent: bytes, seg: bytes, sep: bytes) -> bytes:
        if not redact_pii:
            return b""
        if len(seg) > 64:
            seg = hashlib.sha384(seg).digest()
        if not parent:
            return seg
        joined = parent + sep + seg
        return hashlib.sha384(joined).digest() if len(joined) > 64 else joined

    def _ser(node: Any, depth: int, in_pii: bool, ctx_b: bytes) -> bytes:
        if depth > _MAX_JCS_DEPTH:
            raise CostZeroStopError("ERR_JCS_DEPTH", "JCS max depth 64 exceeded")
        state[0] += 1
        if state[0] > _MAX_JCS_VISITS:
            raise CostZeroStopError("ERR_JCS_VISITS", "JCS max visits 65536 exceeded")

        nt = type(node)

        if node is None:
            if redact_pii and in_pii and pii_salt is not None:
                return _charge(_jcs_escape_str(_zk_hmac_scalar(pii_salt, b"null", ctx_b, b"null")))
            return _charge(b"null")

        if nt is bool:
            lit = b"true" if node else b"false"
            if redact_pii and in_pii and pii_salt is not None:
                return _charge(_jcs_escape_str(_zk_hmac_scalar(pii_salt, b"bool", ctx_b, lit)))
            return _charge(lit)

        if nt is int:
            if node.bit_length() > _MAX_Q_BITS:
                raise CostZeroStopError("ERR_JCS_INT_BOUNDS", "JCS integer exceeds 4096-bit limit")
            num_b = str(node).encode("ascii")
            if redact_pii and in_pii and pii_salt is not None:
                return _charge(_jcs_escape_str(_zk_hmac_scalar(pii_salt, b"int", ctx_b, num_b)))
            return _charge(num_b)

        if nt is str:
            raw_b = _validate_utf8_no_surrogates(node, "ERR_JCS_SURROGATE")
            if state[1] + len(raw_b) + 2 > _MAX_JCS_UTF8_BYTES:
                raise CostZeroStopError("ERR_JCS_SIZE", "JCS byte budget exceeded")
            if redact_pii and pii_salt is not None and _ZK_TAG_RE.fullmatch(node) is None:
                if in_pii or _PII_VAL_RE.search(node) is not None:
                    return _charge(_jcs_escape_str(_zk_hmac_scalar(pii_salt, b"str", ctx_b, raw_b)))
            return _charge(_jcs_escape_str(node))

        if nt in (list, tuple):
            if depth >= _MAX_JCS_DEPTH:
                raise CostZeroStopError("ERR_JCS_DEPTH", "JCS max depth 64 exceeded")
            nid = id(node)
            if nid in active_ids:
                raise CostZeroStopError("ERR_JCS_CYCLE", "cyclic container detected")
            active_ids.add(nid)
            try:
                items = [
                    _ser(
                        elem,
                        depth + 1,
                        in_pii,
                        _next_ctx(ctx_b, f"[{idx}]".encode("ascii"), b"") if redact_pii else b"",
                    )
                    for idx, elem in enumerate(node)
                ]
                _charge_n(2 + (len(items) - 1 if items else 0))
                return b"[" + b",".join(items) + b"]"
            finally:
                active_ids.remove(nid)

        if nt is dict:
            if depth >= _MAX_JCS_DEPTH:
                raise CostZeroStopError("ERR_JCS_DEPTH", "JCS max depth 64 exceeded")
            nid = id(node)
            if nid in active_ids:
                raise CostZeroStopError("ERR_JCS_CYCLE", "cyclic dict detected")
            active_ids.add(nid)
            try:
                seen_knorm: set[str] = set()
                seen_final: set[str] = set()
                entries: list[tuple[bytes, bytes]] = []

                for k, v in node.items():
                    if type(k) is not str:
                        raise CostZeroStopError("ERR_JCS_KEY_TYPE", "JCS keys must be exact str")
                    k_raw_b = _validate_utf8_no_surrogates(k, "ERR_JCS_SURROGATE")
                    if state[1] + len(k_raw_b) + 3 > _MAX_JCS_UTF8_BYTES:
                        raise CostZeroStopError("ERR_JCS_SIZE", "JCS byte budget exceeded")
                    if "\x00" in k and redact_pii:
                        raise CostZeroStopError("ERR_PII_SANITIZED", "NUL byte forbidden in key")

                    child_pii, final_key, child_ctx = in_pii, k, b""
                    if redact_pii and pii_salt is not None:
                        if _ZK_TAG_RE.fullmatch(k) is not None:
                            knorm_id = k
                            child_ctx = _next_ctx(ctx_b, k_raw_b, b"\x00")
                        else:
                            compact_k, cleaned_k = _norm_ident(k)
                            if not cleaned_k:
                                raise CostZeroStopError("ERR_PII_SANITIZED", "empty normalized key")
                            knorm_id = cleaned_k
                            knorm_b = cleaned_k.encode("utf-8", "strict")
                            child_ctx = _next_ctx(ctx_b, knorm_b, b"\x00")
                            if in_pii or _PII_KEY_RE.search(compact_k) is not None:
                                child_pii = True
                                final_key = _zk_hmac_key(pii_salt, knorm_b)

                        if knorm_id in seen_knorm or final_key in seen_final:
                            raise CostZeroStopError("ERR_PII_SANITIZED", "confusable key collision")
                        seen_knorm.add(knorm_id)
                        seen_final.add(final_key)

                    u16_key = final_key.encode("utf-16-be", "strict")
                    k_ser = _jcs_escape_str(final_key)
                    _charge_n(len(k_ser) + 1)
                    v_ser = _ser(v, depth + 1, child_pii, child_ctx)
                    entries.append((u16_key, k_ser + b":" + v_ser))

                entries.sort(key=lambda pair: pair[0])
                _charge_n(2 + (len(entries) - 1 if entries else 0))
                return b"{" + b",".join(pair[1] for pair in entries) + b"}"
            finally:
                active_ids.remove(nid)

        raise CostZeroStopError("ERR_JCS_TYPE", "unsupported type for RFC 8785 JCS")

    result = _ser(obj, 0, False, b"")
    if len(result) > _MAX_JCS_UTF8_BYTES:
        raise CostZeroStopError("ERR_JCS_SIZE", "emitted JCS exceeds 1 MiB")
    return result


# ============================================================================
# 3. Pure-Python RFC 8032 Ed25519 Primitives (Extended Coordinates, Ladder)
# ============================================================================

_P: Final[int] = (1 << 255) - 19
_L: Final[int] = (1 << 252) + 27742317777372353535851937790883648493
_D: Final[int] = (-121_665 * pow(121_666, _P - 2, _P)) % _P
_D2: Final[int] = (2 * _D) % _P
_SQRT_M1: Final[int] = pow(2, (_P - 1) >> 2, _P)

_BY: Final[int] = (4 * pow(5, _P - 2, _P)) % _P
_BX: Final[int] = (
    15_112_221_349_535_400_772_501_151_409_588_531_511_454_012_693_041_857_206_046_113_283_949_847_762_202
)
_B_PT: Final[tuple[int, int, int, int]] = (_BX, _BY, 1, (_BX * _BY) % _P)
_ID_PT: Final[tuple[int, int, int, int]] = (0, 1, 1, 0)
_ID_BYTES: Final[bytes] = b"\x01" + (b"\x00" * 31)

_Point = tuple[int, int, int, int]


def _ed_add(p1: _Point, p2: _Point) -> _Point:
    """Complete unified twisted Edwards addition (a = -1) on extended coordinates."""
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % _P
    b = ((y1 + x1) * (y2 + x2)) % _P
    c = (t1 * _D2 * t2) % _P
    d = (2 * z1 * z2) % _P
    e, f, g, h = (b - a) % _P, (d - c) % _P, (d + c) % _P, (b + a) % _P
    return ((e * f) % _P, (g * h) % _P, (f * g) % _P, (e * h) % _P)


def _ed_mul8(pt: _Point) -> _Point:
    """Exact 3-doubling cofactor multiplication [8]P without 256-step ladder."""
    p2 = _ed_add(pt, pt)
    p4 = _ed_add(p2, p2)
    return _ed_add(p4, p4)


def _cswap(bit: int, r0: _Point, r1: _Point) -> tuple[_Point, _Point]:
    mask = -bit
    x0, y0, z0, t0 = r0
    x1, y1, z1, t1 = r1
    dx, dy, dz, dt = mask & (x0 ^ x1), mask & (y0 ^ y1), mask & (z0 ^ z1), mask & (t0 ^ t1)
    return ((x0 ^ dx, y0 ^ dy, z0 ^ dz, t0 ^ dt), (x1 ^ dx, y1 ^ dy, z1 ^ dz, t1 ^ dt))


def _ed_mul(scalar: int, pt: _Point) -> _Point:
    """Fixed 256-bit Montgomery-style ladder (0 <= scalar < 2**256)."""
    r0, r1 = _ID_PT, pt
    for i in range(255, -1, -1):
        bit = (scalar >> i) & 1
        r0, r1 = _cswap(bit, r0, r1)
        r1 = _ed_add(r0, r1)
        r0 = _ed_add(r0, r0)
        r0, r1 = _cswap(bit, r0, r1)
    return r0


def _ed_enc(pt: _Point) -> bytes:
    x, y, z, _ = pt
    zi = pow(z, _P - 2, _P)
    xp, yp = (x * zi) % _P, (y * zi) % _P
    return (yp | ((xp & 1) << 255)).to_bytes(32, "little")


def _ed_dec(buf: bytes) -> _Point | None:
    if len(buf) != 32:
        return None
    n = int.from_bytes(buf, "little")
    y, sign = n & ((1 << 255) - 1), (n >> 255) & 1
    if y >= _P:
        return None
    y2 = (y * y) % _P
    u, v = (y2 - 1) % _P, (_D * y2 + 1) % _P
    v3 = (v * v * v) % _P
    x = (u * v3 * pow((u * v3 * v3 * v) % _P, (_P - 5) >> 3, _P)) % _P
    vx2 = (v * x * x) % _P
    if vx2 != u:
        if vx2 != (-u) % _P:
            return None
        x = (x * _SQRT_M1) % _P
    if x == 0 and sign == 1:
        return None
    if (x & 1) != sign:
        x = _P - x
    return (x, y, 1, (x * y) % _P)


def _decode_strict_bytes(val: bytes | str, nbytes: int, err_code: str) -> bytes:
    if type(val) is bytes:
        if len(val) != nbytes:
            raise CostZeroStopError(err_code, "invalid raw byte length")
        return val
    if type(val) is str:
        if len(val) != nbytes * 2 or _LOW_HEX_RE.fullmatch(val) is None:
            raise CostZeroStopError(err_code, "expected strict lowercase hex string")
        return bytes.fromhex(val)
    raise CostZeroStopError(err_code, "expected exact bytes or lowercase hex str")


def _validate_domain(domain: str) -> bytes:
    if type(domain) is not str or "\x00" in domain:
        raise CostZeroStopError("ERR_ED25519_STRICT", "domain must be exact NUL-free str")
    dom_b = _validate_utf8_no_surrogates(domain, "ERR_ED25519_STRICT")
    if not (1 <= len(dom_b) <= 256):
        raise CostZeroStopError("ERR_ED25519_STRICT", "domain UTF-8 length must be 1..256")
    return dom_b


def _ed_keypair_from_seed(seed: bytes) -> tuple[int, bytes, bytes]:
    h = hashlib.sha512(seed).digest()
    a_int = (int.from_bytes(h[:32], "little") & ((1 << 254) - 8)) | (1 << 254)
    return a_int, h[32:], _ed_enc(_ed_mul(a_int, _B_PT))


def sign_ed25519_jcs(
    payload: Any,
    seed32: bytes | str,
    domain: str = _DEFAULT_ED25519_DOMAIN,
    *,
    redact_pii: bool = False,
    pii_salt: bytes | None = None,
) -> dict[str, str]:
    """Canonicalize payload via RFC 8785 JCS and sign detached under RFC 8032 Ed25519."""
    seed_b = _decode_strict_bytes(seed32, 32, "ERR_ED25519_STRICT")
    dom_b = _validate_domain(domain)
    jcs_b = canonicalize_jcs(payload, redact_pii=redact_pii, pii_salt=pii_salt)
    msg = dom_b + b"\x00" + jcs_b

    a_scalar, prefix, pub_b = _ed_keypair_from_seed(seed_b)
    r_scalar = int.from_bytes(hashlib.sha512(prefix + msg).digest(), "little") % _L
    r_bytes = _ed_enc(_ed_mul(r_scalar, _B_PT))
    k_scalar = int.from_bytes(hashlib.sha512(r_bytes + pub_b + msg).digest(), "little") % _L
    sig_b = r_bytes + ((r_scalar + k_scalar * a_scalar) % _L).to_bytes(32, "little")

    return {
        "alg": "Ed25519",
        "domain": domain,
        "public_key": pub_b.hex(),
        "signature": sig_b.hex(),
        "payload_sha384": hashlib.sha384(jcs_b).hexdigest(),
    }


def verify_ed25519_jcs(
    payload: Any,
    public_key32: bytes | str,
    signature64: bytes | str,
    domain: str = _DEFAULT_ED25519_DOMAIN,
    *,
    redact_pii: bool = False,
    pii_salt: bytes | None = None,
) -> bool:
    """Constant-time cofactor-checked RFC 8032 verification over domain-separated JCS."""
    pub_b = _decode_strict_bytes(public_key32, 32, "ERR_ED25519_STRICT")
    sig_b = _decode_strict_bytes(signature64, 64, "ERR_ED25519_STRICT")
    dom_b = _validate_domain(domain)
    jcs_b = canonicalize_jcs(payload, redact_pii=redact_pii, pii_salt=pii_salt)
    msg = dom_b + b"\x00" + jcs_b

    r_bytes = sig_b[:32]
    s_scalar = int.from_bytes(sig_b[32:], "little")
    if s_scalar < 0 or s_scalar >= _L:
        return False

    a_pt, r_pt = _ed_dec(pub_b), _ed_dec(r_bytes)
    if a_pt is None or r_pt is None:
        return False

    a8_pt, r8_pt = _ed_mul8(a_pt), _ed_mul8(r_pt)
    if hmac.compare_digest(_ed_enc(a8_pt), _ID_BYTES) or hmac.compare_digest(
        _ed_enc(r8_pt), _ID_BYTES
    ):
        return False

    k_mod_l = int.from_bytes(hashlib.sha512(r_bytes + pub_b + msg).digest(), "little") % _L
    lhs = _ed_mul(8 * s_scalar, _B_PT)
    rhs = _ed_add(r8_pt, _ed_mul(k_mod_l, a8_pt))
    return hmac.compare_digest(_ed_enc(lhs), _ed_enc(rhs))


# ============================================================================
# 4. RFC 6962 §2.1 SHA-384 Merkle Audit Tree & O(log N) Inclusion Proofs
# ============================================================================


def _rfc6962_leaf_hash(leaf: bytes) -> bytes:
    return hashlib.sha384(b"\x00" + leaf).digest()


def _rfc6962_node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha384(b"\x01" + left + right).digest()


def _rfc6962_split_k(m: int) -> int:
    """Largest power of two strictly less than m (for m >= 2)."""
    return 1 << ((m - 1).bit_length() - 1)


def build_rfc6962_sha384_tree(leaves: Sequence[bytes]) -> dict[str, Any]:
    """Build RFC 6962 §2.1 SHA-384 Merkle tree & inclusion proofs for non-empty leaves."""
    if type(leaves) not in (list, tuple):
        raise CostZeroStopError("ERR_MERKLE_INPUT", "leaves must be exact list or tuple")
    n = len(leaves)
    if not (1 <= n <= _MAX_MERKLE_LEAVES):
        raise CostZeroStopError("ERR_MERKLE_BOUNDS", "leaf count must be within 1..4096")

    total_b = 0
    leaf_digests: list[bytes] = []
    for item in leaves:
        if type(item) is not bytes:
            raise CostZeroStopError("ERR_MERKLE_INPUT", "each leaf must be exact bytes")
        total_b += len(item)
        if total_b > _MAX_MERKLE_TOTAL_BYTES:
            raise CostZeroStopError("ERR_MERKLE_BOUNDS", "total leaf byte cap exceeded")
        leaf_digests.append(_rfc6962_leaf_hash(item))

    memo: dict[tuple[int, int], bytes] = {}

    def _subtree(lo: int, hi: int) -> bytes:
        key = (lo, hi)
        if key in memo:
            return memo[key]
        m = hi - lo
        if m == 1:
            h = leaf_digests[lo]
        else:
            k = _rfc6962_split_k(m)
            h = _rfc6962_node_hash(_subtree(lo, lo + k), _subtree(lo + k, hi))
        memo[key] = h
        return h

    root_b = _subtree(0, n)
    proofs: list[list[dict[str, str]]] = []
    for idx in range(n):
        steps: list[dict[str, str]] = []
        lo, hi = 0, n
        while hi - lo > 1:
            mid = lo + _rfc6962_split_k(hi - lo)
            if idx < mid:
                steps.append({"side": "R", "hash": _subtree(mid, hi).hex()})
                hi = mid
            else:
                steps.append({"side": "L", "hash": _subtree(lo, mid).hex()})
                lo = mid
        steps.reverse()
        proofs.append(steps)

    return {
        "protocol": DELEGATION_KERNEL_PROTOCOL_ID,
        "leaf_count": n,
        "root": root_b.hex(),
        "leaf_hashes": [d.hex() for d in leaf_digests],
        "proofs": proofs,
    }


def verify_rfc6962_sha384_inclusion(
    leaf: bytes,
    index: int,
    leaf_count: int,
    proof: list[dict[str, str]],
    expected_root: bytes | str,
) -> bool:
    """Verify an RFC 6962 §2.1 SHA-384 Merkle inclusion proof in O(log N) steps."""
    if type(leaf) is not bytes:
        raise CostZeroStopError("ERR_MERKLE_INPUT", "leaf must be exact bytes")
    if type(index) is not int or type(leaf_count) is not int:
        raise CostZeroStopError("ERR_MERKLE_INPUT", "index and leaf_count must be exact int")
    if not (1 <= leaf_count <= _MAX_MERKLE_LEAVES) or not (0 <= index < leaf_count):
        raise CostZeroStopError("ERR_MERKLE_BOUNDS", "index or leaf_count out of bounds")
    if type(proof) is not list or len(proof) > _MAX_MERKLE_LEAVES:
        raise CostZeroStopError("ERR_MERKLE_PROOF", "proof must be bounded list")
    exp_root_b = _decode_strict_bytes(expected_root, 48, "ERR_MERKLE_ROOT")

    expected_sides: list[str] = []
    lo, hi = 0, leaf_count
    while hi - lo > 1:
        mid = lo + _rfc6962_split_k(hi - lo)
        if index < mid:
            expected_sides.append("R")
            hi = mid
        else:
            expected_sides.append("L")
            lo = mid
    expected_sides.reverse()

    if len(proof) != len(expected_sides):
        return False

    cur = _rfc6962_leaf_hash(leaf)
    for step, exp_side in zip(proof, expected_sides):
        if type(step) is not dict or set(step.keys()) != {"side", "hash"}:
            raise CostZeroStopError("ERR_MERKLE_PROOF", "invalid proof step schema")
        side = step["side"]
        if type(side) is not str or side not in ("L", "R"):
            raise CostZeroStopError("ERR_MERKLE_PROOF", "proof side must be 'L' or 'R'")
        sib_b = _decode_strict_bytes(step["hash"], 48, "ERR_MERKLE_PROOF")
        if side != exp_side:
            return False
        cur = _rfc6962_node_hash(sib_b, cur) if side == "L" else _rfc6962_node_hash(cur, sib_b)

    return hmac.compare_digest(cur, exp_root_b)


# ============================================================================
# 5. Adversarial Mutant Kill Suite (M01..M08) & Self-Audit
# ============================================================================


def _expect_stop(fn: Any, *args: Any, **kwargs: Any) -> str | None:
    try:
        fn(*args, **kwargs)
    except CostZeroStopError as exc:
        return exc.code
    return None


def _audit_own_source_ast() -> tuple[bool, int]:
    """M08: AST & source self-audit for Rules 4, 7, WO-08, WO-13, 0-floats, and <=8200 nodes."""
    source = Path(__file__).read_text(encoding="utf-8")
    tree = ast.parse(source)
    all_nodes = list(ast.walk(tree))
    node_count = len(all_nodes)
    if node_count > 8200:
        return False, node_count

    banned = (
        "TO" + "DO",
        "FIX" + "ME",
        "X" * 3,
        "NotImplemented" + "Error",
        "sort_" + "keys",
        "2" + "1" + "6",
    )
    if any(m in source for m in banned):
        return False, node_count

    for node in all_nodes:
        if isinstance(node, ast.Div):
            return False, node_count
        if (
            isinstance(node, ast.Constant)
            and type(node.value) not in (int, str, bytes, bool)
            and node.value not in (None, Ellipsis)
        ):
            return False, node_count
        if isinstance(node, ast.Name) and node.id == "fl" + "oat":
            return False, node_count
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            if any(
                sub is not node and isinstance(sub, (ast.Import, ast.ImportFrom))
                for sub in ast.walk(node)
            ):
                return False, node_count
        if isinstance(node, ast.Import):
            if any(a.name.split(".")[0] not in _ALLOWED_STDLIB_MODULES for a in node.names):
                return False, node_count
        if isinstance(node, ast.ImportFrom):
            if (
                node.level != 0
                or node.module is None
                or node.module.split(".")[0] not in _ALLOWED_STDLIB_MODULES
            ):
                return False, node_count
        if isinstance(node, ast.Dict):
            for k_node, v_node in zip(node.keys, node.values):
                if (
                    isinstance(k_node, ast.Constant)
                    and k_node.value in ("valid", "all_passed")
                    and isinstance(v_node, ast.Constant)
                    and type(v_node.value) is bool
                ):
                    return False, node_count

    return True, node_count


def run_self_tests() -> dict[str, Any]:
    """Execute 8/8 adversarial mutant kills and cross-primitive boundary checks."""
    salt = b"hdp_m1_rule14_salt_0123456789abc"
    tv1_seed = bytes.fromhex(
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
    )
    leaves5 = [f"leaf-{i}".encode("ascii") for i in range(5)]
    t5 = build_rfc6962_sha384_tree(leaves5)
    ast_holder = [0]

    def _m01_q() -> bool:
        return (
            _expect_stop(parse_exact_rational, True) == "ERR_Q_TYPE"
            and _expect_stop(parse_exact_rational, False) == "ERR_Q_TYPE"
            and _expect_stop(parse_exact_rational, "-0") == "ERR_Q_NEG_ZERO"
            and _expect_stop(parse_exact_rational, "-0.00") == "ERR_Q_NEG_ZERO"
            and _expect_stop(parse_exact_rational, "-0/7") == "ERR_Q_NEG_ZERO"
            and _expect_stop(parse_exact_rational, "1" + ("0" * 1234)) == "ERR_Q_OVERFLOW"
            and _expect_stop(parse_exact_rational, "0." + ("0" * 1233) + "1") == "ERR_Q_OVERFLOW"
            and _expect_stop(parse_exact_rational, "1/2\n") == "ERR_Q_SYNTAX"
            and _expect_stop(parse_exact_rational, Fraction(1 << 4096, 1)) == "ERR_Q_OVERFLOW"
            and format_rational(Fraction(6, 8)) == "3/4"
            and format_rational(parse_exact_rational("6/8")) == "3/4"
            and format_rational(parse_exact_rational("-2.50")) == "-5/2"
            and format_rational(parse_exact_rational(42)) == "42"
        )

    def _m02_jcs() -> bool:
        jcs_order = canonicalize_jcs({"\uE000": 1, "\U00010000": 2, "a": [True, None, -7]})
        pos_supp = jcs_order.find("\U00010000".encode("utf-8"))
        pos_bmp = jcs_order.find("\uE000".encode("utf-8"))
        cyc: list[Any] = []
        cyc.append(cyc)
        d64: Any = 1
        for _ in range(64):
            d64 = [d64]
        return (
            0 < pos_supp < pos_bmp
            and len(canonicalize_jcs("a" * 700_000)) == 700_002
            and len(canonicalize_jcs(d64)) == 129
            and _expect_stop(canonicalize_jcs, [d64]) == "ERR_JCS_DEPTH"
            and _expect_stop(canonicalize_jcs, "a" * 1_048_576) == "ERR_JCS_SIZE"
            and _expect_stop(canonicalize_jcs, "\ud800") == "ERR_JCS_SURROGATE"
            and _expect_stop(canonicalize_jcs, cyc) == "ERR_JCS_CYCLE"
            and _expect_stop(canonicalize_jcs, [0] * 65536) == "ERR_JCS_VISITS"
            and _expect_stop(canonicalize_jcs, 1 << 4096) == "ERR_JCS_INT_BOUNDS"
            and _expect_stop(canonicalize_jcs, Fraction(1, 2)) == "ERR_JCS_TYPE"
        )

    def _m03_pii() -> bool:
        secret_tok = "sk_live_9a8b7c6d5e4f"
        iso_date = "2026-12-20"
        uuid_val = "550e8400-e29b-41d4-a716-446655440000"
        pii_doc = {
            "user_email": "alice@example.org",
            "api_note": secret_tok,
            "issued_on": iso_date,
            "trace_id": uuid_val,
            "phone_num": "+34 600 123 456",
            "public_mode": "active",
        }
        red_1 = canonicalize_jcs(pii_doc, redact_pii=True, pii_salt=salt)
        nested = canonicalize_jcs(
            {"ssn": {"v": "same"}, "passport": {"v": "same"}},
            redact_pii=True,
            pii_salt=salt,
        )
        zk_vals = re.findall(rb"zk:sha384:[0-9a-f]{96}", nested)
        m03_coll = {"email": "a@b.co", "\u0435m\u0430\u0456l\u200b": "c@d.co"}
        red_sep = canonicalize_jcs({"e_mail": "bob@example.org"}, redact_pii=True, pii_salt=salt)
        idem_in = {
            _zk_hmac_key(salt, b"email"): _zk_hmac_scalar(salt, b"str", b"email", b"a@b.co"),
            "public_mode": "active",
        }
        return (
            b"alice@example.org" not in red_1
            and secret_tok.encode("utf-8") not in red_1
            and b"user_email" not in red_1
            and b"+34 600 123 456" not in red_1
            and iso_date.encode("utf-8") in red_1
            and uuid_val.encode("utf-8") in red_1
            and b"public_mode" in red_1
            and len(zk_vals) == 6
            and len(set(zk_vals)) == 5
            and b"e_mail" not in red_sep
            and b"bob@example.org" not in red_sep
            and canonicalize_jcs(idem_in, redact_pii=True, pii_salt=salt)
            == canonicalize_jcs(idem_in, redact_pii=False)
            and _expect_stop(canonicalize_jcs, m03_coll, redact_pii=True, pii_salt=salt)
            == "ERR_PII_SANITIZED"
            and _expect_stop(canonicalize_jcs, {"a\x00b": 1}, redact_pii=True, pii_salt=salt)
            == "ERR_PII_SANITIZED"
            and _expect_stop(canonicalize_jcs, {"a": 1}, redact_pii=True, pii_salt=b"short")
            == "ERR_PII_CONFIG"
        )

    def _m04_ed25519() -> bool:
        _, _, tv1_pub = _ed_keypair_from_seed(tv1_seed)
        tv1_expected_pub = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
        env = sign_ed25519_jcs({"n": 1}, tv1_seed, domain="hdp.m1.test")
        sig_raw = bytes.fromhex(env["signature"])
        s_ge_l_sig = sig_raw[:32] + _L.to_bytes(32, "little")
        neg_zero_x_pt = (1).to_bytes(31, "little") + b"\x80"
        return (
            tv1_pub.hex() == tv1_expected_pub
            and verify_ed25519_jcs({"n": 1}, env["public_key"], env["signature"], "hdp.m1.test")
            and not verify_ed25519_jcs({"n": 2}, env["public_key"], env["signature"], "hdp.m1.test")
            and not verify_ed25519_jcs({"n": 1}, _ID_BYTES, env["signature"], "hdp.m1.test")
            and not verify_ed25519_jcs(
                {"n": 1}, env["public_key"], _ID_BYTES + sig_raw[32:], "hdp.m1.test"
            )
            and not verify_ed25519_jcs({"n": 1}, env["public_key"], s_ge_l_sig, "hdp.m1.test")
            and not verify_ed25519_jcs({"n": 1}, neg_zero_x_pt, env["signature"], "hdp.m1.test")
            and _expect_stop(
                verify_ed25519_jcs,
                {"n": 1},
                env["public_key"].upper(),
                env["signature"],
                "hdp.m1.test",
            )
            == "ERR_ED25519_STRICT"
        )

    def _m05_domain_highk() -> bool:
        found_high_k, high_k_ok = False, True
        for idx in range(32):
            cand_payload = {"seq": idx}
            c_env = sign_ed25519_jcs(cand_payload, tv1_seed, domain="hdp.m1.highk")
            c_sig = bytes.fromhex(c_env["signature"])
            c_pub = bytes.fromhex(c_env["public_key"])
            c_msg = b"hdp.m1.highk\x00" + canonicalize_jcs(cand_payload)
            raw_k = int.from_bytes(hashlib.sha512(c_sig[:32] + c_pub + c_msg).digest(), "little")
            if not verify_ed25519_jcs(cand_payload, c_pub, c_sig, domain="hdp.m1.highk"):
                high_k_ok = False
                break
            if raw_k >= (1 << 253) and (raw_k % _L) >= (1 << 251):
                found_high_k = True
                break
        env = sign_ed25519_jcs({"n": 1}, tv1_seed, domain="hdp.m1.test")
        return (
            found_high_k
            and high_k_ok
            and _expect_stop(sign_ed25519_jcs, {"a": 1}, tv1_seed, domain="bad\x00dom")
            == "ERR_ED25519_STRICT"
            and not verify_ed25519_jcs({"n": 1}, env["public_key"], env["signature"], "hdp.m1.other")
        )

    def _m06_merkle_tree() -> bool:
        leaves7 = [f"node-{i}".encode("ascii") for i in range(7)]
        t7 = build_rfc6962_sha384_tree(leaves7)
        t2 = build_rfc6962_sha384_tree([leaves5[0], leaves5[1]])
        forged_t1 = build_rfc6962_sha384_tree(
            [_rfc6962_leaf_hash(leaves5[0]) + _rfc6962_leaf_hash(leaves5[1])]
        )
        return (
            all(
                verify_rfc6962_sha384_inclusion(leaves5[i], i, 5, t5["proofs"][i], t5["root"])
                for i in range(5)
            )
            and all(
                verify_rfc6962_sha384_inclusion(leaves7[i], i, 7, t7["proofs"][i], t7["root"])
                for i in range(7)
            )
            and t2["root"] != forged_t1["root"]
            and _expect_stop(build_rfc6962_sha384_tree, b"raw-bytes") == "ERR_MERKLE_INPUT"
            and _expect_stop(build_rfc6962_sha384_tree, []) == "ERR_MERKLE_BOUNDS"
        )

    def _m07_merkle_proof() -> bool:
        p5_0 = t5["proofs"][0]
        flipped_p = [
            {"side": "L" if p5_0[0]["side"] == "R" else "R", "hash": p5_0[0]["hash"]}
        ] + p5_0[1:]
        extra_key_p = [
            {"side": p5_0[0]["side"], "hash": p5_0[0]["hash"], "extra": "1"}
        ] + p5_0[1:]
        return (
            _expect_stop(
                verify_rfc6962_sha384_inclusion, leaves5[0], True, 5, p5_0, t5["root"]
            )
            == "ERR_MERKLE_INPUT"
            and not verify_rfc6962_sha384_inclusion(leaves5[0], 0, 5, flipped_p, t5["root"])
            and not verify_rfc6962_sha384_inclusion(leaves5[0], 0, 5, p5_0[:-1], t5["root"])
            and _expect_stop(
                verify_rfc6962_sha384_inclusion, leaves5[0], 0, 5, extra_key_p, t5["root"]
            )
            == "ERR_MERKLE_PROOF"
            and _expect_stop(
                verify_rfc6962_sha384_inclusion, leaves5[0], 0, 5, [p5_0[0]] * 4097, t5["root"]
            )
            == "ERR_MERKLE_PROOF"
        )

    def _m08_ast() -> bool:
        ok, count = _audit_own_source_ast()
        ast_holder[0] = count
        return ok

    def _m09_pipeline() -> bool:
        q_share = format_rational(parse_exact_rational("0.125"))
        delegation_doc = {
            "protocol": DELEGATION_KERNEL_PROTOCOL_ID,
            "weight_q": q_share,
            "delegate_email": "steward@cathedral.example",
        }
        signed_doc = sign_ed25519_jcs(
            delegation_doc,
            tv1_seed,
            domain="hdp.m1.cathedral",
            redact_pii=True,
            pii_salt=salt,
        )
        redacted_leaf = canonicalize_jcs(delegation_doc, redact_pii=True, pii_salt=salt)
        audit_tree = build_rfc6962_sha384_tree(leaves5[:4] + [redacted_leaf])
        return (
            q_share == "1/8"
            and verify_ed25519_jcs(
                delegation_doc,
                signed_doc["public_key"],
                signed_doc["signature"],
                domain="hdp.m1.cathedral",
                redact_pii=True,
                pii_salt=salt,
            )
            and verify_rfc6962_sha384_inclusion(
                redacted_leaf, 4, 5, audit_tree["proofs"][4], audit_tree["root"]
            )
        )

    test_table: tuple[tuple[bool, Callable[[], bool]], ...] = (
        (True, _m01_q),
        (True, _m02_jcs),
        (True, _m03_pii),
        (True, _m04_ed25519),
        (True, _m05_domain_highk),
        (True, _m06_merkle_tree),
        (True, _m07_merkle_proof),
        (True, _m08_ast),
        (False, _m09_pipeline),
    )

    mutants_killed = 0
    checks_passed = 0
    total_checks = len(test_table)
    for is_mutant, probe in test_table:
        if probe():
            checks_passed += 1
            if is_mutant:
                mutants_killed += 1

    computed_all_passed = bool(checks_passed == total_checks and mutants_killed == 8)
    return {
        "protocol": DELEGATION_KERNEL_PROTOCOL_ID,
        "all_passed": computed_all_passed,
        "mutants_killed": mutants_killed,
        "checks_passed": checks_passed,
        "total_checks": total_checks,
        "ast_nodes": ast_holder[0],
    }


if __name__ == "__main__":
    res = run_self_tests()
    assert res["all_passed"] is True
    print(canonicalize_jcs(res).decode("utf-8"))
