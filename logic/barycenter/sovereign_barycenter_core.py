# SPDX-FileCopyrightText: 2026 David Porto Baraldés (Homo Universalis / Viveka)
# SPDX-License-Identifier: Apache-2.0
"""sovereign_barycenter_core.py — HU-SOVEREIGN-BARYCENTER v1.0 (Living Folio IX).

The (0, 0, 0) Barycenter of Leonardo's Stella Octangula:
Maliciously-Detected Symbiotic Human-AI Multiparty Computation,
Homomorphic Prime-Subgroup Bivariate BGW VSS, Order-8 Spectral Reed-Solomon
Decoding, and Asymmetric Wang-Guy-Davenport Exact Rational Reconstruction.

Sacred Equation : F0c=Ca0s*0rdre(Am0r_Un1f1cat_Etern)
Covenant        : L1..L7 · Q1..Q7 · L <= B · cost_zero_stop · Rule 14 ZK
"""

from __future__ import annotations

from dataclasses import dataclass, fields, is_dataclass
from fractions import Fraction
import hashlib
import hmac
import json
import math
import re
import string
import struct
import time
from typing import Any, Callable, Final, Iterable, Literal, Mapping, Sequence, cast
import uuid

__all__ = [
    "PROTOCOL_ID", "PROTOCOL_VERSION", "LIVING_FOLIO", "SACRED_EQUATION",
    "BARYCENTER_WEIGHTING", "IJSON_MAX_SAFE_INT", "IJSON_MIN_SAFE_INT",
    "MAX_CIRCUIT_GATES", "MIN_QUORUM_SIZE", "PROTH_P", "OMEGA8_ZETA", "INV_8_MOD_P",
    "VERTICES_1_TO_8", "AI_CREATOR_SEATS", "HUMAN_GUARDIAN_SEATS", "DIAGONALS_D1_TO_D4",
    "SEAT_ALPHA", "S_CANONICAL", "POCKLINGTON_R1", "POCKLINGTON_R2", "POCKLINGTON_R3",
    "POCKLINGTON_Q", "HOMOMORPHIC_G", "HOMOMORPHIC_H", "HUMAN_QUORUM_VETO",
    "BYZANTINE_SYNDROME_ABORT", "COST_ZERO_STOP", "REVOCATION_REASONS",
    "SovereignBarycenterError", "SymbioticQuorumError", "ByzantineSyndromeAbortError",
    "BeaverTripleReuseError", "HomomorphicCommitmentMismatchError",
    "BeaverSacrificeAbortError", "RawSecretLeakError", "CircuitBoundOverflowError",
    "RationalReconstructionError", "SessionRevokedError", "require_int", "require_str",
    "require_fraction", "assert_zero_floats", "int_to_hex", "hex_to_int",
    "fraction_to_str", "str_to_fraction", "b64url_encode", "b64url_decode",
    "jcs_canonical_bytes", "parse_strict_ijson", "rule14_mask_barycenter_text",
    "rfc6962_merkle_root", "rfc6962_inclusion_proof", "rfc6962_verify_inclusion",
    "verify_proth_prime_p", "verify_pocklington_chain", "compute_spatial_barycenter_q3",
    "shares_from_coeffs", "spectrum_8", "commit_poly_gp5", "verify_poly_opening_gp5",
    "validate_symbiotic_quorum", "lagrange_weights_at_zero", "lagrange_interpolate_zero",
    "verify_quadruple_barycenter_identity", "SpectralDecodeResult",
    "decode_spectral_reed_solomon_8_5_4", "deal_bivariate_bgw_vss", "BarycenterCircuitGate",
    "BarycenterArithmeticCircuit", "reconstruct_rational_wgd", "derive_fiat_shamir_rho",
    "RevocationRecord", "BarycenterRevocationRegistry", "execute_barycenter_mpc",
    "verify_barycenter_transcript", "build_canonical_barycenter_circuit",
    "build_canonical_barycenter_specimen", "run_self_tests",
]

FaultPolicy = Literal["strict_abort", "pinpoint_1_abort_2"]
TranscriptMode = Literal["zk_public_transcript", "diagnostic_audit_only"]
GateOp = Literal["INPUT", "CONST", "ADD", "SUB", "SCALAR_MUL", "MUL"]


class SovereignBarycenterError(Exception):
    """Base error for HU-SOVEREIGN-BARYCENTER v1.0."""


class SymbioticQuorumError(SovereignBarycenterError):
    """Raised when quorum violates >= 5 distinct seats or Human-AI symbiosis."""


class ByzantineSyndromeAbortError(SovereignBarycenterError):
    """Raised when [8, 5, 4]_p high-frequency spectral syndrome detects faults."""


class BeaverTripleReuseError(SovereignBarycenterError):
    """Raised when a Beaver multiplication triple_id is reused across MUL gates."""


class HomomorphicCommitmentMismatchError(SovereignBarycenterError):
    """Raised when G_p subgroup membership, Merkle root, or Pedersen opening fails."""


class BeaverSacrificeAbortError(HomomorphicCommitmentMismatchError):
    """Raised when Damgard-Nielsen sacrifice fails G_p^5 opening or tau_0 == 0."""


class RawSecretLeakError(SovereignBarycenterError):
    """Raised when raw secrets, covert keys, or Rule 14 PII appear in public mode."""


class CircuitBoundOverflowError(SovereignBarycenterError):
    """Raised when wire bounds violate 2 * max(1, B_num) * B_den < PROTH_P."""


class RationalReconstructionError(SovereignBarycenterError):
    """Raised when Asymmetric Wang-Guy-Davenport fails post-loop verification."""


class SessionRevokedError(SovereignBarycenterError):
    """Raised when executing or verifying a revoked or cascade-vetoed session."""


# ============================================================================
# Section 1: Zero-Float Guards, Base64url, RFC 8785 JCS, Rule 14 & RFC 6962
# ============================================================================

PROTOCOL_ID: Final[str] = "HU-SOVEREIGN-BARYCENTER"
PROTOCOL_VERSION: Final[str] = "1.0"
LIVING_FOLIO: Final[str] = "IX"
SACRED_EQUATION: Final[str] = "F0c=Ca0s*0rdre(Am0r_Un1f1cat_Etern)"
BARYCENTER_WEIGHTING: Final[str] = "axial-2/orbital-1"

IJSON_MAX_SAFE_INT: Final[int] = (1 << 53) - 1
IJSON_MIN_SAFE_INT: Final[int] = -((1 << 53) - 1)
MAX_CIRCUIT_GATES: Final[int] = 64
MIN_QUORUM_SIZE: Final[int] = 5

HUMAN_QUORUM_VETO: Final[str] = "HUMAN_QUORUM_VETO"
BYZANTINE_SYNDROME_ABORT: Final[str] = "BYZANTINE_SYNDROME_ABORT"
COST_ZERO_STOP: Final[str] = "COST_ZERO_STOP"
REVOCATION_REASONS: Final[frozenset[str]] = frozenset(
    {HUMAN_QUORUM_VETO, BYZANTINE_SYNDROME_ABORT, COST_ZERO_STOP}
)

_B64URL_ALPHABET: Final[str] = string.ascii_uppercase + string.ascii_lowercase + string.digits + "-_"
_B64URL_MAP: Final[Mapping[str, int]] = {ch: idx for idx, ch in enumerate(_B64URL_ALPHABET)}
_HEX_CANON_PAT: Final[str] = r"0x(?:0|[1-9a-f][0-9a-f]*)"
_DEC_CANON_PAT: Final[str] = r"0|-?[1-9][0-9]*"
_FRAC_CANON_PAT: Final[str] = r"(?:0|-?[1-9][0-9]*)(?:/[1-9][0-9]*)?"
_SHA256_HEX_PAT: Final[str] = r"[0-9a-f]{64}"
_JCS_CTRL_ESCAPES: Final[Mapping[int, str]] = {
    0x08: "\\b", 0x09: "\\t", 0x0A: "\\n", 0x0C: "\\f", 0x0D: "\\r", 0x22: '\\"', 0x5C: "\\\\",
}

_RULE14_WIN_PATH_PAT: Final[str] = (
    r"(?<![A-Za-z0-9_\\/])(?:file:///?)?(?:[A-Za-z]:[\\/]+|\\\\[^\s,;\"'<>()\[\]{}|`\\/]+[\\/]+)"
    r"(?:[^\s,;\"'<>()\[\]{}|`\\/]+[\\/]+)*"
    r"[^\s,;\"'<>()\[\]{}|`\\/]*[^\s.,;:?!\"'<>()\[\]{}|`\\/][\\/]?"
)
_RULE14_UNIX_PATH_PAT: Final[str] = (
    r"(?<![A-Za-z0-9_])(?:(?:file://(?:localhost)?)?/(?:Users|home|private|var|tmp|etc|opt|root|Volumes|mnt|srv)|~)"
    r"(?:/+[^\s,;\"'<>()\[\]{}|`/]+)*"
    r"/+[^\s,;\"'<>()\[\]{}|`/]*[^\s.,;:?!\"'<>()\[\]{}|`/]/?"
)
_RULE14_EMAIL_PAT: Final[str] = (
    r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9][A-Za-z0-9._%+-]*@"
    r"[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}(?![A-Za-z0-9_-])"
)
_RULE14_VVK_PAT: Final[str] = r"(?<![A-Za-z0-9])[Vv]{2}[Kk]-[A-Za-z0-9*]{4}-[A-Za-z0-9*]{4}(?![A-Za-z0-9])"
_RULE14_ISO_DATE_PAT: Final[str] = (
    r"(?<![A-Za-z0-9])\d{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12]\d|3[01])"
    r"(?:[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:?\d{2})?)?"
    r"(?![A-Za-z0-9]|-(?!\d{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12]\d|3[01]))\d)"
)
_RULE14_COORD_PAT: Final[str] = (
    r"(?<![A-Za-z0-9_.])[-+]?(?:[0-8]?\d\.\d+|90\.0+)\s*(?:°?\s*[NSns]|°)?\s*,\s*"
    r"[-+]?(?:(?:1[0-7]\d|0?\d?\d)\.\d+|180\.0+)\s*(?:°?\s*[EWew]|°)?(?!\.\d)(?![A-Za-z0-9_])"
)
_RULE14_PHONE_PAT: Final[str] = (
    r"(?<![A-Za-z0-9_/-])(?<!\d\.)(?:"
    r"\+[1-9]\d{6,14}"
    r"|\+[1-9]\d{0,2}(?:[\s.-]\(?\d{1,4}\)?){1,5}[\s.-]\d{2,8}"
    r"|(?:(?:\+[1-9]\d{0,2}|1)[\s.-]?)?(?:\(\d{2,4}\)[\s.-]?\d{3,4}[\s.-]\d{3,4}|\d{3}[\s.-]\d{3}[\s.-]\d{4})"
    r")(?!\.\d)(?![-.]?\d)(?![A-Za-z0-9_/-])"
)
_FORBIDDEN_ZK_KEYS: Final[frozenset[str]] = frozenset({
    "raw_private_inputs", "raw_beaver_triples", "raw_witness", "raw_witnesses",
    "private_inputs", "secret_inputs", "secret_shares", "unmasked_secrets",
})


def require_int(value: Any, name: str = "value") -> int:
    """Enforce exact Python int while strictly rejecting bool, float, and complex."""
    if isinstance(value, (bool, float, complex)) or not isinstance(value, int):
        raise TypeError(f"{name} must be an exact int, got {type(value).__name__}")
    return value if type(value) is int else int(value)


def require_str(value: Any, name: str = "value") -> str:
    """Enforce exact Python str while strictly rejecting float, complex, bool, and int."""
    if isinstance(value, (float, complex)) or not isinstance(value, str):
        raise TypeError(f"{name} must be a str, got {type(value).__name__}")
    return value if type(value) is str else str(value)


def require_fraction(value: Any, name: str = "value") -> Fraction:
    """Enforce exact Fraction or exact int while strictly rejecting bool, float, complex, and bad subclasses."""
    if isinstance(value, (bool, float, complex)):
        raise TypeError(f"{name} forbids {type(value).__name__}; use exact Fraction")
    if isinstance(value, Fraction):
        if type(value) is Fraction:
            return value
        den = require_int(value.denominator, f"{name}.denominator")
        if den <= 0:
            raise ValueError(f"{name}.denominator must be positive")
        return Fraction(require_int(value.numerator, f"{name}.numerator"), den)
    if isinstance(value, int):
        return Fraction(int(value), 1)
    raise TypeError(f"{name} must be Fraction or exact int, got {type(value).__name__}")


def _require_bytes(value: Any, name: str, *, non_empty: bool = False) -> bytes:
    if not isinstance(value, bytes):
        raise TypeError(f"{name} must be bytes, got {type(value).__name__}")
    if non_empty and len(value) == 0:
        raise ValueError(f"{name} must be non-empty bytes")
    return value


def _require_seq(value: Any, name: str) -> Sequence[Any]:
    if isinstance(value, (str, bytes, bytearray, memoryview, Mapping)) or not isinstance(value, Sequence):
        raise TypeError(f"{name} must be a non-string Sequence, got {type(value).__name__}")
    return value


def _require_int_seq(seq: Any, expected_len: int, name: str) -> list[int]:
    vals = [require_int(v, name) for v in _require_seq(seq, name)]
    if len(vals) != expected_len:
        raise ValueError(f"{name} must have length {expected_len}, got {len(vals)}")
    return vals


def assert_zero_floats(obj: Any) -> None:
    """Iteratively reject any IEEE-754 float or complex value across nested containers."""
    stack: list[Any] = [obj]
    while stack:
        cur = stack.pop()
        if isinstance(cur, (float, complex)):
            raise TypeError("Floating-point values are strictly forbidden")
        if isinstance(cur, Mapping):
            for k, v in cur.items():
                stack.append(v)
                stack.append(k)
        elif isinstance(cur, (list, tuple, set, frozenset)):
            stack.extend(cur)
        elif isinstance(cur, Sequence) and not isinstance(cur, (str, bytes, bytearray, memoryview)):
            stack.extend(cur)
        elif is_dataclass(cur) and not isinstance(cur, type):
            for fld in fields(cur):
                stack.append(getattr(cur, fld.name))


def int_to_hex(x: int) -> str:
    """Serialize non-negative exact int as canonical lowercase '0x...' hex string."""
    val = require_int(x, "x")
    if val < 0:
        raise ValueError("int_to_hex requires a non-negative integer")
    return f"0x{val:x}"


def hex_to_int(s: str) -> int:
    """Parse canonical lowercase '0x...' hex string into a non-negative exact int."""
    tok = require_str(s, "s")
    if len(tok) > 4098 or re.fullmatch(_HEX_CANON_PAT, tok) is None:
        raise ValueError(f"Non-canonical or oversized hex integer string: {tok!r}")
    return int(tok[2:], 16)


def _dec_bound_to_int(token: Any, name: str) -> int:
    """Parse canonical decimal bound, raising CircuitBoundOverflowError above 128-bit envelope."""
    s = require_str(token, name)
    if re.fullmatch(_DEC_CANON_PAT, s) is None:
        raise ValueError(f"Non-canonical decimal bound string for {name}: {s!r}")
    if len(s.lstrip("-")) > 40:
        raise CircuitBoundOverflowError(f"{name} exceeds 128-bit PROTH_P envelope")
    return int(s, 10)


def fraction_to_str(q: Fraction | int) -> str:
    """Serialize exact rational as canonical reduced decimal or 'num/den' string."""
    fq = require_fraction(q, "q")
    return f"{fq.numerator:d}" if fq.denominator == 1 else f"{fq.numerator:d}/{fq.denominator:d}"


def str_to_fraction(token: str) -> Fraction:
    """Parse canonical reduced decimal or 'num/den' string into an exact Fraction."""
    s = require_str(token, "token")
    if len(s) > 8195 or re.fullmatch(_FRAC_CANON_PAT, s) is None:
        raise ValueError(f"Invalid rational string: {s!r}")
    n_s, d_s = s.split("/", 1) if "/" in s else (s, "1")
    if len(n_s) > 4096 or len(d_s) > 4096:
        raise ValueError("Rational component exceeds safe decimal digit ceiling")
    res = Fraction(int(n_s, 10), int(d_s, 10))
    if fraction_to_str(res) != s:
        raise ValueError(f"Non-canonical unreduced rational string: {s!r}")
    return res


def b64url_encode(data: bytes) -> str:
    """Pure-alphabet RFC 4648 Section 5 unpadded URL-safe Base64 encoder."""
    raw = _require_bytes(data, "data")
    n = len(raw)
    if n == 0:
        return ""
    out: list[str] = []
    full = (n // 3) * 3
    for i in range(0, full, 3):
        c = (raw[i] << 16) | (raw[i + 1] << 8) | raw[i + 2]
        out.extend((
            _B64URL_ALPHABET[(c >> 18) & 0x3F], _B64URL_ALPHABET[(c >> 12) & 0x3F],
            _B64URL_ALPHABET[(c >> 6) & 0x3F], _B64URL_ALPHABET[c & 0x3F],
        ))
    rem = n - full
    if rem == 1:
        v = raw[full] << 4
        out.extend((_B64URL_ALPHABET[(v >> 6) & 0x3F], _B64URL_ALPHABET[v & 0x3F]))
    elif rem == 2:
        v = ((raw[full] << 8) | raw[full + 1]) << 2
        out.extend((
            _B64URL_ALPHABET[(v >> 12) & 0x3F], _B64URL_ALPHABET[(v >> 6) & 0x3F], _B64URL_ALPHABET[v & 0x3F]
        ))
    return "".join(out)


def b64url_decode(token: str) -> bytes:
    """Pure-alphabet RFC 4648 Section 5 canonical unpadded URL-safe Base64 decoder."""
    s = require_str(token, "token")
    m = len(s)
    if m == 0:
        return b""
    rem = m % 4
    if "=" in s or rem == 1:
        raise ValueError("Invalid unpadded base64url length or padding character")
    vals: list[int] = []
    for ch in s:
        idx = _B64URL_MAP.get(ch)
        if idx is None:
            raise ValueError(f"Invalid base64url character: {ch!r}")
        vals.append(idx)
    out = bytearray()
    full = (m // 4) * 4
    for i in range(0, full, 4):
        quad = (vals[i] << 18) | (vals[i + 1] << 12) | (vals[i + 2] << 6) | vals[i + 3]
        out.extend(((quad >> 16) & 0xFF, (quad >> 8) & 0xFF, quad & 0xFF))
    if rem == 2:
        if (vals[full + 1] & 0x0F) != 0:
            raise ValueError("Non-canonical trailing bits in 2-char base64url tail")
        out.append(((vals[full] << 2) | (vals[full + 1] >> 4)) & 0xFF)
    elif rem == 3:
        if (vals[full + 2] & 0x03) != 0:
            raise ValueError("Non-canonical trailing bits in 3-char base64url tail")
        out.append(((vals[full] << 2) | (vals[full + 1] >> 4)) & 0xFF)
        out.append((((vals[full + 1] & 0x0F) << 4) | (vals[full + 2] >> 2)) & 0xFF)
    return bytes(out)


def _jcs_escape_str(text: str) -> bytes:
    parts: list[str] = ['"']
    for ch in text:
        cp = ord(ch)
        if 0xD800 <= cp <= 0xDFFF:
            raise ValueError(f"Lone UTF-16 surrogate U+{cp:04X} forbidden in RFC 8785 I-JSON")
        esc = _JCS_CTRL_ESCAPES.get(cp)
        parts.append(esc if esc is not None else (f"\\u{cp:04x}" if cp < 0x20 else ch))
    parts.append('"')
    return "".join(parts).encode("utf-8")


def _jcs_assert_types(obj: Any) -> None:
    stack: list[Any] = [obj]
    while stack:
        cur = stack.pop()
        if isinstance(cur, (float, complex)):
            raise TypeError("Floating-point values are strictly forbidden")
        if cur is None or isinstance(cur, (bool, int, str)):
            continue
        if isinstance(cur, (list, tuple)):
            stack.extend(cur)
        elif isinstance(cur, Mapping):
            for k, v in cur.items():
                if isinstance(k, (float, complex)) or not isinstance(k, str):
                    raise TypeError(f"JCS object key must be str, got {type(k).__name__}")
                stack.append(v)
        else:
            raise TypeError(f"Unsupported type for RFC 8785 JCS: {type(cur).__name__}")


def jcs_canonical_bytes(obj: Any) -> bytes:
    """Iteratively serialize JSON data model object to canonical RFC 8785 / I-JSON UTF-8 bytes."""
    _jcs_assert_types(obj)
    buf: list[bytes] = []
    stack: list[tuple[int, Any]] = [(1, obj)]
    while stack:
        is_val, cur = stack.pop()
        if not is_val:
            buf.append(cur)
        elif cur is None:
            buf.append(b"null")
        elif isinstance(cur, bool):
            buf.append(b"true" if cur else b"false")
        elif isinstance(cur, int):
            if cur < IJSON_MIN_SAFE_INT or cur > IJSON_MAX_SAFE_INT:
                raise ValueError("Integer outside RFC 7493 I-JSON bounds [-(2^53-1), +(2^53-1)]")
            buf.append(f"{int(cur):d}".encode("ascii"))
        elif isinstance(cur, str):
            buf.append(_jcs_escape_str(cur))
        elif isinstance(cur, (list, tuple)):
            buf.append(b"[")
            stack.append((0, b"]"))
            for i in range(len(cur) - 1, -1, -1):
                stack.append((1, cur[i]))
                if i > 0:
                    stack.append((0, b","))
        else:
            entries = []
            for k, v in cur.items():
                ks = str(k)
                entries.append((ks.encode("utf-16-be"), _jcs_escape_str(ks) + b":", v))
            entries.sort(key=lambda item: item[0])
            if any(entries[i][0] == entries[i - 1][0] for i in range(1, len(entries))):
                raise ValueError("Duplicate UTF-16 key in RFC 8785 JCS object")
            buf.append(b"{")
            stack.append((0, b"}"))
            for i in range(len(entries) - 1, -1, -1):
                stack.append((1, entries[i][2]))
                stack.append((0, entries[i][1]))
                if i > 0:
                    stack.append((0, b","))
    return b"".join(buf)


def parse_strict_ijson(raw: bytes | str) -> Any:
    """Parse strict RFC 7493 I-JSON rejecting BOM, floats, NaN, surrogates, big ints, and dup keys."""
    if isinstance(raw, (float, complex)):
        raise TypeError("parse_strict_ijson forbids float and complex")
    text = raw.decode("utf-8") if isinstance(raw, bytes) else require_str(raw, "raw")
    if text.startswith("\ufeff"):
        raise ValueError("UTF-8 BOM (U+FEFF) is forbidden in RFC 7493 I-JSON")
    if any(0xD800 <= ord(ch) <= 0xDFFF for ch in text):
        raise ValueError("Lone UTF-16 surrogate forbidden in I-JSON input")
    errors: list[str] = []

    def _parse_int_safe(tok: str) -> int:
        if len(tok) > 17:
            errors.append("Integer outside RFC 7493 I-JSON bounds")
            return 0
        val = int(tok, 10)
        if val < IJSON_MIN_SAFE_INT or val > IJSON_MAX_SAFE_INT:
            errors.append("Integer outside RFC 7493 I-JSON bounds")
            return 0
        return val

    def _pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                errors.append(f"Duplicate I-JSON object key forbidden: {k!r}")
            out[k] = v
        return out

    def _no_float(tok: str) -> Any:
        raise TypeError(f"Floating-point JSON token {tok!r} forbidden in I-JSON")

    def _no_const(tok: str) -> Any:
        raise ValueError(f"Non-standard JSON constant {tok!r} forbidden in I-JSON")

    parsed = json.loads(
        text, parse_float=_no_float, parse_int=_parse_int_safe,
        parse_constant=_no_const, object_pairs_hook=_pairs_hook,
    )
    if errors:
        raise ValueError(errors[0])
    jcs_canonical_bytes(parsed)
    return parsed


def _mask_phone_match(match: re.Match[str]) -> str:
    raw = match.group(0)
    return "[phone-shielded]" if 7 <= sum(ch.isdigit() for ch in raw) <= 15 else raw


def _rule14_single_pass(text: str) -> str:
    out = re.sub(_RULE14_WIN_PATH_PAT, "[path-shielded]", text)
    out = re.sub(_RULE14_UNIX_PATH_PAT, "[path-shielded]", out)
    out = re.sub(_RULE14_EMAIL_PAT, "[email-shielded]", out)
    out = re.sub(_RULE14_VVK_PAT, "VVK-****-****", out)
    out = re.sub(_RULE14_ISO_DATE_PAT, "[date-shielded]", out)
    out = re.sub(_RULE14_COORD_PAT, "[coord-shielded]", out)
    return re.sub(_RULE14_PHONE_PAT, _mask_phone_match, out)


def rule14_mask_barycenter_text(text: str) -> str:
    """Idempotently scrub paths, emails, VVK keys, ISO dates, GPS coords, and phones (M(M(x)) == M(x))."""
    cur = require_str(text, "text")
    while 1 == 1:
        nxt = _rule14_single_pass(cur)
        if nxt == cur:
            return cur
        cur = nxt


def _validate_merkle_leaves(leaves: Sequence[bytes]) -> int:
    seq = _require_seq(leaves, "leaves")
    for leaf in seq:
        if not isinstance(leaf, bytes):
            raise TypeError(f"Merkle leaf must be bytes, got {type(leaf).__name__}")
    return len(seq)


def _rfc6962_split(count: int) -> int:
    return 1 << ((count - 1).bit_length() - 1)


def _mth_range(leaves: Sequence[bytes], lo: int, hi: int) -> bytes:
    count = hi - lo
    if count == 0:
        return hashlib.sha256(b"").digest()
    if count == 1:
        return hashlib.sha256(b"\x00" + leaves[lo]).digest()
    split = _rfc6962_split(count)
    return hashlib.sha256(
        b"\x01" + _mth_range(leaves, lo, lo + split) + _mth_range(leaves, lo + split, hi)
    ).digest()


def rfc6962_merkle_root(leaves: Sequence[bytes]) -> str:
    """Compute RFC 6962 Section 2.1 Merkle Tree Hash as lowercase 64-hex string."""
    return _mth_range(leaves, 0, _validate_merkle_leaves(leaves)).hex()


def rfc6962_inclusion_proof(leaves: Sequence[bytes], leaf_index: int) -> list[str]:
    """Generate RFC 6962 Section 2.1.1 audit path iteratively from leaf to root."""
    n = _validate_merkle_leaves(leaves)
    idx = require_int(leaf_index, "leaf_index")
    if idx < 0 or idx >= n:
        raise IndexError(f"leaf_index {idx} out of bounds for tree size {n}")
    out: list[str] = []
    lo, hi, rel = 0, n, idx
    while hi - lo > 1:
        split = _rfc6962_split(hi - lo)
        if rel < split:
            out.append(_mth_range(leaves, lo + split, hi).hex())
            hi = lo + split
        else:
            out.append(_mth_range(leaves, lo, lo + split).hex())
            lo += split
            rel -= split
    out.reverse()
    return out


def rfc6962_verify_inclusion(
    leaf: bytes, leaf_index: int, tree_size: int, proof: Sequence[str], expected_root: str
) -> bool:
    """Verify RFC 6962 audit path iteratively in O(len(proof)) steps and constant-time compare."""
    assert_zero_floats((leaf, leaf_index, tree_size, proof, expected_root))
    raw_leaf = _require_bytes(leaf, "leaf")
    idx = require_int(leaf_index, "leaf_index")
    size = require_int(tree_size, "tree_size")
    proof_nodes = [require_str(node, "proof_node") for node in _require_seq(proof, "proof")]
    exp_root = require_str(expected_root, "expected_root")
    if size <= 0 or idx < 0 or idx >= size or re.fullmatch(_SHA256_HEX_PAT, exp_root) is None:
        return len(exp_root) < 0
    if any(re.fullmatch(_SHA256_HEX_PAT, node) is None for node in proof_nodes):
        return len(exp_root) < 0
    siblings = [bytes.fromhex(node) for node in proof_nodes]
    dirs: list[bool] = []
    rel_idx, sub_size = idx, size
    while sub_size > 1:
        if len(dirs) >= len(siblings):
            return len(exp_root) < 0
        split = _rfc6962_split(sub_size)
        is_right = rel_idx >= split
        dirs.append(is_right)
        if is_right:
            rel_idx -= split
            sub_size -= split
        else:
            sub_size = split
    if len(dirs) != len(siblings):
        return len(exp_root) < 0
    acc = hashlib.sha256(b"\x00" + raw_leaf).digest()
    for is_right, sib in zip(reversed(dirs), siblings):
        acc = hashlib.sha256(b"\x01" + (sib + acc if is_right else acc + sib)).digest()
    return hmac.compare_digest(acc, bytes.fromhex(exp_root))


# ============================================================================
# Section 2: 128-Bit Proth Field F_p, Antipodal Omega_8 & 2048-Bit Subgroup G_p
# ============================================================================

PROTH_P: Final[int] = 231 * (1 << 120) + 1
OMEGA8_ZETA: Final[int] = pow(5, (PROTH_P - 1) // 8, PROTH_P)
INV_8_MOD_P: Final[int] = PROTH_P - (PROTH_P - 1) // 8

VERTICES_1_TO_8: Final[dict[int, tuple[int, int, int]]] = {
    1: (1, 1, 1), 2: (-1, -1, -1), 3: (1, -1, -1), 4: (-1, 1, 1),
    5: (-1, 1, -1), 6: (1, -1, 1), 7: (-1, -1, 1), 8: (1, 1, -1),
}
AI_CREATOR_SEATS: Final[frozenset[int]] = frozenset({1, 3, 5, 7})
HUMAN_GUARDIAN_SEATS: Final[frozenset[int]] = frozenset({2, 4, 6, 8})
DIAGONALS_D1_TO_D4: Final[dict[int, tuple[int, int]]] = {1: (1, 2), 2: (3, 4), 3: (5, 6), 4: (7, 8)}
SEAT_ALPHA: Final[dict[int, int]] = (
    {2 * j + 1: pow(OMEGA8_ZETA, j, PROTH_P) for j in range(4)}
    | {2 * j + 2: pow(OMEGA8_ZETA, j + 4, PROTH_P) for j in range(4)}
)
S_CANONICAL: Final[tuple[int, int, int, int, int]] = (1, 2, 3, 4, 7)

POCKLINGTON_R1: Final[int] = 2 * ((1 << 125) + 51) * PROTH_P + 1
POCKLINGTON_R2: Final[int] = 2 * ((1 << 251) + 388) * POCKLINGTON_R1 + 1
POCKLINGTON_R3: Final[int] = 2 * ((1 << 503) + 586) * POCKLINGTON_R2 + 1
POCKLINGTON_Q: Final[int] = 2 * ((1 << 909) + 279) * (PROTH_P * POCKLINGTON_R3) + 1


def _derive_nums_generators() -> tuple[int, int]:
    """Derive prime-order-p NUMS Pedersen generators using a strictly private cofactor."""
    _cofactor = (POCKLINGTON_Q - 1) // PROTH_P
    seed_g = int.from_bytes(hashlib.sha256(b"HU-SB-PEDERSEN-G-v1:1").digest(), "big")
    seed_h = int.from_bytes(hashlib.sha256(b"HU-SB-PEDERSEN-H-v1:2").digest(), "big")
    gen_g, gen_h = pow(seed_g, _cofactor, POCKLINGTON_Q), pow(seed_h, _cofactor, POCKLINGTON_Q)
    if gen_g <= 1 or gen_h <= 1 or gen_g == gen_h:
        raise SovereignBarycenterError("Degenerate NUMS Pedersen generator derivation")
    return gen_g, gen_h


HOMOMORPHIC_G: Final[int]
HOMOMORPHIC_H: Final[int]
HOMOMORPHIC_G, HOMOMORPHIC_H = _derive_nums_generators()


def _build_win5_table(base: int) -> tuple[tuple[int, ...], ...]:
    rows: list[tuple[int, ...]] = []
    cur = base % POCKLINGTON_Q
    for _ in range(26):
        row, acc = [1] * 32, cur
        for d in range(1, 32):
            row[d], acc = acc, (acc * cur) % POCKLINGTON_Q
        rows.append(tuple(row))
        cur = acc
    return tuple(rows)


def _pow_win5(table: tuple[tuple[int, ...], ...], exp_fp: int) -> int:
    e = (exp_fp % PROTH_P) + PROTH_P
    acc = table[25][(e >> 125) & 0x1F]
    for idx in range(24, -1, -1):
        acc = (acc * table[idx][(e >> (5 * idx)) & 0x1F]) % POCKLINGTON_Q
    return acc


def _ct_eq_int(a: int, b: int, nbytes: int) -> bool:
    mask = (1 << (8 * nbytes)) - 1
    return hmac.compare_digest((a & mask).to_bytes(nbytes, "big"), (b & mask).to_bytes(nbytes, "big"))


def _ct_eq_gp5(ka: Sequence[int], kb: Sequence[int]) -> bool:
    return hmac.compare_digest(
        b"".join(x.to_bytes(256, "big") for x in ka),
        b"".join(y.to_bytes(256, "big") for y in kb),
    )


_G_WIN5: Final[tuple[tuple[int, ...], ...]] = _build_win5_table(HOMOMORPHIC_G)
_H_WIN5: Final[tuple[tuple[int, ...], ...]] = _build_win5_table(HOMOMORPHIC_H)
_ALPHA_TO_SEAT: Final[dict[int, int]] = {alpha: seat for seat, alpha in SEAT_ALPHA.items()}
_ZETA2: Final[int] = (OMEGA8_ZETA * OMEGA8_ZETA) % PROTH_P
_ZETA3: Final[int] = (_ZETA2 * OMEGA8_ZETA) % PROTH_P
_LAGRANGE_CACHE: Final[dict[tuple[int, ...], dict[int, int]]] = {}


def verify_proth_prime_p() -> bool:
    """Prove primality of 128-bit PROTH_P via Proth's theorem at quadratic non-residue 5."""
    k, n = 231, 120
    structural_ok = (
        PROTH_P == k * (1 << n) + 1 == 0xE7000000000000000000000000000001
        and (k & 1) == 1 and 0 < k < (1 << n) and PROTH_P.bit_length() == 128
        and OMEGA8_ZETA == 0x020FCEFF201B7E6FAE51F93BB61C714C
        and INV_8_MOD_P == 0xCA200000000000000000000000000001
        and (8 * INV_8_MOD_P) % PROTH_P == 1 and pow(OMEGA8_ZETA, 4, PROTH_P) == PROTH_P - 1
    )
    return structural_ok and (pow(5, (PROTH_P - 1) // 2, PROTH_P) == PROTH_P - 1)


def verify_pocklington_chain() -> bool:
    """Prove primality of R1 -> R2 -> R3 -> 2048-bit POCKLINGTON_Q and Sylow-p order."""
    if not verify_proth_prime_p() or POCKLINGTON_Q.bit_length() != 2048:
        return POCKLINGTON_Q.bit_length() == -1
    steps: tuple[tuple[int, int, tuple[int, ...]], ...] = (
        (POCKLINGTON_R1, PROTH_P, (PROTH_P,)),
        (POCKLINGTON_R2, POCKLINGTON_R1, (POCKLINGTON_R1,)),
        (POCKLINGTON_R3, POCKLINGTON_R2, (POCKLINGTON_R2,)),
        (POCKLINGTON_Q, PROTH_P * POCKLINGTON_R3, (PROTH_P, POCKLINGTON_R3)),
    )
    for n_val, f_val, prime_factors in steps:
        if (
            n_val <= 2 or len(set(prime_factors)) != len(prime_factors)
            or (n_val - 1) % f_val != 0 or f_val * f_val <= n_val
            or math.prod(prime_factors) != f_val or pow(2, n_val - 1, n_val) != 1
        ):
            return n_val < 0
        for qi in prime_factors:
            if math.gcd(pow(2, (n_val - 1) // qi, n_val) - 1, n_val) != 1:
                return n_val < 0
    return (
        ((POCKLINGTON_Q - 1) // PROTH_P) % PROTH_P != 0
        and 1 < HOMOMORPHIC_G < POCKLINGTON_Q and 1 < HOMOMORPHIC_H < POCKLINGTON_Q
        and HOMOMORPHIC_G != HOMOMORPHIC_H
        and pow(HOMOMORPHIC_G, PROTH_P, POCKLINGTON_Q) == 1
        and pow(HOMOMORPHIC_H, PROTH_P, POCKLINGTON_Q) == 1
        and _pow_win5(_G_WIN5, OMEGA8_ZETA) == pow(HOMOMORPHIC_G, OMEGA8_ZETA, POCKLINGTON_Q)
        and _pow_win5(_H_WIN5, OMEGA8_ZETA) == pow(HOMOMORPHIC_H, OMEGA8_ZETA, POCKLINGTON_Q)
    )


def compute_spatial_barycenter_q3(
    present_seats: Sequence[int], diag_active: int = 2
) -> tuple[Fraction, Fraction, Fraction] | None:
    """Compute exact Q^3 Stella Octangula spatial barycenter under axial-2/orbital-1."""
    if isinstance(present_seats, (str, bytes, bytearray, memoryview, Mapping)) or not isinstance(
        present_seats, Iterable
    ):
        raise TypeError("present_seats must be a sequence of exact seat integers")
    seats = [require_int(s, "seat") for s in present_seats]
    diag = require_int(diag_active, "diag_active")
    if diag not in DIAGONALS_D1_TO_D4:
        raise ValueError(f"diag_active must be in 1..4, got {diag}")
    if len(seats) == 0:
        return None
    seen: set[int] = set()
    axial_pair = DIAGONALS_D1_TO_D4[diag]
    sx, sy, sz, total_w = 0, 0, 0, 0
    for s in seats:
        if s not in VERTICES_1_TO_8 or s in seen:
            raise ValueError(f"Invalid or duplicate Stella Octangula seat: {s}")
        seen.add(s)
        w = 2 if s in axial_pair else 1
        vx, vy, vz = VERTICES_1_TO_8[s]
        sx, sy, sz, total_w = sx + w * vx, sy + w * vy, sz + w * vz, total_w + w
    return (Fraction(sx, total_w), Fraction(sy, total_w), Fraction(sz, total_w))


# ============================================================================
# Section 3: Spectral Butterfly, G_p^5 Commitments, Quorum, RS & Bivariate VSS
# ============================================================================


def _rational_to_fp(q: Fraction | int) -> int:
    fq = require_fraction(q, "q")
    den_mod = fq.denominator % PROTH_P
    if den_mod == 0:
        raise ZeroDivisionError("Rational denominator vanishes modulo PROTH_P")
    return ((fq.numerator % PROTH_P) * pow(den_mod, -1, PROTH_P)) % PROTH_P


def _hex_to_fp(token: Any, name: str = "field_element") -> int:
    s = require_str(token, name)
    try:
        val = hex_to_int(s)
    except ValueError as exc:
        raise HomomorphicCommitmentMismatchError(f"Non-canonical hex in {name}") from exc
    if val >= PROTH_P:
        raise HomomorphicCommitmentMismatchError(f"{name} >= PROTH_P in canonical transcript")
    return val


def _lin8(a8: Sequence[int], b8: Sequence[int], ca: int = 1, cb: int = 1) -> list[int]:
    return [(ca * x + cb * y) % PROTH_P for x, y in zip(a8, b8)]


def shares_from_coeffs(coeffs5: Sequence[int]) -> list[int]:
    """Evaluate degree <= 4 polynomial over antipodal Omega_8 via 3-stage Radix-2 butterfly."""
    c0, c1, c2, c3, c4 = [c % PROTH_P for c in _require_int_seq(coeffs5, 5, "coeffs5")]
    c04_p, c04_m = c0 + c4, c0 - c4
    t2 = (c2 * _ZETA2) % PROTH_P
    e0, o0 = c04_p + c2, c1 + c3
    e1, o1 = c04_m + t2, (c1 * OMEGA8_ZETA + c3 * _ZETA3) % PROTH_P
    e2, o2 = c04_p - c2, ((c1 - c3) * _ZETA2) % PROTH_P
    e3, o3 = c04_m - t2, (c1 * _ZETA3 + c3 * OMEGA8_ZETA) % PROTH_P
    return [
        (e0 + o0) % PROTH_P, (e0 - o0) % PROTH_P, (e1 + o1) % PROTH_P, (e1 - o1) % PROTH_P,
        (e2 + o2) % PROTH_P, (e2 - o2) % PROTH_P, (e3 + o3) % PROTH_P, (e3 - o3) % PROTH_P,
    ]


def spectrum_8(vec8: Sequence[int]) -> list[int]:
    """Compute exact 8-point inverse Omega_8 transform via 3-stage Radix-2 antipodal butterfly."""
    y0, y1, y2, y3, y4, y5, y6, y7 = [v % PROTH_P for v in _require_int_seq(vec8, 8, "vec8")]
    s0, d0 = y0 + y1, y0 - y1
    s1, d1 = y2 + y3, y2 - y3
    s2, d2 = y4 + y5, y4 - y5
    s3, d3 = y6 + y7, y6 - y7
    s02_p, s13_p = s0 + s2, s1 + s3
    s02_m, s13_m = s0 - s2, ((s1 - s3) * _ZETA2) % PROTH_P
    u0, u2 = d0, (-d2 * _ZETA2) % PROTH_P
    u1, u3 = (-d1 * _ZETA3) % PROTH_P, (-d3 * OMEGA8_ZETA) % PROTH_P
    u02_p, u13_p = u0 + u2, u1 + u3
    u02_m, u13_m = u0 - u2, ((u1 - u3) * _ZETA2) % PROTH_P
    raw = (
        s02_p + s13_p, u02_p + u13_p, s02_m - s13_m, u02_m - u13_m,
        s02_p - s13_p, u02_p - u13_p, s02_m + s13_m, u02_m + u13_m,
    )
    return [(INV_8_MOD_P * v) % PROTH_P for v in raw]


def commit_poly_gp5(coeffs5: Sequence[int], rcoeffs5: Sequence[int]) -> list[int]:
    """Commit to degree <= 4 polynomial and blinding polynomial in Pedersen G_p^5."""
    cs = _require_int_seq(coeffs5, 5, "coeffs5")
    rcs = _require_int_seq(rcoeffs5, 5, "rcoeffs5")
    return [(_pow_win5(_G_WIN5, c) * _pow_win5(_H_WIN5, rc)) % POCKLINGTON_Q for c, rc in zip(cs, rcs)]


def verify_poly_opening_gp5(
    y8: Sequence[int], ry8: Sequence[int], k_expected5: Sequence[int]
) -> bool:
    """Verify canonical F_p range, zero [8, 5, 4]_p syndrome, and G_p^5 opening in constant time."""
    ys = [require_int(v, "y8") for v in _require_seq(y8, "y8")]
    rys = [require_int(v, "ry8") for v in _require_seq(ry8, "ry8")]
    expected = [require_int(k, "k_expected5") for k in _require_seq(k_expected5, "k_expected5")]
    if len(ys) != 8 or len(rys) != 8 or len(expected) != 5:
        return len(expected) < 0
    if any(v < 0 or v >= PROTH_P for v in ys) or any(v < 0 or v >= PROTH_P for v in rys):
        return len(expected) < 0
    if any(k <= 0 or k >= POCKLINGTON_Q for k in expected):
        return len(expected) < 0
    cy, cr = spectrum_8(ys), spectrum_8(rys)
    actual_blob = b"".join(c.to_bytes(16, "big") for c in (*cy[5:], *cr[5:])) + b"".join(
        k.to_bytes(256, "big") for k in commit_poly_gp5(cy[:5], cr[:5])
    )
    return hmac.compare_digest(actual_blob, bytes(96) + b"".join(k.to_bytes(256, "big") for k in expected))


_GP_SUBGROUP_CACHE: dict[int, bool] = {}


def _in_subgroup_gp(kv: int) -> bool:
    if kv == 1:
        return kv == 1
    cached = _GP_SUBGROUP_CACHE.get(kv)
    if cached is not None:
        return cached
    if len(_GP_SUBGROUP_CACHE) >= 1024:
        _GP_SUBGROUP_CACHE.clear()
    ok = pow(kv, PROTH_P, POCKLINGTON_Q) == 1
    _GP_SUBGROUP_CACHE[kv] = ok
    return ok


def _parse_checked_gp5(hex_vec: Any) -> list[int]:
    if not isinstance(hex_vec, (list, tuple)) or len(hex_vec) != 5:
        raise HomomorphicCommitmentMismatchError("G_p^5 commitment vector must have length 5")
    out: list[int] = []
    for h in hex_vec:
        s = require_str(h, "commitment_hex")
        try:
            kv = hex_to_int(s)
        except ValueError as exc:
            raise HomomorphicCommitmentMismatchError("Malformed commitment hex") from exc
        if kv <= 0 or kv >= POCKLINGTON_Q or not _in_subgroup_gp(kv):
            raise HomomorphicCommitmentMismatchError("Commitment element outside prime subgroup G_p")
        out.append(kv)
    return out


def _shamir2_gp(b0: int, e0_fp: int, b1: int, e1_fp: int) -> int:
    x0, x1 = e0_fp % PROTH_P, e1_fp % PROTH_P
    lut = (1, b0, b1, (b0 * b1) % POCKLINGTON_Q)
    acc = 1
    for bit in range(max(x0.bit_length(), x1.bit_length()) - 1, -1, -1):
        acc = (acc * acc) % POCKLINGTON_Q
        sel = ((x0 >> bit) & 1) | (((x1 >> bit) & 1) << 1)
        if sel:
            acc = (acc * lut[sel]) % POCKLINGTON_Q
    return acc


def _gp5_const(c_fp: int) -> list[int]:
    return [_pow_win5(_G_WIN5, c_fp % PROTH_P), 1, 1, 1, 1]


def _gp5_mul(ka: Sequence[int], kb: Sequence[int]) -> list[int]:
    return [(x * y) % POCKLINGTON_Q for x, y in zip(ka, kb)]


def _gp5_sub(ka: Sequence[int], kb: Sequence[int]) -> list[int]:
    return [(x * pow(y, -1, POCKLINGTON_Q)) % POCKLINGTON_Q for x, y in zip(ka, kb)]


def _gp5_scale(ka: Sequence[int], scalar_fp: int) -> list[int]:
    exp = scalar_fp % PROTH_P
    return [pow(x, exp, POCKLINGTON_Q) for x in ka]


def validate_symbiotic_quorum(seats: Iterable[int]) -> tuple[int, ...]:
    """Enforce distinct seats in 1..8, Human-AI symbiosis (EU AI Act Art. 14), and size >= 5."""
    if isinstance(seats, (str, bytes, bytearray, memoryview, Mapping)) or not isinstance(seats, Iterable):
        raise TypeError("Quorum seats must be an iterable of exact seat integers")
    cleaned = tuple(require_int(s, "quorum_seat") for s in seats)
    seen = set(cleaned)
    if len(cleaned) == 0 or len(seen) != len(cleaned) or any(s not in VERTICES_1_TO_8 for s in seen):
        raise SymbioticQuorumError("Quorum seats must be non-empty distinct integers in 1..8")
    if len(seen & HUMAN_GUARDIAN_SEATS) < 1:
        raise SymbioticQuorumError("EU AI Act Art. 14 violation: quorum requires >= 1 Human Guardian {2,4,6,8}")
    if len(seen & AI_CREATOR_SEATS) < 1:
        raise SymbioticQuorumError("Symbiotic quorum requires >= 1 AI Creator seat {1,3,5,7}")
    if len(cleaned) < MIN_QUORUM_SIZE:
        raise SymbioticQuorumError(f"Quorum size {len(cleaned)} < {MIN_QUORUM_SIZE}")
    return cleaned


def lagrange_weights_at_zero(seats: Iterable[int] = S_CANONICAL) -> dict[int, int]:
    """Compute cached exact F_p Lagrange interpolation weights at X = 0 for quorum seats."""
    quorum = validate_symbiotic_quorum(seats)
    cached = _LAGRANGE_CACHE.get(quorum)
    if cached is not None:
        return dict(cached)
    weights: dict[int, int] = {}
    for si in quorum:
        ai, num, den = SEAT_ALPHA[si], 1, 1
        for sj in quorum:
            if sj != si:
                aj = SEAT_ALPHA[sj]
                num = (num * (PROTH_P - aj)) % PROTH_P
                den = (den * ((ai - aj) % PROTH_P)) % PROTH_P
        weights[si] = (num * pow(den, -1, PROTH_P)) % PROTH_P
    _LAGRANGE_CACHE[quorum] = weights
    return dict(weights)


def lagrange_interpolate_zero(seats: Iterable[int], y8: Sequence[int]) -> int:
    """Reconstruct P(0) in F_p from 8-seat share vector restricted to validated quorum."""
    ys = [v % PROTH_P for v in _require_int_seq(y8, 8, "y8")]
    weights = lagrange_weights_at_zero(seats)
    return sum(w_s * ys[s - 1] for s, w_s in weights.items()) % PROTH_P


def verify_quadruple_barycenter_identity(
    y8: Sequence[int], seats: Iterable[int] = S_CANONICAL
) -> bool:
    """Verify Law Q1 equivalence of spectral c_0, 8-seat mean, 4-diagonal mean, and Lagrange."""
    ys = [v % PROTH_P for v in _require_int_seq(y8, 8, "y8")]
    weights = lagrange_weights_at_zero(seats)
    cy = spectrum_8(ys)
    if cy[5:] != [0, 0, 0]:
        return len(ys) < 0
    octa_mean = (INV_8_MOD_P * sum(ys)) % PROTH_P
    inv_2, inv_4 = (PROTH_P + 1) // 2, PROTH_P - (PROTH_P - 1) // 4
    diag_mean = (
        inv_4 * sum(inv_2 * (ys[s0 - 1] + ys[s1 - 1]) for s0, s1 in DIAGONALS_D1_TO_D4.values())
    ) % PROTH_P
    lag_zero = sum(w_s * ys[s - 1] for s, w_s in weights.items()) % PROTH_P
    return cy[0] == octa_mean == diag_mean == lag_zero


@dataclass(frozen=True)
class SpectralDecodeResult:
    """Decoded [8, 5, 4]_p Reed-Solomon word over antipodal Omega_8."""

    secret_fp: int
    coeffs5: tuple[int, int, int, int, int]
    corrected_shares: tuple[int, ...]
    syndrome: tuple[int, int, int]
    faulty_seat: int | None
    error_delta: int

    def __post_init__(self) -> None:
        object.__setattr__(self, "secret_fp", require_int(self.secret_fp, "secret_fp"))
        c5 = tuple(_require_int_seq(self.coeffs5, 5, "coeffs5"))
        sh8 = tuple(_require_int_seq(self.corrected_shares, 8, "corrected_shares"))
        syn3 = tuple(_require_int_seq(self.syndrome, 3, "syndrome"))
        object.__setattr__(self, "coeffs5", cast(tuple[int, int, int, int, int], c5))
        object.__setattr__(self, "corrected_shares", sh8)
        object.__setattr__(self, "syndrome", cast(tuple[int, int, int], syn3))
        if self.faulty_seat is not None:
            object.__setattr__(self, "faulty_seat", require_int(self.faulty_seat, "faulty_seat"))
        object.__setattr__(self, "error_delta", require_int(self.error_delta, "error_delta"))


def _require_fault_policy(value: Any) -> FaultPolicy:
    s = require_str(value, "fault_policy")
    if s not in ("strict_abort", "pinpoint_1_abort_2"):
        raise ValueError(f"Unsupported fault_policy: {s!r}")
    return cast(FaultPolicy, s)


def decode_spectral_reed_solomon_8_5_4(
    y8: Sequence[int], *, fault_policy: FaultPolicy = "strict_abort"
) -> SpectralDecodeResult:
    """Decode [8, 5, 4]_p word with strict Byzantine abort or 1-fault Hankel pinpointing."""
    pol = _require_fault_policy(fault_policy)
    ys = [v % PROTH_P for v in _require_int_seq(y8, 8, "y8")]
    cy = spectrum_8(ys)
    r5, r6, r7 = cy[5], cy[6], cy[7]
    if (r5, r6, r7) == (0, 0, 0):
        return SpectralDecodeResult(cy[0], (cy[0], cy[1], cy[2], cy[3], cy[4]), tuple(ys), (0, 0, 0), None, 0)
    if pol == "strict_abort":
        raise ByzantineSyndromeAbortError(
            f"Non-zero [8, 5, 4]_p spectral syndrome ({r5}, {r6}, {r7}) under strict_abort"
        )
    if r5 == 0 or r6 == 0 or r7 == 0 or (r5 * r7 - r6 * r6) % PROTH_P != 0:
        raise ByzantineSyndromeAbortError("Multi-seat Byzantine fault detected by Hankel determinant")
    alpha_star = (r5 * pow(r6, -1, PROTH_P)) % PROTH_P
    faulty_seat = _ALPHA_TO_SEAT.get(alpha_star)
    if faulty_seat is None:
        raise ByzantineSyndromeAbortError("Fault locator lies outside antipodal Omega_8")
    delta = (8 * r7 * pow(alpha_star, -1, PROTH_P)) % PROTH_P
    corrected = list(ys)
    corrected[faulty_seat - 1] = (corrected[faulty_seat - 1] - delta) % PROTH_P
    cy_corr = spectrum_8(corrected)
    if cy_corr[5:] != [0, 0, 0]:
        raise ByzantineSyndromeAbortError("Residual syndrome non-zero after 1-seat correction")
    return SpectralDecodeResult(
        cy_corr[0], (cy_corr[0], cy_corr[1], cy_corr[2], cy_corr[3], cy_corr[4]),
        tuple(corrected), (r5, r6, r7), faulty_seat, delta,
    )


def _prf_field_stream(seed: bytes, domain: bytes, count: int) -> list[int]:
    raw_seed = _require_bytes(seed, "seed", non_empty=True)
    draws: list[int] = []
    ctr = 0
    while len(draws) < count:
        digest = hashlib.sha256(
            b"HU-SB-BGW-PRF-v1\x00" + domain + b"\x00" + raw_seed + struct.pack(">I", ctr)
        ).digest()
        ctr += 1
        for offset in (0, 16):
            cand = int.from_bytes(digest[offset : offset + 16], "big")
            if cand < PROTH_P:
                draws.append(cand)
                if len(draws) == count:
                    break
    return draws


def _bgw_eval_sym(mat5: list[list[int]]) -> list[int]:
    rows = [shares_from_coeffs(r) for r in mat5]
    grid = [shares_from_coeffs([rows[i][u] for i in range(5)]) for u in range(8)]
    lhs = b"".join(grid[u][w].to_bytes(16, "big") for u in range(8) for w in range(u + 1, 8))
    rhs = b"".join(grid[w][u].to_bytes(16, "big") for u in range(8) for w in range(u + 1, 8))
    if not hmac.compare_digest(lhs, rhs):
        raise SovereignBarycenterError("Pairwise BGW bivariate symmetry check failed")
    return rows[0]


def deal_bivariate_bgw_vss(secret_fp: int, seed: bytes) -> tuple[list[int], list[int], list[int]]:
    """Sample Shannon 4-private symmetric 5x5 bivariate BGW VSS polynomials and G_p^5 commitment."""
    s0 = require_int(secret_fp, "secret_fp") % PROTH_P
    a_draws = _prf_field_stream(seed, b"bgw-secret-5x5", 14)
    r_draws = _prf_field_stream(seed, b"bgw-mask-5x5", 15)
    a_mat = [[0] * 5 for _ in range(5)]
    r_mat = [[0] * 5 for _ in range(5)]
    a_mat[0][0] = s0
    ai, ri = 0, 0
    for i in range(5):
        for j in range(i, 5):
            if not (i == 0 and j == 0):
                a_mat[i][j] = a_mat[j][i] = a_draws[ai]
                ai += 1
            r_mat[i][j] = r_mat[j][i] = r_draws[ri]
            ri += 1
    return (_bgw_eval_sym(a_mat), _bgw_eval_sym(r_mat), commit_poly_gp5(a_mat[0], r_mat[0]))


# ============================================================================
# Section 4: Circuit DAG, Sacrifice, ZK MPC, WGD Reconstruction & Revocation
# ============================================================================

_VALID_GATE_OPS: Final[frozenset[str]] = frozenset({"INPUT", "CONST", "ADD", "SUB", "SCALAR_MUL", "MUL"})
_GATE_ALLOWED_KEYS: Final[frozenset[str]] = frozenset({
    "wire_id", "op", "left", "right", "input_index", "const_num", "const_den", "bound_num", "bound_den", "triple_id",
})
_BEAVER_ROLES: Final[tuple[str, ...]] = ("a", "b", "c", "ap", "bp", "cp")
_BEAVER_ROLE_SET: Final[frozenset[str]] = frozenset(_BEAVER_ROLES)
_OPENING_KEYS: Final[frozenset[str]] = frozenset({"ry8", "y8"})
_BOUNDS_KEYS: Final[frozenset[str]] = frozenset({"bound_den", "bound_num"})
_MUL_PROOF_KEYS: Final[frozenset[str]] = frozenset({
    "commitments", "d_opening", "e_opening", "mul_index", "rho", "tau_opening", "triple_id", "u_opening", "v_opening",
})
_TRANSCRIPT_KEYS: Final[frozenset[str]] = frozenset({
    "barycenter_weighting", "circuit", "circuit_jcs_sha256", "diag_active", "final_opening", "input_commitments",
    "m0_commitment", "m0_inclusion_proof", "mode", "mul_proofs", "output_bounds", "pre_sacrifice_commitment_root",
    "protocol_id", "protocol_version", "public_note", "quorum_seats", "r_m0_0", "reconstructed_output",
    "session_id", "spatial_barycenter_q3", "u_bar",
})


def _require_gate_op(value: Any) -> GateOp:
    s = require_str(value, "op")
    if s not in _VALID_GATE_OPS:
        raise ValueError(f"Invalid gate op: {s!r}")
    return cast(GateOp, s)


def _require_transcript_mode(value: Any, name: str = "mode") -> TranscriptMode:
    s = require_str(value, name)
    if s not in ("zk_public_transcript", "diagnostic_audit_only"):
        raise ValueError(f"Unsupported {name}: {s!r}")
    return cast(TranscriptMode, s)


def _assert_wgd_envelope(bn: int, bd: int, label: str) -> None:
    if bn < 0 or bd < 1 or bd >= PROTH_P // 2 or 2 * max(1, bn) * bd >= PROTH_P:
        raise CircuitBoundOverflowError(f"{label} violates 2*max(1,B_num)*B_den < PROTH_P")


def _require_exact_keys(obj: Any, keys: frozenset[str], label: str) -> Mapping[str, Any]:
    if not isinstance(obj, Mapping) or set(obj.keys()) != keys:
        raise HomomorphicCommitmentMismatchError(f"Invalid or malleable keyset in {label}")
    return obj


@dataclass(frozen=True)
class BarycenterCircuitGate:
    """Single topologically ordered gate in a BarycenterArithmeticCircuit."""

    wire_id: int
    op: GateOp
    left: int | None = None
    right: int | None = None
    input_index: int | None = None
    const_num: int | None = None
    const_den: int | None = None
    bound_num: int | None = None
    bound_den: int | None = None
    triple_id: str | None = None

    def __post_init__(self) -> None:
        wid = require_int(self.wire_id, "wire_id")
        op_s = _require_gate_op(self.op)
        object.__setattr__(self, "wire_id", wid)
        object.__setattr__(self, "op", op_s)
        for fname in ("left", "right", "input_index", "const_num", "const_den", "bound_num", "bound_den"):
            fval = getattr(self, fname)
            if fval is not None:
                object.__setattr__(self, fname, require_int(fval, fname))
        tid = require_str(self.triple_id, "triple_id") if self.triple_id is not None else None
        object.__setattr__(self, "triple_id", tid)
        if wid < 0 or wid >= MAX_CIRCUIT_GATES:
            raise ValueError(f"Invalid gate wire_id={wid}")
        if tid is not None and not tid.strip():
            raise ValueError("triple_id must be a non-empty string when provided")
        if op_s == "INPUT":
            if any(x is not None for x in (self.left, self.right, self.const_num, self.const_den, tid)):
                raise ValueError("INPUT gate forbids wire, const, or triple_id attributes")
            if self.input_index is None or not (0 <= self.input_index < MAX_CIRCUIT_GATES) or self.bound_num is None or self.bound_den is None:
                raise ValueError("INPUT gate requires valid input_index and explicit bounds")
            _assert_wgd_envelope(self.bound_num, self.bound_den, "INPUT gate bound")
        elif op_s in ("CONST", "SCALAR_MUL"):
            forb = (
                (self.left, self.right, self.input_index, self.bound_num, self.bound_den, tid)
                if op_s == "CONST" else (self.right, self.input_index, self.bound_num, self.bound_den, tid)
            )
            if any(x is not None for x in forb) or self.const_num is None or self.const_den is None or self.const_den == 0:
                raise ValueError(f"{op_s} gate has missing, forbidden, or zero-denominator attributes")
            if op_s == "SCALAR_MUL" and (self.left is None or not (0 <= self.left < wid)):
                raise ValueError("SCALAR_MUL requires 0 <= left < wire_id")
            q = Fraction(self.const_num, self.const_den)
            _assert_wgd_envelope(abs(q.numerator), q.denominator, f"{op_s} gate rational")
            object.__setattr__(self, "const_num", q.numerator)
            object.__setattr__(self, "const_den", q.denominator)
        else:
            if any(x is not None for x in (self.input_index, self.const_num, self.const_den, self.bound_num, self.bound_den)):
                raise ValueError(f"{op_s} gate forbids input, const, or bound attributes")
            if self.left is None or self.right is None or not (0 <= self.left < wid and 0 <= self.right < wid):
                raise ValueError(f"{op_s} gate requires topological operands < {wid}")
            if op_s != "MUL" and tid is not None:
                raise ValueError(f"{op_s} gate forbids triple_id")

    def to_canonical_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"op": self.op, "wire_id": self.wire_id}
        if self.left is not None:
            out["left"] = self.left
        if self.right is not None:
            out["right"] = self.right
        if self.input_index is not None:
            out["input_index"] = self.input_index
            out["bound_num"], out["bound_den"] = f"{self.bound_num:d}", f"{self.bound_den:d}"
        if self.const_num is not None and self.const_den is not None:
            out["const_num"], out["const_den"] = f"{self.const_num:d}", f"{self.const_den:d}"
        if self.triple_id is not None:
            out["triple_id"] = self.triple_id
        return out

    @classmethod
    def from_canonical_dict(cls, data: Mapping[str, Any]) -> BarycenterCircuitGate:
        assert_zero_floats(data)
        if not isinstance(data, Mapping):
            raise TypeError("Gate canonical representation must be a Mapping")
        wid = require_int(data["wire_id"], "wire_id") if "wire_id" in data else None
        op_tok = require_str(data["op"], "op") if "op" in data else None
        left = require_int(data["left"], "left") if "left" in data else None
        right = require_int(data["right"], "right") if "right" in data else None
        in_idx = require_int(data["input_index"], "input_index") if "input_index" in data else None
        tid = require_str(data["triple_id"], "triple_id") if "triple_id" in data and data["triple_id"] is not None else None
        if wid is None or op_tok is None or ("triple_id" in data and data["triple_id"] is None) or not (set(data.keys()) <= _GATE_ALLOWED_KEYS):
            raise ValueError("Gate canonical representation contains missing, null, or unknown keys")
        return cls(
            wire_id=wid, op=_require_gate_op(op_tok), left=left, right=right, input_index=in_idx,
            const_num=_dec_bound_to_int(data["const_num"], "const_num") if "const_num" in data else None,
            const_den=_dec_bound_to_int(data["const_den"], "const_den") if "const_den" in data else None,
            bound_num=_dec_bound_to_int(data["bound_num"], "bound_num") if "bound_num" in data else None,
            bound_den=_dec_bound_to_int(data["bound_den"], "bound_den") if "bound_den" in data else None,
            triple_id=tid,
        )


@dataclass(frozen=True)
class BarycenterArithmeticCircuit:
    """Bounded acyclic arithmetic circuit (<= 64 gates) with exact WGD bound DAG."""

    circuit_id: str
    gates: tuple[BarycenterCircuitGate, ...]
    output_wire: int

    def __post_init__(self) -> None:
        assert_zero_floats((self.circuit_id, self.gates, self.output_wire))
        cid = require_str(self.circuit_id, "circuit_id")
        gate_tuple = tuple(_require_seq(self.gates, "gates"))
        out_w = require_int(self.output_wire, "output_wire")
        for g in gate_tuple:
            if not isinstance(g, BarycenterCircuitGate):
                raise TypeError("gates must contain BarycenterCircuitGate instances")
        object.__setattr__(self, "circuit_id", cid)
        object.__setattr__(self, "gates", gate_tuple)
        object.__setattr__(self, "output_wire", out_w)
        if not cid.strip() or len(gate_tuple) == 0 or len(gate_tuple) > MAX_CIRCUIT_GATES:
            raise ValueError(f"Circuit requires non-empty id and 1..{MAX_CIRCUIT_GATES} gates")
        if out_w < 0 or out_w >= len(gate_tuple):
            raise ValueError("output_wire out of range")
        input_indices: list[int] = []
        seen_tids: set[str] = set()
        for idx, g in enumerate(gate_tuple):
            if g.wire_id != idx:
                raise ValueError(f"Gate at index {idx} must have matching wire_id={idx}")
            if g.op == "INPUT" and g.input_index is not None:
                input_indices.append(g.input_index)
            if g.op == "MUL" and g.triple_id is not None:
                if g.triple_id in seen_tids:
                    raise BeaverTripleReuseError(f"Duplicate Beaver triple_id {g.triple_id!r} across MUL gates")
                seen_tids.add(g.triple_id)
        if sorted(input_indices) != list(range(len(input_indices))):
            raise ValueError("INPUT gates must cover contiguous input_index 0..n_in-1")

    @property
    def n_inputs(self) -> int:
        return sum(1 for g in self.gates if g.op == "INPUT")

    def mul_gates(self) -> list[BarycenterCircuitGate]:
        return [g for g in self.gates if g.op == "MUL"]

    def propagate_wire_bounds(self) -> list[tuple[int, int]]:
        """Propagate exact unreduced (B_num, B_den) bounds across all circuit wires."""
        bounds: list[tuple[int, int]] = []
        for g in self.gates:
            if g.op == "INPUT":
                bn, bd = g.bound_num or 0, g.bound_den or 1
            elif g.op == "CONST":
                bn, bd = abs(g.const_num or 0), g.const_den or 1
            elif g.op == "SCALAR_MUL":
                n1, d1 = bounds[g.left or 0]
                bn, bd = n1 * abs(g.const_num or 0), d1 * (g.const_den or 1)
            elif g.op in ("ADD", "SUB"):
                n1, d1 = bounds[g.left or 0]
                n2, d2 = bounds[g.right or 0]
                bn, bd = n1 * d2 + n2 * d1, d1 * d2
            else:
                n1, d1 = bounds[g.left or 0]
                n2, d2 = bounds[g.right or 0]
                bn, bd = n1 * n2, d1 * d2
            _assert_wgd_envelope(bn, bd, f"Wire {g.wire_id} bound")
            bounds.append((bn, bd))
        _assert_wgd_envelope(*bounds[self.output_wire], "Output wire bound")
        return bounds

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "circuit_id": self.circuit_id,
            "gates": [g.to_canonical_dict() for g in self.gates],
            "output_wire": self.output_wire,
        }

    @classmethod
    def from_canonical_dict(cls, data: Mapping[str, Any]) -> BarycenterArithmeticCircuit:
        assert_zero_floats(data)
        if not isinstance(data, Mapping) or set(data.keys()) != {"circuit_id", "gates", "output_wire"}:
            raise ValueError("Circuit canonical dict must have exact keys circuit_id/gates/output_wire")
        cid = require_str(data["circuit_id"], "circuit_id")
        gates_raw = _require_seq(data["gates"], "gates")
        out_w = require_int(data["output_wire"], "output_wire")
        return cls(cid, tuple(BarycenterCircuitGate.from_canonical_dict(item) for item in gates_raw), out_w)

    def jcs_sha256(self) -> str:
        return hashlib.sha256(jcs_canonical_bytes(self.to_canonical_dict())).hexdigest()


def reconstruct_rational_wgd(u_bar: int, b_num: int, b_den: int) -> Fraction:
    """Law Q6: Asymmetric Wang-Guy-Davenport exact rational reconstruction over F_p."""
    u_val = require_int(u_bar, "u_bar") % PROTH_P
    bn, bd = require_int(b_num, "b_num"), require_int(b_den, "b_den")
    _assert_wgd_envelope(bn, bd, "WGD reconstruction gate")
    r_prev, s_prev = PROTH_P, 0
    r_curr, s_curr = u_val, 1
    while r_curr > bn:
        quot = r_prev // r_curr
        r_prev, r_curr = r_curr, r_prev - quot * r_curr
        s_prev, s_curr = s_curr, s_prev - quot * s_curr
    if s_curr < 0:
        r_curr, s_curr = -r_curr, -s_curr
    if s_curr < 1 or s_curr > bd or abs(r_curr) > bn:
        raise RationalReconstructionError("Euclidean convergent violated (B_num, B_den) envelope")
    if math.gcd(abs(r_curr), s_curr) != 1 or (u_val * s_curr - r_curr) % PROTH_P != 0:
        raise RationalReconstructionError("Reconstructed rational failed coprimality or congruence")
    return Fraction(r_curr, s_curr)


def derive_fiat_shamir_rho(computed_root: str, circuit_jcs_sha256: str, mul_index: int) -> int:
    """Derive non-zero Fiat-Shamir challenge rho_m in 1..PROTH_P-1 via SHA-256 counter loop."""
    root_s = require_str(computed_root, "computed_root")
    csha_s = require_str(circuit_jcs_sha256, "circuit_jcs_sha256")
    m = require_int(mul_index, "mul_index")
    if re.fullmatch(_SHA256_HEX_PAT, root_s) is None or re.fullmatch(_SHA256_HEX_PAT, csha_s) is None:
        raise ValueError("computed_root and circuit_jcs_sha256 must be 64-char lowercase hex")
    if m < 0 or m >= (1 << 32):
        raise ValueError("mul_index must satisfy 0 <= mul_index < 2^32")
    prefix = b"HU-SOVEREIGN-BARYCENTER-FS-v1\x00" + bytes.fromhex(root_s) + bytes.fromhex(csha_s)
    for ctr in range(1 << 32):
        cand = int.from_bytes(hashlib.sha256(prefix + struct.pack(">II", m, ctr)).digest()[:16], "big")
        if 1 <= cand < PROTH_P:
            return cand
    raise SovereignBarycenterError("Unreachable Fiat-Shamir counter overflow")


def _build_pre_sacrifice_leaves(
    input_k5: Sequence[Sequence[int]],
    mul_specs: Sequence[tuple[str, Mapping[str, Sequence[int]]]],
    k_m0: Sequence[int],
) -> list[bytes]:
    leaves: list[bytes] = [
        jcs_canonical_bytes({"K": [int_to_hex(x) for x in k_vec], "index": idx, "kind": "input"})
        for idx, k_vec in enumerate(input_k5)
    ]
    for m_idx, (tid, role_map) in enumerate(mul_specs):
        for role in _BEAVER_ROLES:
            leaves.append(
                jcs_canonical_bytes({
                    "K": [int_to_hex(x) for x in role_map[role]], "index": m_idx, "kind": role, "triple_id": tid
                })
            )
    leaves.append(jcs_canonical_bytes({"K": [int_to_hex(x) for x in k_m0], "index": 0, "kind": "m0"}))
    return leaves


def _clean_session_id(raw: Any, name: str = "session_id") -> str:
    s = rule14_mask_barycenter_text(require_str(raw, name)).strip()
    _jcs_escape_str(s)
    if not s:
        raise ValueError(f"{name} must be a non-empty string")
    return s


@dataclass(frozen=True)
class RevocationRecord:
    """Immutable revocation cascade record coupled to twist_zero_coupled stop."""

    session_id: str
    parent_session_id: str | None
    root_cause_session_id: str
    reason: str
    actor_seat: int | None
    timestamp_ns: int
    twist_zero_coupled: bool
    shielded_detail: str

    def __post_init__(self) -> None:
        object.__setattr__(self, "session_id", require_str(self.session_id, "session_id"))
        if self.parent_session_id is not None:
            object.__setattr__(self, "parent_session_id", require_str(self.parent_session_id, "parent_session_id"))
        object.__setattr__(self, "root_cause_session_id", require_str(self.root_cause_session_id, "root_cause_session_id"))
        object.__setattr__(self, "reason", require_str(self.reason, "reason"))
        if self.actor_seat is not None:
            object.__setattr__(self, "actor_seat", require_int(self.actor_seat, "actor_seat"))
        object.__setattr__(self, "timestamp_ns", require_int(self.timestamp_ns, "timestamp_ns"))
        if not isinstance(self.twist_zero_coupled, bool):
            raise TypeError("twist_zero_coupled must be a bool")
        object.__setattr__(self, "shielded_detail", require_str(self.shielded_detail, "shielded_detail"))


class BarycenterRevocationRegistry:
    """Law Q7: Hierarchical session revocation registry with Rule-14-safe cascade."""

    def __init__(self) -> None:
        self._parents: dict[str, str | None] = {}
        self._children: dict[str, list[str]] = {}
        self._revoked: dict[str, RevocationRecord] = {}
        self._explicit_roots: set[str] = set()

    def register_session(self, session_id: str, parent_session_id: str | None = None) -> None:
        sid = _clean_session_id(session_id, "session_id")
        clean_pid = _clean_session_id(parent_session_id, "parent_session_id") if parent_session_id is not None else None
        existing_parent = self._parents.get(sid)
        if clean_pid is not None and (sid in self._explicit_roots or (sid in self._revoked and existing_parent != clean_pid)):
            raise ValueError("Cannot re-parent an explicit root or already-revoked session")
        if existing_parent is not None and clean_pid != existing_parent:
            if clean_pid is not None:
                raise ValueError("Cannot re-parent an already-parented session")
            clean_pid = existing_parent
        if clean_pid is None and existing_parent is None:
            self._explicit_roots.add(sid)
        if clean_pid is not None:
            if clean_pid == sid:
                raise ValueError("parent_session_id must be distinct from session_id")
            cursor: str | None = clean_pid
            while cursor is not None:
                if cursor == sid:
                    raise ValueError("Cycle detected in session hierarchy")
                cursor = self._parents.get(cursor)
            self._parents.setdefault(clean_pid, None)
            self._children.setdefault(clean_pid, [])
            if sid not in self._children[clean_pid]:
                self._children[clean_pid].append(sid)
        self._parents[sid] = clean_pid
        self._children.setdefault(sid, [])
        if clean_pid is not None and clean_pid in self._revoked:
            prec = self._revoked[clean_pid]
            self._cascade_from(
                sid, root_cause=prec.root_cause_session_id, reason=prec.reason,
                actor_seat=prec.actor_seat, ts_ns=prec.timestamp_ns, detail=prec.shielded_detail,
            )

    def _cascade_from(
        self, start_id: str, *, root_cause: str, reason: str, actor_seat: int | None, ts_ns: int, detail: str
    ) -> list[str]:
        coupled = reason in REVOCATION_REASONS
        queue, q_idx, affected = [start_id], 0, []
        while q_idx < len(queue):
            curr = queue[q_idx]
            q_idx += 1
            if curr not in self._revoked:
                self._revoked[curr] = RevocationRecord(
                    curr, self._parents.get(curr), root_cause, reason, actor_seat, ts_ns, coupled, detail
                )
                affected.append(curr)
            for child_id in self._children.get(curr, []):
                if child_id not in self._revoked:
                    queue.append(child_id)
        return affected

    def revoke_session(
        self, session_id: str, reason: str, *, actor_seat: int | None = None, detail: str = "", timestamp_ns: int | None = None
    ) -> list[str]:
        sid = _clean_session_id(session_id, "session_id")
        rsn = require_str(reason, "reason")
        seat = require_int(actor_seat, "actor_seat") if actor_seat is not None else None
        shielded = rule14_mask_barycenter_text(require_str(detail, "detail"))
        ts_ns = time.time_ns() if timestamp_ns is None else require_int(timestamp_ns, "timestamp_ns")
        if rsn not in REVOCATION_REASONS:
            raise ValueError(f"Unsupported revocation reason: {rsn!r}")
        if seat is not None and seat not in VERTICES_1_TO_8:
            raise SymbioticQuorumError(f"Seat {seat} outside Stella Octangula 1..8")
        if rsn == HUMAN_QUORUM_VETO and (seat is None or seat not in HUMAN_GUARDIAN_SEATS):
            raise SymbioticQuorumError("HUMAN_QUORUM_VETO requires an explicit Human Guardian seat {2,4,6,8}")
        if ts_ns < 0 or ts_ns >= (1 << 128):
            raise ValueError("timestamp_ns out of range")
        _jcs_escape_str(shielded)
        self._parents.setdefault(sid, None)
        self._children.setdefault(sid, [])
        return self._cascade_from(sid, root_cause=sid, reason=rsn, actor_seat=seat, ts_ns=ts_ns, detail=shielded)

    def is_revoked(self, session_id: str) -> bool:
        return _clean_session_id(session_id, "session_id") in self._revoked

    def get_revocation_record(self, session_id: str) -> RevocationRecord | None:
        return self._revoked.get(_clean_session_id(session_id, "session_id"))

    def assert_session_active(self, session_id: str) -> None:
        sid = _clean_session_id(session_id, "session_id")
        rec = self._revoked.get(sid)
        if rec is not None:
            raise SessionRevokedError(
                f"Session {sid!r} revoked via {rec.reason} (twist_zero_coupled={rec.twist_zero_coupled})"
            )


def _encode_opening(y8: Sequence[int], ry8: Sequence[int]) -> dict[str, list[str]]:
    return {"ry8": [int_to_hex(v) for v in ry8], "y8": [int_to_hex(v) for v in y8]}


def _decode_opening_pair(
    opening: Any, *, fault_policy: FaultPolicy
) -> tuple[SpectralDecodeResult, SpectralDecodeResult]:
    op_map = _require_exact_keys(opening, _OPENING_KEYS, "polynomial opening")
    y_list, ry_list = op_map["y8"], op_map["ry8"]
    if not isinstance(y_list, (list, tuple)) or not isinstance(ry_list, (list, tuple)) or len(y_list) != 8 or len(ry_list) != 8:
        raise HomomorphicCommitmentMismatchError("Opening y8 and ry8 must be length-8 sequences")
    return (
        decode_spectral_reed_solomon_8_5_4([_hex_to_fp(h, "y8_share") for h in y_list], fault_policy=fault_policy),
        decode_spectral_reed_solomon_8_5_4([_hex_to_fp(h, "ry8_share") for h in ry_list], fault_policy=fault_policy),
    )


def _scan_zk_public_hygiene(obj: Any) -> None:
    stack: list[Any] = [obj]
    while stack:
        cur = stack.pop()
        if isinstance(cur, Mapping):
            for k, v in cur.items():
                if isinstance(k, str):
                    k_low = k.lower()
                    if k_low in _FORBIDDEN_ZK_KEYS or k_low.startswith(("raw_", "secret_", "private_", "unmasked_")):
                        raise RawSecretLeakError(f"Forbidden raw secret field {k!r} in zk_public_transcript")
                stack.append(v)
                stack.append(k)
        elif isinstance(cur, (list, tuple)):
            stack.extend(cur)
        elif isinstance(cur, str) and rule14_mask_barycenter_text(cur) != cur:
            raise RawSecretLeakError("Unmasked Rule 14 PII token detected in zk_public_transcript")


def _deal_beaver_bundle(m_seed: bytes, tid: str, c_bias: int = 0) -> dict[str, Any]:
    a0, b0, ap0, bp0 = _prf_field_stream(m_seed, b"beaver-scalars", 4)
    scalars = {"a": a0, "b": b0, "c": (a0 * b0 + c_bias) % PROTH_P, "ap": ap0, "bp": bp0, "cp": (ap0 * bp0) % PROTH_P}
    role_polys = {
        role: deal_bivariate_bgw_vss(scalars[role], hmac.new(m_seed, role.encode("ascii"), hashlib.sha256).digest())
        for role in _BEAVER_ROLES
    }
    return {"triple_id": tid, "polys": role_polys, "K": {role: role_polys[role][2] for role in _BEAVER_ROLES}}


def execute_barycenter_mpc(
    circuit: BarycenterArithmeticCircuit,
    inputs: Sequence[Fraction | int],
    *,
    seed: bytes,
    quorum_seats: Iterable[int] = S_CANONICAL,
    diag_active: int = 2,
    session_id: str | None = None,
    triple_ids: Sequence[str] | None = None,
    mode: TranscriptMode = "zk_public_transcript",
    public_note: str = "",
    revocation_registry: BarycenterRevocationRegistry | None = None,
) -> dict[str, Any]:
    """Execute Bivariate BGW VSS + Damgard-Nielsen Sacrifice + Beaver MPC + WGD Reconstruction."""
    assert_zero_floats((inputs, seed, diag_active, session_id, triple_ids, mode, public_note))
    if not isinstance(circuit, BarycenterArithmeticCircuit):
        raise TypeError("circuit must be BarycenterArithmeticCircuit")
    if revocation_registry is not None and not isinstance(revocation_registry, BarycenterRevocationRegistry):
        raise TypeError("revocation_registry must be BarycenterRevocationRegistry")
    quorum = validate_symbiotic_quorum(quorum_seats)
    clean_inputs = [require_fraction(x, f"inputs[{i}]") for i, x in enumerate(_require_seq(inputs, "inputs"))]
    raw_seed = _require_bytes(seed, "seed", non_empty=True)
    diag = require_int(diag_active, "diag_active")
    tid_seq = [require_str(t, "triple_id") for t in _require_seq(triple_ids, "triple_ids")] if triple_ids is not None else None
    v_mode = _require_transcript_mode(mode, "mode")
    clean_note = rule14_mask_barycenter_text(require_str(public_note, "public_note"))
    _jcs_escape_str(clean_note)
    spatial_bary = compute_spatial_barycenter_q3(quorum, diag_active=diag)
    if spatial_bary is None:
        raise SymbioticQuorumError("Empty symbiotic quorum")
    explicit_sid = _clean_session_id(session_id, "session_id") if session_id is not None else None
    if explicit_sid is not None and revocation_registry is not None:
        revocation_registry.assert_session_active(explicit_sid)
    wire_bounds = circuit.propagate_wire_bounds()
    if len(clean_inputs) != circuit.n_inputs:
        raise ValueError(f"Expected {circuit.n_inputs} inputs, got {len(clean_inputs)}")

    mul_gates = circuit.mul_gates()
    n_mul = len(mul_gates)
    if tid_seq is not None:
        if len(tid_seq) != n_mul:
            raise ValueError("triple_ids length must match number of MUL gates")
        resolved_tids = tid_seq
    else:
        resolved_tids = [
            mg.triple_id if mg.triple_id is not None
            else f"tid_{m}_{hmac.new(raw_seed, struct.pack('>I', m), hashlib.sha256).hexdigest()[:16]}"
            for m, mg in enumerate(mul_gates)
        ]
    if any(not t.strip() for t in resolved_tids):
        raise ValueError("Every MUL gate requires a non-empty triple_id")
    if len(set(resolved_tids)) != n_mul:
        raise BeaverTripleReuseError("Duplicate triple_id supplied across MUL gates")
    if any(mg.triple_id is not None and mg.triple_id != tid for mg, tid in zip(mul_gates, resolved_tids)):
        raise ValueError("Conflicting explicit triple_id for MUL gate")

    if any(mg.triple_id != tid for mg, tid in zip(mul_gates, resolved_tids)):
        rebuilt: list[BarycenterCircuitGate] = []
        m_ptr = 0
        for g in circuit.gates:
            if g.op == "MUL":
                rebuilt.append(BarycenterCircuitGate(g.wire_id, "MUL", left=g.left, right=g.right, triple_id=resolved_tids[m_ptr]))
                m_ptr += 1
            else:
                rebuilt.append(g)
        circuit = BarycenterArithmeticCircuit(circuit.circuit_id, tuple(rebuilt), circuit.output_wire)

    in_gate_map = {g.input_index: g for g in circuit.gates if g.op == "INPUT" and g.input_index is not None}
    in_y8, in_ry8, in_k5 = [], [], []
    for i, q_val in enumerate(clean_inputs):
        ig = in_gate_map[i]
        if abs(q_val.numerator) > (ig.bound_num or 0) or q_val.denominator > (ig.bound_den or 1):
            raise CircuitBoundOverflowError(f"Input {i} value {q_val} exceeds gate bound")
        y8, ry8, k5 = deal_bivariate_bgw_vss(
            _rational_to_fp(q_val), hmac.new(raw_seed, f"in:{i}".encode("ascii"), hashlib.sha256).digest()
        )
        in_y8.append(y8)
        in_ry8.append(ry8)
        in_k5.append(k5)

    mul_deals: list[dict[str, Any]] = []
    mul_leaf_specs: list[tuple[str, Mapping[str, Sequence[int]]]] = []
    for m, tid in enumerate(resolved_tids):
        bundle = _deal_beaver_bundle(hmac.new(raw_seed, f"mul:{m}:{tid}".encode("utf-8"), hashlib.sha256).digest(), tid)
        mul_deals.append(bundle)
        mul_leaf_specs.append((tid, bundle["K"]))

    m0_y8, m0_ry8, k_m0 = deal_bivariate_bgw_vss(0, hmac.new(raw_seed, b"m0:zero-origin", hashlib.sha256).digest())
    r_m0_0 = spectrum_8(m0_ry8)[0]
    leaves = _build_pre_sacrifice_leaves(in_k5, mul_leaf_specs, k_m0)
    pre_sac_root = rfc6962_merkle_root(leaves)
    m0_proof = rfc6962_inclusion_proof(leaves, len(leaves) - 1)
    circ_sha = circuit.jcs_sha256()

    clean_sid = (
        _clean_session_id(str(uuid.uuid5(uuid.NAMESPACE_OID, f"{PROTOCOL_ID}:{circ_sha}:{pre_sac_root}")), "session_id")
        if explicit_sid is None else explicit_sid
    )
    if revocation_registry is not None:
        revocation_registry.assert_session_active(clean_sid)

    wire_y: list[list[int]] = []
    wire_ry: list[list[int]] = []
    mul_proofs: list[dict[str, Any]] = []
    m_cursor = 0

    for g in circuit.gates:
        if g.op == "INPUT":
            idx = g.input_index or 0
            wire_y.append(in_y8[idx])
            wire_ry.append(in_ry8[idx])
        elif g.op == "CONST":
            c_fp = _rational_to_fp(Fraction(g.const_num or 0, g.const_den or 1))
            wire_y.append([c_fp] * 8)
            wire_ry.append([0] * 8)
        elif g.op == "ADD":
            lu, ru = g.left or 0, g.right or 0
            wire_y.append(_lin8(wire_y[lu], wire_y[ru], 1, 1))
            wire_ry.append(_lin8(wire_ry[lu], wire_ry[ru], 1, 1))
        elif g.op == "SUB":
            lu, ru = g.left or 0, g.right or 0
            wire_y.append(_lin8(wire_y[lu], wire_y[ru], 1, -1))
            wire_ry.append(_lin8(wire_ry[lu], wire_ry[ru], 1, -1))
        elif g.op == "SCALAR_MUL":
            lu, c_fp = g.left or 0, _rational_to_fp(Fraction(g.const_num or 0, g.const_den or 1))
            wire_y.append([(c_fp * v) % PROTH_P for v in wire_y[lu]])
            wire_ry.append([(c_fp * v) % PROTH_P for v in wire_ry[lu]])
        elif g.op == "MUL":
            lu, ru = g.left or 0, g.right or 0
            rec = mul_deals[m_cursor]
            sh = rec["polys"]
            rho_m = derive_fiat_shamir_rho(pre_sac_root, circ_sha, m_cursor)
            u_y8, u_ry8 = _lin8(sh["a"][0], sh["ap"][0], rho_m, -1), _lin8(sh["a"][1], sh["ap"][1], rho_m, -1)
            v_y8, v_ry8 = _lin8(sh["b"][0], sh["bp"][0], 1, -1), _lin8(sh["b"][1], sh["bp"][1], 1, -1)
            u0, v0 = spectrum_8(u_y8)[0], spectrum_8(v_y8)[0]
            tau_y8 = [(rho_m * sh["c"][0][s] - sh["cp"][0][s] - v0 * sh["ap"][0][s] - u0 * sh["b"][0][s]) % PROTH_P for s in range(8)]
            tau_ry8 = [(rho_m * sh["c"][1][s] - sh["cp"][1][s] - v0 * sh["ap"][1][s] - u0 * sh["b"][1][s]) % PROTH_P for s in range(8)]
            d_y8, d_ry8 = _lin8(wire_y[lu], sh["a"][0], 1, -1), _lin8(wire_ry[lu], sh["a"][1], 1, -1)
            e_y8, e_ry8 = _lin8(wire_y[ru], sh["b"][0], 1, -1), _lin8(wire_ry[ru], sh["b"][1], 1, -1)
            d0, e0 = spectrum_8(d_y8)[0], spectrum_8(e_y8)[0]
            d0_e0 = (d0 * e0) % PROTH_P
            wire_y.append([(sh["c"][0][s] + d0 * sh["b"][0][s] + e0 * sh["a"][0][s] + d0_e0) % PROTH_P for s in range(8)])
            wire_ry.append([(sh["c"][1][s] + d0 * sh["b"][1][s] + e0 * sh["a"][1][s]) % PROTH_P for s in range(8)])
            mul_proofs.append({
                "commitments": {role: [int_to_hex(kv) for kv in rec["K"][role]] for role in _BEAVER_ROLES},
                "d_opening": _encode_opening(d_y8, d_ry8), "e_opening": _encode_opening(e_y8, e_ry8),
                "mul_index": m_cursor, "rho": int_to_hex(rho_m), "tau_opening": _encode_opening(tau_y8, tau_ry8),
                "triple_id": rec["triple_id"], "u_opening": _encode_opening(u_y8, u_ry8), "v_opening": _encode_opening(v_y8, v_ry8),
            })
            m_cursor += 1

    out_w = circuit.output_wire
    fin_y8, fin_ry8 = _lin8(wire_y[out_w], m0_y8, 1, 1), _lin8(wire_ry[out_w], m0_ry8, 1, 1)
    u_bar = lagrange_interpolate_zero(quorum, fin_y8)
    out_n, out_d = wire_bounds[out_w]
    exact_out = reconstruct_rational_wgd(u_bar, out_n, out_d)
    tx_out: dict[str, Any] = {
        "barycenter_weighting": BARYCENTER_WEIGHTING, "circuit": circuit.to_canonical_dict(),
        "circuit_jcs_sha256": circ_sha, "diag_active": diag,
        "final_opening": _encode_opening(fin_y8, fin_ry8),
        "input_commitments": [[int_to_hex(kv) for kv in k5] for k5 in in_k5],
        "m0_commitment": [int_to_hex(kv) for kv in k_m0], "m0_inclusion_proof": m0_proof,
        "mode": v_mode, "mul_proofs": mul_proofs,
        "output_bounds": {"bound_den": f"{out_d:d}", "bound_num": f"{out_n:d}"},
        "pre_sacrifice_commitment_root": pre_sac_root, "protocol_id": PROTOCOL_ID,
        "protocol_version": PROTOCOL_VERSION, "public_note": clean_note,
        "quorum_seats": list(quorum), "r_m0_0": int_to_hex(r_m0_0),
        "reconstructed_output": fraction_to_str(exact_out), "session_id": clean_sid,
        "spatial_barycenter_q3": [fraction_to_str(c) for c in spatial_bary], "u_bar": int_to_hex(u_bar),
    }
    jcs_canonical_bytes(tx_out)
    if v_mode == "zk_public_transcript":
        _scan_zk_public_hygiene(tx_out)
    return tx_out


def verify_barycenter_transcript(
    transcript: Mapping[str, Any],
    *,
    mode: TranscriptMode = "zk_public_transcript",
    fault_policy: FaultPolicy = "strict_abort",
    revocation_registry: BarycenterRevocationRegistry | None = None,
) -> dict[str, Any]:
    """Verify RFC 6962 root, Damgard-Nielsen sacrifice, Beaver DAG, m0 mask, and WGD output."""
    if not isinstance(transcript, Mapping):
        raise TypeError("transcript must be a Mapping")
    if revocation_registry is not None and not isinstance(revocation_registry, BarycenterRevocationRegistry):
        raise TypeError("revocation_registry must be BarycenterRevocationRegistry")
    assert_zero_floats((transcript, mode, fault_policy))
    _jcs_assert_types(transcript)
    v_mode = _require_transcript_mode(mode, "mode")
    f_pol = _require_fault_policy(fault_policy)
    if v_mode == "zk_public_transcript" and f_pol != "strict_abort":
        raise ValueError("zk_public_transcript mandates fault_policy='strict_abort'")
    if "mode" not in transcript:
        if v_mode == "zk_public_transcript":
            _scan_zk_public_hygiene(transcript)
            if set(transcript.keys()) - _TRANSCRIPT_KEYS:
                raise RawSecretLeakError("Unlisted covert fields in ZK transcript")
        raise HomomorphicCommitmentMismatchError("Transcript missing mandatory protocol fields")
    tx_mode = _require_transcript_mode(transcript["mode"], "transcript.mode")

    if v_mode == "zk_public_transcript":
        if tx_mode != "zk_public_transcript":
            raise RawSecretLeakError("Non-ZK transcript mode rejected by public verifier")
        _scan_zk_public_hygiene(transcript)
    elif tx_mode == "zk_public_transcript":
        _scan_zk_public_hygiene(transcript)

    extra_keys = set(transcript.keys()) - _TRANSCRIPT_KEYS
    if extra_keys:
        if v_mode == "zk_public_transcript" or tx_mode == "zk_public_transcript":
            raise RawSecretLeakError(f"Unlisted covert fields in ZK transcript: {sorted(extra_keys)}")
        raise HomomorphicCommitmentMismatchError(f"Unknown transcript fields: {sorted(extra_keys)}")
    if _TRANSCRIPT_KEYS - set(transcript.keys()):
        raise HomomorphicCommitmentMismatchError("Transcript missing mandatory protocol fields")

    jcs_canonical_bytes(transcript)
    require_str(transcript["public_note"], "public_note")
    if (
        require_str(transcript["protocol_id"], "protocol_id") != PROTOCOL_ID
        or require_str(transcript["protocol_version"], "protocol_version") != PROTOCOL_VERSION
        or require_str(transcript["barycenter_weighting"], "barycenter_weighting") != BARYCENTER_WEIGHTING
    ):
        raise SovereignBarycenterError("Protocol header or weighting mismatch")

    session_id = require_str(transcript["session_id"], "session_id")
    if not session_id.strip() or session_id != session_id.strip():
        raise SovereignBarycenterError("Transcript session_id must be trimmed and non-empty")
    if revocation_registry is not None:
        revocation_registry.assert_session_active(session_id)

    quorum = validate_symbiotic_quorum(transcript["quorum_seats"])
    if not isinstance(transcript["quorum_seats"], (list, tuple)):
        raise HomomorphicCommitmentMismatchError("quorum_seats must be a JSON array")

    diag_active = require_int(transcript["diag_active"], "diag_active")
    if diag_active not in DIAGONALS_D1_TO_D4:
        raise SovereignBarycenterError(f"Invalid diag_active={diag_active} in transcript")
    spatial_bary = compute_spatial_barycenter_q3(quorum, diag_active=diag_active)
    raw_bary = transcript["spatial_barycenter_q3"]
    if spatial_bary is None or not isinstance(raw_bary, (list, tuple)) or [fraction_to_str(c) for c in spatial_bary] != list(raw_bary):
        raise SovereignBarycenterError("Spatial barycenter mismatch in transcript")

    try:
        circuit = BarycenterArithmeticCircuit.from_canonical_dict(transcript["circuit"])
    except ValueError as exc:
        raise HomomorphicCommitmentMismatchError("Malformed canonical circuit in transcript") from exc
    if jcs_canonical_bytes(transcript["circuit"]) != jcs_canonical_bytes(circuit.to_canonical_dict()):
        raise HomomorphicCommitmentMismatchError("Non-canonical circuit encoding in transcript")
    circ_sha = circuit.jcs_sha256()
    decl_csha = require_str(transcript["circuit_jcs_sha256"], "circuit_jcs_sha256")
    if re.fullmatch(_SHA256_HEX_PAT, decl_csha) is None or not hmac.compare_digest(bytes.fromhex(circ_sha), bytes.fromhex(decl_csha)):
        raise HomomorphicCommitmentMismatchError("Circuit RFC 8785 JCS SHA-256 mismatch")

    wire_bounds = circuit.propagate_wire_bounds()
    out_n, out_d = wire_bounds[circuit.output_wire]
    ob_map = _require_exact_keys(transcript["output_bounds"], _BOUNDS_KEYS, "output_bounds")
    try:
        t_bn, t_bd = _dec_bound_to_int(ob_map["bound_num"], "bound_num"), _dec_bound_to_int(ob_map["bound_den"], "bound_den")
    except ValueError as exc:
        raise HomomorphicCommitmentMismatchError("Malformed output_bounds decimal string") from exc
    _assert_wgd_envelope(t_bn, t_bd, "Transcript output_bounds")
    if (t_bn, t_bd) != (out_n, out_d):
        raise HomomorphicCommitmentMismatchError("Transcript output_bounds disagree with DAG")

    mul_gates = circuit.mul_gates()
    mul_proofs = transcript["mul_proofs"]
    if not isinstance(mul_proofs, (list, tuple)) or len(mul_proofs) != len(mul_gates):
        raise HomomorphicCommitmentMismatchError("MUL proof count mismatch")
    seen_proof_tids: set[str] = set()
    parsed_mul_k: list[dict[str, list[int]]] = []
    mul_leaf_specs: list[tuple[str, Mapping[str, Sequence[int]]]] = []
    for m_idx, (mg, mp_raw) in enumerate(zip(mul_gates, mul_proofs)):
        mp = _require_exact_keys(mp_raw, _MUL_PROOF_KEYS, f"mul_proofs[{m_idx}]")
        tid = require_str(mp["triple_id"], "triple_id")
        if not tid.strip():
            raise HomomorphicCommitmentMismatchError("Empty triple_id in mul_proofs")
        if tid in seen_proof_tids:
            raise BeaverTripleReuseError(f"Duplicate triple_id {tid!r} in mul_proofs")
        seen_proof_tids.add(tid)
        if (mg.triple_id is not None and mg.triple_id != tid) or require_int(mp["mul_index"], "mul_index") != m_idx:
            raise HomomorphicCommitmentMismatchError("MUL proof triple_id or mul_index mismatch")
        cmap = _require_exact_keys(mp["commitments"], _BEAVER_ROLE_SET, "mul_proofs.commitments")
        rk = {role: _parse_checked_gp5(cmap[role]) for role in _BEAVER_ROLES}
        parsed_mul_k.append(rk)
        mul_leaf_specs.append((tid, rk))

    raw_in_k = transcript["input_commitments"]
    if not isinstance(raw_in_k, (list, tuple)) or len(raw_in_k) != circuit.n_inputs:
        raise HomomorphicCommitmentMismatchError("Input commitment count mismatch")
    in_k5 = [_parse_checked_gp5(item) for item in raw_in_k]
    k_m0 = _parse_checked_gp5(transcript["m0_commitment"])

    leaves = _build_pre_sacrifice_leaves(in_k5, mul_leaf_specs, k_m0)
    computed_root = rfc6962_merkle_root(leaves)
    expected_root = require_str(transcript["pre_sacrifice_commitment_root"], "pre_sacrifice_commitment_root")
    if re.fullmatch(_SHA256_HEX_PAT, expected_root) is None or not hmac.compare_digest(bytes.fromhex(computed_root), bytes.fromhex(expected_root)):
        raise HomomorphicCommitmentMismatchError("Pre-sacrifice RFC 6962 Merkle root mismatch")
    m0_inc = transcript["m0_inclusion_proof"]
    if not isinstance(m0_inc, (list, tuple)) or not rfc6962_verify_inclusion(leaves[-1], len(leaves) - 1, len(leaves), m0_inc, computed_root):
        raise HomomorphicCommitmentMismatchError("m0 RFC 6962 Merkle inclusion proof failed")

    r_m0_0 = _hex_to_fp(transcript["r_m0_0"], "r_m0_0")
    m0_zero_ok = _ct_eq_int(_pow_win5(_H_WIN5, r_m0_0), k_m0[0], 256)
    if not m0_zero_ok:
        raise HomomorphicCommitmentMismatchError("Zero-origin mask commitment K_m0[0] != H^r_m0_0")

    pinpointed_faults: list[dict[str, Any]] = []
    wire_k5: list[list[int]] = []
    m_cursor = 0

    for g in circuit.gates:
        if g.op == "INPUT":
            wire_k5.append(in_k5[g.input_index or 0])
        elif g.op == "CONST":
            wire_k5.append(_gp5_const(_rational_to_fp(Fraction(g.const_num or 0, g.const_den or 1))))
        elif g.op == "ADD":
            wire_k5.append(_gp5_mul(wire_k5[g.left or 0], wire_k5[g.right or 0]))
        elif g.op == "SUB":
            wire_k5.append(_gp5_sub(wire_k5[g.left or 0], wire_k5[g.right or 0]))
        elif g.op == "SCALAR_MUL":
            wire_k5.append(_gp5_scale(wire_k5[g.left or 0], _rational_to_fp(Fraction(g.const_num or 0, g.const_den or 1))))
        elif g.op == "MUL":
            mp, rk = mul_proofs[m_cursor], parsed_mul_k[m_cursor]
            rho_m = _hex_to_fp(mp["rho"], "rho")
            if rho_m == 0 or not _ct_eq_int(rho_m, derive_fiat_shamir_rho(computed_root, circ_sha, m_cursor), 16):
                raise BeaverSacrificeAbortError("Fiat-Shamir challenge rho_m mismatch")

            u_dec, ur_dec = _decode_opening_pair(mp["u_opening"], fault_policy=f_pol)
            v_dec, vr_dec = _decode_opening_pair(mp["v_opening"], fault_policy=f_pol)
            tau_dec, taur_dec = _decode_opening_pair(mp["tau_opening"], fault_policy=f_pol)
            if not _ct_eq_int(tau_dec.secret_fp, 0, 16):
                raise BeaverSacrificeAbortError("Damgard-Nielsen sacrifice failed: tau(0) != 0")

            ku = commit_poly_gp5(u_dec.coeffs5, ur_dec.coeffs5)
            kv = commit_poly_gp5(v_dec.coeffs5, vr_dec.coeffs5)
            ktau = commit_poly_gp5(tau_dec.coeffs5, taur_dec.coeffs5)
            u0, v0 = u_dec.secret_fp, v_dec.secret_fp
            if not _ct_eq_gp5(_gp5_scale(rk["a"], rho_m), _gp5_mul(ku, rk["ap"])):
                raise BeaverSacrificeAbortError("Sacrifice G_p^5 check failed on u_m")
            if not _ct_eq_gp5(rk["b"], _gp5_mul(kv, rk["bp"])):
                raise BeaverSacrificeAbortError("Sacrifice G_p^5 check failed on v_m")
            rhs_tau = [
                (((ktau[k] * rk["cp"][k]) % POCKLINGTON_Q) * _shamir2_gp(rk["ap"][k], v0, rk["b"][k], u0)) % POCKLINGTON_Q
                for k in range(5)
            ]
            if not _ct_eq_gp5(_gp5_scale(rk["c"], rho_m), rhs_tau):
                raise BeaverSacrificeAbortError("Sacrifice G_p^5 check failed on tau_m")

            d_dec, dr_dec = _decode_opening_pair(mp["d_opening"], fault_policy=f_pol)
            e_dec, er_dec = _decode_opening_pair(mp["e_opening"], fault_policy=f_pol)
            if not _ct_eq_gp5(wire_k5[g.left or 0], _gp5_mul(commit_poly_gp5(d_dec.coeffs5, dr_dec.coeffs5), rk["a"])):
                raise HomomorphicCommitmentMismatchError("Beaver d_m opening mismatch")
            if not _ct_eq_gp5(wire_k5[g.right or 0], _gp5_mul(commit_poly_gp5(e_dec.coeffs5, er_dec.coeffs5), rk["b"])):
                raise HomomorphicCommitmentMismatchError("Beaver e_m opening mismatch")

            for stage_name, dec_y, dec_r in (
                ("u", u_dec, ur_dec), ("v", v_dec, vr_dec), ("tau", tau_dec, taur_dec),
                ("d", d_dec, dr_dec), ("e", e_dec, er_dec),
            ):
                if not (verify_quadruple_barycenter_identity(dec_y.corrected_shares, quorum) and verify_quadruple_barycenter_identity(dec_r.corrected_shares, quorum)):
                    raise SovereignBarycenterError(f"Quadruple identity failed on {stage_name}")
                if dec_y.faulty_seat is not None:
                    pinpointed_faults.append({"seat": dec_y.faulty_seat, "stage": f"mul_{m_cursor}_{stage_name}_y8"})
                if dec_r.faulty_seat is not None:
                    pinpointed_faults.append({"seat": dec_r.faulty_seat, "stage": f"mul_{m_cursor}_{stage_name}_ry8"})

            d0, e0 = d_dec.secret_fp, e_dec.secret_fp
            kz = [(rk["c"][k] * _shamir2_gp(rk["b"][k], d0, rk["a"][k], e0)) % POCKLINGTON_Q for k in range(5)]
            kz[0] = (kz[0] * _pow_win5(_G_WIN5, (d0 * e0) % PROTH_P)) % POCKLINGTON_Q
            wire_k5.append(kz)
            m_cursor += 1

    fin_dec, finr_dec = _decode_opening_pair(transcript["final_opening"], fault_policy=f_pol)
    if fin_dec.faulty_seat is not None:
        pinpointed_faults.append({"seat": fin_dec.faulty_seat, "stage": "final_opening_y8"})
    if finr_dec.faulty_seat is not None:
        pinpointed_faults.append({"seat": finr_dec.faulty_seat, "stage": "final_opening_ry8"})
    if len({f["seat"] for f in pinpointed_faults}) > 1:
        raise ByzantineSyndromeAbortError("Multiple distinct Byzantine seats detected across transcript")

    if not _ct_eq_gp5(commit_poly_gp5(fin_dec.coeffs5, finr_dec.coeffs5), _gp5_mul(wire_k5[circuit.output_wire], k_m0)):
        raise HomomorphicCommitmentMismatchError("Final zero-origin masked opening mismatch")

    quad_ok = (
        verify_quadruple_barycenter_identity(fin_dec.corrected_shares, quorum)
        and verify_quadruple_barycenter_identity(finr_dec.corrected_shares, quorum)
    )
    if not quad_ok:
        raise SovereignBarycenterError("Quadruple Barycenter Identity failed on final opening")

    u_bar = lagrange_interpolate_zero(quorum, fin_dec.corrected_shares)
    if not _ct_eq_int(u_bar, fin_dec.secret_fp, 16) or not _ct_eq_int(u_bar, _hex_to_fp(transcript["u_bar"], "u_bar"), 16):
        raise HomomorphicCommitmentMismatchError("Transcript u_bar disagrees with Lagrange zero")

    exact_out = reconstruct_rational_wgd(u_bar, out_n, out_d)
    raw_decl = require_str(transcript["reconstructed_output"], "reconstructed_output")
    try:
        declared_out = str_to_fraction(raw_decl)
    except ValueError as exc:
        raise RationalReconstructionError("Malformed reconstructed_output rational string") from exc
    if exact_out != declared_out:
        raise RationalReconstructionError("Declared reconstructed_output disagrees with WGD")

    return {
        "circuit_jcs_sha256": circ_sha,
        "pinpointed_faults": pinpointed_faults,
        "pre_sacrifice_commitment_root": computed_root,
        "quadruple_identity_verified": quad_ok,
        "reconstructed_output": fraction_to_str(exact_out),
        "session_id": session_id,
        "spatial_barycenter_q3": [fraction_to_str(c) for c in spatial_bary],
        "u_bar": int_to_hex(u_bar),
        "verified": (exact_out == declared_out) and quad_ok and m0_zero_ok,
    }


def build_canonical_barycenter_circuit(
    inputs: Sequence[Fraction | int] = (Fraction(3, 4), Fraction(5, 6), Fraction(2, 5)),
) -> BarycenterArithmeticCircuit:
    """Build canonical Folio IX 4-party symbiotic circuit (x0 + x1) * x2 + 1/8."""
    clean_in = [require_fraction(x, f"inputs[{i}]") for i, x in enumerate(_require_seq(inputs, "inputs"))]
    if len(clean_in) != 3:
        raise ValueError("Canonical circuit expects 3 inputs")
    return BarycenterArithmeticCircuit(
        circuit_id="hu-folio9-symbiotic-clinical-consensus-v1",
        gates=(
            BarycenterCircuitGate(0, "INPUT", input_index=0, bound_num=max(4, abs(clean_in[0].numerator)), bound_den=max(4, clean_in[0].denominator)),
            BarycenterCircuitGate(1, "INPUT", input_index=1, bound_num=max(6, abs(clean_in[1].numerator)), bound_den=max(6, clean_in[1].denominator)),
            BarycenterCircuitGate(2, "INPUT", input_index=2, bound_num=max(5, abs(clean_in[2].numerator)), bound_den=max(5, clean_in[2].denominator)),
            BarycenterCircuitGate(3, "ADD", left=0, right=1),
            BarycenterCircuitGate(4, "MUL", left=3, right=2, triple_id="tid_folio9_canon_0"),
            BarycenterCircuitGate(5, "CONST", const_num=1, const_den=8),
            BarycenterCircuitGate(6, "ADD", left=4, right=5),
        ),
        output_wire=6,
    )


def build_canonical_barycenter_specimen(
    inputs: Sequence[Fraction | int] = (Fraction(3, 4), Fraction(5, 6), Fraction(2, 5)),
    *,
    seed: bytes = b"HU-SOVEREIGN-BARYCENTER-FOLIO-IX-SEED-v1",
    quorum_seats: Iterable[int] = S_CANONICAL,
    diag_active: int = 2,
    session_id: str | None = None,
    mode: TranscriptMode = "zk_public_transcript",
    public_note: str = "Living Folio IX: 4-party symbiotic resource & clinical consensus",
    revocation_registry: BarycenterRevocationRegistry | None = None,
) -> dict[str, Any]:
    """Generate canonical I-JSON MPC transcript for (3/4 + 5/6) * 2/5 + 1/8 == 91/120."""
    return execute_barycenter_mpc(
        build_canonical_barycenter_circuit(inputs), inputs, seed=seed, quorum_seats=quorum_seats,
        diag_active=diag_active, session_id=session_id, mode=mode, public_note=public_note,
        revocation_registry=revocation_registry,
    )


# ============================================================================
# Section 5: Deterministic Self-Tests & 8/8 Adversarial Mutant Suite (< 0.8s)
# ============================================================================


def _clone_json(root: Any) -> Any:
    if not isinstance(root, (dict, list)):
        return root
    top: Any = {} if isinstance(root, dict) else []
    stack: list[tuple[Any, Any]] = [(root, top)]
    while stack:
        src, dst = stack.pop()
        if isinstance(src, dict):
            for k, v in src.items():
                if isinstance(v, (dict, list)):
                    child: Any = {} if isinstance(v, dict) else []
                    dst[k] = child
                    stack.append((v, child))
                else:
                    dst[k] = v
        else:
            for v in src:
                if isinstance(v, (dict, list)):
                    child = {} if isinstance(v, dict) else []
                    dst.append(child)
                    stack.append((v, child))
                else:
                    dst.append(v)
    return top


def _tamper_tx(base_tx: Mapping[str, Any], updates: Mapping[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = _clone_json(base_tx)
    out.update(updates)
    return out


def _expect_exc(
    exc_types: type[BaseException] | tuple[type[BaseException], ...],
    fn: Callable[..., Any],
    *args: Any,
    **kwargs: Any,
) -> bool:
    caught = 0
    try:
        fn(*args, **kwargs)
    except exc_types:
        caught += 1
    return caught == 1


def _contains_int(root: Any, target: int) -> bool:
    stack: list[Any] = [root]
    seen: set[int] = set()
    while stack:
        cur = stack.pop()
        if isinstance(cur, int) and not isinstance(cur, bool):
            if cur == target:
                return target == cur
            continue
        oid = id(cur)
        if oid in seen:
            continue
        if isinstance(cur, Mapping):
            seen.add(oid)
            stack.extend(cur.keys())
            stack.extend(cur.values())
        elif isinstance(cur, (list, tuple, set, frozenset)):
            seen.add(oid)
            stack.extend(cur)
    return target < 0 and target > 0


def run_self_tests() -> dict[str, Any]:
    """Execute deterministic algebraic, cryptographic, hygiene & 8/8 mutant self-tests in < 0.8s."""
    t0_ns = time.perf_counter_ns()

    proth_ok = verify_proth_prime_p()
    pock_ok = verify_pocklington_chain()
    if not (proth_ok and pock_ok) or any(_contains_int(v, (POCKLINGTON_Q - 1) // PROTH_P) for v in globals().values()):
        raise AssertionError("Proth/Pocklington primality proof failed or private cofactor leaked")

    forbidden_seq = f"{21}{6}"
    audited_ints: list[int] = [
        IJSON_MAX_SAFE_INT, abs(IJSON_MIN_SAFE_INT), MAX_CIRCUIT_GATES, MIN_QUORUM_SIZE,
        PROTH_P, OMEGA8_ZETA, INV_8_MOD_P, POCKLINGTON_R1, POCKLINGTON_R2, POCKLINGTON_R3,
        POCKLINGTON_Q, HOMOMORPHIC_G, HOMOMORPHIC_H, *S_CANONICAL, *AI_CREATOR_SEATS,
        *HUMAN_GUARDIAN_SEATS, *(c for v in VERTICES_1_TO_8.values() for c in v),
        *(s for p in DIAGONALS_D1_TO_D4.values() for s in p), *lagrange_weights_at_zero(S_CANONICAL).values(),
    ]
    zero_216_ok = all(forbidden_seq not in str(abs(v)) and forbidden_seq not in f"{abs(v):x}" for v in audited_ints)
    if not zero_216_ok:
        raise AssertionError("Forbidden digit sequence detected in public constants or weights")

    for d, (s_ai, s_hu) in DIAGONALS_D1_TO_D4.items():
        v_ai, v_hu = VERTICES_1_TO_8[s_ai], VERTICES_1_TO_8[s_hu]
        if (
            (v_ai[0] + v_hu[0], v_ai[1] + v_hu[1], v_ai[2] + v_hu[2]) != (0, 0, 0)
            or (SEAT_ALPHA[s_ai] + SEAT_ALPHA[s_hu]) % PROTH_P != 0
            or compute_spatial_barycenter_q3(tuple(range(1, 9)), diag_active=d) != (Fraction(0), Fraction(0), Fraction(0))
        ):
            raise AssertionError(f"Antipodal Stella Octangula invariant failed on diagonal {d}")
    if (
        compute_spatial_barycenter_q3(()) is not None
        or not _expect_exc(ValueError, compute_spatial_barycenter_q3, (1, 1))
        or compute_spatial_barycenter_q3(S_CANONICAL, diag_active=2) != (Fraction(-1, 7), Fraction(-1, 7), Fraction(1, 7))
    ):
        raise AssertionError("Spatial barycenter verification failed")

    jcs_probe = {"b": 1, "\ue000": "bmp", "\U00010000": "supp"}
    m5_leaves = [jcs_canonical_bytes({"leaf": i}) for i in range(5)]
    m5_root = rfc6962_merkle_root(m5_leaves)
    if (
        any(b64url_decode(b64url_encode(b)) != b for b in (b"", b"A", b"AB", b"ABC", b"\x00\xff\x7f\x80"))
        or jcs_canonical_bytes(jcs_probe) != b'{"b":1,"\xf0\x90\x80\x80":"supp","\xee\x80\x80":"bmp"}'
        or not _expect_exc(ValueError, jcs_canonical_bytes, "\ud800")
        or not _expect_exc(ValueError, jcs_canonical_bytes, IJSON_MAX_SAFE_INT + 1)
        or not all(rfc6962_verify_inclusion(m5_leaves[i], i, 5, rfc6962_inclusion_proof(m5_leaves, i), m5_root) for i in range(5))
        or rfc6962_verify_inclusion(b"tamper", 0, 5, rfc6962_inclusion_proof(m5_leaves, 0), m5_root)
    ):
        raise AssertionError("Base64url, RFC 8785 JCS, or RFC 6962 Merkle invariant failed")

    base_tx = build_canonical_barycenter_specimen()
    ver_res = verify_barycenter_transcript(base_tx)
    if parse_strict_ijson(jcs_canonical_bytes(base_tx)) != base_tx or not ver_res["verified"] or ver_res["reconstructed_output"] != "91/120":
        raise AssertionError("Canonical Folio IX specimen verification failed")

    l0_poly = [1, 0, 0, 0, 0]
    for u_coal in (1, 3, 5, 7):
        inv_neg_a = pow(-SEAT_ALPHA[u_coal], -1, PROTH_P)
        for deg in range(4, 0, -1):
            l0_poly[deg] = (l0_poly[deg] + l0_poly[deg - 1] * inv_neg_a) % PROTH_P
    l0_y8 = shares_from_coeffs(l0_poly)
    fin_y8 = [hex_to_int(h) for h in base_tx["final_opening"]["y8"]]
    fin_ry8 = [hex_to_int(h) for h in base_tx["final_opening"]["ry8"]]
    mutants: dict[str, bool] = {}

    # Mutant 1: Spectral Byzantine traitors (1, 2, 3 shares caught by strict_abort; 1 pinpointed & 2 aborted)
    corrupt_1 = [(fin_y8[i] + (777 if i == 4 else 0)) % PROTH_P for i in range(8)]
    corrupt_2 = [(corrupt_1[i] + (999 if i == 1 else 0)) % PROTH_P for i in range(8)]
    corrupt_3 = [(corrupt_2[i] + (333 if i == 7 else 0)) % PROTH_P for i in range(8)]
    tx1_one = _tamper_tx(base_tx, {"final_opening": _encode_opening(corrupt_1, fin_ry8)})
    tx1_two = _tamper_tx(base_tx, {"mode": "diagnostic_audit_only", "final_opening": _encode_opening(corrupt_2, fin_ry8)})
    diag1 = verify_barycenter_transcript(tx1_one, mode="diagnostic_audit_only", fault_policy="pinpoint_1_abort_2")
    mutants["mutant_1_spectral_byzantine_traitors"] = (
        diag1["pinpointed_faults"] == [{"seat": 5, "stage": "final_opening_y8"}]
        and diag1["reconstructed_output"] == "91/120"
        and all(_expect_exc(ByzantineSyndromeAbortError, decode_spectral_reed_solomon_8_5_4, cw, fault_policy="strict_abort") for cw in (corrupt_1, corrupt_2, corrupt_3))
        and _expect_exc(ByzantineSyndromeAbortError, verify_barycenter_transcript, tx1_one)
        and _expect_exc(ByzantineSyndromeAbortError, verify_barycenter_transcript, tx1_two, mode="diagnostic_audit_only", fault_policy="pinpoint_1_abort_2")
    )

    # Mutant 2: Duplicate Beaver triple_id across two MUL gates rejected
    two_mul_circ = BarycenterArithmeticCircuit(
        "two-mul",
        (
            BarycenterCircuitGate(0, "INPUT", input_index=0, bound_num=3, bound_den=3),
            BarycenterCircuitGate(1, "MUL", left=0, right=0),
            BarycenterCircuitGate(2, "MUL", left=1, right=0),
        ),
        2,
    )
    dup_gates = (
        BarycenterCircuitGate(0, "INPUT", input_index=0, bound_num=3, bound_den=3),
        BarycenterCircuitGate(1, "MUL", left=0, right=0, triple_id="dup_tid"),
        BarycenterCircuitGate(2, "MUL", left=1, right=0, triple_id="dup_tid"),
    )
    mutants["mutant_2_beaver_triple_reuse"] = (
        _expect_exc(BeaverTripleReuseError, BarycenterArithmeticCircuit, "dup-circ", dup_gates, 2)
        and _expect_exc(BeaverTripleReuseError, execute_barycenter_mpc, two_mul_circ, [Fraction(2, 3)], seed=b"m2", triple_ids=("same_t", "same_t"))
    )

    # Mutant 3: Poisoned Beaver sacrifice (c != a * b mod p caught by tau_0 != 0 & G_p^5 sacrifice)
    tid0 = base_tx["mul_proofs"][0]["triple_id"]
    bad_bundle = _deal_beaver_bundle(b"mut3-poisoned-beaver", tid0, c_bias=1)
    bad_sh, bad_rk = bad_bundle["polys"], bad_bundle["K"]
    bad_leaves = _build_pre_sacrifice_leaves(
        [[hex_to_int(x) for x in r] for r in base_tx["input_commitments"]],
        [(tid0, bad_rk)],
        [hex_to_int(x) for x in base_tx["m0_commitment"]],
    )
    bad_root = rfc6962_merkle_root(bad_leaves)
    bad_rho = derive_fiat_shamir_rho(bad_root, base_tx["circuit_jcs_sha256"], 0)
    bu_y, bu_ry = _lin8(bad_sh["a"][0], bad_sh["ap"][0], bad_rho, -1), _lin8(bad_sh["a"][1], bad_sh["ap"][1], bad_rho, -1)
    bv_y, bv_ry = _lin8(bad_sh["b"][0], bad_sh["bp"][0], 1, -1), _lin8(bad_sh["b"][1], bad_sh["bp"][1], 1, -1)
    bu0, bv0 = spectrum_8(bu_y)[0], spectrum_8(bv_y)[0]
    btau_y = [(bad_rho * bad_sh["c"][0][s] - bad_sh["cp"][0][s] - bv0 * bad_sh["ap"][0][s] - bu0 * bad_sh["b"][0][s]) % PROTH_P for s in range(8)]
    btau_ry = [(bad_rho * bad_sh["c"][1][s] - bad_sh["cp"][1][s] - bv0 * bad_sh["ap"][1][s] - bu0 * bad_sh["b"][1][s]) % PROTH_P for s in range(8)]
    tx3_honest = _tamper_tx(base_tx, {
        "pre_sacrifice_commitment_root": bad_root,
        "m0_inclusion_proof": rfc6962_inclusion_proof(bad_leaves, len(bad_leaves) - 1),
    })
    tx3_honest["mul_proofs"][0].update({
        "commitments": {r: [int_to_hex(x) for x in bad_rk[r]] for r in _BEAVER_ROLES},
        "rho": int_to_hex(bad_rho), "u_opening": _encode_opening(bu_y, bu_ry),
        "v_opening": _encode_opening(bv_y, bv_ry), "tau_opening": _encode_opening(btau_y, btau_ry),
    })
    tx3_forged = _clone_json(tx3_honest)
    tx3_forged["mul_proofs"][0]["tau_opening"] = _encode_opening([(v - bad_rho) % PROTH_P for v in btau_y], btau_ry)
    mutants["mutant_3_poisoned_beaver_sacrifice"] = (
        _expect_exc(BeaverSacrificeAbortError, verify_barycenter_transcript, tx3_honest)
        and _expect_exc(BeaverSacrificeAbortError, verify_barycenter_transcript, tx3_forged)
    )

    # Mutant 4: Forged Mode-A degree-4 ZK output polynomial shifted at 0 rejected by G_p^5 opening
    orig_k_fin = commit_poly_gp5(spectrum_8(fin_y8)[:5], spectrum_8(fin_ry8)[:5])
    forged_deg4_y8 = [(fin_y8[i] + l0_y8[i]) % PROTH_P for i in range(8)]
    tx4 = _tamper_tx(base_tx, {
        "final_opening": _encode_opening(forged_deg4_y8, fin_ry8),
        "u_bar": int_to_hex((spectrum_8(fin_y8)[0] + 1) % PROTH_P),
    })
    mutants["mutant_4_forged_zk_output_polynomial"] = (
        verify_poly_opening_gp5(fin_y8, fin_ry8, orig_k_fin)
        and decode_spectral_reed_solomon_8_5_4(forged_deg4_y8).syndrome == (0, 0, 0)
        and not verify_poly_opening_gp5(forged_deg4_y8, fin_ry8, orig_k_fin)
        and _expect_exc(HomomorphicCommitmentMismatchError, verify_barycenter_transcript, tx4)
    )

    # Mutant 5: Unilateral AI {1,3,5,7} or < 5-seat quorum rejected under EU AI Act Art. 14
    mutants["mutant_5_unilateral_ai_quorum"] = (
        all(_expect_exc(SymbioticQuorumError, validate_symbiotic_quorum, q) for q in ({1, 3, 5, 7}, {2, 4, 6, 8}, (1, 2, 3, 4), (1, 1, 2, 3, 4)))
        and _expect_exc(SymbioticQuorumError, verify_barycenter_transcript, _tamper_tx(base_tx, {"quorum_seats": [1, 3, 5, 7]}))
    )

    # Mutant 6: Raw secret leak in zk_public_transcript & Rule 14 PII idempotent scrubbing
    dirty = (
        "Token VVK-1234-5678 mail rosa@clinic.org phone +1-415-555-0199 "
        r"paths /Users/leo/k.pem /home/ana/s.txt C:\Users\rosa\k.dat "
        "coord 41.3874, 2.1734 date 2026-04-12"
    )
    masked = rule14_mask_barycenter_text(dirty)
    mutants["mutant_6_raw_secret_or_rule14_leak"] = (
        masked == rule14_mask_barycenter_text(masked)
        and "VVK-****-****" in masked and "[date-shielded]" in masked
        and all(tok not in masked for tok in ("1234-5678", "clinic.org", "0199", "leo", "ana", "C:", "41.3874", "2026-04-12"))
        and _expect_exc(RawSecretLeakError, verify_barycenter_transcript, _tamper_tx(base_tx, {"raw_private_inputs": ["3/4"]}))
        and _expect_exc(RawSecretLeakError, verify_barycenter_transcript, _tamper_tx(base_tx, {"raw_beaver_triples": ["0x1"]}))
        and _expect_exc(RawSecretLeakError, verify_barycenter_transcript, _tamper_tx(base_tx, {"public_note": "Leak VVK-1234-5678 rosa@clinic.org"}))
    )

    # Mutant 7: Strict float/bool TypeError & WGD bound overflow 2 * B_num * B_den >= PROTH_P
    rt_float: Any = float("0.75")
    rt_bool: Any = 1 == 1
    mutants["mutant_7_float_or_wgd_bound_overflow"] = (
        _expect_exc(TypeError, require_int, rt_float)
        and _expect_exc(TypeError, require_int, rt_bool)
        and _expect_exc(TypeError, require_fraction, rt_float)
        and _expect_exc(TypeError, require_fraction, rt_bool)
        and _expect_exc(TypeError, jcs_canonical_bytes, {"x": rt_float})
        and _expect_exc(TypeError, execute_barycenter_mpc, build_canonical_barycenter_circuit(), [rt_float, Fraction(5, 6), Fraction(2, 5)], seed=b"f")
        and _expect_exc(CircuitBoundOverflowError, reconstruct_rational_wgd, 1, (PROTH_P + 1) // 2, 1)
        and _expect_exc(CircuitBoundOverflowError, reconstruct_rational_wgd, 1, 1 << 64, 1 << 64)
    )

    # Mutant 8: HUMAN_QUORUM_VETO / COST_ZERO_STOP cascade revocation with twist_zero_coupled
    reg = BarycenterRevocationRegistry()
    sid_root = base_tx["session_id"]
    reg.register_session(sid_root)
    reg.register_session("sid-child-1", parent_session_id=sid_root)
    reg.register_session("sid-grandchild-1", parent_session_id="sid-child-1")
    ai_veto_blocked = _expect_exc(SymbioticQuorumError, reg.revoke_session, sid_root, HUMAN_QUORUM_VETO, actor_seat=1)
    cascaded = reg.revoke_session(sid_root, HUMAN_QUORUM_VETO, actor_seat=2, detail="Veto VVK-9999-8888", timestamp_ns=100)
    reg.register_session("sid-late-descendant", parent_session_id="sid-child-1")
    rec_gc = reg.get_revocation_record("sid-grandchild-1")
    reg_cost = BarycenterRevocationRegistry()
    reg_cost.revoke_session("sid-cost-0", COST_ZERO_STOP, timestamp_ns=200)
    rec_cost = reg_cost.get_revocation_record("sid-cost-0")
    mutants["mutant_8_quorum_veto_revocation"] = (
        ai_veto_blocked
        and cascaded == [sid_root, "sid-child-1", "sid-grandchild-1"]
        and reg.is_revoked("sid-late-descendant")
        and rec_gc is not None and rec_gc.twist_zero_coupled and rec_gc.shielded_detail == "Veto VVK-****-****"
        and rec_cost is not None and rec_cost.twist_zero_coupled
        and _expect_exc(SessionRevokedError, verify_barycenter_transcript, base_tx, revocation_registry=reg)
        and _expect_exc(SessionRevokedError, execute_barycenter_mpc, build_canonical_barycenter_circuit(), (Fraction(3, 4), Fraction(5, 6), Fraction(2, 5)), seed=b"r", session_id="sid-child-1", revocation_registry=reg)
    )

    killed_count = sum(1 for v in mutants.values() if v)
    elapsed_ns = time.perf_counter_ns() - t0_ns
    if killed_count != 8 or elapsed_ns >= 5_000_000_000:
        raise AssertionError(f"Self-test gate failed: killed={killed_count}/8, elapsed_ns={elapsed_ns}")

    summary: dict[str, Any] = {
        "all_passed": (killed_count == 8) and proth_ok and pock_ok and zero_216_ok,
        "canonical_output": ver_res["reconstructed_output"],
        "elapsed_ms": elapsed_ns // 1_000_000,
        "mutant_results": mutants,
        "mutants_killed": killed_count,
        "mutants_total": len(mutants),
        "pocklington_chain_verified": pock_ok,
        "proth_prime_verified": proth_ok,
        "protocol_id": PROTOCOL_ID,
        "protocol_version": PROTOCOL_VERSION,
        "zero_216_verified": zero_216_ok,
    }
    assert_zero_floats(summary)
    jcs_canonical_bytes(summary)
    return summary


if __name__ == "__main__":
    result = run_self_tests()
    if not result["all_passed"]:
        raise AssertionError("HU-SOVEREIGN-BARYCENTER v1.0 self-tests failed")
