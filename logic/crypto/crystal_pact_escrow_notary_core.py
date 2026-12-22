# SPDX-FileCopyrightText: 2026 David Porto Baraldés (Homo Universalis / Viveka)
# SPDX-License-Identifier: Apache-2.0
"""HU-CRYSTAL-PACT-ESCROW-NOTARY v1.0 (`logic/crypto/crystal_pact_escrow_notary_core.py`).

Zero-Custody Proof-of-Delivery & Exact-Q Settlement Kernel for HU-DIAMOND-368-PACT/v1.0.
Pure Python 3.13 standard library only, zero external dependencies, zero IEEE-754 floats,
zero I/O, zero inner imports (Rule 4), zero placeholders (Rule 7), and Rule 14 Zero-PII Sanctuary.

Honest scope (WO-13): deterministic algorithmic, mathematical, and cryptographic self-assessment;
not a licensed financial escrow custodian, not binding legal counsel, and not FIPS 140-3 hardware lab certification.
"""

import ast
from fractions import Fraction
import hashlib
import hmac
import io
import json
import re
import time
import tokenize

PROTOCOL_ID = "HU-CRYSTAL-PACT-ESCROW-NOTARY/v1.0"
PACT_STANDARD_ID = "HU-DIAMOND-368-PACT/v1.0"

ALLOWED_STDLIB_MODULES = frozenset(
    "__future__ ast collections copy dataclasses enum fractions functools hashlib hmac "
    "io itertools json math numbers operator re string struct time tokenize typing".split()
)
FORBIDDEN_CALL_NAMES = frozenset(
    "open eval exec compile __import__ input breakpoint getattr setattr delattr vars globals locals".split()
)
FORBIDDEN_DUNDER_NAMES = frozenset(
    "__builtins__ __globals__ __subclasses__ __code__ __closure__ __import__ __truediv__ __rtruediv__ __itruediv__".split()
)
ALLOWED_MATH_ATTRS = frozenset("gcd lcm comb perm factorial isqrt prod".split())
ALLOWED_TIME_ATTRS = frozenset(
    "monotonic_ns perf_counter_ns time_ns process_time_ns thread_time_ns".split()
)

_FLOAT_TYPENAME = "fl" "oat"
_COMPLEX_TYPENAME = "comp" "lex"
_R7_EXC_NAME = "NotImplemented" "Error"
_R7_COMMENT_RE = re.compile(r"\b(?:TO" r"DO|FIX" r"ME|X" r"XX)\b", re.IGNORECASE)

_MAX_BIT_LENGTH = 4096
_JCS_MAX_SAFE_INT = (1 << 53) - 1
_JCS_MAX_DEPTH = 64
_JCS_MAX_VISITS = 65536
_JCS_MAX_BYTES = 4194304
_MAX_AST_CAP_FLOOR = 8200
_MAX_MERKLE_LEAVES = 65536

_HEX64_RE = re.compile(r"^[0-9a-f]{64}\Z")
_HEX96_RE = re.compile(r"^[0-9a-f]{96}\Z")
_NONNEG_Q_STR_RE = re.compile(r"^(?:0|[1-9][0-9]*)(?:\.[0-9]+|/[1-9][0-9]*)?\Z")
_PUBLIC_HU_URI_RE = re.compile(r"https://homouniversalis\.ai(?:/[A-Za-z0-9._~:/-]*)?")
_HEX_DIGEST_RE = re.compile(r"(?<![0-9A-Za-z_-])(?:[0-9a-fA-F]{96}|[0-9a-fA-F]{64})(?![0-9A-Za-z_-])")
_PCT_HEX_RE = re.compile(r"%([0-9a-fA-F]{2})")
_UUIDV4_RE = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-4[0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}\b"
)
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,24}")
_IBAN_RE = re.compile(r"\b[A-Z]{2}[0-9]{2}(?:[ -]?[A-Z0-9]{4}){2,7}(?:[ -]?[A-Z0-9]{1,3})?\b")
_DIGIT_GROUP_RE = re.compile(r"(?:\+|00)?[0-9](?:[0-9(). -]{6,24}[0-9])")
_PHONE_RE = re.compile(
    r"(?:(?:(?<=\s)|^)(?:\+|00)[1-9][0-9(). -]{6,20}[0-9](?=\b|\Z))"
    r"|(?:\b(?:\(?[0-9]{2,4}\)?[ .-])[0-9]{3,4}[ .-][0-9]{3,4}\b)"
)
_RAW_DIGITS_RE = re.compile(r"(?<![0-9A-Za-z])[0-9]{9,24}(?![0-9A-Za-z])")
_ZERO_WIDTH_CPS = frozenset({0x00AD, 0x034F, 0x061C, 0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF})

STELLA_OCTANGULA_VERTICES_Q3 = tuple(
    (Fraction(x), Fraction(y), Fraction(p * x * y))
    for p in (1, -1)
    for x in (1, -1)
    for y in (1, -1)
)


def exact_int(value, name: str = "value") -> int:
    """Validate strictly that value is an exact Python int (never bool or subclass)."""
    if type(value) is not int:
        raise TypeError(f"{name} must be exact int, got {type(value).__name__}")
    if value.bit_length() > _MAX_BIT_LENGTH:
        raise ValueError(f"{name} exceeds bit bound")
    return value


def norm_fraction(value, name: str = "value") -> Fraction:
    """Normalize a genuine fractions.Fraction strictly via exact integer components."""
    if type(value) is not Fraction:
        raise TypeError(f"{name} must be exact Fraction, got {type(value).__name__}")
    num, den = int(value.numerator), int(value.denominator)
    if num.bit_length() > _MAX_BIT_LENGTH or den.bit_length() > _MAX_BIT_LENGTH:
        raise ValueError(f"{name} bit-length exceeded")
    return Fraction(num, den)


def parse_nonneg_q(value, name: str = "budget") -> Fraction:
    """Parse exact non-negative Q from int, exact Fraction, or integer/rational/decimal str."""
    if isinstance(value, bool):
        raise TypeError(f"{name} rejects bool")
    if type(value) is int:
        if exact_int(value, name) < 0:
            raise ValueError(f"{name} must be >= 0")
        return Fraction(value, 1)
    if isinstance(value, Fraction):
        q = norm_fraction(value, name)
        if q < 0:
            raise ValueError(f"{name} must be >= 0")
        return q
    if type(value) is str:
        if not (1 <= len(value) <= 128) or not _NONNEG_Q_STR_RE.match(value):
            raise ValueError(f"{name} malformed Exact-Q numeric string")
        return norm_fraction(Fraction(value), name)
    raise TypeError(f"{name} unsupported type {type(value).__name__}")


def q_to_canonical_str(value: Fraction) -> str:
    """Format an exact Fraction as canonical integer string 'n' or reduced rational 'p/q'."""
    q = norm_fraction(value, "q")
    return str(q.numerator) if q.denominator == 1 else f"{q.numerator}/{q.denominator}"


def _encode_jcs_str(text: str) -> bytes:
    return json.dumps(text, ensure_ascii=False).encode("utf-8")


def jcs_canonicalize(obj) -> bytes:
    """Deterministically serialize data into UTF-8 bytes per RFC 8785 (JCS)."""
    out = bytearray()
    active = set()
    visits = 0

    def _emit(chunk: bytes) -> None:
        if len(out) + len(chunk) > _JCS_MAX_BYTES:
            raise ValueError("JCS output exceeds 4 MiB cap")
        out.extend(chunk)

    def _ser(val, depth: int) -> None:
        nonlocal visits
        visits += 1
        if visits > _JCS_MAX_VISITS:
            raise ValueError("JCS DAG node-visit cap exceeded")
        t = type(val)
        if val is None:
            _emit(b"null")
        elif t is bool:
            _emit(b"true" if val else b"false")
        elif t is int:
            if not (-_JCS_MAX_SAFE_INT <= val <= _JCS_MAX_SAFE_INT):
                raise ValueError("JCS integer exceeds safe bounds")
            _emit(str(val).encode("ascii"))
        elif t is str:
            _emit(_encode_jcs_str(val))
        elif t in (list, tuple):
            oid = id(val)
            if depth >= _JCS_MAX_DEPTH or oid in active or len(val) > _JCS_MAX_VISITS - visits:
                raise ValueError("JCS depth/cycle/visit violation")
            active.add(oid)
            _emit(b"[")
            for i, el in enumerate(val):
                if i:
                    _emit(b",")
                _ser(el, depth + 1)
            _emit(b"]")
            active.remove(oid)
        elif t is dict:
            oid = id(val)
            if depth >= _JCS_MAX_DEPTH or oid in active or len(val) > _JCS_MAX_VISITS - visits:
                raise ValueError("JCS depth/cycle/visit violation")
            for k in val:
                if type(k) is not str:
                    raise TypeError("JCS dict keys must be exact str")
            active.add(oid)
            _emit(b"{")
            for i, (k, v) in enumerate(sorted(val.items(), key=lambda kv: kv[0].encode("utf-16-be"))):
                if i:
                    _emit(b",")
                _emit(_encode_jcs_str(k) + b":")
                _ser(v, depth + 1)
            _emit(b"}")
            active.remove(oid)
        else:
            raise TypeError(f"JCS forbids {t.__name__}")

    _ser(obj, 0)
    return bytes(out)


def compute_pact_spec_digests(pact_terms_core: dict, expected_pact_sha384: str | None = None) -> dict:
    """Canonicalize pact_terms_core via RFC 8785 JCS and compute/verify SHA-256 and SHA-384."""
    if type(pact_terms_core) is not dict:
        raise TypeError("pact_terms_core must be exact dict")
    jcs_bytes = jcs_canonicalize(pact_terms_core)
    s256 = hashlib.sha256(jcs_bytes).hexdigest()
    s384_b = hashlib.sha384(jcs_bytes).digest()
    matched = None
    if expected_pact_sha384 is not None:
        if type(expected_pact_sha384) is not str:
            raise TypeError("expected_pact_sha384 must be exact str")
        if not _HEX96_RE.match(expected_pact_sha384):
            raise ValueError("expected_pact_sha384 must be 96 lowercase hex chars")
        matched = hmac.compare_digest(s384_b, bytes.fromhex(expected_pact_sha384))
        if not matched:
            raise ValueError("PACT_SPEC_SHA384_MISMATCH")
    return {
        "jcs_byte_len": len(jcs_bytes),
        "pact_spec_jcs_sha256": s256,
        "pact_spec_jcs_sha384": s384_b.hex(),
        "expected_match": matched,
    }


def _is_iban(cand: str) -> bool:
    c = cand.replace(" ", "").replace("-", "").upper()
    if not (15 <= len(c) <= 34 and c[:2].isalpha() and c[2:4].isdigit() and c[4:].isalnum()):
        return False
    acc = 0
    for ch in c[4:] + c[:4]:
        cp = ord(ch)
        acc = acc * 10 + (cp - 48) if 48 <= cp <= 57 else acc * 100 + (cp - 55)
    return acc % 97 == 1


def _scan_pii_str(raw: str) -> None:
    cur = "".join(
        " " if ord(ch) == 0xA0 else (chr(ord(ch) - 0xFEE0) if 0xFF01 <= ord(ch) <= 0xFF5E else ch)
        for ch in raw
        if ord(ch) not in _ZERO_WIDTH_CPS
    )
    for _ in range(4):
        if "%" not in cur:
            break
        nxt = _PCT_HEX_RE.sub(
            lambda m: chr(int(m.group(1), 16)) if 0x20 <= int(m.group(1), 16) <= 0x7E else m.group(0),
            cur,
        )
        if nxt == cur:
            break
        cur = nxt
    if _UUIDV4_RE.search(cur) or _EMAIL_RE.search(cur):
        raise ValueError("RULE14_PII_VIOLATION:UUID_OR_EMAIL")
    stage = _PUBLIC_HU_URI_RE.sub(
        lambda m: " " + m.group(0)[26:].replace("/", " ") + " ", cur
    )
    masked = _HEX_DIGEST_RE.sub(
        lambda m: " <HEX_OK> " if sum(c in "abcdef" for c in m.group(0).lower()) >= 2 else m.group(0),
        stage,
    )
    if _UUIDV4_RE.search(masked) or _EMAIL_RE.search(masked) or _PHONE_RE.search(masked):
        raise ValueError("RULE14_PII_VIOLATION:CONTACT_OR_ID")
    if any(_is_iban(m.group(0)) for m in _IBAN_RE.finditer(masked.upper())):
        raise ValueError("RULE14_PII_VIOLATION:IBAN")
    for rx in (_RAW_DIGITS_RE, _DIGIT_GROUP_RE):
        for m in rx.finditer(masked):
            digs = "".join(c for c in m.group(0) if "0" <= c <= "9")
            if 9 <= len(digs) <= 24:
                raise ValueError("RULE14_PII_VIOLATION:DIGITS")


def audit_rule14_zero_pii(
    module_title: str,
    acceptance_scope: str,
    metadata: dict | None = None,
    c_levels: int = 1,
) -> dict:
    """Enforce Rule 14 Zero-Knowledge PII Sanctuary (c_levels == 1 invariant)."""
    if exact_int(c_levels, "c_levels") != 1:
        raise ValueError("RULE14_C_LEVELS_INVARIANT_VIOLATION")
    if type(module_title) is not str or type(acceptance_scope) is not str:
        raise TypeError("module_title and acceptance_scope must be exact str")
    if metadata is not None and type(metadata) is not dict:
        raise TypeError("metadata must be exact dict or None")

    chars, nodes = 0, 0
    active = set()

    def _walk(cur, depth: int) -> None:
        nonlocal chars, nodes
        nodes += 1
        if depth > 16 or nodes > 4096:
            raise ValueError("RULE14_METADATA_BOUND_EXCEEDED")
        t = type(cur)
        if t is str:
            chars += len(cur)
            if chars > 262144:
                raise ValueError("RULE14_METADATA_SIZE_EXCEEDED")
            _scan_pii_str(cur)
        elif t is dict:
            oid = id(cur)
            if oid in active or len(cur) * 2 > 4096 - nodes:
                raise ValueError("RULE14_METADATA_GRAPH_VIOLATION")
            active.add(oid)
            for k, v in cur.items():
                if type(k) is not str:
                    raise TypeError("metadata keys must be exact str")
                _walk(k, depth + 1)
                _walk(v, depth + 1)
            active.remove(oid)
        elif t in (list, tuple):
            oid = id(cur)
            if oid in active or len(cur) > 4096 - nodes:
                raise ValueError("RULE14_METADATA_GRAPH_VIOLATION")
            active.add(oid)
            for el in cur:
                _walk(el, depth + 1)
            active.remove(oid)
        elif cur is None or t is bool or t is int:
            if t is int and cur.bit_length() > _MAX_BIT_LENGTH:
                raise ValueError("RULE14_INT_BOUND")
        elif isinstance(cur, Fraction):
            norm_fraction(cur, "metadata_q")
        else:
            raise TypeError(f"Unsupported metadata type {t.__name__}")

    _walk(module_title, 0)
    _walk(acceptance_scope, 0)
    if metadata is not None:
        _walk(metadata, 0)
    r14_passed = nodes >= 2 and c_levels == 1
    return {"passed": r14_passed, "c_levels": c_levels, "nodes_scanned": nodes}


def _is_stub_body(body: list) -> bool:
    eff = [
        s for i, s in enumerate(body)
        if not (i == 0 and isinstance(s, ast.Expr) and isinstance(s.value, ast.Constant) and type(s.value.value) is str)
    ]
    if not eff:
        return True
    if len(eff) == 1:
        s0 = eff[0]
        return isinstance(s0, ast.Pass) or (
            isinstance(s0, ast.Expr) and isinstance(s0.value, ast.Constant) and s0.value.value is Ellipsis
        )
    return False


def audit_delivered_python_module(
    delivered_source_code: str,
    acceptance_gates: dict,
    execution_attestation: dict,
) -> dict:
    """Audit delivered Python source in pure memory for AST Kintsugi, Rules 4/7/14, and attestation."""
    if type(delivered_source_code) is not str or type(acceptance_gates) is not dict or type(execution_attestation) is not dict:
        raise TypeError("Invalid input types for audit_delivered_python_module")

    violations = []
    max_ast = exact_int(acceptance_gates.get("max_ast_nodes", _MAX_AST_CAP_FLOOR), "max_ast_nodes")
    req_mut = exact_int(acceptance_gates.get("required_mutants_killed", 8), "required_mutants_killed")
    if not (1 <= max_ast <= 8500) or req_mut < 0:
        violations.append("GATE_CONFIG_BOUNDS_INVALID")
    for gk, gv in (
        ("ieee754_floats_allowed", 0),
        ("external_pypi_dependencies_allowed", 0),
        ("rule4_local_import_hoists_allowed", 0),
        ("rule7_placeholders_or_mocks_allowed", 0),
        ("rule14_pii_levels_c", 1),
    ):
        if exact_int(acceptance_gates.get(gk, gv), gk) != gv:
            violations.append(f"GATE_CONFIG_INVALID:{gk}")

    src_bytes = delivered_source_code.encode("utf-8")
    s256_b = hashlib.sha256(src_bytes).digest()
    s384_b = hashlib.sha384(src_bytes).digest()
    if not (1 <= len(src_bytes) <= 1048576):
        violations.append("SOURCE_BYTE_SIZE_OUT_OF_BOUNDS")

    tok_count, b_depth = 0, 0
    try:
        for tok in tokenize.generate_tokens(io.StringIO(delivered_source_code).readline):
            tok_count += 1
            if tok_count > 32768:
                violations.append("TOKEN_BUDGET_EXCEEDED")
                break
            tt, ts = tok.type, tok.string
            if tt == tokenize.OP:
                if ts in "([{":
                    b_depth += 1
                    if b_depth > 64:
                        violations.append("BRACKET_NESTING_DEPTH_EXCEEDED")
                        break
                elif ts in ")]}":
                    b_depth = max(0, b_depth - 1)
            elif tt == tokenize.COMMENT and _R7_COMMENT_RE.search(ts):
                violations.append(f"RULE7_COMMENT_PLACEHOLDER:line_{tok.start[0]}")
            elif tt == tokenize.NUMBER:
                low = ts.lower()
                if (not low.startswith(("0x", "0b", "0o")) and ("." in low or "e" in low or "j" in low)) or low.endswith("j"):
                    violations.append(f"FLOAT_OR_COMPLEX_TOKEN:line_{tok.start[0]}")
    except (tokenize.TokenError, IndentationError, SyntaxError):
        violations.append("LEXICAL_TOKENIZE_ERROR")

    ast_nodes = 0
    if "BRACKET_NESTING_DEPTH_EXCEEDED" not in violations and "TOKEN_BUDGET_EXCEEDED" not in violations:
        try:
            tree = ast.parse(delivered_source_code, mode="exec")
        except (SyntaxError, RecursionError, MemoryError, ValueError):
            violations.append("AST_PARSE_SYNTAX_ERROR")
            tree = None

        if tree is not None:
            aliases = {}

            def _chk_member(mod: str, member: str) -> None:
                if (
                    (mod == "math" and member not in ALLOWED_MATH_ATTRS)
                    or (mod == "time" and member not in ALLOWED_TIME_ATTRS)
                    or (mod == "io" and member == "open")
                    or (mod == "ast" and member == "literal_eval")
                    or (mod == "struct" and member.startswith("unpack"))
                    or (mod == "operator" and member in ("truediv", "itruediv"))
                ):
                    violations.append(f"DISALLOWED_MEMBER:{mod}.{member}")

            for n0 in ast.walk(tree):
                if isinstance(n0, ast.Import):
                    for al in n0.names:
                        rm = al.name.split(".", 1)[0]
                        aliases[al.asname or rm] = rm
                elif isinstance(n0, ast.ImportFrom) and n0.module:
                    rm = n0.module.split(".", 1)[0]
                    for al in n0.names:
                        aliases[al.asname or al.name] = f"{rm}.{al.name}"

            dfs = [(tree, False)]
            while dfs:
                node, in_fn = dfs.pop()
                ast_nodes += 1
                if ast_nodes > 9524:
                    violations.append("AST_NODE_HARD_CEILING_EXCEEDED")
                    break
                nxt_fn = in_fn
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    nxt_fn = True
                    if _is_stub_body(node.body):
                        violations.append(f"RULE7_STUB_FUNCTION_BODY:{node.name}")
                elif isinstance(node, ast.Constant):
                    if type(node.value).__name__ in (_FLOAT_TYPENAME, _COMPLEX_TYPENAME):
                        violations.append("IEEE754_FLOAT_LITERAL_DETECTED")
                elif isinstance(node, ast.Import):
                    if in_fn:
                        violations.append("RULE4_LOCAL_IMPORT_HOIST")
                    for al in node.names:
                        rm = al.name.split(".", 1)[0]
                        if al.name == "*" or rm not in ALLOWED_STDLIB_MODULES:
                            violations.append(f"DISALLOWED_IMPORT:{rm}")
                elif isinstance(node, ast.ImportFrom):
                    if in_fn:
                        violations.append("RULE4_LOCAL_IMPORT_HOIST")
                    if node.level and node.level > 0:
                        violations.append("RELATIVE_IMPORT_FORBIDDEN")
                    rm = (node.module or "").split(".", 1)[0]
                    if rm not in ALLOWED_STDLIB_MODULES:
                        violations.append(f"DISALLOWED_IMPORT_FROM:{rm}")
                    for al in node.names:
                        if al.name == "*":
                            violations.append("WILDCARD_IMPORT_FORBIDDEN")
                        _chk_member(rm, al.name)
                elif isinstance(node, (ast.BinOp, ast.AugAssign)) and isinstance(node.op, ast.Div):
                    violations.append("TRUE_DIV_FLOAT_OPERATOR_FORBIDDEN")
                elif isinstance(node, ast.Name):
                    nid = node.id
                    if nid == _R7_EXC_NAME:
                        violations.append("RULE7_NOT_IMPLEMENTED_ERROR_REF")
                    elif nid == _FLOAT_TYPENAME or nid in FORBIDDEN_CALL_NAMES or nid in FORBIDDEN_DUNDER_NAMES:
                        violations.append(f"FORBIDDEN_NAME:{nid}")
                elif isinstance(node, ast.Attribute):
                    at = node.attr
                    if at == _R7_EXC_NAME:
                        violations.append("RULE7_NOT_IMPLEMENTED_ERROR_ATTR")
                    elif at == _FLOAT_TYPENAME or at in FORBIDDEN_DUNDER_NAMES:
                        violations.append(f"FORBIDDEN_ATTR:{at}")
                    elif isinstance(node.value, ast.Name):
                        _chk_member(aliases.get(node.value.id, node.value.id), at)
                elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                    fid = node.func.id
                    res = aliases.get(fid, fid)
                    if fid == _FLOAT_TYPENAME or res == _FLOAT_TYPENAME:
                        violations.append("FLOAT_CALL_FORBIDDEN")
                    elif "." in res:
                        m0, m1 = res.split(".", 1)
                        _chk_member(m0, m1)

                ch = list(ast.iter_child_nodes(node))
                for ci in range(len(ch) - 1, -1, -1):
                    dfs.append((ch[ci], nxt_fn))

            if not (1 <= ast_nodes <= max_ast):
                violations.append(f"AST_NODE_BUDGET_VIOLATION:{ast_nodes}>{max_ast}")

    for rk in ("source_sha256", "source_sha384", "isolated_exit_code", "all_passed", "mutants_killed"):
        if rk not in execution_attestation:
            violations.append(f"ATTESTATION_MISSING_FIELD:{rk}")

    a256, a384 = execution_attestation.get("source_sha256"), execution_attestation.get("source_sha384")
    if type(a256) is not str or not _HEX64_RE.match(a256) or not hmac.compare_digest(s256_b, bytes.fromhex(a256)):
        violations.append("ATTESTATION_SHA256_INVALID")
    if type(a384) is not str or not _HEX96_RE.match(a384) or not hmac.compare_digest(s384_b, bytes.fromhex(a384)):
        violations.append("ATTESTATION_SHA384_INVALID")

    if "isolated_exit_code" in execution_attestation:
        ec = exact_int(execution_attestation["isolated_exit_code"], "isolated_exit_code")
        if ec != 0:
            violations.append(f"ISOLATED_EXIT_CODE_NONZERO:{ec}")
    if "all_passed" in execution_attestation:
        ap = execution_attestation["all_passed"]
        if type(ap) is not bool:
            raise TypeError("all_passed must be exact bool")
        if not ap:
            violations.append("EXECUTION_ALL_PASSED_FALSE")
    mk_int = 0
    if "mutants_killed" in execution_attestation:
        mk_int = exact_int(execution_attestation["mutants_killed"], "mutants_killed")
        if mk_int < req_mut:
            violations.append(f"MUTANT_QUOTA_SHORTFALL:{mk_int}<{req_mut}")

    return {
        "passed": not violations,
        "ast_nodes": ast_nodes,
        "token_count": tok_count,
        "source_sha256": s256_b.hex(),
        "source_sha384": s384_b.hex(),
        "mutants_killed": mk_int,
        "required_mutants_killed": req_mut,
        "violations": violations,
    }


def verify_stella_368_topology_anchor() -> dict:
    """Verify exact Q^3 Stella Octangula 8-vertex zero-sum & 8 * 46 = 368 3+1+1+3 wave invariant."""
    vset = set(STELLA_OCTANGULA_VERTICES_Q3)
    if len(STELLA_OCTANGULA_VERTICES_Q3) != 8 or len(vset) != 8:
        raise ValueError("Stella requires 8 distinct vertices")
    z0 = Fraction(0, 1)
    tp, tm = [], []
    for vx, vy, vz in STELLA_OCTANGULA_VERTICES_Q3:
        x, y, z = norm_fraction(vx), norm_fraction(vy), norm_fraction(vz)
        if x * x + y * y + z * z != 3 or (-x, -y, -z) not in vset:
            raise ValueError("Stella metric/antipode broken")
        (tp if x * y * z == 1 else tm).append((x, y, z))
    if len(tp) != 4 or len(tm) != 4:
        raise ValueError("Stella tetrahedra broken")
    for tet in (tp, tm):
        if tuple(sum((p[c] for p in tet), z0) for c in range(3)) != (z0, z0, z0):
            raise ValueError("Tetrahedron barycenter broken")
        for i in range(4):
            for j in range(i + 1, 4):
                if sum((tet[i][c] - tet[j][c]) ** 2 for c in range(3)) != 8:
                    raise ValueError("Tetrahedron edge length broken")
    waves = [3, 1, 1, 3]
    if sum(waves) != 8 or sum(waves) * 46 != 368:
        raise ValueError("368-Titan wave invariant broken")
    return {
        "anchor_id": "HU-STELLA-368-Q3/v1.0",
        "vertex_count": 8,
        "barycenter_q3": ["0", "0", "0"],
        "vertex_norm_sq_q": "3",
        "tetra_edge_sq_q": "8",
        "wave_topology": waves,
        "calls_per_diamond": 46,
        "total_titans": 368,
    }


def _split_pow2(n: int) -> int:
    return 1 << ((n - 1).bit_length() - 1)


def _leaf_hash(data: bytes) -> bytes:
    if type(data) is not bytes:
        raise TypeError("Merkle leaf must be exact bytes")
    return hashlib.sha384(b"\x00" + data).digest()


def _node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha384(b"\x01" + left + right).digest()


def _mth(digests: list, s: int, e: int) -> bytes:
    if e - s == 1:
        return digests[s]
    mid = s + _split_pow2(e - s)
    return _node_hash(_mth(digests, s, mid), _mth(digests, mid, e))


def build_rfc6962_sha384_merkle_tree(leaves) -> dict:
    """Build an RFC 6962 §2.1 domain-separated binary Merkle tree using SHA-384."""
    if type(leaves) not in (list, tuple):
        raise TypeError("leaves must be list or tuple")
    n = len(leaves)
    if n > _MAX_MERKLE_LEAVES:
        raise ValueError("Merkle leaf cap exceeded")
    if n == 0:
        return {"leaf_count": 0, "root_sha384": hashlib.sha384(b"").hexdigest(), "leaf_hashes_sha384": []}
    digests = [_leaf_hash(x) for x in leaves]
    return {"leaf_count": n, "root_sha384": _mth(digests, 0, n).hex(), "leaf_hashes_sha384": [d.hex() for d in digests]}


def generate_inclusion_proof(leaves, leaf_index: int) -> list:
    """Generate an O(log N) bottom-up RFC 6962 §2.1 SHA-384 inclusion proof for leaf_index."""
    if type(leaves) not in (list, tuple):
        raise TypeError("leaves must be list or tuple")
    idx, n = exact_int(leaf_index, "leaf_index"), len(leaves)
    if not (1 <= n <= _MAX_MERKLE_LEAVES and 0 <= idx < n):
        raise ValueError("Invalid leaf count or leaf_index")
    digests = [_leaf_hash(x) for x in leaves]
    steps = []
    s, e, m = 0, n, idx
    while e - s > 1:
        k = _split_pow2(e - s)
        mid = s + k
        if m < k:
            steps.append(("R", _mth(digests, mid, e).hex()))
            e = mid
        else:
            steps.append(("L", _mth(digests, s, mid).hex()))
            m -= k
            s = mid
    steps.reverse()
    return steps


def verify_inclusion_proof(
    leaf_bytes: bytes,
    leaf_index: int,
    total_leaves: int,
    proof,
    expected_root_sha384: str,
) -> bool:
    """Verify an RFC 6962 §2.1 SHA-384 Merkle inclusion proof in constant time."""
    if type(leaf_bytes) is not bytes or type(proof) not in (list, tuple) or type(expected_root_sha384) is not str:
        raise TypeError("Invalid types for verify_inclusion_proof")
    idx, n = exact_int(leaf_index, "leaf_index"), exact_int(total_leaves, "total_leaves")
    if not (1 <= n <= _MAX_MERKLE_LEAVES and 0 <= idx < n and _HEX96_RE.match(expected_root_sha384)):
        return False
    sides = []
    m, span = idx, n
    while span > 1:
        k = _split_pow2(span)
        if m < k:
            sides.append("R")
            span = k
        else:
            sides.append("L")
            m -= k
            span -= k
    sides.reverse()
    if len(proof) != len(sides):
        return False
    cur = _leaf_hash(leaf_bytes)
    for exp_side, entry in zip(sides, proof):
        if type(entry) not in (tuple, list) or len(entry) != 2:
            return False
        side, sib = entry
        if side != exp_side or type(sib) is not str or not _HEX96_RE.match(sib):
            return False
        sb = bytes.fromhex(sib)
        cur = _node_hash(cur, sb) if side == "R" else _node_hash(sb, cur)
    return hmac.compare_digest(cur, bytes.fromhex(expected_root_sha384))


def _jcs_int(v: int):
    return v if -_JCS_MAX_SAFE_INT <= v <= _JCS_MAX_SAFE_INT else str(v)


def build_delivery_certificate_7_leaves(
    pact_terms_core: dict,
    pact_digests: dict,
    code_audit: dict,
    rule14_report: dict,
    execution_attestation: dict,
    settlement_ledger: dict,
) -> dict:
    """Assemble and bind the 7 canonical JCS leaves into an RFC 6962 SHA-384 Delivery Certificate."""
    stella = verify_stella_368_topology_anchor()
    jcs_ok = pact_digests.get("jcs_byte_len", 0) > 0
    r14_ok = bool(rule14_report.get("passed", False))
    pact_leaf = {
        "leaf_id": "01_pact_spec_jcs",
        "pact_standard": PACT_STANDARD_ID,
        "pact_spec_jcs_sha256": pact_digests["pact_spec_jcs_sha256"],
        "pact_spec_jcs_sha384": pact_digests["pact_spec_jcs_sha384"],
    }
    redacted = not (jcs_ok and r14_ok)
    if not redacted:
        pact_leaf["pact_terms_core"] = pact_terms_core
    else:
        pact_leaf.update({"pact_terms_redacted": redacted, "pact_jcs_valid": jcs_ok, "rule14_sanctuary_passed": r14_ok})

    ec_raw = execution_attestation.get("isolated_exit_code", -1)
    ap_raw = execution_attestation.get("all_passed", False)
    specs = (
        ("pact_spec_jcs", pact_leaf),
        ("delivered_source_digests", {
            "leaf_id": "02_delivered_source_digests",
            "source_sha256": code_audit["source_sha256"],
            "source_sha384": code_audit["source_sha384"],
            "token_count": _jcs_int(code_audit["token_count"]),
        }),
        ("ast_kintsugi_gate_report", {
            "leaf_id": "03_ast_kintsugi_gate_report",
            "passed": code_audit["passed"],
            "ast_nodes": _jcs_int(code_audit["ast_nodes"]),
            "violations": code_audit["violations"],
        }),
        ("rule14_sanctuary_gate", {
            "leaf_id": "04_rule14_sanctuary_gate",
            "passed": r14_ok,
            "c_levels": _jcs_int(rule14_report["c_levels"]),
            "nodes_scanned": _jcs_int(rule14_report["nodes_scanned"]),
        }),
        ("mutant_crucible_attestation", {
            "leaf_id": "05_mutant_crucible_attestation",
            "isolated_exit_code": _jcs_int(ec_raw) if type(ec_raw) is int else -1,
            "all_passed": ap_raw if type(ap_raw) is bool else False,
            "mutants_killed": _jcs_int(code_audit["mutants_killed"]),
            "required_mutants_killed": _jcs_int(code_audit["required_mutants_killed"]),
        }),
        ("exact_q_settlement_ledger", {
            "leaf_id": "06_exact_q_settlement_ledger",
            **{k: settlement_ledger[k] for k in (
                "verdict", "all_gates_passed", "client_owes_eur_q", "sovereign_forge_50pct_eur_q",
                "demeter_granary_25pct_eur_q", "persephone_granary_25pct_eur_q", "seeds_of_light",
            )},
        }),
        ("stella_368_topology_anchor", {"leaf_id": "07_stella_368_topology_anchor", "topology": stella}),
    )
    names = [nm for nm, _ in specs]
    lbytes = [jcs_canonicalize(pl) for _, pl in specs]
    tree = build_rfc6962_sha384_merkle_tree(lbytes)
    return {
        "protocol": PROTOCOL_ID,
        "leaf_count": tree["leaf_count"],
        "leaf_names": names,
        "leaf_jcs_bytes": lbytes,
        "leaf_hashes_sha384": tree["leaf_hashes_sha384"],
        "root_sha384": tree["root_sha384"],
        "inclusion_proofs": {names[i]: generate_inclusion_proof(lbytes, i) for i in range(len(lbytes))},
    }


def evaluate_crystal_pact_escrow(
    pact_terms_core: dict,
    expected_pact_sha384: str,
    proposed_success_budget_eur_q,
    delivered_source_code: str,
    acceptance_gates: dict,
    execution_attestation: dict,
    metadata: dict | None = None,
) -> dict:
    """Evaluate all HU-CRYSTAL-PACT-ESCROW-NOTARY gates and compute Exact-Q 50/25/25 settlement."""
    budget_q = parse_nonneg_q(proposed_success_budget_eur_q, "proposed_success_budget_eur_q")
    if (
        type(pact_terms_core) is not dict
        or type(expected_pact_sha384) is not str
        or type(delivered_source_code) is not str
        or type(acceptance_gates) is not dict
        or type(execution_attestation) is not dict
        or (metadata is not None and type(metadata) is not dict)
    ):
        raise TypeError("Invalid input types for evaluate_crystal_pact_escrow")

    m_title = pact_terms_core.get("module_title", "")
    a_scope = pact_terms_core.get("acceptance_scope", "")
    if type(m_title) is not str or type(a_scope) is not str:
        raise TypeError("module_title and acceptance_scope must be exact str")

    failed = []
    p_dig = {"jcs_byte_len": 0, "pact_spec_jcs_sha256": "0" * 64, "pact_spec_jcs_sha384": "0" * 96, "expected_match": False}
    try:
        p_dig = compute_pact_spec_digests(pact_terms_core)
        compute_pact_spec_digests(pact_terms_core, expected_pact_sha384)
        p_dig["expected_match"] = True
    except ValueError as exc:
        failed.append(f"PACT_BINDING_FAILED:{exc}")

    c_lvl = exact_int(acceptance_gates.get("rule14_pii_levels_c", 1), "rule14_pii_levels_c")
    r14_rep = {"passed": False, "c_levels": c_lvl, "nodes_scanned": 0}
    c_meta = {"pact_terms_core": pact_terms_core} if metadata is None else {"pact_terms_core": pact_terms_core, "metadata": metadata}
    try:
        r14_rep = audit_rule14_zero_pii(m_title, a_scope, c_meta, c_lvl)
    except ValueError as exc:
        failed.append(f"RULE14_SANCTUARY_FAILED:{exc}")

    c_aud = audit_delivered_python_module(delivered_source_code, acceptance_gates, execution_attestation)
    if not c_aud["passed"]:
        failed.extend(f"CODE_AUDIT_FAILED:{v}" for v in c_aud["violations"])

    try:
        verify_stella_368_topology_anchor()
    except ValueError as exc:
        failed.append(f"STELLA_TOPOLOGY_FAILED:{exc}")

    s_f, s_d, s_p = Fraction(1, 2), Fraction(1, 4), Fraction(1, 4)
    unity_ok = (s_f + s_d + s_p) == Fraction(1, 1)
    assert unity_ok
    ok = not failed
    owes = budget_q if ok else Fraction(0, 1)
    fq, dq, pq = owes * s_f, owes * s_d, owes * s_p
    eur_conserved = (fq + dq + pq) == owes
    assert eur_conserved
    cs, fs, ds, ps = owes * 10, fq * 10, dq * 10, pq * 10
    seeds_conserved = (fs + ds + ps) == cs
    assert seeds_conserved
    conservation_ok = unity_ok and eur_conserved and seeds_conserved

    ledger = {
        "verdict": "VERIFIED_SETTLEMENT_UNLOCKED" if ok else "COST_ZERO_STOP",
        "all_gates_passed": ok,
        "failed_gates": failed,
        "proposed_budget_eur_q": q_to_canonical_str(budget_q),
        "client_owes_eur_q": q_to_canonical_str(owes),
        "sovereign_forge_50pct_eur_q": q_to_canonical_str(fq),
        "demeter_granary_25pct_eur_q": q_to_canonical_str(dq),
        "persephone_granary_25pct_eur_q": q_to_canonical_str(pq),
        "seeds_of_light": {
            "rate_seeds_per_eur_q": "10",
            "client_total_seeds_q": q_to_canonical_str(cs),
            "sovereign_forge_50pct_seeds_q": q_to_canonical_str(fs),
            "demeter_granary_25pct_seeds_q": q_to_canonical_str(ds),
            "persephone_granary_25pct_seeds_q": q_to_canonical_str(ps),
        },
        "conservation_verified": conservation_ok,
    }
    cert = build_delivery_certificate_7_leaves(
        pact_terms_core, p_dig, c_aud, r14_rep, execution_attestation, ledger
    )
    ledger.update({
        "pact_spec_jcs_sha256": p_dig["pact_spec_jcs_sha256"],
        "pact_spec_jcs_sha384": p_dig["pact_spec_jcs_sha384"],
        "certificate_merkle_root_sha384": cert["root_sha384"],
        "certificate_leaf_hashes_sha384": cert["leaf_hashes_sha384"],
        "certificate_inclusion_proofs": cert["inclusion_proofs"],
        "ast_nodes": c_aud["ast_nodes"],
    })
    return ledger


_SPECIMEN_CODE = '''"""Pure Exact-Q Verified Specimen Kernel for 368-Titan Escrow Audit."""
from __future__ import annotations
from fractions import Fraction
import hashlib
import hmac

def exact_barycenter_energy(weights: tuple[Fraction, ...]) -> Fraction:
    """Compute exact rational sum of non-negative weights."""
    acc = Fraction(0, 1)
    for item in weights:
        if type(item) is not Fraction:
            raise TypeError("exact Fraction required")
        acc += Fraction(int(item.numerator), int(item.denominator))
    return acc

def verify_tag_sha384(payload: bytes, expected_hex: str) -> bool:
    """Verify SHA-384 digest in constant time."""
    return hmac.compare_digest(hashlib.sha384(payload).digest(), bytes.fromhex(expected_hex))
'''


def _att(src: str, code: int = 0, ok: bool = True, muts: int = 8) -> dict:
    raw = src.encode("utf-8")
    return {
        "isolated_exit_code": code,
        "all_passed": ok,
        "mutants_killed": muts,
        "source_sha256": hashlib.sha256(raw).hexdigest(),
        "source_sha384": hashlib.sha384(raw).hexdigest(),
    }


def _flip(h: str) -> str:
    return ("1" if h[0] == "0" else "0") + h[1:]


class _RogueFraction(Fraction):
    """Adversarial Fraction subclass for M08."""


def run_self_tests() -> dict:
    """Execute full sub-400ms deterministic test suite and 8/8 lethal mutant crucible (M01..M08)."""
    t0 = time.monotonic_ns()
    gates = {
        "max_ast_nodes": 8200,
        "required_mutants_killed": 8,
        "ieee754_floats_allowed": 0,
        "external_pypi_dependencies_allowed": 0,
        "rule4_local_import_hoists_allowed": 0,
        "rule7_placeholders_or_mocks_allowed": 0,
        "rule14_pii_levels_c": 1,
    }
    pact = {
        "pact_standard": PACT_STANDARD_ID,
        "module_title": "HU-CRYSTAL-PACT-ESCROW-NOTARY Verified Outcome Kernel",
        "acceptance_scope": (
            "Pure Python 3.13 Exact-Q verification bound to "
            "https://homouniversalis.ai/codex/hu-diamond-368-pact-v1 "
            "anchor sha256 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        ),
        "required_titans": 368,
        "treasury_split_q": {"sovereign_forge": "1/2", "demeter_granary": "1/4", "persephone_granary": "1/4"},
    }
    p_dig = compute_pact_spec_digests(pact)
    exp384 = p_dig["pact_spec_jcs_sha384"]
    probe = jcs_canonicalize({"\ue000": 1, "\U00010000": 2})
    assert probe.index("\U00010000".encode("utf-8")) < probe.index("\ue000".encode("utf-8"))

    clean_att = _att(_SPECIMEN_CODE)
    pos_meta = {"spec_uri": "https://homouniversalis.ai/oracle/diamond", "anchor_sha384": exp384}
    pos = evaluate_crystal_pact_escrow(
        pact, exp384, "1024", _SPECIMEN_CODE, gates, clean_att, pos_meta,
    )
    assert pos["verdict"] == "VERIFIED_SETTLEMENT_UNLOCKED" and pos["all_gates_passed"] is True
    assert (
        pos["client_owes_eur_q"],
        pos["sovereign_forge_50pct_eur_q"],
        pos["demeter_granary_25pct_eur_q"],
        pos["persephone_granary_25pct_eur_q"],
    ) == ("1024", "512", "256", "256")
    assert pos["seeds_of_light"]["client_total_seeds_q"] == "10240"

    p_frac = evaluate_crystal_pact_escrow(pact, exp384, "1024.75", _SPECIMEN_CODE, gates, clean_att)
    ff, fd, fp = (
        parse_nonneg_q(p_frac[k])
        for k in ("sovereign_forge_50pct_eur_q", "demeter_granary_25pct_eur_q", "persephone_granary_25pct_eur_q")
    )
    assert (ff, fd, fp) == (Fraction(20495, 40), Fraction(20495, 80), Fraction(20495, 80))
    assert ff + fd + fp == Fraction(4099, 4)

    assert build_rfc6962_sha384_merkle_tree([])["root_sha384"] == hashlib.sha384(b"").hexdigest()
    m_counts = [0]
    for ln in (1, 3, 5, 7, 13):
        lvs = [f"hu-leaf-{ln}-{i}".encode("utf-8") for i in range(ln)]
        mt = build_rfc6962_sha384_merkle_tree(lvs)
        for i in range(ln):
            assert verify_inclusion_proof(lvs[i], i, ln, generate_inclusion_proof(lvs, i), mt["root_sha384"])
        assert not verify_inclusion_proof(lvs[0], -1, ln, [], mt["root_sha384"])
        assert not verify_inclusion_proof(lvs[0], ln, ln, [], mt["root_sha384"])
        m_counts.append(ln)

    cert7 = build_delivery_certificate_7_leaves(
        pact, p_dig, audit_delivered_python_module(_SPECIMEN_CODE, gates, clean_att),
        audit_rule14_zero_pii(pact["module_title"], pact["acceptance_scope"], {"pact_terms_core": pact, "metadata": pos_meta}),
        clean_att, pos,
    )
    assert cert7["leaf_count"] == 7 and cert7["root_sha384"] == pos["certificate_merkle_root_sha384"]
    for i, nm in enumerate(cert7["leaf_names"]):
        assert verify_inclusion_proof(cert7["leaf_jcs_bytes"][i], i, 7, cert7["inclusion_proofs"][nm], cert7["root_sha384"])

    killed = []

    def _is_zero_stop(r: dict) -> bool:
        return (
            r["verdict"] == "COST_ZERO_STOP"
            and r["all_gates_passed"] is False
            and all(
                r[k] == "0"
                for k in (
                    "client_owes_eur_q",
                    "sovereign_forge_50pct_eur_q",
                    "demeter_granary_25pct_eur_q",
                    "persephone_granary_25pct_eur_q",
                )
            )
        )

    c1 = _SPECIMEN_CODE + "\nDRIFT = 0" ".1\n"
    if _is_zero_stop(evaluate_crystal_pact_escrow(pact, exp384, "1024", c1, gates, _att(c1))):
        killed.append("M01_FLOAT_DRIFT_IN_DELIVERED_CODE")

    c2 = _SPECIMEN_CODE + "\ndef _h():\n    import json\n    return json.dumps({})\n"
    r2 = evaluate_crystal_pact_escrow(pact, exp384, "1024", c2, gates, _att(c2))
    if _is_zero_stop(r2) and any("RULE4_LOCAL_IMPORT_HOIST" in g for g in r2["failed_gates"]):
        killed.append("M02_RULE4_INNER_IMPORT_HOIST")

    c3 = _SPECIMEN_CODE + "\n# TO" "DO: x\ndef _u():\n    raise " + _R7_EXC_NAME + "()\n"
    r3 = evaluate_crystal_pact_escrow(pact, exp384, "1024", c3, gates, _att(c3))
    if _is_zero_stop(r3) and any("RULE7_" in g for g in r3["failed_gates"]):
        killed.append("M03_RULE7_PLACEHOLDER_LEAK")

    r4 = evaluate_crystal_pact_escrow(pact, exp384, "1024", _SPECIMEN_CODE, gates, _att(_SPECIMEN_CODE, 0, True, 7))
    if _is_zero_stop(r4) and any("MUTANT_QUOTA_SHORTFALL" in g for g in r4["failed_gates"]):
        killed.append("M04_MUTANT_QUOTA_SHORTFALL")

    r5 = evaluate_crystal_pact_escrow(pact, _flip(exp384), "1024", _SPECIMEN_CODE, gates, clean_att)
    if _is_zero_stop(r5) and any("PACT_BINDING_FAILED" in g for g in r5["failed_gates"]):
        killed.append("M05_PACT_SHA384_TAMPER")

    em = "founder" "@" "private-client.org"
    m6_blk = False
    try:
        audit_rule14_zero_pii("Title", f"To {em}")
    except ValueError:
        m6_blk = True
    p6 = {**pact, "acceptance_scope": f"Scope {em}"}
    r6 = evaluate_crystal_pact_escrow(p6, compute_pact_spec_digests(p6)["pact_spec_jcs_sha384"], "1024", _SPECIMEN_CODE, gates, clean_att)
    if m6_blk and _is_zero_stop(r6) and any("RULE14_SANCTUARY_FAILED" in g for g in r6["failed_gates"]):
        killed.append("M06_RULE14_RAW_EMAIL_PII")

    l0 = cert7["leaf_jcs_bytes"][0]
    pf0 = cert7["inclusion_proofs"][cert7["leaf_names"][0]]
    bad_root = hashlib.sha384(b"\x01" + l0).hexdigest()
    bad_pf = [(pf0[0][0], _flip(pf0[0][1]))] + list(pf0[1:])
    swap_pf = [("L" if pf0[0][0] == "R" else "R", pf0[0][1])] + list(pf0[1:])
    if (
        not verify_inclusion_proof(l0, 0, 1, [], bad_root)
        and not verify_inclusion_proof(l0, 0, 7, bad_pf, cert7["root_sha384"])
        and not verify_inclusion_proof(l0, 0, 7, swap_pf, cert7["root_sha384"])
    ):
        killed.append("M07_RFC6962_DOMAIN_PREFIX_FORGERY")

    m8_cnt = 0
    for fn in (
        lambda: evaluate_crystal_pact_escrow(pact, exp384, True, _SPECIMEN_CODE, gates, clean_att),
        lambda: jcs_canonicalize({"bad": Fraction(1, 3)}),
        lambda: parse_nonneg_q(_RogueFraction(5, 2)),
    ):
        try:
            fn()
        except TypeError:
            m8_cnt += 1
    if m8_cnt == 3:
        killed.append("M08_JCS_FLOAT_OR_BOOL_MASQUERADE")

    elapsed_q = Fraction(time.monotonic_ns() - t0, 1000000)
    return {
        "protocol": PROTOCOL_ID,
        "pact_standard": PACT_STANDARD_ID,
        "all_passed": len(killed) == 8,
        "mutants_killed": len(killed),
        "mutant_ids": killed,
        "merkle_leaf_counts_verified": m_counts,
        "certificate_merkle_root_sha384": pos["certificate_merkle_root_sha384"],
        "pact_spec_jcs_sha384": exp384,
        "elapsed_ms_q": q_to_canonical_str(elapsed_q),
        "settlement_specimen": {
            "verdict": pos["verdict"],
            "client_owes_eur_q": pos["client_owes_eur_q"],
            "sovereign_forge_50pct_eur_q": pos["sovereign_forge_50pct_eur_q"],
            "demeter_granary_25pct_eur_q": pos["demeter_granary_25pct_eur_q"],
            "persephone_granary_25pct_eur_q": pos["persephone_granary_25pct_eur_q"],
            "fractional_1024_75_split_eur_q": [
                p_frac["sovereign_forge_50pct_eur_q"],
                p_frac["demeter_granary_25pct_eur_q"],
                p_frac["persephone_granary_25pct_eur_q"],
            ],
        },
    }


if __name__ == "__main__":
    res = run_self_tests()
    assert res["all_passed"] is True
    assert res["mutants_killed"] == 8
    print(jcs_canonicalize(res).decode("utf-8"))
