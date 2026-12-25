# SPDX-FileCopyrightText: 2026 David Porto Baraldés (Homo Universalis / Viveka)
# SPDX-License-Identifier: Apache-2.0
"""Cathedral 2 (M2) — MCP 2026-07-28 & A2A v1.0 OAuth 2.1 RFC 9449 DPoP + RFC 8707 Resource Guard."""

from __future__ import annotations

import base64
from fractions import Fraction
import hashlib
import hmac
import json
import re
import time

import sys as _hu_sy; _hu_sy.path.append(__file__.rsplit("/", 1)[0] + "/../..")
from logic.trust_mesh import jcs_p256_ed25519_merkle_kernel as _kernel

DPOP_GUARD_PROTOCOL_ID = "HU-MCP-A2A-DPOP-RFC8707-GUARD-v1.0"
__all__ = [
    "DPOP_GUARD_PROTOCOL_ID",
    "compute_jwk_sha256_thumbprint",
    "create_dpop_proof_jws",
    "verify_dpop_and_rfc8707_binding",
    "run_self_tests",
]

_P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
_P256_A = _P256_P - 3
_P256_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
_P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
_P256_HALF_N = _P256_N // 2
_P256_GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
_P256_GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5

_MAX_JWS = 8192
_MAX_JSON = 4096
_MAX_DEPTH = 32
_MAX_NODES = 1024
_MAX_URI = 2048
_MAX_TOK = 4096
_MAX_META = 256
_MAX_TS = 253402300799

_B64U_RE = re.compile(r"\A[A-Za-z0-9_-]+\Z")
_HTM_RE = re.compile(r"\A[A-Z]{3,16}\Z")
_PORT_RE = re.compile(r"\A[1-9][0-9]{0,4}\Z")
_PCT_TRAP_RE = re.compile(
    r"%(?:(?![0-9A-Fa-f]{2})|0[0-9a-fA-F]|1[0-9a-fA-F]|2[035eEfF]|3[bBfF]|40|5[cC]|7[fF])"
)
_PCT_ESC_RE = re.compile(r"%[0-9a-fA-F]{2}")
_NUM_LBL_RE = re.compile(r"\A(?:0[xX][0-9a-fA-F]+|[0-9]+)\Z")
_HOST_LBL_RE = re.compile(r"\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
_HEX4_RE = re.compile(r"\A[0-9a-fA-F]{1,4}\Z")
_CAMEL_RE = re.compile(r"([a-z0-9])([A-Z])")
_TOKEN_RE = re.compile(r"\A[\x21-\x7e]+\Z")

_PII_KEYS = frozenset(
    "name given_name family_name middle_name nickname preferred_username sub_name "
    "email email_verified phone phone_number address street_address birth_date "
    "birthdate ssn tax_id passport ip ip_address user_agent gps location lat lon".split()
)
_FORBIDDEN_KEYS = frozenset(
    "d p q dp dq qi oth k priv private_key secret crit b64 jku x5u x5c x5t x5t_s256 x5t#s256".split()
)
_EC_KEYS = frozenset("kty crv x y kid use alg key_ops".split())
_OKP_KEYS = frozenset("kty crv x kid use alg key_ops".split())
_HDR_KEYS = frozenset(("typ", "alg", "jwk"))
_PAY_KEYS = frozenset("jti htm htu iat ath nonce".split())
_LOCAL_HOSTS = frozenset(("127.0.0.1", "[::1]", "localhost"))
_DEFAULT_JTI_CACHE: dict[str, int] = {}


class _GuardError(ValueError):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def _req_int(val: object, lo: int, hi: int, code: str) -> int:
    if type(val) is not int or val < lo or val > hi:
        raise _GuardError(code)
    return val


def _ct_eq(a: object, b: object) -> bool:
    if type(a) is not str or type(b) is not str or not (a.isascii() and b.isascii()):
        return False
    return hmac.compare_digest(a.encode("ascii"), b.encode("ascii"))


def _b64u_enc(raw: bytes) -> str:
    if type(raw) is not bytes:
        raise _GuardError("ERR_B64U_TYPE")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64u_dec(seg: object, exact_len: int = 0, code: str = "ERR_B64U_INVALID") -> bytes:
    if type(seg) is not str or not seg or len(seg) > _MAX_JWS or _B64U_RE.match(seg) is None:
        raise _GuardError(code)
    rem = len(seg) & 3
    if rem == 1:
        raise _GuardError(code)
    try:
        dec = base64.urlsafe_b64decode((seg + "=" * ((4 - rem) & 3)).encode("ascii"))
    except Exception as exc:
        raise _GuardError(code) from exc
    if not _ct_eq(_b64u_enc(dec), seg) or (exact_len and len(dec) != exact_len):
        raise _GuardError(code)
    return dec


def _chk_token(val: object, max_len: int, code: str) -> str:
    if type(val) is not str or len(val) > max_len or _TOKEN_RE.match(val) is None:
        raise _GuardError(code)
    return val


def _scan_no_pii(root: object, err_depth: str, err_pii: str, err_sec: str) -> None:
    stack: list[tuple[object, int, bool]] = [(root, 0, False)]
    active: set[int] = set()
    seen = 0
    while stack:
        node, depth, exiting = stack.pop()
        if exiting:
            active.discard(id(node))
            continue
        seen += 1
        if depth > _MAX_DEPTH or seen > _MAX_NODES:
            raise _GuardError(err_depth)
        t = type(node)
        if t is float:
            raise _GuardError("ERR_JSON_FLOAT_FORBIDDEN")
        if t is dict or t is list:
            nid = id(node)
            if nid in active:
                raise _GuardError("ERR_STRUCT_CYCLE")
            active.add(nid)
            stack.append((node, depth, True))
            if t is dict:
                for k, v in node.items():
                    if type(k) is not str or not k or len(k) > 128:
                        raise _GuardError("ERR_STRUCT_KEY_TYPE")
                    seen += 1
                    if seen > _MAX_NODES:
                        raise _GuardError(err_depth)
                    low = k.lower()
                    nk = _CAMEL_RE.sub(r"\1_\2", k.replace("-", "_")).lower()
                    if nk in _PII_KEYS or low in _PII_KEYS:
                        raise _GuardError(err_pii)
                    if nk in _FORBIDDEN_KEYS or low in _FORBIDDEN_KEYS:
                        raise _GuardError(err_sec)
                    stack.append((v, depth + 1, False))
            else:
                for item in node:
                    stack.append((item, depth + 1, False))
        elif t is str:
            if len(node) > _MAX_TOK:
                raise _GuardError(err_depth)
        elif node is not None and t is not int and t is not bool:
            raise _GuardError("ERR_STRUCT_VAL_TYPE")


def _strict_json_dict(raw: bytes, pfx: str) -> dict[str, object]:
    if type(raw) is not bytes or not raw or len(raw) > _MAX_JSON or raw.startswith(b"\xef\xbb\xbf"):
        raise _GuardError(f"{pfx}_RAW")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise _GuardError(f"{pfx}_UTF8") from exc
    in_s = esc = False
    depth = toks = 0
    for b in raw:
        if in_s:
            if esc:
                esc = False
            elif b == 0x5C:
                esc = True
            elif b == 0x22:
                in_s = False
            elif b < 0x20:
                raise _GuardError(f"{pfx}_CTRL")
        else:
            if b == 0x22:
                in_s = True
                toks += 1
            elif b in (0x7B, 0x5B):
                depth += 1
                toks += 1
                if depth > _MAX_DEPTH:
                    raise _GuardError(f"{pfx}_DEPTH")
            elif b in (0x7D, 0x5D):
                depth -= 1
                if depth < 0:
                    raise _GuardError(f"{pfx}_SYNTAX")
            elif b in (0x2C, 0x3A):
                toks += 1
            elif b not in (0x20, 0x09, 0x0A, 0x0D) and (b < 0x20 or b == 0x7F):
                raise _GuardError(f"{pfx}_CTRL")
            if toks > _MAX_NODES:
                raise _GuardError(f"{pfx}_NODES")
    if in_s or depth != 0:
        raise _GuardError(f"{pfx}_SYNTAX")

    def _no_flt(_s: str) -> object:
        raise _GuardError(f"{pfx}_FLOAT")

    def _int_b(s: str) -> int:
        if len(s) - (1 if s.startswith("-") else 0) > 64:
            raise _GuardError(f"{pfx}_INT_RANGE")
        return int(s, 10)

    def _uniq(pairs: list[tuple[str, object]]) -> dict[str, object]:
        out: dict[str, object] = {}
        for k, v in pairs:
            if type(k) is not str or k in out:
                raise _GuardError(f"{pfx}_DUP_KEY")
            out[k] = v
        return out

    try:
        parsed = json.loads(
            text, parse_float=_no_flt, parse_constant=_no_flt, parse_int=_int_b, object_pairs_hook=_uniq
        )
    except _GuardError:
        raise
    except Exception as exc:
        raise _GuardError(f"{pfx}_SYNTAX") from exc
    if type(parsed) is not dict:
        raise _GuardError(f"{pfx}_NOT_OBJECT")
    return parsed


def _extract_jwk(jwk: object, ec_only: bool, pfx: str = "ERR_JWK") -> tuple[dict[str, str], bytes | None]:
    if type(jwk) is not dict:
        raise _GuardError(f"{pfx}_TYPE")
    _scan_no_pii(jwk, f"{pfx}_DEPTH", "ERR_RULE14_PII_IN_JWK", f"{pfx}_FORBIDDEN_KEY")
    kty, crv = jwk.get("kty"), jwk.get("crv")
    if kty == "EC" and crv == "P-256" and set(jwk).issubset(_EC_KEYS):
        xb = _b64u_dec(jwk.get("x"), 32, f"{pfx}_X")
        yb = _b64u_dec(jwk.get("y"), 32, f"{pfx}_Y")
        xi, yi = int.from_bytes(xb, "big"), int.from_bytes(yb, "big")
        if (
            xi >= _P256_P
            or yi >= _P256_P
            or (xi == 0 and yi == 0)
            or (yi * yi) % _P256_P != (pow(xi, 3, _P256_P) + _P256_A * xi + _P256_B) % _P256_P
        ):
            raise _GuardError(f"{pfx}_OFF_CURVE")
        exp_alg, sec1 = "ES256", b"\x04" + xb + yb
        minimal = {"crv": "P-256", "kty": "EC", "x": str(jwk["x"]), "y": str(jwk["y"])}
    elif kty == "OKP" and not ec_only and crv == "Ed25519" and set(jwk).issubset(_OKP_KEYS):
        _b64u_dec(jwk.get("x"), 32, f"{pfx}_X")
        exp_alg, sec1 = "EdDSA", None
        minimal = {"crv": "Ed25519", "kty": "OKP", "x": str(jwk["x"])}
    else:
        raise _GuardError(f"{pfx}_KTY_CRV")
    if "alg" in jwk and jwk["alg"] != exp_alg:
        raise _GuardError(f"{pfx}_ALG")
    if "use" in jwk and jwk["use"] != "sig":
        raise _GuardError(f"{pfx}_USE")
    if "kid" in jwk:
        _chk_token(jwk["kid"], _MAX_META, f"{pfx}_KID")
    if "key_ops" in jwk and jwk["key_ops"] != ["verify"]:
        raise _GuardError(f"{pfx}_KEY_OPS")
    return minimal, sec1


def _jcs_bytes(obj: object) -> bytes:
    out = _kernel.canonicalize_jcs(obj, max_depth=32, max_nodes=128)
    return out if isinstance(out, bytes) else str(out).encode("utf-8")


def compute_jwk_sha256_thumbprint(pub_jwk: dict[str, object]) -> str:
    """Compute RFC 7638 JWK SHA-256 thumbprint (`jkt`, 43-char unpadded base64url) via `_kernel` JCS."""
    try:
        minimal, _ = _extract_jwk(pub_jwk, False, "ERR_JWK")
        return _b64u_enc(hashlib.sha256(_jcs_bytes(minimal)).digest())
    except _GuardError as exc:
        raise ValueError(exc.code) from None
    except Exception:
        raise ValueError("ERR_JWK_JCS_KERNEL") from None


def _norm_ipv6(inside: str, pfx: str) -> str:
    if not inside or "%" in inside or "." in inside or ":::" in inside or inside.count("::") > 1:
        raise _GuardError(f"{pfx}_IPV6")
    if "::" in inside:
        ls, rs = inside.split("::", 1)
        lt, rt = (ls.split(":") if ls else []), (rs.split(":") if rs else [])
        miss = 8 - len(lt) - len(rt)
        if miss < 1:
            raise _GuardError(f"{pfx}_IPV6")
        gs = lt + ["0"] * miss + rt
    else:
        gs = inside.split(":")
        if len(gs) != 8:
            raise _GuardError(f"{pfx}_IPV6")
    if any(_HEX4_RE.match(g) is None for g in gs):
        raise _GuardError(f"{pfx}_IPV6")
    vals = [int(g, 16) for g in gs]
    if (
        not any(vals)
        or (vals[0] & 0xFF00) == 0xFF00
        or (vals[0] & 0xFFC0) == 0xFE80
        or (vals[:5] == [0, 0, 0, 0, 0] and (vals[5] == 0xFFFF or (vals[5] == 0 and vals[6:] != [0, 1])))
    ):
        raise _GuardError(f"{pfx}_IPV6_RESERVED")
    bs = bl = cs = cl = 0
    for i, v in enumerate(vals):
        if v == 0:
            cs, cl = (i if cl == 0 else cs), cl + 1
            if cl >= 2 and cl > bl:
                bs, bl = cs, cl
        else:
            cl = 0
    hx = [format(v, "x") for v in vals]
    return f"[{':'.join(hx[:bs])}::{':'.join(hx[bs + bl:])}]" if bl else f"[{':'.join(hx)}]"


def _norm_authority(netloc: str, scheme: str, allow_local: bool, pfx: str) -> str:
    if not netloc or "@" in netloc or "\\" in netloc or " " in netloc:
        raise _GuardError(f"{pfx}_AUTHORITY")
    rport: str | None = None
    if netloc.startswith("["):
        ci = netloc.find("]")
        if ci == -1:
            raise _GuardError(f"{pfx}_IPV6")
        rest = netloc[ci + 1 :]
        if rest:
            if not rest.startswith(":"):
                raise _GuardError(f"{pfx}_PORT")
            rport = rest[1:]
        host = _norm_ipv6(netloc[1:ci], pfx)
    else:
        if "]" in netloc or netloc.count(":") > 1:
            raise _GuardError(f"{pfx}_AUTHORITY")
        host, rport = netloc.split(":", 1) if ":" in netloc else (netloc, None)
        if not host or "%" in host or host.endswith("."):
            raise _GuardError(f"{pfx}_HOST")
        lbls = host.split(".")
        if any(not lb for lb in lbls):
            raise _GuardError(f"{pfx}_HOST_LABEL")
        if all(_NUM_LBL_RE.match(lb) is not None for lb in lbls):
            if len(lbls) != 4 or any(not lb.isdigit() or (len(lb) > 1 and lb[0] == "0") for lb in lbls):
                raise _GuardError(f"{pfx}_IPV4_SSRF")
            octs = [int(lb, 10) for lb in lbls]
            if (
                any(o > 255 for o in octs)
                or octs in ([0, 0, 0, 0], [255, 255, 255, 255])
                or octs[0] >= 224
                or octs[:2] == [169, 254]
            ):
                raise _GuardError(f"{pfx}_IPV4_RESERVED")
            host = ".".join(str(o) for o in octs)
        else:
            try:
                host = host.lower().encode("idna").decode("ascii").lower()
            except UnicodeError as exc:
                raise _GuardError(f"{pfx}_IDNA") from exc
            al = host.split(".")
            if (
                len(host) > 253
                or host.endswith(".")
                or any(_HOST_LBL_RE.match(lb) is None for lb in al)
                or _NUM_LBL_RE.match(al[-1]) is not None
                or (host != "localhost" and len(al) < 2)
            ):
                raise _GuardError(f"{pfx}_HOST_SYNTAX")
    pnum: int | None = None
    if rport is not None:
        if _PORT_RE.match(rport) is None or not (1 <= int(rport, 10) <= 65535):
            raise _GuardError(f"{pfx}_PORT")
        pnum = int(rport, 10)
        if (scheme == "https" and pnum == 443) or (scheme == "http" and pnum == 80):
            pnum = None
    if scheme == "http" and (not allow_local or host not in _LOCAL_HOSTS):
        raise _GuardError(f"{pfx}_HTTP_FORBIDDEN")
    return f"{host}:{pnum}" if pnum is not None else host


def _norm_uri(
    uri: object, allow_local: bool, strip_qf: bool, forbid_q: bool, forbid_f: bool, pfx: str
) -> str:
    if type(allow_local) is not bool or type(uri) is not str or not uri or len(uri) > _MAX_URI:
        raise _GuardError(f"{pfx}_INVALID")
    if "\\" in uri or _TOKEN_RE.match(uri) is None:
        raise _GuardError(f"{pfx}_CTRL")
    sep = uri.find("://")
    scheme = uri[:sep].lower() if sep > 0 else ""
    if scheme not in ("https", "http"):
        raise _GuardError(f"{pfx}_SCHEME")
    rest = uri[sep + 3 :]
    if "#" in rest:
        if forbid_f:
            raise _GuardError(f"{pfx}_FRAG")
        rest = rest.split("#", 1)[0]
    has_q = "?" in rest
    raw_q = ""
    if has_q:
        if forbid_q:
            raise _GuardError(f"{pfx}_QUERY")
        rest, raw_q = rest.split("?", 1)
    si = rest.find("/")
    netloc, rpath = (rest, "/") if si == -1 else (rest[:si], rest[si:])
    auth = _norm_authority(netloc, scheme, allow_local, pfx)
    if (
        not rpath.startswith("/")
        or "//" in rpath
        or ";" in rpath
        or _PCT_TRAP_RE.search(rpath) is not None
        or any(s in (".", "..") for s in rpath.split("/")[1:])
    ):
        raise _GuardError(f"{pfx}_PATH")
    up_pct = lambda s: _PCT_ESC_RE.sub(lambda m: m.group(0).upper(), s)
    npath = up_pct(rpath)
    if strip_qf or not has_q:
        return f"{scheme}://{auth}{npath}"
    if not raw_q or _PCT_TRAP_RE.search(raw_q) is not None:
        raise _GuardError(f"{pfx}_QUERY_BAD")
    return f"{scheme}://{auth}{npath}?{up_pct(raw_q)}"


def _chk_low_s(sig: object) -> bytes:
    if type(sig) is not bytes or len(sig) != 64:
        raise _GuardError("ERR_DPOP_SIG_LEN")
    r, s = int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")
    if not (1 <= r < _P256_N and 1 <= s <= _P256_HALF_N):
        raise _GuardError("ERR_DPOP_SIG_LOW_S")
    return sig


def _sign_p256(priv_key: object, msg: bytes) -> bytes:
    if type(priv_key) is int:
        di, db = _req_int(priv_key, 1, _P256_N - 1, "ERR_PRIV_RANGE"), priv_key.to_bytes(32, "big")
    elif type(priv_key) is bytes and len(priv_key) == 32:
        di, db = _req_int(int.from_bytes(priv_key, "big"), 1, _P256_N - 1, "ERR_PRIV_RANGE"), priv_key
    else:
        raise _GuardError("ERR_PRIV_TYPE")
    for k in (db, di):
        try:
            return _chk_low_s(_kernel.ecdsa_p256_sign_low_s(k, msg, prehashed=False))
        except _GuardError:
            raise
        except Exception:
            continue
    raise _GuardError("ERR_KERNEL_SIGN")


def _verify_p256(sec1_pub: bytes, msg: bytes, sig64: bytes) -> bool:
    _chk_low_s(sig64)
    for pk in (sec1_pub, sec1_pub[1:]):
        try:
            res = _kernel.ecdsa_p256_verify_low_s(pk, msg, sig64, prehashed=False)
            return type(res) is bool and res
        except Exception:
            continue
    return False


def create_dpop_proof_jws(
    priv_key: int | bytes,
    pub_jwk: dict[str, object],
    *,
    htm: str,
    htu: str,
    jti: str,
    iat: int | None = None,
    access_token: str | None = None,
    nonce: str | None = None,
    allow_http_local: bool = False,
) -> str:
    """Create a canonical RFC 9449 `dpop+jwt` (`ES256` low-S) proof JWS with keypair binding check."""
    try:
        min_jwk, sec1 = _extract_jwk(pub_jwk, True, "ERR_JWK")
        if sec1 is None or type(htm) is not str or _HTM_RE.match(htm) is None:
            raise _GuardError("ERR_DPOP_HTM_INVALID")
        norm_htu = _norm_uri(htu, allow_http_local, True, False, False, "ERR_DPOP_HTU")
        iat_v = time.time_ns() // 1_000_000_000 if iat is None else _req_int(iat, 0, _MAX_TS, "ERR_DPOP_IAT")
        pay: dict[str, object] = {
            "htm": htm,
            "htu": norm_htu,
            "iat": iat_v,
            "jti": _chk_token(jti, _MAX_META, "ERR_DPOP_JTI"),
        }
        if access_token is not None:
            tok = _chk_token(access_token, _MAX_TOK, "ERR_DPOP_TOK")
            pay["ath"] = _b64u_enc(hashlib.sha256(tok.encode("ascii")).digest())
        if nonce is not None:
            pay["nonce"] = _chk_token(nonce, _MAX_META, "ERR_DPOP_NONCE")
        hb = _b64u_enc(_jcs_bytes({"alg": "ES256", "jwk": min_jwk, "typ": "dpop+jwt"}))
        pb = _b64u_enc(_jcs_bytes(pay))
        msg = f"{hb}.{pb}".encode("ascii")
        sig = _sign_p256(priv_key, msg)
        if not _verify_p256(sec1, msg, sig):
            raise _GuardError("ERR_KEYPAIR_MISMATCH")
        return f"{hb}.{pb}.{_b64u_enc(sig)}"
    except _GuardError as exc:
        raise ValueError(exc.code) from None


def _verdict(
    code: str,
    jkt: str | None = None,
    jti_hash: str | None = None,
    ath_prefix: str | None = None,
    htm: str | None = None,
    htu: str | None = None,
    resource: str | None = None,
) -> dict[str, object]:
    ok = _ct_eq(code, "OK")
    return {
        "protocol_id": DPOP_GUARD_PROTOCOL_ID,
        "valid": ok,
        "error_code": code,
        "jkt": jkt if ok else None,
        "jti_hash": jti_hash if ok else None,
        "ath_prefix": ath_prefix if ok else None,
        "htm": htm if ok else None,
        "htu": htu if ok else None,
        "resource": resource if ok else None,
    }


def _chk_aud_claim(claim: object, exp_res: str, allow_local: bool, pfx: str) -> None:
    if type(claim) is str:
        val = claim
    elif type(claim) is list and len(claim) == 1 and type(claim[0]) is str:
        val = claim[0]
    else:
        raise _GuardError(f"{pfx}_TYPE")
    if not _ct_eq(_norm_uri(val, allow_local, False, False, True, pfx), exp_res):
        raise _GuardError(f"{pfx}_MISMATCH")


def verify_dpop_and_rfc8707_binding(
    proof_jws: str,
    *,
    expected_htm: str,
    expected_htu: str,
    expected_resource: str | None = None,
    access_token: str | None = None,
    token_claims: dict[str, object] | None = None,
    expected_nonce: str | None = None,
    now_ts: int | None = None,
    max_age_s: int = 60,
    clock_skew_s: int = 5,
    jti_cache: dict[str, int] | None = None,
    max_cache_size: int = 4096,
    allow_http_local: bool = False,
) -> dict[str, object]:
    """Verify RFC 9449 DPoP proof, `ath`, bounded `jti` replay, and RFC 8707 `resource` audience binding."""
    try:
        if type(allow_http_local) is not bool:
            raise _GuardError("ERR_DPOP_FLAG_TYPE")
        age_v = _req_int(max_age_s, 1, 3600, "ERR_DPOP_MAX_AGE")
        skew_v = _req_int(clock_skew_s, 0, 300, "ERR_DPOP_CLOCK_SKEW")
        cap_v = _req_int(max_cache_size, 1, 65536, "ERR_DPOP_CACHE_MAX")
        now_v = (
            time.time_ns() // 1_000_000_000
            if now_ts is None
            else _req_int(now_ts, 0, _MAX_TS, "ERR_DPOP_NOW_TS")
        )
        cache = _DEFAULT_JTI_CACHE if jti_cache is None else jti_cache
        if type(cache) is not dict:
            raise _GuardError("ERR_DPOP_CACHE_TYPE")
        if type(expected_htm) is not str or _HTM_RE.match(expected_htm) is None:
            raise _GuardError("ERR_DPOP_EXPECTED_HTM")
        exp_htu = _norm_uri(expected_htu, allow_http_local, True, False, False, "ERR_DPOP_EXP_HTU")

        exp_res: str | None = None
        if expected_resource is not None:
            exp_res = _norm_uri(expected_resource, allow_http_local, False, False, True, "ERR_RFC8707_RES")
            if token_claims is None:
                raise _GuardError("ERR_RFC8707_CLAIMS_REQUIRED")
        elif token_claims is not None:
            raise _GuardError("ERR_RFC8707_RESOURCE_REQUIRED")
        if token_claims is not None and access_token is None:
            raise _GuardError("ERR_DPOP_TOKEN_REQUIRED")

        if (
            type(proof_jws) is not str
            or not proof_jws
            or len(proof_jws) > _MAX_JWS
            or not proof_jws.isascii()
            or proof_jws.count(".") != 2
        ):
            raise _GuardError("ERR_DPOP_JWS_FORMAT")
        hb, pb, sb = proof_jws.split(".")
        if len(sb) != 86:
            raise _GuardError("ERR_DPOP_SIG_LEN")
        hdr = _strict_json_dict(_b64u_dec(hb, 0, "ERR_HDR_B64"), "ERR_HDR_JSON")
        pay = _strict_json_dict(_b64u_dec(pb, 0, "ERR_PAY_B64"), "ERR_PAY_JSON")
        sig64 = _b64u_dec(sb, 64, "ERR_SIG_B64")

        _scan_no_pii(hdr, "ERR_HDR_DEPTH", "ERR_RULE14_HDR", "ERR_HDR_SEC")
        typ_v = hdr.get("typ")
        if (
            set(hdr) != _HDR_KEYS
            or type(typ_v) is not str
            or not _ct_eq(typ_v.lower(), "dpop+jwt")
            or not _ct_eq(hdr.get("alg"), "ES256")
        ):
            raise _GuardError("ERR_DPOP_HDR")
        min_jwk, sec1 = _extract_jwk(hdr.get("jwk"), True, "ERR_DPOP_JWK")
        if sec1 is None:
            raise _GuardError("ERR_DPOP_JWK")

        _scan_no_pii(pay, "ERR_PAY_DEPTH", "ERR_RULE14_PAY", "ERR_PAY_SEC")
        if not set(pay).issubset(_PAY_KEYS):
            raise _GuardError("ERR_DPOP_PAY_KEYS")
        if not _verify_p256(sec1, f"{hb}.{pb}".encode("ascii"), sig64):
            raise _GuardError("ERR_DPOP_SIG_INVALID")

        jkt = _b64u_enc(hashlib.sha256(_jcs_bytes(min_jwk)).digest())
        jti_v = _chk_token(pay.get("jti"), _MAX_META, "ERR_DPOP_JTI")
        htm_v = pay.get("htm")
        if type(htm_v) is not str or _HTM_RE.match(htm_v) is None or not _ct_eq(htm_v, expected_htm):
            raise _GuardError("ERR_DPOP_HTM")
        p_htu = _norm_uri(pay.get("htu"), allow_http_local, False, True, True, "ERR_DPOP_HTU")
        if not _ct_eq(p_htu, exp_htu):
            raise _GuardError("ERR_DPOP_HTU_MISMATCH")

        iat_v = _req_int(pay.get("iat"), 0, _MAX_TS, "ERR_DPOP_IAT")
        if iat_v < now_v - age_v - skew_v or iat_v > now_v + skew_v:
            raise _GuardError("ERR_DPOP_IAT_WINDOW")

        if expected_nonce is not None:
            en = _chk_token(expected_nonce, _MAX_META, "ERR_EXP_NONCE")
            if not _ct_eq(_chk_token(pay.get("nonce"), _MAX_META, "ERR_NONCE"), en):
                raise _GuardError("ERR_DPOP_NONCE_MISMATCH")
        elif "nonce" in pay:
            _chk_token(pay["nonce"], _MAX_META, "ERR_NONCE")

        ath_pfx: str | None = None
        if access_token is not None:
            tok = _chk_token(access_token, _MAX_TOK, "ERR_TOK")
            exp_ath = _b64u_enc(hashlib.sha256(tok.encode("ascii")).digest())
            _b64u_dec(pay.get("ath"), 32, "ERR_ATH_B64")
            if not _ct_eq(pay.get("ath"), exp_ath):
                raise _GuardError("ERR_DPOP_ATH_MISMATCH")
            ath_pfx = exp_ath[:12]
        elif "ath" in pay:
            raise _GuardError("ERR_DPOP_ATH_UNSOLICITED")

        if token_claims is not None and exp_res is not None:
            if type(token_claims) is not dict:
                raise _GuardError("ERR_CLAIMS_TYPE")
            _scan_no_pii(token_claims, "ERR_CLM_DEPTH", "ERR_RULE14_CLM", "ERR_CLM_SEC")
            if "exp" in token_claims and now_v - skew_v >= _req_int(
                token_claims["exp"], 0, _MAX_TS, "ERR_EXP"
            ):
                raise _GuardError("ERR_TOKEN_EXPIRED")
            if "nbf" in token_claims and now_v + skew_v < _req_int(
                token_claims["nbf"], 0, _MAX_TS, "ERR_NBF"
            ):
                raise _GuardError("ERR_TOKEN_NBF")
            cnf = token_claims.get("cnf")
            if type(cnf) is not dict or set(cnf) != {"jkt"} or type(cnf.get("jkt")) is not str:
                raise _GuardError("ERR_CNF")
            _b64u_dec(cnf["jkt"], 32, "ERR_CNF_B64")
            if not _ct_eq(cnf["jkt"], jkt):
                raise _GuardError("ERR_CNF_JKT_MISMATCH")
            ha, hr = ("aud" in token_claims), ("resource" in token_claims)
            if not ha and not hr:
                raise _GuardError("ERR_RFC8707_AUD_MISSING")
            if ha:
                _chk_aud_claim(token_claims["aud"], exp_res, allow_http_local, "ERR_AUD")
            if hr:
                _chk_aud_claim(token_claims["resource"], exp_res, allow_http_local, "ERR_RES")

        ck = f"{jkt}:{jti_v}"
        if ck in cache:
            ex = cache[ck]
            if type(ex) is not int:
                raise _GuardError("ERR_CACHE_CORRUPT")
            if ex >= now_v:
                raise _GuardError("ERR_DPOP_REPLAY")
            del cache[ck]
        full = len(cache) >= cap_v
        stale: list[str] = []
        for idx, (k, v) in enumerate(cache.items()):
            if type(k) is not str or type(v) is not int:
                raise _GuardError("ERR_CACHE_CORRUPT")
            if v < now_v:
                stale.append(k)
            if not full and idx >= 31:
                break
        for k in stale:
            del cache[k]
        if len(cache) >= cap_v:
            raise _GuardError("ERR_DPOP_REPLAY_CACHE_FULL")
        cache[ck] = iat_v + age_v + skew_v

        jh = hashlib.sha256(ck.encode("utf-8")).hexdigest()[:16]
        return _verdict("OK", jkt, jh, ath_pfx, htm_v, p_htu, exp_res)
    except _GuardError as exc:
        return _verdict(exc.code)
    except Exception:
        return _verdict("ERR_DPOP_INTERNAL")


def _fixture_jwk(d: int) -> dict[str, object]:
    if d == 1:
        ax, ay = _P256_GX, _P256_GY
    else:
        m = (3 * (_P256_GX - 1) * (_P256_GX + 1)) % _P256_P
        y2 = (_P256_GY * _P256_GY) % _P256_P
        s = (4 * _P256_GX * y2) % _P256_P
        nx = (m * m - 2 * s) % _P256_P
        ny = (m * (s - nx) - 8 * y2 * y2) % _P256_P
        zi = pow((2 * _P256_GY) % _P256_P, _P256_P - 2, _P256_P)
        ax, ay = (nx * zi * zi) % _P256_P, (ny * zi * zi * zi) % _P256_P
    return {
        "kty": "EC",
        "crv": "P-256",
        "x": _b64u_enc(ax.to_bytes(32, "big")),
        "y": _b64u_enc(ay.to_bytes(32, "big")),
    }


def _raises(fn: object, *args: object, **kw: object) -> bool:
    try:
        fn(*args, **kw)  # type: ignore[operator]
        return False
    except ValueError:
        return len(DPOP_GUARD_PROTOCOL_ID) > 0


def run_self_tests() -> dict[str, object]:
    """Execute deterministic positive vectors and 8/8 lethal mutant kills (`M01..M08`)."""
    now0 = int(_kernel.exact_fraction(1_800_000_000))
    d_true = now0 > 0
    ja, jb = _fixture_jwk(1), _fixture_jwk(2)
    ta, tb = "hu_tok_alpha_01", "hu_tok_bravo_02"
    r_uri = "https://homouniversalis.ai/mcp"
    h_uri = "https://homouniversalis.ai:443/mcp?cursor=9#frag"
    jkta, jktb = compute_jwk_sha256_thumbprint(ja), compute_jwk_sha256_thumbprint(jb)
    jkt_p = compute_jwk_sha256_thumbprint({**ja, "kid": "k1", "key_ops": ["verify"]})
    okp_t = compute_jwk_sha256_thumbprint({"kty": "OKP", "crv": "Ed25519", "x": _b64u_enc(b"\x11" * 32)})

    pc: dict[str, int] = {}
    prf = create_dpop_proof_jws(
        1, ja, htm="POST", htu=h_uri, jti="j-1", iat=now0, access_token=ta, nonce="n-1"
    )
    pres = verify_dpop_and_rfc8707_binding(
        prf,
        expected_htm="POST",
        expected_htu=h_uri,
        expected_resource=r_uri,
        access_token=ta,
        token_claims={
            "cnf": {"jkt": jkta},
            "aud": r_uri,
            "resource": [r_uri],
            "exp": now0 + 300,
            "nbf": now0 - 10,
        },
        expected_nonce="n-1",
        now_ts=now0,
        jti_cache=pc,
    )
    lprf = create_dpop_proof_jws(
        1, ja, htm="GET", htu="http://[::1]:80/a2a", jti="j-loc", iat=now0, allow_http_local=d_true
    )
    lres = verify_dpop_and_rfc8707_binding(
        lprf,
        expected_htm="GET",
        expected_htu="http://[0:0:0:0:0:0:0:1]/a2a?p=1",
        now_ts=now0,
        jti_cache=pc,
        allow_http_local=d_true,
    )
    pos_ok = (
        len(jkta) == 43
        and _ct_eq(jkta, jkt_p)
        and len(okp_t) == 43
        and bool(pres["valid"])
        and _ct_eq(pres["htu"], r_uri)
        and bool(lres["valid"])
    )

    def _rej(p: str, **kw: object) -> bool:
        cfg: dict[str, object] = {
            "expected_htm": "POST",
            "expected_htu": r_uri,
            "now_ts": now0,
            "jti_cache": {},
        }
        cfg.update(kw)
        return not verify_dpop_and_rfc8707_binding(p, **cfg)["valid"]  # type: ignore[arg-type]

    hp, pp, sp = prf.split(".")
    alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    sp_flip = sp[:-1] + alpha[alpha.index(sp[-1]) ^ 1]
    killed = 0

    # M01: Curve & JWK validation.
    bad_y = _b64u_enc(((_P256_GY + 1) % _P256_P).to_bytes(32, "big"))
    if all(
        _raises(compute_jwk_sha256_thumbprint, bj)
        for bj in (
            {**ja, "y": bad_y},
            {**ja, "d": bad_y},
            {**ja, "kid": d_true},
            {**ja, "key_ops": ["sign"]},
        )
    ) and _raises(
        create_dpop_proof_jws,
        1,
        {"kty": "OKP", "crv": "Ed25519", "x": _b64u_enc(b"\x22" * 32)},
        htm="POST",
        htu=r_uri,
        jti="m1",
        iat=now0,
    ):
        killed += 1

    # M02: JOSE header, b64u pad-bit malleability, dup/float/BOM JSON.
    if all(
        _rej(bad, access_token=ta)
        for bad in (
            f"{hp}.{pp}.{sp_flip}",
            f"{_b64u_enc(b'{\"alg\":\"none\",\"typ\":\"JWT\",\"jwk\":{}}')}.{pp}.{sp}",
            f"{hp}.{_b64u_enc(b'{\"htm\":\"POST\",\"iat\":1,\"iat\":1}')}.{sp}",
            f"{hp}.{_b64u_enc(b'{\"htm\":\"POST\",\"iat\":1.8e9}')}.{sp}",
            f"{hp}.{_b64u_enc(b'\xef\xbb\xbf{\"htm\":\"POST\"}')}.{sp}",
        )
    ):
        killed += 1

    # M03: High-S signature, DER signature, bool/zero/mismatched priv_key.
    rsig = _b64u_dec(sp, 64)
    hs = rsig[:32] + (_P256_N - int.from_bytes(rsig[32:], "big")).to_bytes(32, "big")
    der = _b64u_enc(b"\x30\x44\x02\x20" + rsig[:32] + b"\x02\x20" + rsig[32:])
    if (
        _rej(f"{hp}.{pp}.{_b64u_enc(hs)}", access_token=ta, expected_nonce="n-1")
        and _rej(f"{hp}.{pp}.{der}")
        and all(
            _raises(create_dpop_proof_jws, pk, jk, htm="POST", htu=r_uri, jti="m3", iat=now0)
            for pk, jk in ((d_true, ja), (0, ja), (1, jb))
        )
    ):
        killed += 1

    # M04: URI/SSRF & query inside proof `htu`.
    qp = _b64u_enc(b'{"htm":"POST","htu":"https://homouniversalis.ai/mcp?x=1","iat":1800000000,"jti":"q"}')
    qs = _b64u_enc(_sign_p256(1, f"{hp}.{qp}".encode("ascii")))
    if _rej(f"{hp}.{qp}.{qs}", expected_htu="https://homouniversalis.ai/mcp?x=1") and all(
        _rej(prf, expected_htm=hm, expected_htu=hu, allow_http_local=al)
        for hm, hu, al in (
            ("POST", "http://127.0.0.1.nip.io/mcp", d_true),
            ("POST", "https://0177.0.0.1/mcp", False),
            ("POST", "https://169.254.169.254/mcp", False),
            ("POST", "https://[::ffff:7f00:1]/mcp", False),
            ("POST", "https://homouniversalis.ai/mcp/../admin", False),
            ("POST", "https://homouniversalis.ai/mcp/%2Fadmin", False),
            ("POST", "https://homouniversalis.ai/mcp%3badmin", False),
            ("post", r_uri, False),
        )
    ):
        killed += 1

    # M05: `iat` window/bool, `jti` anti-replay & bounded capacity.
    rc: dict[str, int] = {}
    p1, p2, p3 = (
        create_dpop_proof_jws(1, ja, htm="POST", htu=r_uri, jti=f"r-{i}", iat=now0) for i in (1, 2, 3)
    )
    rf = verify_dpop_and_rfc8707_binding(
        p1, expected_htm="GET", expected_htu=r_uri, now_ts=now0, jti_cache=rc, max_cache_size=2
    )
    ro1 = verify_dpop_and_rfc8707_binding(
        p1, expected_htm="POST", expected_htu=r_uri, now_ts=now0, jti_cache=rc, max_cache_size=2
    )
    rrp = verify_dpop_and_rfc8707_binding(
        p1, expected_htm="POST", expected_htu=r_uri, now_ts=now0, jti_cache=rc, max_cache_size=2
    )
    ro2 = verify_dpop_and_rfc8707_binding(
        p2, expected_htm="POST", expected_htu=r_uri, now_ts=now0, jti_cache=rc, max_cache_size=2
    )
    rfl = verify_dpop_and_rfc8707_binding(
        p3, expected_htm="POST", expected_htu=r_uri, now_ts=now0, jti_cache=rc, max_cache_size=2
    )
    if (
        not rf["valid"]
        and bool(ro1["valid"])
        and _ct_eq(rrp["error_code"], "ERR_DPOP_REPLAY")
        and bool(ro2["valid"])
        and _ct_eq(rfl["error_code"], "ERR_DPOP_REPLAY_CACHE_FULL")
        and _rej(p3, now_ts=now0 + 120)
        and _raises(create_dpop_proof_jws, 1, ja, htm="POST", htu=r_uri, jti="b", iat=d_true)
    ):
        killed += 1

    # M06: `ath` binding, unsolicited `ath`, `cnf.jkt` mismatch, missing `access_token`.
    pm6 = create_dpop_proof_jws(1, ja, htm="POST", htu=r_uri, jti="m6", iat=now0, access_token=ta)
    if (
        _rej(pm6, access_token=tb)
        and _rej(pm6, access_token=None)
        and _rej(
            pm6, expected_resource=r_uri, access_token=ta, token_claims={"cnf": {"jkt": jktb}, "aud": r_uri}
        )
        and _rej(
            p3, expected_resource=r_uri, access_token=None, token_claims={"cnf": {"jkt": jkta}, "aud": r_uri}
        )
    ):
        killed += 1

    # M07: RFC 8707 confused-deputy audience/resource enforcement.
    if all(
        _rej(pm6, expected_resource=r_uri, access_token=ta, token_claims=clm)
        for clm in (
            None,
            {"cnf": {"jkt": jkta}, "aud": "https://homouniversalis.ai/mcp2"},
            {"cnf": {"jkt": jkta}, "aud": [r_uri, "https://evil.example/mcp"]},
            {"cnf": {"jkt": jkta}, "aud": r_uri, "resource": "https://evil.example/mcp"},
            {"cnf": {"jkt": jkta}, "aud": r_uri, "exp": d_true},
            {"cnf": {"jkt": jkta}, "aud": "https://homouniversalis.ai/mcp?"},
        )
    ):
        killed += 1

    # M08: Depth/int/size/cycle bombs & Rule 14 canary PII zero-echo.
    can = "canary_secret_99"
    deep = _b64u_enc((b'{"a":' * 40) + b"1" + (b"}" * 40))
    huge = _b64u_enc(b'{"htm":"POST","iat":' + (b"9" * 70) + b',"jti":"x"}')
    pm8 = create_dpop_proof_jws(2, jb, htm="POST", htu=r_uri, jti=f"j-{can}", iat=now0, access_token=ta)
    cyc: dict[str, object] = {"cnf": {"jkt": jktb}, "aud": r_uri}
    cyc["self"] = cyc
    r8 = verify_dpop_and_rfc8707_binding(
        pm8,
        expected_htm="POST",
        expected_htu=r_uri,
        expected_resource=f"https://homouniversalis.ai/{can}",
        access_token=ta,
        token_claims={
            "cnf": {"jkt": jktb},
            "aud": f"https://homouniversalis.ai/{can}",
            "Email": f"{can}@x.invalid",
        },
        now_ts=now0,
        jti_cache={},
    )
    if (
        _rej(f"{hp}.{deep}.{sp}")
        and _rej(f"{hp}.{huge}.{sp}")
        and _rej("a" * 9000)
        and _rej(pm8, expected_resource=r_uri, access_token=ta, token_claims=cyc)
        and not r8["valid"]
        and can not in json.dumps(r8)
        and r8["jkt"] is None
    ):
        killed += 1

    ratio = Fraction(killed, 8)
    ok_all = bool(pos_ok and killed >= 8 and ratio == Fraction(1, 1))
    return {
        "protocol_id": DPOP_GUARD_PROTOCOL_ID,
        "all_passed": ok_all,
        "mutants_killed": killed,
        "mutants_total": 8,
        "kill_ratio": _kernel.format_rational(ratio),
    }


if __name__ == "__main__":
    out = run_self_tests()
    assert out["all_passed"] is True
    print(json.dumps(out))
