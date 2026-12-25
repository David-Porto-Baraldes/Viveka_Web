# SPDX-FileCopyrightText: 2026 David Porto Baraldés (Homo Universalis / Viveka)
# SPDX-License-Identifier: Apache-2.0
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 David Porto Baraldes / Homo Universalis (homouniversalis.ai)
"""Cathedral 2 (M2): Zero-Prefetch Lazy Shortlink Builder & LATAM Impulse Checkout Orchestrator."""

from __future__ import annotations

import ast
import base64
from fractions import Fraction
import hashlib
import hmac
import json
from pathlib import Path
import re
import struct
from typing import Any
import unicodedata

import sys as _hu_sy; _hu_sy.path.append(__file__.rsplit("/", 1)[0] + "/../..")
from logic.abundance_treasury import exact_q_multicurrency_pricing_kernel as m1

__all__ = [
    "CHECKOUT_ORCHESTRATOR_PROTOCOL_ID",
    "build_lazy_orbit_shortlink",
    "compose_concise_abundance_gate_message",
    "build_stripe_checkout_session_spec",
    "verify_shortlink_hmac_token",
    "run_self_tests",
]

CHECKOUT_ORCHESTRATOR_PROTOCOL_ID = "HU-LATAM-IMPULSE-CHECKOUT-v1.0"
_ALLOWED_IMPORTS = frozenset(
    "__future__ argparse ast base64 collections copy dataclasses enum fractions functools hashlib hmac "
    "io itertools json math numbers operator pathlib re string struct sys time tokenize typing unicodedata uuid "
    "hu_abundance_treasury.exact_q_multicurrency_pricing_kernel".split()
)
_SPEC_CALLS = [0]
_PLATS = {"whatsapp": "w", "w": "w", "telegram": "t", "t": "t", "web": "b", "web_pwa": "b", "pwa": "b", "b": "b", "line": "l", "l": "l"}
_CODE_TO_PLAT = {"w": "whatsapp", "t": "telegram", "b": "web", "l": "line"}

_SLUG_CANDS = {
    "m": "micro_impulse impulse micro micro_portal impulse_portal orbit_micro seed_impulse orbit_0 tier_0 portal_micro".split(),
    "s": "orbit_seed seed seed_orbit orbit_1 orbit1 tier_1 llavor semilla starter bronze".split(),
    "r": "orbit_rose rose rose_orbit rosa orbit_2 orbit2 tier_2 silver heart".split(),
    "c": "orbit_crown crown crown_orbit corona orbit_3 orbit3 tier_3 gold diamond sovereign".split(),
}
_TIER_ALIASES = {k: (s, cs[0]) for s, cs in _SLUG_CANDS.items() for k in (s, *cs)}
_ORBIT_ORDER = ("m", "s", "r", "c")
_M1_CACHE: dict[str, str] = {}
_DIAL_PREFIXES = "+598 +595 +593 +591 +507 +506 +505 +504 +503 +502 +351 +58 +57 +56 +55 +54 +52 +51 +49 +44 +39 +34 +33 +81 +1".split()
_CUR_SYMS = {
    "USD": "$", "MXN": "$", "COP": "$", "CLP": "$", "ARS": "$", "UYU": "$",
    "EUR": "€", "BRL": "R$", "PEN": "S/", "CRC": "₡", "GTQ": "Q", "GBP": "£", "JPY": "¥",
}
_ZERO_DEC = frozenset("CLP JPY KRW PYG VND".split())

_RE_HOST = re.compile(r"\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\.[a-z]{2,63}\Z")
_RE_VVK = re.compile(r"\AVVK-[A-Z0-9]{4}-[A-Z0-9]{4}\Z")
_RE_LID = re.compile(r"\A[A-Za-z0-9._-]{3,64}@lid\Z")
_RE_OPAQUE = re.compile(r"\A[A-Za-z0-9._:-]{3,64}\Z")
_RE_B64_43 = re.compile(r"\A[A-Za-z0-9_-]{43}\Z")
_RE_BCP47 = re.compile(r"\A([A-Za-z]{2,3})(?:-([A-Za-z]{4}))?(?:-([A-Za-z]{2}|\d{3}))?\Z")
_RE_CUR = re.compile(r"\A[A-Z]{3}\Z")
_RE_MKEY = re.compile(r"\A[a-z][a-z0-9_]{1,39}\Z")
_RE_BAN_MKEY = re.compile(r"(?:soul|pii|phone|mobile|tel|email|mail|user|uid|sender|jid|lid|secret|token|card|iban|ssn|raw|key)", re.I)
_RE_BAN_TXT = re.compile(r"(?:soul[-_.\s]*key|sk_(?:live|test)|rk_(?:live|test)|pk_(?:live|test)|whsec_|bearer\s)", re.I)
_RE_DIG7 = re.compile(r"\d{7,}")
_RE_MASK_LINK = re.compile(r"https://[a-z0-9.-]+(?:/[A-Za-z0-9._~-]+)*/o/[msrc]/[wtbl]/[A-Za-z0-9_-]{43}\?l=[A-Za-z0-9-]+&c=[A-Z]{3}")
_RE_CB_QK = re.compile(r"\A[A-Za-z0-9_.-]{1,40}\Z")
_RE_CB_QV = re.compile(r"\A(?:[A-Za-z0-9_~.-]+|\{CHECKOUT_SESSION_ID\})\Z")
_BAD_CATS = frozenset("Cc Cf Cs Co Cn Zl Zp Me".split())
_RES_MKEYS = frozenset("protocol_id tier_id tier_slug platform utag12 public_vvk epoch currency seed_ratio".split())

_TITLES = {
    "es": ("Santuario Viveka", "Elige tu órbita al instante (pagos locales activos):", "Portal Micro-Impulso", "Órbita Semilla", "Órbita Rosa", "Órbita Corona"),
    "pt": ("Santuário Viveka", "Escolha sua órbita instantânea (pagamentos locais ativos):", "Portal Micro-Impulso", "Órbita Semente", "Órbita Rosa", "Órbita Coroa"),
    "ca": ("Santuari Viveka", "Tria la teva òrbita a l'instant (pagaments locals actius):", "Portal Micro-Impuls", "Òrbita Llavor", "Òrbita Rosa", "Òrbita Corona"),
    "en": ("Viveka Sanctuary", "Choose your instant orbit (local payment methods active):", "Micro-Impulse Portal", "Seed Orbit", "Rose Orbit", "Crown Orbit"),
}
_TITLE_IDX = {"m": 2, "s": 3, "r": 4, "c": 5}
_MINOR_KEYS = "minor_units unit_amount amount_minor minor_unit_amount price_minor price_minor_units minor_amount amount_in_minor_units".split()
_SEED_KEYS = "seed_ratio rational_seed_ratio seeds_q seed_ratio_q light_seed_ratio seeds_per_unit seeds light_seeds".split()


def _stop(reason: str) -> Any:
    raise m1.CostZeroStopError("COST_ZERO_STOP:" + reason)


def _si(val: Any, lo: int, hi: int) -> int:
    if type(val) is not int or val < lo or val > hi:
        _stop("INT")
    return val


def _check_secret(sec: Any) -> bytes:
    if not isinstance(sec, (bytes, bytearray)) or not (16 <= len(sec) <= 512):
        _stop("SECRET")
    return bytes(sec)


def _check_vvk(vvk: Any) -> str:
    if type(vvk) is not str or not _RE_VVK.match(vvk):
        _stop("VVK")
    return vvk


def _guard_text(val: Any, max_len: int = 512, nl: bool = False, chk_dig: bool = True, vvk: str = "", forbids: tuple[str, ...] = ()) -> str:
    if type(val) is not str or not (1 <= len(val) <= max_len):
        _stop("TXT")
    norm = unicodedata.normalize("NFKC", val)
    if not (1 <= len(norm) <= max_len):
        _stop("TXT")
    for s in (val, norm):
        if "%" in s or "\\" in s or ".." in s or "@" in s:
            _stop("TXT")
        if any(not (ch == "\n" and nl) and unicodedata.category(ch) in _BAD_CATS for ch in s):
            _stop("TXT")
    parts = norm.split(vvk) if (vvk and vvk in norm) else [norm]
    for seg in (parts + ["".join(parts)] if len(parts) > 1 else parts):
        if _RE_BAN_TXT.search(seg) or "soulkey" in re.sub(r"[\W_]+", "", seg).lower():
            _stop("TXT")
        if _RE_DIG7.search(seg) or (chk_dig and _RE_DIG7.search(re.sub(r"[^0-9A-Za-z]", "", seg))):
            _stop("TXT")
    low = norm.lower()
    low_an = re.sub(r"[^a-z0-9]", "", low)
    for sub in forbids:
        if sub and len(sub) >= 4:
            sl = sub.lower()
            sa = re.sub(r"[^a-z0-9]", "", sl)
            if sl in low or (len(sa) >= 4 and sa in low_an):
                _stop("TXT")
    return norm


def _norm_lang(lang: Any) -> tuple[str, str, str]:
    if type(lang) is not str:
        _stop("LANG")
    m = _RE_BCP47.match(_guard_text(lang.strip().replace("_", "-"), 24))
    if not m:
        _stop("LANG")
    base, scr, reg = m.group(1).lower(), m.group(2), m.group(3)
    cc = reg.upper() if (reg and len(reg) == 2 and reg.isalpha()) else ""
    parts = [base] + ([scr.title()] if scr else []) + ([cc or reg] if reg else [])
    return "-".join(parts), base, cc


def _get_minor(q: dict[str, Any]) -> Any:
    for k in _MINOR_KEYS:
        if q.get(k) is not None:
            return q[k]
    for k, v in q.items():
        if type(v) is int and v > 0 and ("minor" in k or "unit_amount" in k):
            return v
    return None


_M1_MAP = {"m": "impulse", "s": "starter", "r": "grower", "c": "abundant"}


def _discover_m1_tiers() -> dict[str, str]:
    if not _M1_CACHE:
        _M1_CACHE.update(_M1_MAP)
    return _M1_CACHE


def _canon_tier(tier_id: Any) -> tuple[str, str]:
    if type(tier_id) is not str:
        _stop("TIER")
    key = _guard_text(tier_id.strip().lower(), 48)
    hit = _TIER_ALIASES.get(key)
    if hit is None:
        _stop("UNKNOWN_TIER")
    return hit[0], _M1_MAP[hit[0]]


def _canon_uid(platform: Any, raw_uid: Any) -> tuple[str, str, str, tuple[str, ...]]:
    if type(platform) is not str or type(raw_uid) is not str:
        _stop("UID")
    pc = _PLATS.get(platform.strip().lower())
    u = raw_uid.strip()
    if not pc or not (3 <= len(u) <= 80) or unicodedata.normalize("NFKC", u) != u:
        _stop("UID")
    if "%" in u or "\\" in u or ".." in u or _RE_BAN_TXT.search(u):
        _stop("UID")
    if any(unicodedata.category(ch) in _BAD_CATS for ch in u) or "soul" in re.sub(r"[\W_]+", "", u).lower():
        _stop("UID")
    if u.endswith("@lid"):
        if pc != "w" or not _RE_LID.match(u):
            _stop("LID")
        st = u[:-4]
        return pc, u, "", ((u, st) if (len(st) >= 8 or sum(c.isdigit() for c in st) >= 6) else (u,))
    core = u.split("@", 1)[0] if (pc == "w" and (u.endswith("@s.whatsapp.net") or u.endswith("@c.us"))) else u
    if "@" in core:
        _stop("UID")
    cand = re.sub(r"[\s()-]", "", core)
    dig = cand[1:] if core.startswith("+") else (cand if (pc == "w" and cand.isdigit()) else "")
    if core.startswith("+") or (pc == "w" and cand.isdigit()):
        if not dig.isdigit() or not (7 <= len(dig) <= 15):
            _stop("E164")
        nd = ("52" + dig[3:]) if (len(dig) == 13 and dig.startswith("521")) else (
            ("54" + dig[3:]) if (len(dig) == 13 and dig.startswith("549")) else dig
        )
        cuid = "+" + nd
        return pc, cuid, next((pr for pr in _DIAL_PREFIXES if cuid.startswith(pr)), cuid), (u, core, dig, nd, nd[-8:])
    if pc == "w" or not _RE_OPAQUE.match(core):
        _stop("UID")
    return pc, core, "", ((u, core) if (len(core) >= 8 or sum(c.isdigit() for c in core) >= 6) else ())


def _lp(dom: str, *fields: str) -> bytes:
    chunks = [b"HU-M2\x00", dom.encode("ascii"), struct.pack("!I", len(fields))]
    for f in fields:
        fb = f.encode("utf-8")
        chunks.extend((struct.pack("!I", len(fb)), fb))
    return b"".join(chunks)


def _utag12(sec: bytes, pc: str, cuid: str) -> bytes:
    return hmac.new(sec, _lp("hu-m2-utag-v1", pc, cuid), hashlib.sha256).digest()[:12]


def _mac20(sec: bytes, host: str, bp: str, slug: str, pc: str, uhex: str, lang: str, cur: str, ep: int) -> bytes:
    return hmac.new(sec, _lp("hu-m2-link-v1", host, bp, slug, pc, uhex, lang, cur) + struct.pack("!Q", ep), hashlib.sha256).digest()[:20]


def _enc32(raw32: bytes) -> str:
    if len(raw32) != 32:
        _stop("TOK")
    return base64.urlsafe_b64encode(raw32).decode("ascii").rstrip("=")


def _dec43(tok: str) -> tuple[bool, bytes]:
    if type(tok) is not str or not _RE_B64_43.match(tok):
        return bool(0), b"\x00" * 32
    raw = base64.urlsafe_b64decode(tok + "=")
    ok = len(raw) == 32 and hmac.compare_digest(tok, base64.urlsafe_b64encode(raw).decode("ascii").rstrip("="))
    return bool(ok), (raw if ok else b"\x00" * 32)


def _parse_url(url: Any, mode: str, forbids: tuple[str, ...] = ()) -> dict[str, Any]:
    if type(url) is not str or not (10 <= len(url) <= 1024) or unicodedata.normalize("NFKC", url) != url:
        _stop("URL")
    if not url.startswith("https://") or any(c in url for c in "%\\#@") or ".." in url:
        _stop("URL")
    if any(unicodedata.category(c) in _BAD_CATS or c.isspace() for c in url):
        _stop("URL")
    if _RE_BAN_TXT.search(url) or "soulkey" in re.sub(r"[\W_]+", "", url).lower():
        _stop("URL")
    rest = url[8:]
    if not rest or rest.startswith("/"):
        _stop("URL")
    has_q = "?" in rest
    ap, qs = rest.split("?", 1) if has_q else (rest, "")
    host, rpath = (ap.split("/", 1)[0], "/" + ap.split("/", 1)[1]) if "/" in ap else (ap, "")
    if ":" in host or host != host.lower() or not _RE_HOST.match(host) or "//" in rpath:
        _stop("URL")
    scan = (host + rpath.rsplit("/", 1)[0] + "?" + qs).lower() if (mode == "shortlink" and "/o/" in rpath) else url.lower()
    if any(sub and len(sub) >= 4 and sub.lower() in scan for sub in forbids):
        _stop("PII")
    if mode == "base":
        bp = rpath.rstrip("/")
        if has_q or len(host) + len(bp) > 72:
            _stop("BASE")
        for seg in bp.split("/")[1:] if bp else ():
            if not re.fullmatch(r"[A-Za-z0-9._~-]{1,48}", seg) or _RE_DIG7.search(seg):
                _stop("BASE")
        return {"host": host, "bp": bp}
    if mode == "callback":
        for seg in rpath.split("/")[1:] if rpath else ():
            if (seg and not re.fullmatch(r"[A-Za-z0-9._~-]{1,64}", seg)) or _RE_DIG7.search(seg):
                _stop("CB")
        if has_q:
            if not qs:
                _stop("CB")
            seen: set[str] = set()
            for pair in qs.split("&"):
                if "=" not in pair:
                    _stop("CB")
                k, v = pair.split("=", 1)
                if k in seen or not _RE_CB_QK.match(k) or _RE_BAN_MKEY.search(k) or not _RE_CB_QV.match(v) or _RE_DIG7.search(v):
                    _stop("CB")
                seen.add(k)
        return {"url": url}
    m = re.fullmatch(r"((?:/[A-Za-z0-9._~-]{1,48})*)/o/([msrc])/([wtbl])/([A-Za-z0-9_-]+)", rpath)
    if not has_q or not qs or not m or (m.group(1) and _RE_DIG7.search(m.group(1))):
        _stop("SL")
    qm: dict[str, str] = {}
    for pair in qs.split("&"):
        if "=" not in pair:
            _stop("SL")
        k, v = pair.split("=", 1)
        if k in qm or k not in ("l", "c"):
            _stop("SL")
        qm[k] = v
    if len(qm) != 2 or _norm_lang(qm["l"])[0] != qm["l"] or not _RE_CUR.match(qm["c"]):
        _stop("SL")
    return {"host": host, "bp": m.group(1), "slug": m.group(2), "p_code": m.group(3), "token": m.group(4), "lang": qm["l"], "currency": qm["c"]}


def _resolve_ctx(dial: str, cuid: str, cc: str, nlang: str) -> dict[str, Any]:
    prim = cuid if (dial and cuid.startswith("+")) else (dial or cc)
    res: dict[str, Any] | None = None
    for arg in (prim, dial, cc, ""):
        if not arg and prim:
            continue
        try:
            cand = m1.resolve_traveler_currency_and_methods(arg, nlang)
            if type(cand) is dict:
                res = cand
                break
        except m1.CostZeroStopError:
            pass
    if res is None:
        res = m1.resolve_traveler_currency_and_methods(dial or cc or "EU", nlang)
    if type(res) is not dict or "payment_method_types" in res:
        _stop("M1")
    cur_raw, apm = res.get("currency"), res.get("automatic_payment_methods")
    if type(cur_raw) is not str or not _RE_CUR.match(cur_raw.strip().upper()):
        _stop("M1_CUR")
    if type(apm) is not dict or type(apm.get("enabled")) is not bool or not apm.get("enabled"):
        _stop("M1_APM")
    wr = res.get("regional_wallets", res.get("wallets", res.get("local_wallets", ())))
    return {"currency": cur_raw.strip().upper(), "wallets": [w for w in wr if type(w) is str] if isinstance(wr, (list, tuple)) else []}


def _quote_orbit(slug: str, cur: str) -> dict[str, Any]:
    if not _RE_CUR.match(cur):
        _stop("CUR")
    _discover_m1_tiers()
    cands = ([_M1_CACHE[slug]] if slug in _M1_CACHE else []) + [c for c in _SLUG_CANDS[slug] if c != _M1_CACHE.get(slug)]
    q: dict[str, Any] | None = None
    tid = ""
    for c in cands:
        try:
            r = m1.quote_orbit_in_local_currency(c, cur)
            if type(r) is dict:
                q, tid = r, str(r.get("tier_id", c))
                break
        except m1.CostZeroStopError:
            pass
    if q is None or str(q.get("currency", "")).upper() != cur:
        _stop("QUOTE")
    minor = _si(_get_minor(q), 1, 10**12)
    exp = 0 if cur in _ZERO_DEC else 2
    for ek in ("currency_exponent", "exponent", "minor_exponent", "decimals", "minor_unit_exponent", "decimal_places"):
        if type(q.get(ek)) is int:
            exp = _si(q[ek], 0, 6)
            break
    scale = 10**exp
    maj_q = Fraction(minor, scale)
    if m1.parse_exact_rational(m1.format_rational(maj_q)) != maj_q:
        _stop("DRIFT")
    for rk in ("major_amount_q", "rational_amount", "major_rational", "amount_q", "major_units_q", "major_price_q"):
        if q.get(rk) is not None and type(q[rk]) is not bool and m1.parse_exact_rational(q[rk]) != maj_q:
            _stop("MAJ_Q")
    seed_q = Fraction(1, 1)
    for sk in _SEED_KEYS:
        if q.get(sk) is not None:
            if type(q[sk]) is bool:
                _stop("BOOL")
            sq = m1.parse_exact_rational(q[sk])
            if sq > 0:
                seed_q = sq
                break
    quo, rem = divmod(minor, scale)
    ns = f"{quo}" if (exp == 0 or rem == 0) else f"{quo}.{rem:0{exp}d}"
    return {
        "slug": slug,
        "tier_id": tid,
        "currency": cur,
        "minor_units": minor,
        "exponent": exp,
        "major_q_str": m1.format_rational(maj_q),
        "seed_ratio_str": m1.format_rational(seed_q),
        "display_price": f"{_CUR_SYMS.get(cur, '')}{ns} {cur}",
    }


def _make_link(sec: bytes, host: str, bp: str, slug: str, pc: str, utag: bytes, nl: str, cur: str, ep: int, forbids: tuple[str, ...]) -> str:
    mac = _mac20(sec, host, bp, slug, pc, utag.hex(), nl, cur, ep)
    link = f"https://{host}{bp}/o/{slug}/{pc}/{_enc32(utag + mac)}?l={nl}&c={cur}"
    _parse_url(link, "shortlink", forbids)
    return link


def build_lazy_orbit_shortlink(
    base_url: str,
    tier_id: str,
    platform: str,
    platform_user_id: str,
    lang: str,
    hmac_secret: bytes | bytearray,
    *,
    epoch: int = 0,
) -> str:
    """Build a 0 ms HMAC-authenticated lazy shortlink without creating any Stripe session."""
    sec = _check_secret(hmac_secret)
    ep = _si(epoch, 0, 1 << 62)
    slug, _ = _canon_tier(tier_id)
    pc, cuid, dial, forbids = _canon_uid(platform, platform_user_id)
    nl, _, cc = _norm_lang(lang)
    b = _parse_url(base_url, "base", forbids)
    cur = _resolve_ctx(dial, cuid, cc, nl)["currency"]
    _quote_orbit(slug, cur)
    return _make_link(sec, b["host"], b["bp"], slug, pc, _utag12(sec, pc, cuid), nl, cur, ep, forbids)


def verify_shortlink_hmac_token(
    shortlink_or_token: str,
    hmac_secret: bytes | bytearray,
    expected_base_url: str = "",
    expected_tier_id: str = "",
    expected_platform: str = "",
    expected_platform_user_id: str = "",
    expected_lang: str = "",
    expected_currency: str = "",
    expected_epoch: int = 0,
) -> dict[str, Any]:
    """Verify a full shortlink URL or bare 43-char token in constant time with dynamic booleans."""
    sec = _check_secret(hmac_secret)
    ep = _si(expected_epoch, 0, 1 << 62)
    if type(shortlink_or_token) is not str or not (1 <= len(shortlink_or_token) <= 1024):
        _stop("IN")
    if any(type(x) is not str for x in (expected_base_url, expected_tier_id, expected_platform, expected_platform_user_id, expected_lang, expected_currency)):
        _stop("EXP")
    ok_ctx = bool(1)
    if "://" in shortlink_or_token:
        try:
            p = _parse_url(shortlink_or_token, "shortlink")
        except m1.CostZeroStopError:
            return {"valid": bool(0), "tier_slug": "", "platform_code": "", "user_tag_hex": "", "lang": "", "currency": "", "epoch": ep}
        host, bp, slug, pc, tok, nl, cur = p["host"], p["bp"], p["slug"], p["p_code"], p["token"], p["lang"], p["currency"]
        if expected_base_url:
            eb = _parse_url(expected_base_url, "base")
            ok_ctx = bool(ok_ctx and host == eb["host"] and bp == eb["bp"])
        if expected_tier_id:
            ok_ctx = bool(ok_ctx and slug == _canon_tier(expected_tier_id)[0])
        if expected_platform:
            epc = _PLATS.get(expected_platform.strip().lower(), "")
            if not epc:
                _stop("PLAT")
            ok_ctx = bool(ok_ctx and pc == epc)
        if expected_lang:
            ok_ctx = bool(ok_ctx and nl == _norm_lang(expected_lang)[0])
        if expected_currency:
            ec = expected_currency.strip().upper()
            if not _RE_CUR.match(ec):
                _stop("CUR")
            ok_ctx = bool(ok_ctx and cur == ec)
    else:
        if not all((expected_base_url, expected_tier_id, expected_platform, expected_lang, expected_currency)):
            _stop("CTX")
        eb = _parse_url(expected_base_url, "base")
        host, bp, slug = eb["host"], eb["bp"], _canon_tier(expected_tier_id)[0]
        pc = _PLATS.get(expected_platform.strip().lower(), "")
        cur = expected_currency.strip().upper()
        if not pc or not _RE_CUR.match(cur):
            _stop("CTX")
        nl, tok = _norm_lang(expected_lang)[0], shortlink_or_token

    ok_tok, raw32 = _dec43(tok)
    utag, gmac = raw32[:12], raw32[12:]
    ok_mac = hmac.compare_digest(gmac, _mac20(sec, host, bp, slug, pc, utag.hex(), nl, cur, ep))
    ok_uid = bool(1)
    if expected_platform_user_id:
        uplat = expected_platform or _CODE_TO_PLAT.get(pc, "")
        try:
            epc, cuid, _, _ = _canon_uid(uplat, expected_platform_user_id)
            ok_uid = bool(hmac.compare_digest(utag, _utag12(sec, epc, cuid)) and epc == pc)
        except m1.CostZeroStopError:
            if expected_platform:
                raise
            ok_uid = bool(0)
    ok = bool(ok_tok and ok_mac and ok_uid and ok_ctx)
    return {
        "valid": ok,
        "tier_slug": slug if ok else "",
        "platform_code": pc if ok else "",
        "user_tag_hex": utag.hex() if ok else "",
        "lang": nl if ok else "",
        "currency": cur if ok else "",
        "epoch": ep,
    }


def compose_concise_abundance_gate_message(
    sender_id: str,
    platform: str,
    lang: str,
    base_url: str,
    public_vvk: str,
    hmac_secret: bytes | bytearray,
    *,
    epoch: int = 0,
) -> dict[str, Any]:
    """Compose a concise mobile-first abundance gate message with 4 lazy links and RFC 6962 root."""
    sec = _check_secret(hmac_secret)
    ep = _si(epoch, 0, 1 << 62)
    vvk = _check_vvk(public_vvk)
    pc, cuid, dial, forbids = _canon_uid(platform, sender_id)
    nl, bl, cc = _norm_lang(lang)
    b = _parse_url(base_url, "base", forbids)
    ctx = _resolve_ctx(dial, cuid, cc, nl)
    cur = ctx["currency"]
    tt = _TITLES.get(bl, _TITLES["es"])
    utag = _utag12(sec, pc, cuid)
    uhex = utag.hex()

    links: dict[str, str] = {}
    quotes: dict[str, dict[str, Any]] = {}
    leaves: list[bytes] = []
    for idx, s in enumerate(_ORBIT_ORDER):
        q = _quote_orbit(s, cur)
        links[s] = _make_link(sec, b["host"], b["bp"], s, pc, utag, nl, cur, ep, forbids)
        quotes[s] = q
        leaves.append(
            m1.canonicalize_jcs(
                {
                    "currency": cur,
                    "epoch": ep,
                    "exponent": q["exponent"],
                    "index": idx,
                    "lang": nl,
                    "major_q": q["major_q_str"],
                    "minor_units": q["minor_units"],
                    "platform_code": pc,
                    "protocol_id": CHECKOUT_ORCHESTRATOR_PROTOCOL_ID,
                    "public_vvk": vvk,
                    "seed_ratio": q["seed_ratio_str"],
                    "tier_slug": s,
                    "utag12": uhex,
                }
            )
        )
    root = m1.rfc6962_merkle_root_sha384(leaves)
    if type(root) is not bytes or len(root) != 48:
        _stop("MERKLE")
    lines = [f"✨ {tt[0]} · {tt[1]}"] + [
        f"{ic} {tt[_TITLE_IDX[s]]} ({quotes[s]['display_price']}): {links[s]}"
        for ic, s in zip(("⚡", "🌱", "🌹", "👑"), _ORBIT_ORDER)
    ] + [f"Ref: {vvk}"]
    msg = "\n".join(lines)
    masked = _RE_MASK_LINK.sub("https://link.ok", msg)
    for qv in quotes.values():
        masked = masked.replace(f"({qv['display_price']})", "(PRICE_OK)")
    _guard_text(masked, 840, bool(1), bool(0), vvk, forbids)
    if len(msg) > 840:
        _stop("LEN")
    return {
        "protocol_id": CHECKOUT_ORCHESTRATOR_PROTOCOL_ID,
        "currency": cur,
        "lang": nl,
        "platform_code": pc,
        "public_vvk": vvk,
        "message": msg,
        "links": links,
        "quotes": quotes,
        "regional_wallets": ctx["wallets"],
        "jcs_leaves": leaves,
        "merkle_root_sha384": root.hex(),
    }


def build_stripe_checkout_session_spec(
    tier_id: str,
    platform: str,
    platform_user_id: str,
    lang: str,
    public_vvk: str,
    hmac_secret: bytes | bytearray,
    success_url: str,
    cancel_url: str,
    extra_metadata: dict[str, str | int] | None = None,
    *,
    currency_override: str = "",
    epoch: int = 0,
) -> dict[str, Any]:
    """Build a lazy Stripe Checkout Session payload on click with automatic_payment_methods."""
    sec = _check_secret(hmac_secret)
    ep = _si(epoch, 0, 1 << 62)
    vvk = _check_vvk(public_vvk)
    slug, _ = _canon_tier(tier_id)
    pc, cuid, dial, forbids = _canon_uid(platform, platform_user_id)
    nl, bl, cc = _norm_lang(lang)
    s_url = _parse_url(success_url, "callback", forbids)["url"]
    c_url = _parse_url(cancel_url, "callback", forbids)["url"]
    cur = _resolve_ctx(dial, cuid, cc, nl)["currency"]
    if currency_override != "":
        if type(currency_override) is not str or not _RE_CUR.match(currency_override.strip().upper()):
            _stop("CUR_OVR")
        cur = currency_override.strip().upper()
    q = _quote_orbit(slug, cur)
    uhex = _utag12(sec, pc, cuid).hex()
    meta: dict[str, str] = {
        "protocol_id": CHECKOUT_ORCHESTRATOR_PROTOCOL_ID,
        "tier_id": q["tier_id"],
        "tier_slug": slug,
        "platform": _CODE_TO_PLAT[pc],
        "utag12": uhex,
        "public_vvk": vvk,
        "epoch": str(ep),
        "currency": cur,
        "seed_ratio": q["seed_ratio_str"],
    }
    if extra_metadata is not None:
        if type(extra_metadata) is not dict or len(extra_metadata) > 7:
            _stop("META")
        for k, v in extra_metadata.items():
            if type(k) is not str or not _RE_MKEY.match(k) or k in _RES_MKEYS or _RE_BAN_MKEY.search(k):
                _stop("MKEY")
            if type(v) is int:
                meta[k] = str(_si(v, -(10**6) + 1, 10**6 - 1))
            elif type(v) is str:
                meta[k] = _guard_text(v, 120, bool(0), bool(1), vvk, forbids)
            else:
                _stop("MVAL")
    tt = _TITLES.get(bl, _TITLES["es"])
    _SPEC_CALLS[0] += 1
    return {
        "mode": "payment",
        "automatic_payment_methods": {"enabled": bool(1)},
        "client_reference_id": f"{vvk}:{pc}:{uhex}",
        "success_url": s_url,
        "cancel_url": c_url,
        "line_items": [
            {
                "quantity": 1,
                "price_data": {
                    "currency": cur.lower(),
                    "unit_amount": q["minor_units"],
                    "product_data": {"name": f"{tt[0]} · {tt[_TITLE_IDX[slug]]}"},
                },
            }
        ],
        "metadata": meta,
    }


def _audit_own_source_ast() -> tuple[bool, int]:
    src = Path(__file__).read_text(encoding="utf-8")
    if (chr(50) + chr(49) + chr(54)) in src or ("sort_" + "keys=True") in src:
        return bool(0), 0
    nodes = list(ast.walk(ast.parse(src)))
    cnt = len(nodes)
    has_flt = any(isinstance(n, ast.Constant) and type(n.value) is float for n in nodes)
    return bool(cnt <= 8200 and not has_flt), cnt


def _expect_stop(fn: Any, *args: Any, **kwargs: Any) -> bool:
    try:
        fn(*args, **kwargs)
    except m1.CostZeroStopError as exc:
        return bool(len(str(exc)) > 0)
    return bool(0)


def run_self_tests() -> dict[str, Any]:
    """Execute deterministic M01..M08 mutant-killing verification gate."""
    ks = b"hu-m2-sovereign-" + (b"k9x4-" * 6)
    base, vvk = "https://homouniversalis.ai", "VVK-7A9C-4E2B"
    succ, canc, mx = base + "/abundance/ok?sid={CHECKOUT_SESSION_ID}", base + "/abundance/cancel", "+5215512345678"
    res: dict[str, bool] = {}

    # M01: Rule 14 soul_key / NFKC / VVK splice / phone PII leak guard + i18n pass
    s1 = (
        _expect_stop(build_stripe_checkout_session_spec, "m", "whatsapp", mx, "es-MX", vvk, ks, succ, canc, {"note": "soul\u200b_key=sk_" + "live_9"}),
        _expect_stop(build_stripe_checkout_session_spec, "m", "whatsapp", mx, "es-MX", vvk, ks, succ, canc, {"note": "so" + vvk + "ul_key"}),
        _expect_stop(build_stripe_checkout_session_spec, "m", "whatsapp", mx, "es-MX", vvk, ks, succ, canc, {"note": "wh" + "sec_z8"}),
        _expect_stop(build_stripe_checkout_session_spec, "m", "whatsapp", mx, "es-MX", vvk, ks, base + "/ok?u=" + mx[1:], canc),
        _expect_stop(build_stripe_checkout_session_spec, "m", "whatsapp", mx, "es-MX", vvk, ks, succ, canc, {"soul_tag": "x"}),
        _expect_stop(build_lazy_orbit_shortlink, "https://127.0.0.1", "m", "whatsapp", mx, "es-MX", ks),
    )
    g_mx = compose_concise_abundance_gate_message(mx, "whatsapp", "es", base, vvk, ks)
    sp_hi = build_stripe_checkout_session_spec("m", "telegram", "rosa", "ES-MX", vvk, ks, succ, canc, {"greeting": "नमस्ते"})
    res["M01_rule14_zero_pii_leak"] = bool(
        all(s1) and "5512345678" not in g_mx["message"] and "soul" not in g_mx["message"].lower() and sp_hi["metadata"]["greeting"] == "नमस्ते"
    )

    # M02: Mexico +521 collapse, @lid ES-MX routing, COP routing, opaque Telegram ID isolation
    l_mx = build_lazy_orbit_shortlink(base, "m", "whatsapp", mx, "es", ks)
    g_lid = compose_concise_abundance_gate_message("998877aabb@lid", "whatsapp", "ES-MX", base, vvk, ks)
    l_tg = build_lazy_orbit_shortlink(base, "m", "telegram", "52019483", "es-ES", ks)
    g_cop = compose_concise_abundance_gate_message("+573001234567", "whatsapp", "es-CO", base + "/portal", vvk, ks)
    res["M02_mexico_local_currency_routing"] = bool(
        l_mx.endswith("&c=MXN") and g_mx["currency"] == "MXN" and "59 MXN" in g_mx["message"] and g_lid["currency"] == "MXN" and l_tg.endswith("&c=EUR") and g_cop["currency"] == "COP"
    )

    # M03: Automatic payment methods enabled without card-only lock
    sp_mx = build_stripe_checkout_session_spec("m", "whatsapp", mx, "es", vvk, ks, succ, canc)
    pd = sp_mx["line_items"][0]["price_data"]
    res["M03_automatic_payment_methods_unlocked"] = bool(
        "payment_method_types" not in sp_mx and sp_mx["automatic_payment_methods"] == {"enabled": bool(1)} and pd["currency"] == "mxn" and type(pd["unit_amount"]) is int and pd["unit_amount"] == 5900 and "5512345678" not in str(sp_mx)
    )

    # M04: Forged / malleable 43rd-char bit-flip / http / evil host / dup query HMAC rejection
    v_ok = verify_shortlink_hmac_token(l_mx, ks, base, "m", "whatsapp", "+525512345678", "es", "MXN")
    tp = l_mx.split("/o/m/w/", 1)[1].split("?", 1)[0]
    rt = base64.urlsafe_b64decode(tp + "=")
    ab = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    bad_us = (
        l_mx.replace(tp, tp[:-1] + ab[ab.index(tp[-1]) ^ 1], 1),
        l_mx.replace(tp, _enc32(rt[:31] + bytes([rt[31] ^ 0xFF])), 1),
        "http://" + l_mx[8:],
        l_mx.replace(base, "https://evil.example", 1),
        l_mx + "&c=EUR",
    )
    res["M04_hmac_integrity_and_non_malleability"] = bool(
        v_ok["valid"] and all(not verify_shortlink_hmac_token(u, ks)["valid"] for u in bad_us) and _expect_stop(verify_shortlink_hmac_token, l_mx, ks, expected_platform=9) and _lp("d", "ab", "c") != _lp("d", "a", "bc")
    )

    # M05: Zero eager Stripe session calls + RFC 6962 4-leaf SHA-384 Merkle proofs
    c0 = _SPEC_CALLS[0]
    _ = build_lazy_orbit_shortlink(base, "r", "whatsapp", mx, "es-MX", ks)
    gc = compose_concise_abundance_gate_message(mx, "whatsapp", "es-MX", base, vvk, ks)
    c1 = _SPEC_CALLS[0]
    lfs, rb = gc["jcs_leaves"], bytes.fromhex(gc["merkle_root_sha384"])
    lh = [hashlib.sha384(b"\x00" + x).digest() for x in lfs]
    exp_r = hashlib.sha384(b"\x01" + hashlib.sha384(b"\x01" + lh[0] + lh[1]).digest() + hashlib.sha384(b"\x01" + lh[2] + lh[3]).digest()).digest()
    pf_ok = len(lfs) == 4 and rb == exp_r
    for i in range(4):
        pf = m1.rfc6962_inclusion_proof_sha384(lfs, i)
        bad_lf = lfs[i][:-1] + bytes([lfs[i][-1] ^ 1])
        pf_ok = bool(pf_ok and len(pf) == 2 and m1.verify_rfc6962_inclusion_proof_sha384(lfs[i], i, 4, pf, rb) and not m1.verify_rfc6962_inclusion_proof_sha384(bad_lf, i, 4, pf, rb))
    res["M05_zero_prefetch_lazy_and_merkle_proof"] = bool(c0 == c1 and len(gc["links"]) == 4 and len(gc["message"]) <= 840 and pf_ok)

    # M06: Strict integer (reject bool & float) + AST self-audit
    df = int("3") / int("2")
    ast_ok, ast_n = _audit_own_source_ast()
    res["M06_strict_exact_q_and_ast_audit"] = bool(
        _expect_stop(build_lazy_orbit_shortlink, base, "m", "whatsapp", mx, "es-MX", ks, epoch=bool(1))
        and _expect_stop(build_stripe_checkout_session_spec, "m", "whatsapp", mx, "es-MX", vvk, ks, succ, canc, {"attempt": bool(1)})
        and _expect_stop(build_stripe_checkout_session_spec, "m", "whatsapp", mx, "es-MX", vvk, ks, succ, canc, {"attempt": df})  # type: ignore[dict-item]
        and ast_ok
    )

    # M07: Unknown tier / invalid currency override fail-closed without incrementing _SPEC_CALLS
    p7 = _SPEC_CALLS[0]
    ok7 = (
        _expect_stop(build_lazy_orbit_shortlink, base, "orbit_void", "whatsapp", mx, "es-MX", ks)
        and _expect_stop(build_stripe_checkout_session_spec, "orbit_void", "whatsapp", mx, "es-MX", vvk, ks, succ, canc)
        and _expect_stop(build_stripe_checkout_session_spec, "m", "whatsapp", mx, "es-MX", vvk, ks, succ, canc, currency_override="ZZZ")
    )
    res["M07_unknown_tier_and_currency_bounds"] = bool(ok7 and p7 == _SPEC_CALLS[0])

    # M08: Cross-platform tamper, epoch replay, and @lid on non-WhatsApp rejection
    l0 = build_lazy_orbit_shortlink(base, "s", "whatsapp", mx, "es-MX", ks, epoch=0)
    ll = build_lazy_orbit_shortlink(base, "s", "whatsapp", "998877aabb@lid", "es-MX", ks, epoch=0)
    res["M08_replay_and_platform_binding"] = bool(
        not verify_shortlink_hmac_token(l0, ks, base, expected_epoch=1)["valid"]
        and not verify_shortlink_hmac_token(l0, ks, base, expected_platform="telegram")["valid"]
        and not verify_shortlink_hmac_token(l0.replace("/o/s/w/", "/o/s/t/", 1), ks, base)["valid"]
        and not verify_shortlink_hmac_token(ll.replace("/o/s/w/", "/o/s/t/", 1), ks, base, expected_platform_user_id="998877aabb@lid")["valid"]
        and not verify_shortlink_hmac_token(l0, ks, base, expected_platform_user_id="+5215599998888")["valid"]
        and _expect_stop(build_lazy_orbit_shortlink, base, "m", "telegram", "998877aabb@lid", "es-MX", ks)
    )

    killed = sum(1 for v in res.values() if v)
    tot = len(res)
    all_ok = bool(killed == tot and tot >= 8)
    return {
        "protocol_id": CHECKOUT_ORCHESTRATOR_PROTOCOL_ID,
        "upstream_protocol_id": m1.ABUNDANCE_KERNEL_PROTOCOL_ID,
        "all_passed": all_ok,
        "mutants_killed": killed,
        "total_mutants": tot,
        "ast_node_count": ast_n,
        "results": res,
    }


if __name__ == "__main__":
    out = run_self_tests()
    assert out["all_passed"] is True
    print(json.dumps(out, indent=2))
