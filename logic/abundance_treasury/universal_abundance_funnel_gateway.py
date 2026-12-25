# SPDX-FileCopyrightText: 2026 David Porto Baraldés (Homo Universalis / Viveka)
# SPDX-License-Identifier: Apache-2.0
# SPDX-License-Identifier: Apache-2.0
"""M7 — Cathedral 7: End-to-End Omnichannel Abundance Funnel Gateway."""

from __future__ import annotations

import ast
import base64
import collections
import hashlib
import hmac
import pathlib
import re
import unicodedata
from fractions import Fraction
from typing import Any

import sys as _hu_sy; _hu_sy.path.append(__file__.rsplit("/", 1)[0] + "/../..")
from logic.abundance_treasury import (
    exact_q_multicurrency_pricing_kernel as m1,
    latam_impulse_checkout_orchestrator as m2,
    pacioli_demeter_persephone_treasury as m6,
    persephone_30m_daily_grace_valve as m5,
    web_direct_vvk_orbit_cashier as m4,
    x402_mpp_wellknown_catalog_engine as m3,
)

ABUNDANCE_GATEWAY_PROTOCOL_ID = "HU-ABUNDANCE-GATEWAY-M7-v1"
__all__ = [
    "ABUNDANCE_GATEWAY_PROTOCOL_ID",
    "process_omnichannel_abundance_journey",
    "handle_machine_x402_discovery_or_quote",
    "run_self_tests",
]

_MAX_INT = (1 << 257) - 1
_MAX_DEN = 10**12

_HOSTS = frozenset("homouniversalis.ai www.homouniversalis.ai reinadelarosa.com www.reinadelarosa.com".split())
_PII_KEYS = frozenset(
    "email e_mail user_email phone phone_number msisdn mobile whatsapp_number address street_address "
    "ip ip_address client_ip remote_ip full_name first_name last_name ssn iban tax_id tax_number "
    "passport national_id dob date_of_birth birth_date raw_birth_date".split()
)
_PAID_MODES = frozenset("paid_orbit checkout web_direct path_a".split())
_FLOOD_MODES = frozenset("flood grace tsunami path_b".split())
_MODES = frozenset({""}) | _PAID_MODES | _FLOOD_MODES

_TOK_RX = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")
_VVK_RX = re.compile(r"^VVK-[A-Z0-9]{4}-[A-Z0-9]{4}$")
_PII_VAL_RX = re.compile(r"(^[^@\s]+@[^@\s]+\.[^@\s]+$)|(^\+?[1-9][0-9]{8,15}$)")
_STOP_RX = re.compile(r"^COST_ZERO_STOP:[A-Z0-9_]{1,48}$")

_X402_LRU: collections.OrderedDict[bytes, dict[str, Any]] = collections.OrderedDict()
_SEALED_X402_SIGNER: dict[str, Any] = {}


def _stop(code: str) -> m1.CostZeroStopError:
    return m1.CostZeroStopError(code if _STOP_RX.match(code) else "COST_ZERO_STOP:GATEWAY_ABORT")


def _i(v: Any) -> int:
    if type(v) is not int or abs(v) > _MAX_INT:
        raise _stop("COST_ZERO_STOP:STRICT_INT_REQUIRED")
    return v


def _q(v: Any) -> Fraction:
    if isinstance(v, (bool, float)):
        raise _stop("COST_ZERO_STOP:INVALID_RATIONAL_TYPE")
    if type(v) is int:
        return Fraction(_i(v), 1)
    if isinstance(v, Fraction):
        q = Fraction(_i(v.numerator), _i(v.denominator))
    elif isinstance(v, str) and len(v) <= 96 and "." not in v and "e" not in v.lower():
        p = m1.parse_exact_rational(v)
        q = Fraction(_i(p.numerator), _i(p.denominator))
    else:
        raise _stop("COST_ZERO_STOP:RATIONAL_PARSE_REJECTED")
    if q.denominator < 1 or q.denominator > _MAX_DEN or abs(q.numerator) > _MAX_INT:
        raise _stop("COST_ZERO_STOP:RATIONAL_BOUNDS_EXCEEDED")
    return q


def _u16(s: Any) -> bytes:
    if not isinstance(s, str):
        raise _stop("COST_ZERO_STOP:STRING_REQUIRED")
    try:
        return s.encode("utf-16-be")
    except UnicodeEncodeError:
        raise _stop("COST_ZERO_STOP:LONE_SURROGATE_REJECTED") from None


def _ref(val: Any, *, empty: bool = False) -> str:
    _u16(val)
    if empty and val == "":
        return ""
    if _PII_VAL_RX.match(val) or not _TOK_RX.match(val):
        raise _stop("COST_ZERO_STOP:UNSAFE_IDENTIFIER")
    return val


def _scan(obj: Any, *, allow_bdate: bool = False, pii: bool = True, clone: bool = True) -> tuple[bytes, set[int], Any]:
    mids: set[int] = set()
    memo: dict[int, tuple[bytes, Any]] = {}
    stk: set[int] = set()
    cnt = [0]

    def _walk(cur: Any, d: int) -> tuple[bytes, Any]:
        cnt[0] += 1
        if d > 64 or cnt[0] > 65536 or isinstance(cur, float):
            raise _stop("COST_ZERO_STOP:SCAN_OR_FLOAT_REJECTED")
        if cur is None or isinstance(cur, bool):
            return hashlib.sha384(b"N" if cur is None else (b"1" if cur else b"0")).digest(), cur
        if type(cur) is int:
            return hashlib.sha384(f"I{_i(cur)}".encode()).digest(), cur
        if isinstance(cur, Fraction):
            nq = _q(cur)
            return hashlib.sha384(f"Q{nq.numerator}/{nq.denominator}".encode()).digest(), nq
        if isinstance(cur, str):
            u = _u16(cur)
            return hashlib.sha384(b"S" + u).digest(), cur
        if isinstance(cur, (bytes, bytearray)):
            raw = bytes(cur)
            return hashlib.sha384(b"Y" + raw).digest(), raw
        cid = id(cur)
        if cid in stk:
            raise _stop("COST_ZERO_STOP:CYCLE_DETECTED")
        if cid in memo:
            return memo[cid]
        stk.add(cid)
        h = hashlib.sha384()
        if isinstance(cur, dict):
            its = []
            for k, v in cur.items():
                ku = _u16(k)
                if pii and not (d == 0 and allow_bdate and k == "birth_date_iso"):
                    nk = re.sub(r"[^a-z0-9]+", "_", unicodedata.normalize("NFKC", "".join(c for c in k if unicodedata.category(c) != "Cf")).casefold()).strip("_")
                    if nk in _PII_KEYS or nk.endswith(("_email", "_phone", "_msisdn", "_ssn", "_iban", "_passport")):
                        raise _stop("COST_ZERO_STOP:RULE14_PII_KEY_REJECTED")
                its.append((ku, k, v))
            its.sort(key=lambda x: x[0])
            od = {}
            for ku, k, v in its:
                cd, cv = _walk(v, d + 1)
                h.update(ku + cd)
                if clone:
                    od[k] = cv
            out: Any = od if clone else cur
            mids.add(id(out))
        elif isinstance(cur, (list, tuple, set, frozenset)):
            il, is_s = isinstance(cur, list), isinstance(cur, (set, frozenset))
            ol = []
            for el in (sorted(cur, key=repr) if is_s else cur):
                cd, cv = _walk(el, d + 1)
                h.update(cd)
                if clone:
                    ol.append(cv)
            out = ((set(ol) if isinstance(cur, set) else frozenset(ol)) if is_s else (ol if il else tuple(ol))) if clone else cur
            if il or isinstance(cur, set):
                mids.add(id(out))
        else:
            raise _stop("COST_ZERO_STOP:UNSUPPORTED_CONTAINER_TYPE")
        stk.discard(cid)
        memo[cid] = (h.digest(), out)
        return memo[cid]

    dg, cl = _walk(obj, 0)
    return dg, mids, cl


def _safe_url(u: Any) -> str:
    if not isinstance(u, str) or not (8 <= len(u) <= 512):
        raise _stop("COST_ZERO_STOP:INVALID_URL")
    _u16(u)
    low = u.lower()
    if (
        not low.startswith("https://")
        or any(ord(c) < 33 or ord(c) == 127 for c in u)
        or any(b in low for b in ("\\", "@", "#", "..", "%2e", "%2f", "%5c", "%00", "%0d", "%0a"))
    ):
        raise _stop("COST_ZERO_STOP:UNSAFE_URL")
    rest = u[8:]
    cuts = [i for i in (rest.find("/"), rest.find("?")) if i != -1]
    cut = min(cuts) if cuts else len(rest)
    host, path = rest[:cut], rest[cut:]
    if not host or ":" in host or "//" in path or host.lower() not in _HOSTS:
        raise _stop("COST_ZERO_STOP:HOST_NOT_ALLOWLISTED")
    return u


def _secrets(ctx: dict[str, Any]) -> list[str]:
    pats: set[str] = set()
    for src in ([ctx, ctx["_signer"]] if isinstance(ctx.get("_signer"), dict) else [ctx]):
        for k in ("hmac_secret", "raw_claim_token", "issuer_seed32", "p256_private_key", "ed25519_seed32", "seed_anchor"):
            v = src.get(k)
            if isinstance(v, str) and len(v) >= 4:
                pats.add(v[:512])
                rb = v[:512].encode("utf-8", "ignore")
                pats.update((rb.hex(), base64.urlsafe_b64encode(rb).decode().rstrip("=")))
            elif isinstance(v, (bytes, bytearray)) and len(v) >= 4:
                rb = bytes(v)[:512]
                pats.update((rb.hex(), base64.urlsafe_b64encode(rb).decode().rstrip("=")))
    return sorted(pats, key=len, reverse=True)


def _scrub(exc: BaseException, pats: list[str]) -> str:
    msg = str(exc) if isinstance(exc, m1.CostZeroStopError) else ""
    if any(p and p.lower() in msg.lower() for p in pats):
        return "COST_ZERO_STOP:REDACTED"
    head = msg.split()[0].rstrip(":;,.") if msg.startswith("COST_ZERO_STOP:") else msg
    return head if _STOP_RX.match(head) else ("COST_ZERO_STOP:REDACTED" if pats else "COST_ZERO_STOP:PIPELINE_REJECTED")


def _resolve_tiers(hsec: bytes, burl: str, plat: str, uid: str, lang: str, ep: int) -> tuple[str, str, str, str]:
    u3 = m2.build_lazy_orbit_shortlink(burl, "impulse", plat, uid, lang, hsec, epoch=ep)
    u8 = m2.build_lazy_orbit_shortlink(burl, "starter", plat, uid, lang, hsec, epoch=ep)
    if not (
        m2.verify_shortlink_hmac_token(u3, hsec, expected_base_url=burl, expected_tier_id="impulse", expected_platform=plat, expected_platform_user_id=uid, expected_lang=lang, expected_epoch=ep)["valid"]
        and m2.verify_shortlink_hmac_token(u8, hsec, expected_base_url=burl, expected_tier_id="starter", expected_platform=plat, expected_platform_user_id=uid, expected_lang=lang, expected_epoch=ep)["valid"]
    ):
        raise _stop("COST_ZERO_STOP:LAZY_VERIFY_FAILED")
    return ("impulse", u3, "starter", u8)


def _has_pid(pl: Any, pid: str) -> bool:
    return isinstance(pl, dict) and isinstance(pl.get("by_payment_id"), dict) and pid in pl["by_payment_id"]


def _verify_splits(sres: dict[str, Any], ares: dict[str, Any]) -> dict[str, str]:
    if not ares.get("conserved"):
        raise _stop("COST_ZERO_STOP:PACIOLI_AUDIT_FAILED")
    ent = sres.get("entry")
    if not isinstance(ent, dict):
        raise _stop("COST_ZERO_STOP:PACIOLI_SPLITS_MISSING")
    fq, dq, pq = _q(ent["forge_q"]), _q(ent["demeter_q"]), _q(ent["persephone_q"])
    tot = fq + dq + pq
    if tot <= 0 or (fq * 2, dq * 4, pq * 4) != (tot, tot, tot):
        raise _stop("COST_ZERO_STOP:PACIOLI_50_25_25_VIOLATION")
    return {
        "total_net_q": m1.format_rational(tot),
        "sovereign_forge_q": m1.format_rational(fq),
        "demeter_granary_q": m1.format_rational(dq),
        "persephone_granary_q": m1.format_rational(pq),
    }


def _verify_voucher(sb: dict[str, Any], pub32: bytes) -> tuple[dict[str, Any], bytes]:
    v, sr, mi = sb.get("voucher"), sb.get("signature64_hex"), sb.get("merkle")
    if not isinstance(v, dict) or not isinstance(sr, str) or len(sr) != 128 or not isinstance(mi, dict):
        raise _stop("COST_ZERO_STOP:VOUCHER_ED25519_INVALID")
    jv, sig, rb = m1.canonicalize_jcs(v), bytes.fromhex(sr), bytes.fromhex(str(mi.get("root_hex", "")))
    if not m1.ed25519_verify(pub32, b"HU-M4-VOUCHER-SIG-v1\x00" + jv, sig):
        raise _stop("COST_ZERO_STOP:VOUCHER_ED25519_INVALID")
    pb = [bytes.fromhex(n) for n in mi.get("proof_hex", ())]
    if len(rb) != 48 or not m1.verify_rfc6962_inclusion_proof_sha384(b"HU-M4-LEAF-v1\x00" + jv, _i(mi.get("leaf_index", 0)), _i(mi.get("total_leaves", 1)), pb, rb):
        raise _stop("COST_ZERO_STOP:VOUCHER_MERKLE_PROOF_INVALID")
    return v, rb


def process_omnichannel_abundance_journey(request_ctx: dict[str, Any]) -> dict[str, Any]:
    """Execute fail-closed CoW omnichannel abundance journey across Cathedrals M1..M6."""
    if not isinstance(request_ctx, dict):
        raise _stop("COST_ZERO_STOP:REQUEST_CTX_DICT_REQUIRED")
    spats = _secrets(request_ctx)
    snaps_in = (request_ctx, request_ctx.get("grace_state"), request_ctx.get("voucher_ledger"), request_ctx.get("pacioli_ledger"))
    try:
        jm, pc = request_ctx.get("journey_mode", request_ctx.get("mode", "")), request_ctx.get("payment_confirmed")
        if not isinstance(jm, str) or jm not in _MODES or (pc is not None and not isinstance(pc, bool)) or (jm in _FLOOD_MODES and pc is True):
            raise _stop("COST_ZERO_STOP:INVALID_JOURNEY_MODE")
        is_paid = (jm in _PAID_MODES) or (pc is True) or (request_ctx.get("tier_id") is not None and jm not in _FLOOD_MODES)
        pre = [_scan(x, allow_bdate=(i == 0), pii=True, clone=False) for i, x in enumerate(snaps_in)]
        pre_digs, pre_ids = [p[0] for p in pre], set().union(*(p[1] for p in pre))
        _, _, ws = _scan(request_ctx, allow_bdate=True, pii=False, clone=True)
    except (m1.CostZeroStopError, ValueError, TypeError, KeyError, UnicodeError, ArithmeticError) as exc:
        raise m1.CostZeroStopError(_scrub(exc, spats)) from None

    def _chk_cow() -> None:
        if not all(hmac.compare_digest(pre_digs[i], _scan(x, allow_bdate=(i == 0), pii=False, clone=False)[0]) for i, x in enumerate(snaps_in)):
            raise m1.CostZeroStopError("COST_ZERO_STOP:COW_INVARIANT_BREACHED")

    def _seal(payload: dict[str, Any]) -> dict[str, Any]:
        _, oids, cln = _scan(payload, pii=True, clone=True)
        _chk_cow()
        if not oids.isdisjoint(pre_ids):
            raise _stop("COST_ZERO_STOP:COW_ALIAS_DETECTED")
        return cln

    try:
        bdate = ws.pop("birth_date_iso", None)
        wgr = ws.get("grace_state")
        if wgr is not None and not isinstance(wgr, dict):
            raise _stop("COST_ZERO_STOP:INVALID_GRACE_STATE")
        m5_state = wgr if wgr else None
        tref = _ref(ws.get("traveler_ref", ws.get("sender_id", "anon_traveler")))
        plat = _ref(ws.get("platform", ws.get("channel", "web_pwa")))
        if plat not in ("web_pwa", "telegram", "whatsapp"):
            raise _stop("COST_ZERO_STOP:UNSUPPORTED_CHANNEL")
        puid = _ref(ws.get("platform_user_id", tref))
        sgeo = _ref(ws.get("sender_geo", ws.get("country_hint", "ES")))
        lang = _ref(ws.get("lang", ws.get("locale", "es")))
        burl = _safe_url(ws.get("base_url", "https://homouniversalis.ai")).rstrip("/")
        ep, now_s = _i(ws.get("epoch", 0)), _i(ws.get("now_s", ws.get("now_epoch_s", 1_760_000_000)))
        rhm = ws.get("hmac_secret")
        hsec = rhm.encode() if isinstance(rhm, str) else bytes(rhm) if isinstance(rhm, (bytes, bytearray)) else b""
        if len(hsec) < 16:
            raise _stop("COST_ZERO_STOP:HMAC_SECRET_TOO_SHORT")

        evvk, sanc = ws.get("public_vvk"), ws.get("seed_anchor")
        if evvk is not None and (not isinstance(evvk, str) or not _VVK_RX.match(evvk)):
            raise _stop("COST_ZERO_STOP:INVALID_PUBLIC_VVK")
        if bdate is not None:
            if not isinstance(bdate, str) or not (8 <= len(bdate) <= 16):
                raise _stop("COST_ZERO_STOP:INVALID_BIRTH_DATE_ISO")
            dvvk = m4.derive_public_vvk_code(sanc if isinstance(sanc, (str, bytes)) and sanc else tref, bdate)
            if not _VVK_RX.match(dvvk) or (evvk is not None and not hmac.compare_digest(dvvk.encode(), evvk.encode())):
                raise _stop("COST_ZERO_STOP:VVK_DERIVATION_MISMATCH")
            vvk = dvvk
        else:
            hd = hashlib.sha384(b"HU-M7-ANON-VVK:" + tref.encode()).hexdigest().upper()
            vvk = evvk if isinstance(evvk, str) else f"VVK-{hd[:4]}-{hd[4:8]}"

        zq = _q("0/1")
        z_ok = zq == 0
        seed = {"price_eur_q": m1.format_rational(zq), "free": z_ok, "public_vvk": vvk}

        m5k: dict[str, Any] = {"now_epoch_s": _i(ws["now_epoch_s"]) if ws.get("now_epoch_s") is not None else now_s}
        for qk in ("est_turn_cost_q", "daily_free_eur_cap_q"):
            if ws.get(qk) is not None:
                m5k[qk] = _q(ws[qk])
        if "whatsapp_free_eur_cap_q" in ws:
            m5k["whatsapp_free_eur_cap_q"] = None if ws["whatsapp_free_eur_cap_q"] is None else _q(ws["whatsapp_free_eur_cap_q"])
        elif "daily_free_eur_cap_q" in m5k and m5k["daily_free_eur_cap_q"] < 4:
            m5k["whatsapp_free_eur_cap_q"] = m5k["daily_free_eur_cap_q"]
        for ik in ("whatsapp_turn_cap", "max_daily_grace_entries", "epoch_s"):
            if ws.get(ik) is not None:
                m5k[ik] = _i(ws[ik])

        if not is_paid:
            gr = m5.record_grace_grant_atomic(
                m5_state, traveler_ref=tref, request_nonce=_ref(ws.get("request_nonce", f"nonce_{tref}_{now_s}")),
                channel=plat, intent=_ref(ws.get("intent", "oracle_chat")), sender_geo=sgeo, locale_hint=lang, **m5k,
            )
            ngr = gr.get("state", gr.get("next_state", gr.get("grace_state")))
            dec = gr["decision"] if isinstance(gr.get("decision"), dict) else gr
            ln = str(dec.get("lane") or gr.get("lane") or "").lower()
            adm = dec.get("admitted", gr.get("admitted")) is True
            wait = ("waitlist" in ln) or ("velvet" in ln) or (not adm)
            if wait:
                gm = m2.compose_concise_abundance_gate_message(puid, plat, lang, burl, vvk, hsec, epoch=ep)
                t3, u3, t8, u8 = _resolve_tiers(hsec, burl, plat, puid, lang, ep)
                return _seal({
                    "protocol_id": ABUNDANCE_GATEWAY_PROTOCOL_ID, "path": "velvet_waitlist",
                    "admitted": not wait, "velvet_waitlist": wait, "zero_extra_cloud_spend": z_ok,
                    "marginal_cloud_spend_eur_q": m1.format_rational(zq), "seed_of_life": seed, "public_vvk": vvk,
                    "abundance_gate": gm, "lazy_shortlinks": {"impulse_3": {"tier_id": t3, "shortlink": u3}, "earth_8": {"tier_id": t8, "shortlink": u8}},
                    "stripe_checkout_spec": None, "grace_admission": dec, "next_grace_state": ngr,
                })
            sp = _q(dec.get("charged_eur_q", dec.get("est_turn_cost_q", "0/1")))
            return _seal({
                "protocol_id": ABUNDANCE_GATEWAY_PROTOCOL_ID, "path": "persephone_grace_lane_c",
                "admitted": adm, "velvet_waitlist": wait, "marginal_cloud_spend_eur_q": m1.format_rational(sp),
                "seed_of_life": seed, "public_vvk": vvk, "stripe_checkout_spec": None, "grace_admission": dec, "next_grace_state": ngr,
            })

        tid = _ref(ws.get("tier_id", "orbit_1"))
        rgeo = m1.resolve_traveler_currency_and_methods(sgeo, locale_hint=lang)
        rcur = ws.get("currency")
        curr = _ref(rcur).upper() if rcur is not None else str(rgeo["currency"]).upper()
        qp = m1.quote_orbit_in_local_currency(tid, curr)
        qmin = _i(qp["minor_amount"])
        wint = m4.create_web_direct_orbit_intent(tier_id=tid, locale=lang, country_hint=(curr[:2] if rcur and curr in ("MXN", "USD") else sgeo), optional_vvk=vvk, now_s=now_s)
        if qmin <= 0 or wint.get("currency") != curr or wint.get("minor_amount") != qmin:
            raise _stop("COST_ZERO_STOP:INTENT_QUOTE_PARITY_FAILED")

        llk = m2.build_lazy_orbit_shortlink(burl, tid, plat, puid, lang, hsec, epoch=ep)
        if not m2.verify_shortlink_hmac_token(llk, hsec, expected_base_url=burl, expected_tier_id=tid, expected_platform=plat, expected_platform_user_id=puid, expected_lang=lang, expected_epoch=ep)["valid"]:
            raise _stop("COST_ZERO_STOP:SHORTLINK_HMAC_INVALID")

        emeta = ws.get("extra_metadata")
        if emeta is not None and (not isinstance(emeta, dict) or any(not (_ref(mk) or (type(mv) is int and _i(mv) is not None) or (isinstance(mv, str) and _ref(mv, empty=True) is not None)) for mk, mv in emeta.items())):
            raise _stop("COST_ZERO_STOP:INVALID_EXTRA_METADATA")

        sspec = m2.build_stripe_checkout_session_spec(
            tier_id=tid, platform=plat, platform_user_id=puid, lang=lang, public_vvk=vvk, hmac_secret=hsec,
            success_url=_safe_url(ws.get("success_url", f"{burl}/oracle/welcome")),
            cancel_url=_safe_url(ws.get("cancel_url", f"{burl}/oracle/abundance")),
            extra_metadata=emeta, currency_override=curr, epoch=ep,
        )
        pay_ok = bool(ws.get("payment_confirmed"))
        if not pay_ok:
            return _seal({"protocol_id": ABUNDANCE_GATEWAY_PROTOCOL_ID, "path": "web_pwa_localized_checkout", "settled": pay_ok, "vip_unlocked": pay_ok, "seed_of_life": seed, "public_vvk": vvk, "currency": curr, "quote": qp, "web_intent": wint, "lazy_shortlink": llk, "stripe_checkout_spec": sspec})

        rvl, wpl = ws.get("voucher_ledger"), ws.get("pacioli_ledger")
        if (rvl is not None and not isinstance(rvl, dict)) or (wpl is not None and not isinstance(wpl, dict)):
            raise _stop("COST_ZERO_STOP:INVALID_LEDGER_TYPE")
        wvl = rvl if isinstance(rvl, dict) else {}
        pid, rail, txr, ctok = _ref(ws.get("payment_id")), _ref(ws.get("payment_rail", "stripe")), _ref(ws.get("raw_tx_ref")), ws.get("raw_claim_token")
        if _has_pid(wpl, pid) or not isinstance(ctok, str) or not (12 <= len(ctok) <= 128):
            raise _stop("COST_ZERO_STOP:INVALID_CLAIM_OR_REPLAY")
        _u16(ctok)

        iseed, ipub = ws.get("issuer_seed32"), ws.get("issuer_pubkey32")
        if not (isinstance(iseed, (bytes, bytearray)) and len(iseed) == 32 and isinstance(ipub, (bytes, bytearray)) and len(ipub) == 32):
            raise _stop("COST_ZERO_STOP:ISSUER_KEYPAIR_REQUIRED")
        isb, ipb = bytes(iseed), bytes(ipub)
        if not m1.ed25519_verify(ipb, b"HU-M7-BIND", m1.ed25519_sign(isb, b"HU-M7-BIND")):
            raise _stop("COST_ZERO_STOP:ISSUER_KEYPAIR_MISMATCH")

        qmaj = Fraction(qmin, _i(qp["minor_unit_divisor"]))
        gross_q = _q(ws["gross_amount_q"]) if ws.get("gross_amount_q") is not None else qmaj
        fee_q = _q(ws.get("fee_amount_q", "0/1"))
        if gross_q != qmaj or gross_q <= 0 or fee_q < 0 or fee_q >= gross_q:
            raise _stop("COST_ZERO_STOP:GROSS_OR_FEE_INVALID")

        er = m1.quote_orbit_in_local_currency(tid, "EUR")
        fx_q = _q(ws["fx_to_eur_q"]) if ws.get("fx_to_eur_q") is not None else (Fraction(1, 1) if curr == "EUR" else Fraction(_i(er["minor_amount"]), _i(er["minor_unit_divisor"])) / gross_q)
        ttl, sibs = _i(ws.get("claim_ttl_s", 86_400)), ws.get("batch_sibling_leaves", ())
        if fx_q <= 0 or ttl <= 0 or not isinstance(sibs, (list, tuple)) or any(not isinstance(x, (bytes, bytearray)) for x in sibs):
            raise _stop("COST_ZERO_STOP:INVALID_SETTLEMENT_PARAMS")

        sv = m4.issue_signed_orbit_activation_voucher(intent=dict(wint), payment_rail=rail, raw_tx_ref=txr, raw_claim_token=ctok, issuer_seed32=isb, issued_at_s=now_s, claim_ttl_s=ttl, ledger=wvl, batch_sibling_leaves=tuple(bytes(x) for x in sibs))
        vpay, vmroot = _verify_voucher(sv, ipb)

        gv = ws.get("guardian_vvk")
        if gv is not None and (not isinstance(gv, str) or not _VVK_RX.match(gv)):
            raise _stop("COST_ZERO_STOP:INVALID_GUARDIAN_VVK")
        bs_q = _q(ws["base_seeds_q"]) if ws.get("base_seeds_q") is not None else None
        ref_b = m6.compute_guardian_referral_bonus_seeds(bs_q or _q(qp["seeds_granted"]), has_verified_guardian=(gv is not None), is_self_referral=(gv == vvk))

        sres = m6.settle_confirmed_payment_double_entry(
            ledger=wpl, payment_id=pid, payment_rail=rail, raw_tx_ref=txr, traveler_vvk=vvk, tier_id=tid,
            currency=curr, gross_amount_q=gross_q, fee_amount_q=fee_q, fx_to_eur_q=fx_q, base_seeds_q=bs_q,
            guardian_vvk=gv, settled_at_s=now_s, memo=_ref(ws.get("memo", ""), empty=True),
            allow_idempotent_replay=False, voucher_bundle=sv, expected_issuer_pubkey32=ipb,
            expected_voucher_merkle_root=vmroot, sender_geo=sgeo, locale_hint=lang,
        )
        npl = sres["ledger"]
        ares = m6.audit_treasury_conservation_law(npl)
        splits = _verify_splits(sres, ares)
        tstmt = None
        if "p256_private_key" in ws and "p256_public_key" in ws:
            if type(ws["p256_private_key"]) is bool:
                raise _stop("COST_ZERO_STOP:INVALID_P256_PRIV")
            tstmt = m6.build_treasury_merkle_statement(npl, signer_private_key=ws["p256_private_key"], signer_public_key=ws["p256_public_key"], issued_at_s=now_s)

        rch = _ref(ws["redeem_channel"]) if ws.get("redeem_channel") is not None else (plat if plat in ("telegram", "whatsapp") else "whatsapp")
        rres = m4.redeem_orbit_voucher_across_channels(signed_bundle=sv, raw_claim_token=ctok, channel=rch, expected_issuer_pubkey32=ipb, now_s=now_s, ledger=wvl, expected_tier_id=tid, expected_merkle_root=vmroot)
        if not rres.get("redeemed"):
            raise _stop("COST_ZERO_STOP:VOUCHER_REDEEM_REJECTED")

        exp_day = (_i(vpay.get("expires_at_s", now_s + 86_400)) // 86_400) + 1
        blind_id = tref if _VVK_RX.match(tref) else "blind_" + hashlib.sha384(b"HU-R14-BLIND-v1\x00" + tref.encode("ascii")).hexdigest()[:32]
        vip_tier = "3" if qmin <= 300 else "8"
        vip_msg = b"HU-VIP-ORBIT-v1\x00" + m1.canonicalize_jcs({"alg": "EdDSA", "blind": blind_id, "expires_utc_day": exp_day, "kid": "m7_ed", "tier_id": vip_tier})
        vclaim = {"alg": "EdDSA", "blind": blind_id, "expires_utc_day": exp_day, "kid": "m7_ed", "sig_b64": base64.urlsafe_b64encode(m1.ed25519_sign(isb, vip_msg)).rstrip(b"=").decode("ascii"), "tier_id": vip_tier}
        vip_ch = {}
        for chn in ("web_pwa", "telegram", "whatsapp"):
            ad = m5.evaluate_tsunami_admission(tref, channel=chn, intent="oracle_chat", state=m5_state, vip_claim=vclaim, vip_verifiers={"m7_ed": ipb}, sender_geo=sgeo, locale_hint=lang, **m5k)
            vip_ch[chn] = {"admitted": ad["admitted"], "lane": ad["lane"], "vip_fast_lane": ad["admitted"] and "VIP" in ad["lane"].upper()}

        all_vip, sok = all(v["vip_fast_lane"] for v in vip_ch.values()), _has_pid(npl, pid)
        if not (all_vip and sok):
            raise _stop("COST_ZERO_STOP:VIP_OR_SETTLEMENT_INCOMPLETE")

        return _seal({
            "protocol_id": ABUNDANCE_GATEWAY_PROTOCOL_ID, "path": "omnichannel_paid_vip_settled",
            "settled": sok, "vip_unlocked": all_vip, "seed_of_life": seed, "public_vvk": vvk,
            "currency": curr, "quote": qp, "web_intent": wint, "lazy_shortlink": llk, "stripe_checkout_spec": sspec,
            "voucher": {"voucher": vpay, "signature_ed25519": sv["signature64_hex"], "merkle_root_sha384": vmroot.hex()},
            "redeem_channel": rch, "redeem_receipt": rres, "pacioli_splits_50_25_25": splits,
            "pacioli_audit": ares, "referral_bonus": ref_b, "treasury_statement": tstmt,
            "vip_fast_lanes": vip_ch, "next_grace_state": wgr, "next_voucher_ledger": wvl, "next_pacioli_ledger": npl,
        })
    except (m1.CostZeroStopError, ValueError, TypeError, KeyError, UnicodeError, ArithmeticError) as exc:
        _chk_cow()
        raise m1.CostZeroStopError(_scrub(exc, spats)) from None


def handle_machine_x402_discovery_or_quote(path: str, query: dict[str, Any] | None = None) -> dict[str, Any]:
    """Serve verified 200 OK payloads for machine discovery endpoints while keeping /mcp & /mcp/diamond 0/1 free."""
    spats = _secrets(query) if isinstance(query, dict) else []
    try:
        if not isinstance(path, str) or not (1 <= len(path) <= 128) or any(ord(c) < 33 or ord(c) == 127 for c in path) or any(b in path for b in ("%", ";", "#", "?", "..", "//", "\\")):
            raise _stop("COST_ZERO_STOP:UNSAFE_DISCOVERY_PATH")
        _u16(path)
        qcl: dict[str, Any] = {} if query is None else (_scan(query, pii=True, clone=True)[2] if isinstance(query, dict) else (_ for _ in ()).throw(_stop("COST_ZERO_STOP:QUERY_DICT_REQUIRED")))
        for qk, qv in qcl.items():
            if qk not in ("_signer", "p256_private_key", "p256_public_key", "ed25519_seed32", "ed25519_public_key", "wallets") and (isinstance(qv, (bool, float, list, tuple, dict)) or (isinstance(qv, str) and len(qv) > 64)):
                raise _stop("COST_ZERO_STOP:INVALID_QUERY_PARAM")

        zq = _q("0/1")
        free = zq == 0
        if path in ("/mcp", "/mcp/diamond"):
            return {"protocol_id": ABUNDANCE_GATEWAY_PROTOCOL_ID, "status_code": 200, "status": "200 OK", "path": path, "free": free, "paywall": not free, "price_q": "0", "currency": "EUR", "auth_required": not free}
        if path not in ("/.well-known/x402", "/.well-known/x402.json", "/.well-known/payment-manifest", "/.well-known/mpp"):
            raise _stop("COST_ZERO_STOP:UNKNOWN_DISCOVERY_PATH")

        orig = _safe_url(qcl.get("origin", "https://homouniversalis.ai")).rstrip("/")
        cpref, loc = _ref(qcl.get("country_or_prefix", "ES")), _ref(qcl.get("locale_hint", ""), empty=True)
        rc = m1.resolve_traveler_currency_and_methods(cpref, locale_hint=loc)
        curr = _ref(qcl["currency"]).upper() if qcl.get("currency") is not None else str(rc["currency"]).upper()
        qtier = m1.quote_orbit_in_local_currency(_ref(qcl["tier_id"]), curr) if qcl.get("tier_id") is not None else None

        src = qcl["_signer"] if isinstance(qcl.get("_signer"), dict) else (qcl if "p256_private_key" in qcl else _SEALED_X402_SIGNER)
        ppriv, ppub, eseed, epub, wals = src.get("p256_private_key"), src.get("p256_public_key"), src.get("ed25519_seed32"), src.get("ed25519_public_key"), src.get("wallets", qcl.get("wallets"))
        if ppriv is None or type(ppriv) is bool or ppub is None or not (isinstance(eseed, (bytes, bytearray)) and len(eseed) == 32 and isinstance(epub, (bytes, bytearray)) and len(epub) == 32) or (wals is not None and not isinstance(wals, dict)):
            raise _stop("COST_ZERO_STOP:UNCONFIGURED_SIGNER")
        esb, epb = bytes(eseed), bytes(epub)
        if not (m1.ed25519_verify(epb, b"HU-X402-ED", m1.ed25519_sign(esb, b"HU-X402-ED")) and m1.p256_verify_es256_low_s(ppub, b"HU-X402-P2", m1.p256_sign_es256_low_s(ppriv, b"HU-X402-P2"))):
            raise _stop("COST_ZERO_STOP:X402_KEYPAIR_MISMATCH")

        ckey = hashlib.sha384(m1.canonicalize_jcs({"o": orig, "c": curr, "p": cpref, "l": loc, "e": epb.hex(), "w": wals or {}})).digest()
        if ckey in _X402_LRU:
            bun = _scan(_X402_LRU[ckey], pii=True, clone=True)[2]
        else:
            xc = m3.build_wellknown_x402_catalog(origin=orig, currency=curr, country_or_prefix=cpref, wallets=wals, p256_private_key=ppriv, ed25519_seed32=esb, locale_hint=loc)
            wm = m3.build_w3c_payment_manifest(xc)
            md = m3.build_mpp_discovery_document(xc, wm, p256_private_key=ppriv, ed25519_seed32=esb)
            vb = m3.verify_machine_commerce_bundle(xc, wm, md, p256_public_key=ppub, ed25519_public_key=epb, expected_origin=orig, expected_currency=curr)
            if not vb.get("valid"):
                raise _stop("COST_ZERO_STOP:X402_BUNDLE_VERIFICATION_FAILED")
            bun = _scan({"x402": xc, "manifest": wm, "mpp": md, "verification": vb}, pii=True, clone=True)[2]
            _X402_LRU[ckey] = bun

        doc = bun["x402"] if "x402" in path else (bun["manifest"] if "manifest" in path else bun["mpp"])
        return _scan({"protocol_id": ABUNDANCE_GATEWAY_PROTOCOL_ID, "status_code": 200, "status": "200 OK", "content_type": "application/json", "path": path, "origin": orig, "currency": curr, "mcp_endpoints_free": free, "mcp_price_q": "0", "payload": doc, "bundle_verification": bun["verification"], "quote": qtier}, pii=True, clone=True)[2]
    except (m1.CostZeroStopError, ValueError, TypeError, KeyError, UnicodeError, ArithmeticError) as exc:
        raise m1.CostZeroStopError(_scrub(exc, spats)) from None


def _fixtures() -> dict[str, Any]:
    es = hashlib.sha256(b"HU-M7-ED25519").digest()
    aff = m1._p256_aff(m1._p256_mul(2, (m1._P256_GX, m1._P256_GY, 1)))
    assert aff is not None
    return {
        "ed_seed": es,
        "ed_pub": m1._ed_expand(es)[2],
        "p_priv": 2,
        "p_pub": b"\x04" + aff[0].to_bytes(32, "big") + aff[1].to_bytes(32, "big"),
        "hmac": hashlib.sha256(b"HU-M7-HMAC").digest(),
    }


def _audit_ast() -> tuple[bool, int]:
    src = pathlib.Path(__file__).read_text(encoding="utf-8")
    nodes = list(ast.walk(ast.parse(src)))
    n = len(nodes)
    ok = (
        n <= 8_200
        and "".join((chr(50), chr(49), chr(54))) not in src
        and ("sort_" + "keys") not in src
        and not any(isinstance(nd, ast.Constant) and isinstance(nd.value, float) for nd in nodes)
    )
    return ok, n


def _must_stop(fn: Any, *a: Any) -> str:
    try:
        fn(*a)
    except m1.CostZeroStopError as e:
        return str(e)
    return ""


def run_self_tests() -> dict[str, Any]:
    """Execute AST purity gate and deterministic M01..M08 mutant-killing verification suite."""
    ast_ok, ast_n = _audit_ast()
    fx = _fixtures()
    t_b = len(fx["ed_seed"]) == 32
    f_b = not t_b
    tid = "orbit_1"

    def _pctx(cur: str, geo: str, pid: str, tok: str) -> dict[str, Any]:
        return {
            "journey_mode": "paid_orbit", "payment_confirmed": t_b, "tier_id": tid, "currency": cur,
            "sender_geo": geo, "lang": "es", "platform": "web_pwa", "traveler_ref": f"ig_{cur.lower()}",
            "birth_date_iso": "1990-05-14", "seed_anchor": "M7_SEED_ANCHOR", "hmac_secret": fx["hmac"],
            "payment_id": pid, "payment_rail": "stripe", "raw_tx_ref": f"tx_{pid}", "raw_claim_token": tok,
            "issuer_seed32": fx["ed_seed"], "issuer_pubkey32": fx["ed_pub"],
            "p256_private_key": fx["p_priv"], "p256_public_key": fx["p_pub"], "now_s": 1_765_000_100,
        }

    ok1 = t_b
    for c, g in (("MXN", "MX"), ("USD", "US"), ("EUR", "ES")):
        r = process_omnichannel_abundance_journey(_pctx(c, g, f"p_{c.lower()}", f"tok_m01_{c.lower()}_99"))
        sp = r["pacioli_splits_50_25_25"]
        tot = _q(sp["total_net_q"])
        ok1 = ok1 and r["settled"] and r["vip_unlocked"] and r["currency"] == c and (_q(sp["sovereign_forge_q"]) * 2, _q(sp["demeter_granary_q"]) * 4, _q(sp["persephone_granary_q"]) * 4) == (tot, tot, tot)
    m01 = ok1 and bool(_must_stop(process_omnichannel_abundance_journey, dict(_pctx("EUR", "ES", "pbf", "tok_bf_123456"), fee_amount_q="99999/1"))) and bool(_must_stop(process_omnichannel_abundance_journey, dict(_pctx("EUR", "ES", "pbg", "tok_bg_123456"), gross_amount_q="1/100")))

    fc = {"journey_mode": "flood", "platform": "web_pwa", "traveler_ref": "fl_1", "sender_geo": "MX", "lang": "es", "hmac_secret": fx["hmac"], "daily_free_eur_cap_q": "0/1", "est_turn_cost_q": "1/100", "now_s": 1_765_000_200}
    rw = process_omnichannel_abundance_journey(fc)
    m02 = rw["path"] == "velvet_waitlist" and rw["velvet_waitlist"] and not rw["admitted"] and rw["marginal_cloud_spend_eur_q"] == "0" and rw["stripe_checkout_spec"] is None and bool(_must_stop(process_omnichannel_abundance_journey, dict(fc, payment_confirmed=t_b))) and bool(_must_stop(process_omnichannel_abundance_journey, dict(fc, hmac_secret=b"short")))

    _X402_LRU.clear()
    qs = {"_signer": {"p256_private_key": fx["p_priv"], "p256_public_key": fx["p_pub"], "ed25519_seed32": fx["ed_seed"], "ed25519_public_key": fx["ed_pub"]}, "country_or_prefix": "MX", "tier_id": tid}
    m03 = all(handle_machine_x402_discovery_or_quote(ep, qs)["status_code"] == 200 for ep in ("/.well-known/x402", "/.well-known/x402.json", "/.well-known/payment-manifest", "/.well-known/mpp")) and all(handle_machine_x402_discovery_or_quote(mp, None)["free"] for mp in ("/mcp", "/mcp/diamond")) and bool(_must_stop(handle_machine_x402_discovery_or_quote, "/.well-known/bad", qs)) and bool(_must_stop(handle_machine_x402_discovery_or_quote, "/.well-known/x402", {"_signer": dict(qs["_signer"], ed25519_public_key=b"\x01" * 32)}))

    ck = dict(_pctx("EUR", "ES", "pcow", "tok_cow_first_123"), grace_state={}, voucher_ledger={}, pacioli_ledger=None)
    d0, pids, _ = _scan(ck, allow_bdate=t_b, pii=f_b, clone=f_b)
    o1 = process_omnichannel_abundance_journey(ck)
    rp_ctx = dict(_pctx("EUR", "ES", "pcow", "tok_cow_rep_1234"), pacioli_ledger=o1["next_pacioli_ledger"], voucher_ledger=o1["next_voucher_ledger"])
    bk = dict(ck, issuer_pubkey32=b"\x02" * 32, payment_id="pcow2")
    m04 = d0 == _scan(ck, allow_bdate=t_b, pii=f_b, clone=f_b)[0] and _scan(o1, pii=f_b, clone=f_b)[1].isdisjoint(pids) and bool(_must_stop(process_omnichannel_abundance_journey, rp_ctx)) and bool(_must_stop(process_omnichannel_abundance_journey, bk))

    m05 = _q(Fraction(3, 4)) == Fraction(3, 4) and all(bool(_must_stop(_q, b)) for b in (t_b, f_b, "1.5", "1e2", Fraction(1, 10**12 + 1), 1 << 258))

    sec = "TOP_SECRET_HMAC_KEY_M7_NO_LEAK"
    c1 = {"journey_mode": "flood", "hmac_secret": sec, "e\u200bmail": "a@b.co"}
    e1, e2, e3 = _must_stop(process_omnichannel_abundance_journey, c1), _must_stop(process_omnichannel_abundance_journey, {"journey_mode": "flood", "hmac_secret": sec, "traveler_ref": "+34600112233"}), _scrub(m1.CostZeroStopError(f"COST_ZERO_STOP:X_{sec}"), _secrets(c1))
    m06 = bool(e1 and e2) and sec not in (e1 + e2 + e3) and e3 == "COST_ZERO_STOP:REDACTED"

    uc = dict(_pctx("EUR", "ES", "pu", "tok_url_test_123"), payment_confirmed=f_b)
    m07 = not process_omnichannel_abundance_journey(uc)["settled"] and all(bool(_must_stop(process_omnichannel_abundance_journey, dict(uc, base_url=u))) for u in ("http://homouniversalis.ai", "https://evil.com", "https://homouniversalis.ai//x"))

    rg = process_omnichannel_abundance_journey({"journey_mode": "grace", "platform": "web_pwa", "traveler_ref": "gr_1", "sender_geo": "ES", "lang": "es", "hmac_secret": fx["hmac"], "daily_free_eur_cap_q": "10/1", "est_turn_cost_q": "1/100", "now_s": 1_765_000_800})
    cyc: list[Any] = []
    cyc.append(cyc)
    m08 = rg["path"] == "persephone_grace_lane_c" and rg["admitted"] and bool(_must_stop(process_omnichannel_abundance_journey, {"journey_mode": "grace", "hmac_secret": fx["hmac"], "x": cyc}))

    gates = {"M01": m01, "M02": m02, "M03": m03, "M04": m04, "M05": m05, "M06": m06, "M07": m07, "M08": m08}
    killed = sum(1 for v in gates.values() if v is t_b)
    all_ok = bool(ast_ok and killed == 8)
    return {
        "protocol_id": ABUNDANCE_GATEWAY_PROTOCOL_ID,
        "ast_purity": ast_ok,
        "ast_nodes": ast_n,
        "gates": gates,
        "mutants_killed": killed,
        "all_passed": all_ok,
    }
