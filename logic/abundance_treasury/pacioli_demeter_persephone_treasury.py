# SPDX-FileCopyrightText: 2026 David Porto Baraldés (Homo Universalis / Viveka)
# SPDX-License-Identifier: Apache-2.0
"""Cathedral 6 (M6): Pacioli Double-Entry Exact-Q Treasury & Idempotent Ledger."""

from __future__ import annotations

import base64, copy, hashlib, re, sys, unicodedata
sys.path.append(__file__.rsplit("/", 1)[0] + "/../..")
from fractions import Fraction
from typing import Any

from logic.abundance_treasury import (
    exact_q_multicurrency_pricing_kernel as m1,
    persephone_30m_daily_grace_valve as m3,
    web_direct_vvk_orbit_cashier as m2,
)

PACIOLI_TREASURY_PROTOCOL_ID = "HU-PACIOLI-TREASURY-v1"

__all__ = "PACIOLI_TREASURY_PROTOCOL_ID settle_confirmed_payment_double_entry compute_guardian_referral_bonus_seeds audit_treasury_conservation_law build_treasury_merkle_statement run_self_tests".split()

_MAX_IN_DEN = 10**6
_MAX_ST_DEN = 10**32
_GENESIS_SHA = "0" * 96
_DEF_CAP = "10"

_RAILS = frozenset("stripe evm x402 ton web_direct".split())

(_RE_PID, _RE_CCY, _RE_TID, _RE_VVK, _RE_H96, _RE_H64, _RE_STRIPE, _RE_EVM, _RE_TON_RAW, _RE_TON_B64, _RE_TON_HASH) = map(
    re.compile,
    (
        r"^[A-Za-z0-9._:-]{1,96}$",
        r"^[A-Z]{3}$",
        r"^[A-Za-z0-9_-]{1,48}$",
        r"^VVK-[A-Z0-9]{4}-[A-Z0-9]{4}$",
        r"^[0-9a-f]{96}$",
        r"^[0-9a-fA-F]{64}$",
        r"^[A-Za-z0-9_:-]{6,128}$",
        r"^0x[0-9a-fA-F]{64}$",
        r"^(-1|0):([0-9a-fA-F]{64})$",
        r"^[A-Za-z0-9_-]{48}$",
        r"^[A-Za-z0-9+/=_-]{43,64}$",
    ),
)

_RE_PII = re.compile(
    r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"
    r"|\b(?:\d{1,3}\.){3}\d{1,3}\b"
    r"|\b(?:19|20)\d{2}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12]\d|3[01])\b"
    r"|(?:sk_live_|sk_test_|rk_live_|whsec_|Bearer\s+[A-Za-z0-9._~+/-]+=*"
    r"|eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}|-----BEGIN\s+[A-Z ]+-----)"
    r"|(?:\+\d[\d\s().-]{6,}\d|\b\d{3}[-.\s]\d{3}[-.\s]\d{4}\b)"
    r"|\b[A-Za-z]{2}\d{2}[A-Za-z0-9]{11,30}\b"
)
_RE_IPV6 = re.compile(r"(?:[0-9a-fA-F]{1,4}:){3,7}[0-9a-fA-F]{1,4}")
_RE_PAN = re.compile(r"(?:\d[ -]?){12,19}\d")

_PII_KEYS = frozenset(
    "email mail phone telephone mobile msisdn whatsapp telegramid chatid "
    "ip ipaddress clientip remoteaddr name fullname firstname lastname surname "
    "address street postalcode zipcode iban bic swift pan cardnumber cvv cvc ssn "
    "nif dni passport dob birthdate birthday birthplace lat lon latitude longitude "
    "gps rawtxref sendergeo localehint rawclaimtoken claimtoken secret password "
    "privatekey apikey".split()
)

_CONFUSABLES = str.maketrans(
    "\u0430\u0435\u043e\u0440\u0441\u0443\u0445\u0456"
    "\u0410\u0412\u0415\u041a\u041c\u041d\u041e\u0420\u0421\u0422\u0425"
    "\u03b1\u03b5\u03bf\u03c1\u0391\u0392\u0395\u0397\u0399\u039a\u039c\u039d\u039f\u03a1\u03a4\u03a7",
    "aeopcyxiABEKMHOPCTXaeopABEHIKMNOPTX",
)


def _req(cond: bool, code: str = "HU-PACIOLI-ERR") -> None:
    if not cond:
        raise m1.CostZeroStopError(code)


def _to_q(val: Any, *, z: bool = False, neg: bool = False, cap: int = _MAX_IN_DEN, code: str = "HU-PACIOLI-Q") -> Fraction:
    _req(type(val) in (int, str, Fraction) and (type(val) is not str or (0 < len(val) <= 96 and val.strip() == val)), code)
    q = m1.parse_exact_rational(val)
    _req(q.denominator <= cap and (neg or q >= 0) and (z or neg or q != 0), code)
    return q


def _fq(q: Fraction) -> str:
    return m1.format_rational(q)


def _jcs_sha(dom: bytes, obj: Any) -> str:
    return hashlib.sha384(dom + b"\x00" + m1.canonicalize_jcs(obj)).hexdigest()


def _crc16(data: bytes) -> int:
    c = 0
    for b in data:
        c ^= b << 8
        for _ in range(8):
            c = (((c << 1) ^ 0x1021) if (c & 0x8000) else (c << 1)) & 0xFFFF
    return c


def _skel(s: str) -> str:
    _req(all(not (0xD800 <= ord(c) <= 0xDFFF) and unicodedata.category(c) not in ("Cc", "Cf", "Cs") for c in s))
    return "".join(c for c in unicodedata.normalize("NFKC", s).translate(_CONFUSABLES) if unicodedata.category(c) not in ("Mn", "Mc", "Me"))


def _b64_raw(s: str) -> bytes:
    n = s.replace("-", "+").replace("_", "/")
    try:
        return base64.b64decode(n + ("=" * ((-len(n)) % 4)), validate=True)
    except Exception:
        raise m1.CostZeroStopError("HU-PACIOLI-B64") from None


def _canon_tx_digest(rail: str, raw_tx: str) -> str:
    _req(rail in _RAILS and type(raw_tx) is str and 0 < len(raw_tx) <= 160 and not _RE_PII.search(_skel(raw_tx)), "HU-PACIOLI-RAIL")
    if rail in ("stripe", "web_direct"):
        _req(bool(_RE_STRIPE.match(raw_tx)), "HU-PACIOLI-STRIPE-TX")
        canon = raw_tx
    elif rail in ("evm", "x402"):
        _req(bool(_RE_EVM.match(raw_tx)), "HU-PACIOLI-EVM-TX")
        canon = raw_tx.lower()
    elif _RE_TON_RAW.match(raw_tx):
        canon = raw_tx.lower()
    elif _RE_TON_B64.match(raw_tx) and raw_tx[:2] in ("EQ", "UQ", "kQ", "0Q"):
        d = _b64_raw(raw_tx)
        _req(len(d) == 36 and d[0] in (0x11, 0x51, 0x91, 0xD1) and d[1] in (0x00, 0xFF) and _crc16(d[:34]) == ((d[34] << 8) | d[35]))
        canon = f"{0 if d[1] == 0 else -1}:{d[2:34].hex()}"
    elif _RE_EVM.match(raw_tx) or _RE_H64.match(raw_tx):
        canon = "tx:" + raw_tx.removeprefix("0x").lower()
    else:
        rb = _b64_raw(raw_tx) if _RE_TON_HASH.match(raw_tx) else b""
        _req(len(rb) == 32, "HU-PACIOLI-TON-TX")
        canon = "tx:" + rb.hex()
    return hashlib.sha384(f"HU-PACIOLI-TX-v1:{rail}:{canon}".encode("ascii")).hexdigest()


def _is_luhn(cand: str) -> bool:
    ds = [ord(c) - 48 for c in cand if "0" <= c <= "9"]
    if not (13 <= len(ds) <= 19) or len(set(ds)) == 1:
        return False
    p = len(ds) % 2
    return sum((d * 2 - 9 if d * 2 > 9 else d * 2) if (i % 2 == p) else d for i, d in enumerate(ds)) % 10 == 0


def _check_str_pii(s: str, *, colon_ok: bool = False) -> None:
    _req(len(s) <= 160, "HU-PACIOLI-STR-LEN")
    sk = _skel(s)
    if any(rx.match(sk) for rx in (_RE_VVK, _RE_H96, _RE_EVM, _RE_TON_RAW, _RE_H64)):
        return
    _req(not _RE_PII.search(sk) and (colon_ok or not _RE_IPV6.search(sk)), "HU-PACIOLI-PII")
    _req(all(not _is_luhn(m.group(0)) for m in _RE_PAN.finditer(sk)), "HU-PACIOLI-PAN")


def _scan_no_pii(root: Any) -> None:
    act: set[int] = set()
    seen: set[int] = set()
    cnt = [0]

    def _w(nd: Any, dp: int, col: bool) -> None:
        cnt[0] += 1
        _req(cnt[0] <= 65536 and dp <= 32, "HU-PACIOLI-SCAN-CAP")
        t = type(nd)
        if nd is None or t is bool or t is int:
            return
        if t is Fraction:
            _req(nd.denominator <= _MAX_ST_DEN, "HU-PACIOLI-DENOM")
        elif t is str:
            _check_str_pii(nd, colon_ok=col)
        elif t in (dict, list, tuple):
            oid = id(nd)
            _req(oid not in act and len(nd) <= 65536, "HU-PACIOLI-CYCLE")
            if oid in seen:
                return
            act.add(oid)
            seen.add(oid)
            if t is dict:
                for k, v in nd.items():
                    _req(type(k) is str, "HU-PACIOLI-KEY")
                    _check_str_pii(k, colon_ok=bool(_RE_PID.match(k)))
                    _req("".join(c for c in _skel(k).lower() if c.isalnum()) not in _PII_KEYS, "HU-PACIOLI-PII-KEY")
                    _w(v, dp + 1, k == "payment_id" and type(v) is str and bool(_RE_PID.match(v)))
            else:
                for it in nd:
                    _w(it, dp + 1, False)
            act.remove(oid)
        else:
            raise m1.CostZeroStopError("HU-PACIOLI-TYPE")

    _w(root, 0, False)


def _check_dag(links: dict[str, str], tvvk: str, gvvk: str) -> None:
    _req(tvvk != gvvk and links.get(tvvk) in (None, gvvk), "HU-PACIOLI-DAG")
    cur: str | None = gvvk
    vis = {tvvk}
    for _ in range(len(links) + 3):
        if cur is None:
            return
        _req(cur not in vis, "HU-PACIOLI-CYCLE")
        vis.add(cur)
        cur = links.get(cur)
    raise m1.CostZeroStopError("HU-PACIOLI-CYCLE")


def compute_guardian_referral_bonus_seeds(
    base_seeds: int | str | Fraction,
    has_verified_guardian: bool,
    is_self_referral: bool,
) -> dict[str, Any]:
    """Compute exact +10 % Family Guardian referral bonus seeds over Q."""
    _req(type(has_verified_guardian) is bool and type(is_self_referral) is bool, "HU-PACIOLI-BOOL")
    bq = _to_q(base_seeds, code="HU-PACIOLI-BASE-SEEDS")
    _req(not is_self_referral, "HU-PACIOLI-SELF-REFERRAL")
    bonus = bq * Fraction(1, 10) if has_verified_guardian else Fraction(0, 1)
    return {
        "protocol_id": PACIOLI_TREASURY_PROTOCOL_ID,
        "base_seeds_q": _fq(bq),
        "bonus_seeds_q": _fq(bonus),
        "total_q": _fq(bq + bonus),
        "bonus_granted": bool(has_verified_guardian and (not is_self_referral) and bonus > 0),
    }


def _quote_m1(tier_id: str, ccy: str) -> tuple[Fraction | None, Fraction | None]:
    try:
        q = m1.quote_orbit_in_local_currency(tier_id, ccy)
    except Exception:
        return (None, None)
    return (_to_q(q["major_amount_str"], cap=_MAX_ST_DEN), _to_q(q["seeds_granted"], cap=_MAX_ST_DEN))


def _dec_bytes(val: Any, ln: int) -> bytes:
    if type(val) is bytes and len(val) == ln:
        return val
    if type(val) is str:
        raw = bytes.fromhex(val) if len(val) == ln * 2 else _b64_raw(val)
        if len(raw) == ln:
            return raw
    raise m1.CostZeroStopError("HU-PACIOLI-BYTES")


def _verify_voucher(
    bnd: dict[str, Any],
    pub32: bytes | None,
    tid: str,
    rail: str,
    vvk: str,
    ts: int,
    seen: dict[str, Any],
    root: bytes | None,
    aseq: int | None = None,
) -> str:
    _req(type(bnd) is dict and type(pub32) is bytes and len(pub32) == 32, "HU-PACIOLI-VCH-IN")
    pl = bnd.get("voucher")
    sv = bnd.get("signature64_hex") or bnd.get("signature")
    _req(type(pl) is dict and sv is not None, "HU-PACIOLI-VCH-FIELDS")
    assert type(pl) is dict
    pjcs = m1.canonicalize_jcs(pl)
    sig_b = _dec_bytes(sv, 64)
    sig_ok = m1.ed25519_verify(pub32, b"HU-M4-VOUCHER-SIG-v1\x00" + pjcs, sig_b) or m1.ed25519_verify(pub32, pjcs, sig_b)
    _req(sig_ok, "HU-PACIOLI-VCH-SIG")
    vv = pl.get("vvk_code") or pl.get("traveler_vvk")
    iss, exp = pl.get("issued_at_s", 0), pl.get("expires_at_s", ts)
    _req((vv is None or vv == vvk) and type(iss) is int and type(exp) is int and iss <= ts <= exp, "HU-PACIOLI-VCH-TIME")
    mk = bnd.get("merkle")
    if type(mk) is dict and root is not None:
        pfs = [_dec_bytes(p, 48) for p in mk.get("proof_hex", ())]
        li, tl = mk.get("leaf_index", 0), mk.get("total_leaves", 1)
        _req(m1.verify_rfc6962_inclusion_proof_sha384(b"HU-M4-LEAF-v1\x00" + pjcs, li, tl, pfs, root))
    vd = hashlib.sha384(b"HU-PACIOLI-VOUCHER-v1\x00" + pjcs).hexdigest()
    _req(seen.get(vd) in (None, aseq), "HU-PACIOLI-VCH-REPLAY")
    return vd


def _fresh_ledger(cap: str = _DEF_CAP) -> dict[str, Any]:
    s = _fq(_to_q(cap, z=True))
    return {
        "protocol_id": PACIOLI_TREASURY_PROTOCOL_ID,
        "initial_persephone_cap_eur_q": s,
        "persephone_cap_eur_q": s,
        "last_settled_at_s": -1,
        "last_entry_sha384": _GENESIS_SHA,
        "entries": [],
        "accounts_q": {},
        "accounts_eur_q": {},
        "seed_balances_q": {},
        "guardian_links": {},
        "by_payment_id": {},
        "by_rail_tx": {},
        "seen_vouchers": {},
    }


def _journal_lines(
    rail: str, ccy: str, nq: Any, fq: Any, fgq: Any, dq: Any, pq: Any, fx: Any
) -> list[dict[str, Any]]:
    ru = rail.upper()
    return [
        {"account": a, "side": s, "currency": ccy, "amount_q": _fq(m), "amount_eur_q": _fq(m * fx)}
        for a, s, m in (
            (f"ASSET:CLEARING:{ru}", "DEBIT", nq),
            (f"EXPENSE:GATEWAY_FEE:{ru}", "DEBIT", fq),
            (f"LIABILITY:GATEWAY_FEE_PAYABLE:{ru}", "CREDIT", fq),
            ("EQUITY:SOVEREIGN_FORGE_50", "CREDIT", fgq),
            ("LIABILITY:DEMETER_GRANARY_25", "CREDIT", dq),
            ("LIABILITY:PERSEPHONE_GRANARY_25", "CREDIT", pq),
        )
    ]


def _payload_sha(
    pid: str, rail: str, txh: str, tv: str, gv: Any, tid: str, ccy: str,
    gq: Any, fq: Any, fx: Any, sq: Any, memo: str, vid: str,
) -> str:
    return _jcs_sha(
        b"HU-PACIOLI-PAYLOAD-v1",
        {
            "base_seeds_q": _fq(sq), "currency": ccy, "fee_amount_q": _fq(fq), "fx_to_eur_q": _fq(fx),
            "gross_amount_q": _fq(gq), "guardian_vvk": gv or "", "memo": memo, "payment_id": pid,
            "payment_rail": rail, "tier_id": tid, "traveler_vvk": tv, "tx_sha384": txh, "voucher_id": vid,
        },
    )


def _probe_m3(cap: str, vvk: str, geo: str, loc: str, ts: int) -> tuple[dict[str, Any], dict[str, Any]]:
    cr = m3.verify_zero_bill_ceiling_invariant(simulated_arrivals=100, daily_free_eur_cap_q=cap, est_turn_cost_q="1/100")
    ar = m3.evaluate_tsunami_admission(vvk, channel="web_pwa", intent="oracle_chat", est_turn_cost_q="1/100", daily_free_eur_cap_q=cap, sender_geo=geo, locale_hint=loc, epoch_s=ts, now_epoch_s=ts)
    return (cr, ar)


def settle_confirmed_payment_double_entry(
    ledger: Any = None,
    *,
    payment_id: str,
    payment_rail: str,
    raw_tx_ref: str,
    traveler_vvk: str,
    tier_id: str = "orbit_1",
    currency: str = "EUR",
    gross_amount_q: Any,
    fee_amount_q: Any = "0",
    fx_to_eur_q: Any = "1",
    base_seeds_q: Any = None,
    guardian_vvk: Any = None,
    settled_at_s: int = 0,
    memo: str = "",
    allow_idempotent_replay: bool = True,
    voucher_bundle: Any = None,
    expected_issuer_pubkey32: Any = None,
    expected_voucher_merkle_root: Any = None,
    sender_geo: str = "ES",
    locale_hint: str = "en",
) -> dict[str, Any]:
    """Settle a confirmed receipt into an immutable CoW double-entry Pacioli ledger."""
    _req(
        type(allow_idempotent_replay) is bool and type(settled_at_s) is int and settled_at_s >= 0
        and all(type(x) is str for x in (payment_id, tier_id, currency, traveler_vvk, memo, sender_geo, locale_hint))
        and bool(_RE_PID.match(payment_id) and _RE_TID.match(tier_id) and _RE_CCY.match(currency) and _RE_VVK.match(traveler_vvk))
        and (guardian_vvk is None or (type(guardian_vvk) is str and bool(_RE_VVK.match(guardian_vvk)))),
        "HU-PACIOLI-ARGS",
    )
    _check_str_pii(payment_id, colon_ok=True)
    _check_str_pii(memo)
    m1.resolve_traveler_currency_and_methods(sender_geo, locale_hint)

    txh = _canon_tx_digest(payment_rail, raw_tx_ref)
    gq, fq, fx = _to_q(gross_amount_q), _to_q(fee_amount_q, z=True), _to_q(fx_to_eur_q)
    _req(fq < gq and (currency != "EUR" or fx == 1), "HU-PACIOLI-BOUNDS")

    qm, qs = _quote_m1(tier_id, currency)
    _req(qm is None or gq >= qm, "HU-PACIOLI-QUOTE-LOW")
    sq = (qs or Fraction(108, 1)) if base_seeds_q is None else _to_q(base_seeds_q)
    _req(base_seeds_q is None or qs is None or sq <= qs, "HU-PACIOLI-SEEDS-HIGH")

    if ledger is not None:
        _req(type(ledger) is dict and all(type(ledger.get(k)) is dict for k in ("by_payment_id", "by_rail_tx", "seen_vouchers")) and type(ledger.get("entries")) is list, "HU-PACIOLI-LEDGER")
        ph, rh = ledger["by_payment_id"].get(payment_id), ledger["by_rail_tx"].get(txh)
        if ph is not None or rh is not None:
            _req(allow_idempotent_replay and type(ph) is dict and type(rh) is dict, "HU-PACIOLI-REPLAY")
            si = ph["seq"]
            rvid = _verify_voucher(voucher_bundle, expected_issuer_pubkey32, tier_id, payment_rail, traveler_vvk, settled_at_s, ledger["seen_vouchers"], expected_voucher_merkle_root, si) if voucher_bundle is not None else ""
            _req(type(si) is int and si == rh.get("seq") and 0 <= si < len(ledger["entries"]) and (ph.get("payment_id"), ph.get("tx_sha384"), ph.get("payload_sha384")) == (payment_id, txh, _payload_sha(payment_id, payment_rail, txh, traveler_vvk, guardian_vvk, tier_id, currency, gq, fq, fx, sq, memo, rvid)), "HU-PACIOLI-MUTATED")
            pre = audit_treasury_conservation_law(ledger)
            _req(pre["conserved"], "HU-PACIOLI-UNCONSERVED")
            cow = copy.deepcopy(ledger)
            ex, cs = cow["entries"][si], cow["persephone_cap_eur_q"]
            cr, ar = _probe_m3(cs, ex["traveler_vvk"], sender_geo, locale_hint, settled_at_s)
            return {"protocol_id": PACIOLI_TREASURY_PROTOCOL_ID, "ledger": cow, "entry": ex, "idempotent_replay": ph is not None, "conserved": pre["conserved"], "traveler_seeds_awarded_q": ex["traveler_seeds_awarded_q"], "guardian_bonus_awarded_q": ex["guardian_bonus_awarded_q"], "persephone_cap_eur_q": cs, "admission_probe": ar, "ceiling_invariant": cr}
        _req(audit_treasury_conservation_law(ledger)["conserved"], "HU-PACIOLI-UNCONSERVED")
        nxt = copy.deepcopy(ledger)
    else:
        nxt = _fresh_ledger()

    vid = _verify_voucher(voucher_bundle, expected_issuer_pubkey32, tier_id, payment_rail, traveler_vvk, settled_at_s, nxt["seen_vouchers"], expected_voucher_merkle_root) if voucher_bundle is not None else ""
    psha = _payload_sha(payment_id, payment_rail, txh, traveler_vvk, guardian_vvk, tier_id, currency, gq, fq, fx, sq, memo, vid)
    if guardian_vvk is not None:
        _check_dag(nxt["guardian_links"], traveler_vvk, guardian_vvk)
    bi = compute_guardian_referral_bonus_seeds(sq, guardian_vvk is not None, guardian_vvk == traveler_vvk)
    bq = _to_q(bi["bonus_seeds_q"], z=True, cap=_MAX_ST_DEN)

    nq = gq - fq
    fgq, dq = nq * Fraction(1, 2), nq * Fraction(1, 4)
    pq = nq - fgq - dq
    peq = pq * fx
    lines = _journal_lines(payment_rail, currency, nq, fq, fgq, dq, pq, fx)

    seq = len(nxt["entries"])
    core: dict[str, Any] = {
        "currency": currency, "demeter_q": _fq(dq), "fee_amount_q": _fq(fq), "forge_q": _fq(fgq),
        "fx_to_eur_q": _fq(fx), "gross_amount_q": _fq(gq), "guardian_bonus_awarded_q": _fq(bq),
        "guardian_vvk": guardian_vvk or "", "lines": lines, "memo": memo, "net_revenue_q": _fq(nq),
        "payment_id": payment_id, "payment_rail": payment_rail, "payload_sha384": psha,
        "persephone_eur_q": _fq(peq), "persephone_q": _fq(pq), "prev_sha384": nxt["last_entry_sha384"],
        "protocol_id": PACIOLI_TREASURY_PROTOCOL_ID, "seq": seq, "settled_at_s": settled_at_s,
        "tier_id": tier_id, "traveler_seeds_awarded_q": _fq(sq), "traveler_vvk": traveler_vvk,
        "tx_sha384": txh, "voucher_id": vid,
    }
    esha = _jcs_sha(b"HU-PACIOLI-ENTRY-v1", core)
    ent = {**core, "entry_sha384": esha}
    _scan_no_pii(ent)

    nxt["entries"].append(ent)
    nxt["last_entry_sha384"] = esha
    nxt["last_settled_at_s"] = max(nxt["last_settled_at_s"], settled_at_s)

    cb, ae_map = nxt["accounts_q"].setdefault(currency, {}), nxt["accounts_eur_q"]
    for ln in lines:
        ac, sg = ln["account"], (1 if ln["side"] == "DEBIT" else -1)
        cb[ac] = _fq(_to_q(cb.get(ac, "0"), z=True, neg=True, cap=_MAX_ST_DEN) + _to_q(ln["amount_q"], z=True, cap=_MAX_ST_DEN) * sg)
        ae_map[ac] = _fq(_to_q(ae_map.get(ac, "0"), z=True, neg=True, cap=_MAX_ST_DEN) + _to_q(ln["amount_eur_q"], z=True, cap=_MAX_ST_DEN) * sg)

    sb = nxt["seed_balances_q"]
    sb[traveler_vvk] = _fq(_to_q(sb.get(traveler_vvk, "0"), z=True, cap=_MAX_ST_DEN) + sq)
    if guardian_vvk:
        nxt["guardian_links"][traveler_vvk] = guardian_vvk
        sb[guardian_vvk] = _fq(_to_q(sb.get(guardian_vvk, "0"), z=True, cap=_MAX_ST_DEN) + bq)

    ncap = _fq(_to_q(nxt["persephone_cap_eur_q"], z=True, cap=_MAX_ST_DEN) + peq)
    nxt["persephone_cap_eur_q"] = ncap
    irec = {"entry_sha384": esha, "payload_sha384": psha, "payment_id": payment_id, "seq": seq, "tx_sha384": txh}
    nxt["by_payment_id"][payment_id], nxt["by_rail_tx"][txh] = irec, dict(irec)
    if vid:
        nxt["seen_vouchers"][vid] = seq

    cr, ar = _probe_m3(ncap, traveler_vvk, sender_geo, locale_hint, settled_at_s)
    return {"protocol_id": PACIOLI_TREASURY_PROTOCOL_ID, "ledger": nxt, "entry": ent, "idempotent_replay": seq < 0, "conserved": audit_treasury_conservation_law(nxt)["conserved"], "traveler_seeds_awarded_q": _fq(sq), "guardian_bonus_awarded_q": _fq(bq), "persephone_cap_eur_q": ncap, "admission_probe": ar, "ceiling_invariant": cr}


def audit_treasury_conservation_law(ledger: dict[str, Any]) -> dict[str, Any]:
    """Audit full Pacioli conservation laws, chain hashes, DAG acyclicity, and Zero-PII."""
    errs: list[str] = []
    if type(ledger) is not dict:
        errs.append("LEDGER")
        return {"protocol_id": PACIOLI_TREASURY_PROTOCOL_ID, "conserved": not errs, "entry_count": 0, "total_debits_q": "0", "total_credits_q": "0", "total_debits_eur_q": "0", "total_credits_eur_q": "0", "persephone_cap_eur_q": "0", "errors": errs}
    try:
        _scan_no_pii(ledger)
    except m1.CostZeroStopError as exc:
        errs.append(f"PII:{exc}")
    if ledger.get("protocol_id") != PACIOLI_TREASURY_PROTOCOL_ID:
        errs.append("PROTO")
    entries = ledger.get("entries") if type(ledger.get("entries")) is list else (errs.append("ENTRIES") or [])
    try:
        icap = _to_q(ledger.get("initial_persephone_cap_eur_q", _DEF_CAP), z=True, cap=_MAX_ST_DEN)
    except Exception:
        errs.append("ICAP")
        icap = Fraction(0, 1)

    td = tc = tde = tce = padd = Fraction(0, 1)
    rccy: dict[str, dict[str, Fraction]] = {}
    reur: dict[str, Fraction] = {}
    rsds: dict[str, Fraction] = {}
    rgrd: dict[str, str] = {}
    rpid: dict[str, dict[str, Any]] = {}
    rrtx: dict[str, dict[str, Any]] = {}
    rvch: dict[str, int] = {}
    prev = _GENESIS_SHA
    qks = ("gross_amount_q", "fee_amount_q", "net_revenue_q", "fx_to_eur_q", "forge_q", "demeter_q", "persephone_q", "persephone_eur_q", "traveler_seeds_awarded_q", "guardian_bonus_awarded_q")

    for idx, ent in enumerate(entries):
        if type(ent) is not dict:
            errs.append(f"E{idx}")
            continue
        ec = dict(ent)
        cs = ec.pop("entry_sha384", None)
        if ent.get("seq") != idx or ent.get("prev_sha384") != prev or cs != _jcs_sha(b"HU-PACIOLI-ENTRY-v1", ec):
            errs.append(f"E{idx}_CHAIN")
        prev = cs if type(cs) is str else ""

        pid, txh, rail, vid, ccy, tv, gv = ent.get("payment_id"), ent.get("tx_sha384"), ent.get("payment_rail"), ent.get("voucher_id"), ent.get("currency"), ent.get("traveler_vvk"), ent.get("guardian_vvk")
        if rail not in _RAILS or type(pid) is not str or not _RE_PID.match(pid) or pid in rpid or type(txh) is not str or not _RE_H96.match(txh) or txh in rrtx or type(vid) is not str or (vid and (not _RE_H96.match(vid) or vid in rvch)) or type(ccy) is not str or not _RE_CCY.match(ccy) or type(tv) is not str or not _RE_VVK.match(tv):
            errs.append(f"E{idx}_META")
            continue
        if vid:
            rvch[vid] = idx
        try:
            qs = {k: _to_q(ent[k], z=k in ("fee_amount_q", "guardian_bonus_awarded_q"), cap=_MAX_ST_DEN) for k in qks}
        except Exception:
            errs.append(f"E{idx}_Q")
            continue
        if any(ent[k] != _fq(qs[k]) for k in qks):
            errs.append(f"E{idx}_FMT")

        gq, fq, nq, fx, fgq, dq, pq, peq, tsq, gbq = (qs[k] for k in qks)
        if (ccy == "EUR" and fx != 1) or fq >= gq or (gq - fq, nq * Fraction(1, 2), nq * Fraction(1, 4), nq - fgq - dq, pq * fx) != (nq, fgq, dq, pq, peq):
            errs.append(f"E{idx}_SPLIT")
        padd += peq
        rsds[tv] = rsds.get(tv, Fraction(0, 1)) + tsq
        if gv:
            try:
                _req(type(gv) is str and bool(_RE_VVK.match(gv)) and gbq == tsq * Fraction(1, 10))
                _check_dag(rgrd, tv, gv)
                rgrd[tv] = gv
                rsds[gv] = rsds.get(gv, Fraction(0, 1)) + gbq
            except m1.CostZeroStopError:
                errs.append(f"E{idx}_DAG")
        elif gbq != 0:
            errs.append(f"E{idx}_GZERO")

        if ent.get("payload_sha384") != _payload_sha(pid, rail, txh, tv, gv or None, str(ent.get("tier_id", "")), ccy, gq, fq, fx, tsq, str(ent.get("memo", "")), vid):
            errs.append(f"E{idx}_PSHA")
        rc = {"entry_sha384": cs, "payload_sha384": ent.get("payload_sha384"), "payment_id": pid, "seq": idx, "tx_sha384": txh}
        rpid[pid], rrtx[txh] = rc, dict(rc)

        lns = ent.get("lines")
        if lns != _journal_lines(rail, ccy, nq, fq, fgq, dq, pq, fx):
            errs.append(f"E{idx}_LINES")
        cm = rccy.setdefault(ccy, {})
        ed = ec_q = ede = ece = Fraction(0, 1)
        for ln in (lns if type(lns) is list else ()):
            try:
                la, le = _to_q(ln["amount_q"], z=True, cap=_MAX_ST_DEN), _to_q(ln["amount_eur_q"], z=True, cap=_MAX_ST_DEN)
                sg = 1 if ln["side"] == "DEBIT" else -1
            except Exception:
                errs.append(f"E{idx}_LQ")
                continue
            if sg > 0:
                ed, ede = ed + la, ede + le
            else:
                ec_q, ece = ec_q + la, ece + le
            ac = ln["account"]
            cm[ac], reur[ac] = cm.get(ac, Fraction(0, 1)) + la * sg, reur.get(ac, Fraction(0, 1)) + le * sg
        if (ed, ede) != (ec_q, ece) or (ed, ede) != (gq, gq * fx):
            errs.append(f"E{idx}_UNBAL")
        td, tc, tde, tce = td + ed, tc + ec_q, tde + ede, tce + ece

    ecap = icap + padd
    rcap = ledger.get("persephone_cap_eur_q", "")
    scap = ecap if rcap == _fq(ecap) else (errs.append("CAP") or Fraction(0, 1))
    if (
        ledger.get("last_entry_sha384") != prev
        or ledger.get("accounts_q") != {c: {a: _fq(v) for a, v in m.items()} for c, m in rccy.items()}
        or ledger.get("accounts_eur_q") != {a: _fq(v) for a, v in reur.items()}
        or sum(reur.values(), Fraction(0, 1)) != 0
        or ledger.get("seed_balances_q") != {u: _fq(v) for u, v in rsds.items()}
        or (ledger.get("guardian_links"), ledger.get("by_payment_id"), ledger.get("by_rail_tx"), ledger.get("seen_vouchers")) != (rgrd, rpid, rrtx, rvch)
    ):
        errs.append("STATE_DRIFT")

    return {"protocol_id": PACIOLI_TREASURY_PROTOCOL_ID, "conserved": not errs and td == tc and tde == tce, "entry_count": len(entries), "total_debits_q": _fq(td), "total_credits_q": _fq(tc), "total_debits_eur_q": _fq(tde), "total_credits_eur_q": _fq(tce), "persephone_cap_eur_q": _fq(scap), "errors": errs}


def build_treasury_merkle_statement(
    ledger: dict[str, Any],
    *,
    signer_private_key: int | bytes,
    signer_public_key: bytes | tuple[int, int],
    issued_at_s: int = 0,
) -> dict[str, Any]:
    """Seal all Pacioli ledger entries into an ES256 low-S + RFC 6962 SHA-384 statement."""
    _req(type(issued_at_s) is int and issued_at_s >= 0 and type(signer_private_key) in (int, bytes) and type(signer_public_key) in (bytes, tuple))
    aud = audit_treasury_conservation_law(ledger)
    _req(bool(aud["conserved"]), "HU-PACIOLI-STMT-UNCONSERVED")
    entries: list[dict[str, Any]] = ledger["entries"]
    n = len(entries)
    _req(n > 0, "HU-PACIOLI-STMT-EMPTY")

    leaves = [m1.canonicalize_jcs(e) for e in entries]
    rb = m1.rfc6962_merkle_root_sha384(leaves)
    proofs = [{"leaf_index": i, "entry_sha384": entries[i]["entry_sha384"], "proof_sha384": [x.hex() for x in m1.rfc6962_inclusion_proof_sha384(leaves, i)]} for i in range(n)]
    p_ok = all(m1.verify_rfc6962_inclusion_proof_sha384(leaves[i], i, n, [bytes.fromhex(h) for h in proofs[i]["proof_sha384"]], rb) for i in range(n))
    _req(p_ok, "HU-PACIOLI-PROOF")

    ae_cp, sb_cp = dict(ledger["accounts_eur_q"]), dict(ledger["seed_balances_q"])
    body: dict[str, Any] = {
        "accounts_eur_q": ae_cp, "entry_count": n,
        "initial_persephone_cap_eur_q": ledger["initial_persephone_cap_eur_q"],
        "issued_at_s": issued_at_s, "last_entry_sha384": ledger["last_entry_sha384"],
        "merkle_root_sha384": rb.hex(), "persephone_cap_eur_q": ledger["persephone_cap_eur_q"],
        "protocol_id": PACIOLI_TREASURY_PROTOCOL_ID, "seed_balances_q": sb_cp,
        "total_credits_eur_q": aud["total_credits_eur_q"], "total_debits_eur_q": aud["total_debits_eur_q"],
    }
    _scan_no_pii(body)
    bjcs = m1.canonicalize_jcs(body)
    sig = m1.p256_sign_es256_low_s(signer_private_key, bjcs)
    s_ok = m1.p256_verify_es256_low_s(signer_public_key, bjcs, sig)
    _req(s_ok, "HU-PACIOLI-KEYPAIR")

    return {
        "protocol_id": PACIOLI_TREASURY_PROTOCOL_ID, "issued_at_s": issued_at_s, "entry_count": n,
        "merkle_root_sha384": rb.hex(), "last_entry_sha384": ledger["last_entry_sha384"],
        "persephone_cap_eur_q": ledger["persephone_cap_eur_q"], "accounts_eur_q": dict(ae_cp),
        "seed_balances_q": dict(sb_cp), "statement_body": body,
        "statement_sha384": hashlib.sha384(b"HU-PACIOLI-STMT-v1\x00" + bjcs).hexdigest(),
        "signature_hex": sig.hex(), "inclusion_proofs": proofs,
        "signature_verified": s_ok, "proofs_verified": p_ok,
    }


def _p256_pub(d: int) -> bytes:
    aff = m1._p256_aff(m1._p256_mul(d, (m1._P256_GX, m1._P256_GY, 1)))
    assert aff is not None
    return b"\x04" + aff[0].to_bytes(32, "big") + aff[1].to_bytes(32, "big")


def _ton_b64(bounce: bool, addr32: bytes) -> str:
    b = bytes([0x11 if bounce else 0x51, 0x00]) + addr32
    c = _crc16(b)
    return base64.urlsafe_b64encode(b + bytes([(c >> 8) & 0xFF, c & 0xFF])).decode("ascii")


def _stops(fn: Any, *args: Any, **kw: Any) -> bool:
    try:
        fn(*args, **kw)
    except m1.CostZeroStopError:
        return True
    return False


def run_self_tests() -> dict[str, Any]:
    """Execute deterministic M01..M08 mutant-killing verification suite under python3 -I."""
    va, vb, vc = (m2.derive_public_vvk_code(f"anchor-{x}", d) for x, d in (("alpha", "1990-05-14"), ("beta", "1988-11-03"), ("gamma", "1992-07-19")))
    st = settle_confirmed_payment_double_entry
    bkw: dict[str, Any] = {"tier_id": "custom_a", "currency": "EUR", "gross_amount_q": "20", "fee_amount_q": "1", "base_seeds_q": "108", "settled_at_s": 1000}
    s1 = st(None, payment_id="pay:s:1", payment_rail="stripe", raw_tx_ref="cs_live_Ab9XyZ7711Qq", traveler_vvk=va, memo="ok_a", **bkw)
    s1r = st(s1["ledger"], payment_id="pay:s:1", payment_rail="stripe", raw_tx_ref="cs_live_Ab9XyZ7711Qq", traveler_vvk=va, memo="ok_a", **bkw)
    ev, ta = "0x" + ("AbCdEf01" * 8), bytes(range(1, 33))
    s2 = st(s1r["ledger"], payment_id="pe1", payment_rail="evm", raw_tx_ref=ev, traveler_vvk=va, **bkw)
    s3 = st(s2["ledger"], payment_id="pt1", payment_rail="ton", raw_tx_ref=_ton_b64(True, ta), traveler_vvk=va, **bkw)
    sj = st(s3["ledger"], payment_id="pj1", payment_rail="stripe", raw_tx_ref="cs_live_JpyFxCheck99", traveler_vvk=vb, tier_id="custom_j", currency="JPY", gross_amount_q="3200", fee_amount_q="160", fx_to_eur_q="1/160", base_seeds_q="100", settled_at_s=1040)
    tdc, tac = copy.deepcopy(sj["ledger"]), copy.deepcopy(sj["ledger"])
    tdc["entries"][0]["lines"][0]["amount_q"] = "999"
    tac["accounts_eur_q"]["EQUITY:SOVEREIGN_FORGE_50"] = "0"
    scp = st(None, payment_id="pcp", payment_rail="x402", raw_tx_ref="0x" + ("7f" * 32), traveler_vvk=va, tier_id="custom_c", currency="USD", gross_amount_q="11/3", fee_amount_q="1/7", fx_to_eur_q="13/11", base_seeds_q="108/7", settled_at_s=2000)
    ecp = scp["entry"]
    br, bn = compute_guardian_referral_bonus_seeds("108", True, False), compute_guardian_referral_bonus_seeds("108", False, False)
    g2 = st(st(None, payment_id="pg1", payment_rail="stripe", raw_tx_ref="cs_live_GuardAB01", traveler_vvk=va, guardian_vvk=vb, **bkw)["ledger"], payment_id="pg2", payment_rail="stripe", raw_tx_ref="cs_live_GuardBC02", traveler_vvk=vb, guardian_vvk=vc, **bkw)
    pd = 0x1A2B3C4D5E6F77889900AABBCCDDEEFF112233445566778899AABBCCDDEEFF01
    pq = _p256_pub(pd)
    stmt = build_treasury_merkle_statement(sj["ledger"], signer_private_key=pd, signer_public_key=pq, issued_at_s=5000)
    rb, p0 = bytes.fromhex(stmt["merkle_root_sha384"]), [bytes.fromhex(h) for h in stmt["inclusion_proofs"][0]["proof_sha384"]]
    lf0, cnt = m1.canonicalize_jcs(sj["ledger"]["entries"][0]), stmt["entry_count"]
    sjcs, sraw = m1.canonicalize_jcs(stmt["statement_body"]), bytes.fromhex(stmt["signature_hex"])
    si = int.from_bytes(sraw[32:], "big")
    cyc: list[Any] = []
    cyc.append(cyc)
    sh = {"tag": "ok", "vvk": va}
    res = {
        "M01_replay_and_alias": (not s1["idempotent_replay"]) and s1r["idempotent_replay"] and len(s1r["ledger"]["entries"]) == 1 and s1r["ledger"]["seed_balances_q"][va] == "108" and _stops(st, s2["ledger"], payment_id="pe2", payment_rail="evm", raw_tx_ref=ev.lower(), traveler_vvk=va, **bkw) and _stops(st, s3["ledger"], payment_id="pt2", payment_rail="ton", raw_tx_ref=_ton_b64(False, ta), traveler_vvk=va, **bkw) and _stops(st, s3["ledger"], payment_id="pay:s:1", payment_rail="stripe", raw_tx_ref="cs_live_Ab9XyZ7711Qq", traveler_vvk=va, memo="bad", **bkw) and _stops(st, s3["ledger"], payment_id="pay:s:1", payment_rail="stripe", raw_tx_ref="cs_live_Ab9XyZ7711Qq", traveler_vvk=va, memo="ok_a", allow_idempotent_replay=False, **bkw),
        "M02_double_entry_balance": audit_treasury_conservation_law(sj["ledger"])["conserved"] and _stops(st, sj["ledger"], payment_id="pfx", payment_rail="stripe", raw_tx_ref="cs_live_BadEurFx01", traveler_vvk=vb, fx_to_eur_q="6/5", **bkw) and (not audit_treasury_conservation_law(tdc)["conserved"]) and (not audit_treasury_conservation_law(tac)["conserved"]),
        "M03_exact_50_25_25_q": scp["conserved"] and (ecp["net_revenue_q"], ecp["forge_q"], ecp["demeter_q"], ecp["persephone_q"], scp["persephone_cap_eur_q"]) == ("74/21", "37/21", "37/42", "37/42", "5101/462") and _stops(compute_guardian_referral_bonus_seeds, True, False, False),
        "M04_guardian_bonus_and_dag": br["bonus_granted"] and br["bonus_seeds_q"] == "54/5" and (not bn["bonus_granted"]) and _stops(compute_guardian_referral_bonus_seeds, "108", True, True) and all(_stops(st, g2["ledger"], payment_id=f"pgx{i}", payment_rail="stripe", raw_tx_ref=f"cs_live_GuardErr0{i}", traveler_vvk=tv, guardian_vvk=gv, **bkw) for i, (tv, gv) in enumerate(((vc, vc), (va, vc), (vc, va)))),
        "M05_negative_and_bounds": all(_stops(st, None, payment_id=f"pb{i}", payment_rail=rl, raw_tx_ref=f"cs_live_Bad000{i}", traveler_vvk=va, tier_id="cb", currency="EUR", gross_amount_q=g, fee_amount_q=f, base_seeds_q="50") for i, (g, f, rl) in enumerate((("-10", "0", "stripe"), ("0", "0", "stripe"), ("10", "10", "stripe"), ("10", "-1", "stripe"), ("10", "0", "paypal")))) and _stops(build_treasury_merkle_statement, _fresh_ledger(), signer_private_key=pd, signer_public_key=pq),
        "M06_merkle_tamper_guard": stmt["proofs_verified"] and m1.verify_rfc6962_inclusion_proof_sha384(lf0, 0, cnt, p0, rb) and (not m1.verify_rfc6962_inclusion_proof_sha384(lf0[:-2] + b"9}", 0, cnt, p0, rb)),
        "M07_es256_low_s": stmt["signature_verified"] and si <= m1._P256_HN and m1.p256_verify_es256_low_s(pq, sjcs, sraw) and (not m1.p256_verify_es256_low_s(pq, sjcs, sraw[:32] + (m1._P256_N - si).to_bytes(32, "big"))),
        "M08_zero_pii_sanitizer": all(_stops(st, None, payment_id=f"pp{i}", payment_rail="stripe", raw_tx_ref=f"cs_live_Pii000{i}", traveler_vvk=va, memo=bm, **bkw) for i, bm in enumerate(("alice@example.org", "192.168.1.45", "1991-08-24", "sk_live_998877665544", "+34 600 123 456", "4532 0151 1283 0366"))) and _stops(_scan_no_pii, {"em\u0430il": "tok"}) and (not _stops(_scan_no_pii, {"a": sh, "b": sh})) and _stops(_scan_no_pii, cyc),
    }

    killed = sum(1 for ok in res.values() if ok)
    tot = len(res)
    return {
        "protocol_id": PACIOLI_TREASURY_PROTOCOL_ID,
        "all_passed": bool(tot == 8 and killed == tot),
        "mutants_killed": killed,
        "mutants_total": tot,
        "checks": res,
    }


if __name__ == "__main__":
    out = run_self_tests()
    assert out["all_passed"] is True
    print(m1.canonicalize_jcs(out).decode("utf-8"))
