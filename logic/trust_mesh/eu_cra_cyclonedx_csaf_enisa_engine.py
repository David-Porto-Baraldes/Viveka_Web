# SPDX-FileCopyrightText: 2026 David Porto Baraldés (Homo Universalis / Viveka)
# SPDX-License-Identifier: Apache-2.0
"""M4 — Cathedral 4: EU CRA Art. 14 ENISA Clock, CycloneDX 1.6 <-> CSAF 2.0 / OpenVEX & SRP Dossier."""

from __future__ import annotations

from fractions import Fraction
import hashlib
import hmac
import json
import re
import unicodedata

import sys as _hu_sy; _hu_sy.path.append(__file__.rsplit("/", 1)[0] + "/../..")
from logic.trust_mesh import jcs_p256_ed25519_merkle_kernel as kernel

__all__ = [
    "EU_CRA_ENGINE_PROTOCOL_ID",
    "CostZeroStopError",
    "compute_cra_art14_deadlines",
    "translate_cyclonedx16_to_csaf20_vex",
    "build_enisa_srp_dossier_packet",
    "verify_enisa_srp_dossier_packet",
    "run_self_tests",
]

EU_CRA_ENGINE_PROTOCOL_ID = "HU-CRA-ART14-CDX16-CSAF20-OPENVEX-SRP-v1.0"

_MAX_IJSON = (1 << 53) - 1
_MAX_UNIX_S = 253_402_300_799
_MAX_HEADROOM_S = 2_678_400
_P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551

_SRP_SIGN_DOMAIN = b"HU-ENISA-SRP-DOSSIER-v1\x00"
_SRP_LEAF_LABELS = ("clock", "cdx16", "csaf20", "openvex020")
_VALID_STAGES = frozenset("early_warning_24h notification_72h interim_report final_report".split())
_EU_EEA_CSIRT_CODES = frozenset("AT BE BG CY CZ DE DK EE EL ES EU FI FR GR HR HU IE IS IT LI LT LU LV MT NL NO PL PT RO SE SI SK".split())

_HEX_RE = re.compile(r"^[0-9a-f]+$")
_VULN_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{1,127}$")
_SAFE_HTTPS_RE = re.compile(r"^(?:git\+)?https://([a-z0-9-]+(?:\.[a-z0-9-]+)+)(?::([1-9][0-9]{0,4}))?(?:/[^\s\\]*)?$", re.IGNORECASE)
_PURL_RE = re.compile(r"^pkg:([a-z][a-z0-9.+-]*)/([^\s?#\\]+)(?:\?([^\s#\\]+))?(?:#([^\s\\]+))?$")
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]+\.[A-Za-z]{2,24}")
_OS_PATH_RE = re.compile(r"(?:/Users/|/home/|/root/|/etc/(?:passwd|shadow)|C:\\Users\\)", re.IGNORECASE)
_SECRET_RE = re.compile(r"(?:gh[pousr]_[A-Za-z0-9]{20,}|AIza[0-9A-Za-z_-]{35}|AKIA[0-9A-Z]{16}|sk-(?:ant|proj|live|test)-[A-Za-z0-9_-]{12,}|-----BEGIN [A-Z ]*PRIVATE KEY-----)")
_BANNED_KEY_STEMS = frozenset("apikey secret token password passwd privatekey privkey authorization cookie email phone fullname passport ssn".split())
_URL_KEYS = frozenset("url href uri location repositoryurl downloadurl vcsurl homepage".split())

_NORM_TO_CDX_JUST = {
    "component_not_present": "requires_dependency",
    "vulnerable_code_not_present": "code_not_present",
    "vulnerable_code_not_in_execute_path": "code_not_reachable",
    "vulnerable_code_cannot_be_controlled_by_adversary": "requires_configuration",
    "inline_mitigations_already_exist": "protected_by_mitigating_control",
}
_CDX_JUST_TO_NORM = {k: k for k in _NORM_TO_CDX_JUST} | {v: k for k, v in _NORM_TO_CDX_JUST.items()}
_STATUS_TO_CDX = {"affected": "exploitable", "not_affected": "not_affected", "fixed": "resolved", "under_investigation": "in_triage"}
_CDX_TO_STATUS = {k: k for k in _STATUS_TO_CDX} | {v: k for k, v in _STATUS_TO_CDX.items()} | {"false_positive": "not_affected", "resolved_with_pedigree": "fixed"}
_STATUS_TO_CSAF = {"affected": "known_affected", "not_affected": "known_not_affected", "fixed": "fixed", "under_investigation": "under_investigation"}
_CSAF_TO_STATUS = {v: k for k, v in _STATUS_TO_CSAF.items()}
_DIGEST_WIDTHS = {"sha256": 64, "sha384": 96, "sha512": 128}
_ALG_CDX = {"sha256": "SHA-256", "sha384": "SHA-384", "sha512": "SHA-512"}
_ALG_OVEX = {"sha256": "sha-256", "sha384": "sha-384", "sha512": "sha-512"}
_FMT_ALIASES = {
    "cyclonedx_1_6": "cdx16", "cdx16": "cdx16", "cyclonedx": "cdx16",
    "csaf_2_0": "csaf20", "csaf_vex": "csaf20", "csaf20": "csaf20",
    "openvex_0_2_0": "openvex020", "openvex": "openvex020", "openvex020": "openvex020",
}
_RFC8032_SEED = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
_RFC8032_PUB = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")


class CostZeroStopError(ValueError):
    pass


def _stop(code: str = "STOP_ERR"):
    raise CostZeroStopError(code) from None


def _req_int(v, code: str = "CLOCK_ERR") -> int:
    if type(v) is not int or abs(v) > _MAX_IJSON:
        _stop(code)
    return v


def _chk_str(s, code: str = "VEX_ERR") -> str:
    if type(s) is not str or len(s) > 131072:
        _stop(code)
    for ch in s:
        if ch not in "\n\t" and unicodedata.category(ch) in ("Cc", "Cf", "Cs"):
            _stop(code)
    return s


def _chk_url(u: str) -> str:
    _chk_str(u, "SSRF_BLOCK")
    m = _SAFE_HTTPS_RE.fullmatch(u)
    if not m or "/.." in u or "%00" in u.lower():
        _stop("SSRF_BLOCK")
    host, port_s = m.group(1).lower(), m.group(2)
    parts = host.split(".")
    if parts[0] == "localhost" or parts[-1] in ("local", "localhost", "internal", "onion") or all(p.isdigit() for p in parts):
        _stop("SSRF_BLOCK")
    if port_s and int(port_s) > 65535:
        _stop("SSRF_BLOCK")
    return u


def _scan_r14(k: str, v=None) -> None:
    stem = "".join(c for c in k.lower() if c.isalnum())
    if stem in _BANNED_KEY_STEMS:
        _stop("R14_PII")
    if type(v) is str:
        _chk_str(v)
        if _SECRET_RE.search(v) or (not v.startswith("pkg:") and _EMAIL_RE.search(v)) or _OS_PATH_RE.search(v):
            _stop("R14_PII")
        if stem in _URL_KEYS:
            _chk_url(v)


def _canon_purl(raw: str) -> str:
    _chk_str(raw)
    if "%00" in raw.lower() or "%25" in raw.lower() or "/.." in raw:
        _stop("VEX_ERR")
    m = _PURL_RE.fullmatch(raw)
    if not m or "@" in m.group(2) and m.group(2).endswith("@"):
        _stop("VEX_ERR")
    ptype, body = m.group(1), m.group(2)
    path_p, ver = body.split("@", 1) if "@" in body else (body, None)
    path_p = re.sub(r"%40", "@", re.sub(r"%2[fF]", "/", path_p))
    segs = [s for s in path_p.split("/") if s]
    if not segs or any(s in (".", "..") for s in segs):
        _stop("VEX_ERR")
    ns, name = segs[:-1], segs[-1]
    if ptype == "pypi":
        name = re.sub(r"[-_.]+", "-", name).lower()
    elif ptype in ("npm", "github"):
        name, ns = name.lower(), [ ("%40" + x[1:].lower() if x.startswith("@") else x.lower()) for x in ns]
    return f"pkg:{ptype}/" + ("/".join(ns) + "/" if ns else "") + name + (f"@{ver}" if ver else "")


def _val_digest(alg_raw, val_raw) -> tuple[str, str]:
    alg = _chk_str(alg_raw, "BAD_DIGEST").strip().lower().replace("-", "")
    val = _chk_str(val_raw, "BAD_DIGEST")
    if len(val) != _DIGEST_WIDTHS.get(alg, -1) or not _HEX_RE.fullmatch(val):
        _stop("BAD_DIGEST")
    return alg, val


def _merge_h(dst: dict, alg: str, dig: str) -> None:
    if alg in dst and not hmac.compare_digest(dst[alg], dig):
        _stop("BAD_DIGEST")
    dst[alg] = dig


def _load_doc(raw) -> dict:
    obj = json.loads(_chk_str(raw), parse_float=_stop, parse_constant=_stop) if type(raw) is str else raw
    if type(obj) is not dict:
        _stop("VEX_ERR")

    def _w(v, k: str, d: int):
        if d > 24:
            _stop("VEX_ERR")
        t = type(v)
        if t is str:
            _scan_r14(k, v)
            return v
        _scan_r14(k)
        if t is int:
            return _req_int(v, "VEX_ERR")
        if t is bool or v is None:
            return v
        if t is list:
            return [_w(x, "item", d + 1) for x in v]
        if t is dict:
            return {_chk_str(rk): _w(rv, _chk_str(rk), d + 1) for rk, rv in v.items()}
        _stop("VEX_ERR")

    return _w(obj, "root", 0)


def _civil_from_days(z_in: int) -> tuple[int, int, int]:
    z = z_in + 719468
    era = (z if z >= 0 else z - 146096) // 146097
    doe = z - era * 146097
    yoe = (doe - doe // 1460 + doe // 36524 - doe // 146096) // 365
    doy = doe - (365 * yoe + yoe // 4 - yoe // 100)
    mp = (5 * doy + 2) // 153
    d, m = doy - (153 * mp + 2) // 5 + 1, (mp + 3 if mp < 10 else mp - 9)
    return yoe + era * 400 + (1 if m <= 2 else 0), m, d


def _days_from_civil(y_in: int, m: int, d: int) -> int:
    y = y_in - (1 if m <= 2 else 0)
    era = (y if y >= 0 else y - 399) // 400
    yoe = y - era * 400
    doy = (153 * (m + (9 if m <= 2 else -3)) + 2) // 5 + d - 1
    return era * 146097 + yoe * 365 + yoe // 4 - yoe // 100 + doy - 719468


def _iso(ts: int) -> str:
    days, rem = divmod(ts, 86400)
    y, m, d = _civil_from_days(days)
    hh, rem2 = divmod(rem, 3600)
    mm, ss = divmod(rem2, 60)
    return f"{y:04d}-{m:02d}-{d:02d}T{hh:02d}:{mm:02d}:{ss:02d}Z"


def _add_month(ts: int) -> int:
    days, rem = divmod(ts, 86400)
    y, m, d = _civil_from_days(days)
    ny, nm = (y + 1, 1) if m == 12 else (y, m + 1)
    leap = (ny % 4 == 0) and (ny % 100 != 0 or ny % 400 == 0)
    md = 31 if nm in (1, 3, 5, 7, 8, 10, 12) else (30 if nm in (4, 6, 9, 11) else (29 if leap else 28))
    return _days_from_civil(ny, nm, min(d, md)) * 86400 + rem


def _q_str(n: int, d: int) -> str:
    s = kernel.format_rational(kernel.exact_fraction(Fraction(n, d)))
    return s if "/" in s else f"{s}/1"


def compute_cra_art14_deadlines(
    awareness_unix_s: int,
    report_type: str = "actively_exploited_vulnerability",
    now_unix_s: int | None = None,
    *,
    remediated_unix_s: int | None = None,
) -> dict:
    aw = _req_int(awareness_unix_s)
    if not (0 <= aw <= _MAX_UNIX_S - _MAX_HEADROOM_S) or report_type not in ("actively_exploited_vulnerability", "severe_incident"):
        _stop("CLOCK_ERR")
    nv = aw if now_unix_s is None else _req_int(now_unix_s)
    if not (aw <= nv <= _MAX_UNIX_S):
        _stop("CLOCK_ERR")
    rv = None if remediated_unix_s is None else _req_int(remediated_unix_s)
    if rv is not None and (report_type == "severe_incident" or not (aw <= rv <= _MAX_UNIX_S - _MAX_HEADROOM_S)):
        _stop("CLOCK_ERR")
    e24, n72 = aw + 86_400, aw + 259_200
    anch, fin, rule = (aw if rv is None else rv, (aw if rv is None else rv) + 1_209_600, "art14_2c_plus_14d") if report_type == "actively_exploited_vulnerability" else (aw, _add_month(aw), "art14_4c_plus_1_calendar_month")
    eo, no, fo = nv > e24, nv > n72, nv > fin
    return {
        "regulation": "Regulation (EU) 2024/2847 (Cyber Resilience Act) Article 14",
        "report_type": report_type,
        "awareness_unix_s": aw,
        "awareness_iso_utc": _iso(aw),
        "now_unix_s": nv,
        "remediated_unix_s": rv,
        "early_warning_24h_unix_s": e24,
        "early_warning_24h_iso_utc": _iso(e24),
        "notification_72h_unix_s": n72,
        "notification_72h_iso_utc": _iso(n72),
        "final_report_unix_s": fin,
        "final_report_iso_utc": _iso(fin),
        "final_report_rule": rule,
        "overdue": {"early_warning_24h": eo, "notification_72h": no, "final_report": fo, "any_overdue": eo or no or fo},
        "sla_ratios": {"early_warning_24h": _q_str(nv - aw, 86_400), "notification_72h": _q_str(nv - aw, 259_200), "final_report": _q_str(max(0, nv - anch), fin - anch)},
    }


def _val_st_j(st: str, j: str | None) -> tuple[str, str | None]:
    if st not in _STATUS_TO_CDX or (st == "not_affected" and j not in _NORM_TO_CDX_JUST) or (st != "not_affected" and j is not None):
        _stop("VEX_ERR")
    return st, j


def _val_vid(v) -> str:
    s = _chk_str(v).strip()
    if not _VULN_ID_RE.fullmatch(s):
        _stop("VEX_ERR")
    return s


def _fin_ir(ph: dict, bp: dict) -> tuple[dict, list]:
    if not bp:
        _stop("VEX_ERR")
    ord_s = sorted(bp.values(), key=lambda x: (x[0].encode("utf-16-be"), x[1].encode("utf-16-be")))
    return ph, [(*s[:5], dict(ph.get(s[1], {})), s[6]) for s in ord_s]


def _rec(bp: dict, s: tuple) -> None:
    k = (s[0], s[1])
    if k in bp:
        if bp[k][2:5] != s[2:5]:
            _stop("VEX_ERR")
        bp[k] = (*bp[k][:6], tuple(sorted(set(bp[k][6]) | set(s[6]))))
    else:
        bp[k] = s


def _parse_cdx16(doc: dict):
    if doc.get("bomFormat") != "CycloneDX" or doc.get("specVersion") != "1.6":
        _stop("VEX_ERR")
    bmap, ph = {}, {}
    md = doc.get("metadata")
    cstack = ([md["component"]] if type(md) is dict and type(md.get("component")) is dict else []) + list(doc.get("components") or [])
    while cstack:
        c = cstack.pop()
        if type(c) is not dict:
            _stop("VEX_ERR")
        if "purl" in c and c["purl"] is not None:
            cp = _canon_purl(c["purl"])
            hm = ph.setdefault(cp, {})
            for h in c.get("hashes") or []:
                _merge_h(hm, *_val_digest(h.get("alg"), h.get("content")))
            if "bom-ref" in c and c["bom-ref"] is not None:
                bmap[_chk_str(c["bom-ref"])] = cp
        if type(c.get("components")) is list:
            cstack.extend(c["components"])
    bp = {}
    for v in doc.get("vulnerabilities") or []:
        an = v.get("analysis") if type(v) is dict else None
        if type(an) is not dict or an.get("state") not in _CDX_TO_STATUS:
            _stop("VEX_ERR")
        vid, st, rj = _val_vid(v.get("id")), _CDX_TO_STATUS[an["state"]], an.get("justification")
        det = _chk_str(an.get("detail", "")).strip()
        m = re.match(r"^\[hu-vex-justification:([a-z_]+)\]\s*(.*)$", det, re.DOTALL)
        nj = m.group(1) if m else (_CDX_JUST_TO_NORM.get(rj) if rj else None)
        if m:
            det = m.group(2).strip()
        elif rj and nj is None:
            _stop("VEX_ERR")
        st, nj = _val_st_j(st, nj)
        urls = tuple(sorted({_chk_url(e["url"]) for e in (v.get("advisories") or []) if type(e) is dict and "url" in e}))
        for af in v.get("affects") or []:
            ref = _chk_str(af.get("ref")) if type(af) is dict else ""
            cp = bmap.get(ref) or (_canon_purl(ref) if ref.startswith("pkg:") else "")
            if cp not in ph:
                _stop("VEX_ERR")
            _rec(bp, (vid, cp, st, nj, det, {}, urls))
    return _fin_ir(ph, bp)


def _parse_csaf20(doc: dict):
    dm, pt = doc.get("document"), doc.get("product_tree")
    if type(dm) is not dict or dm.get("category") != "csaf_vex" or dm.get("csaf_version") != "2.0" or type(pt) is not dict:
        _stop("VEX_ERR")
    pmap, ph = {}, {}
    for fp in pt.get("full_product_names") or []:
        pih = fp.get("product_identification_helper") if type(fp) is dict else None
        if type(pih) is not dict or "purl" not in pih:
            _stop("VEX_ERR")
        cp = _canon_purl(pih["purl"])
        pmap[_chk_str(fp.get("product_id"))] = cp
        hm = ph.setdefault(cp, {})
        for fh in pih.get("hashes") or []:
            for it in (fh.get("file_hashes") or []):
                _merge_h(hm, *_val_digest(it.get("algorithm"), it.get("value")))
    bp = {}
    for v in doc.get("vulnerabilities") or []:
        ps = v.get("product_status") if type(v) is dict else None
        if type(ps) is not dict:
            _stop("VEX_ERR")
        vid = _val_vid(v.get("cve") or (v["ids"][0]["text"] if v.get("ids") else v.get("title")))
        urls = tuple(sorted({_chk_url(r["url"]) for r in (v.get("references") or []) if type(r) is dict and "url" in r}))
        pstat = {pid: _CSAF_TO_STATUS[bk] for bk, pids in ps.items() if bk in _CSAF_TO_STATUS for pid in pids if pid in pmap}
        pjust = {pid: fl["label"] for fl in (v.get("flags") or []) for pid in fl.get("product_ids", [])}
        pdet = {pid: it["details"].strip() for grp in ("threats", "remediations") for it in (v.get(grp) or []) for pid in it.get("product_ids", []) if "details" in it}
        for pid, st in pstat.items():
            sv, jv = _val_st_j(st, pjust.get(pid))
            _rec(bp, (vid, pmap[pid], sv, jv, pdet.get(pid, ""), {}, urls))
    return _fin_ir(ph, bp)


def _parse_ovex(doc: dict):
    ctx = doc.get("@context")
    if type(ctx) is not str or not ctx.startswith("https://openvex.dev/ns/v0.2.0"):
        _stop("VEX_ERR")
    ph, bp = {}, {}
    for so in doc.get("statements") or []:
        vo = so.get("vulnerability") if type(so) is dict else None
        if type(vo) is not dict:
            _stop("VEX_ERR")
        vid = _val_vid(vo.get("name"))
        urls = tuple(sorted({_chk_url(u) for u in ([vo["@id"]] if "@id" in vo else []) + (vo.get("references") or [])}))
        st, nj = _val_st_j(_chk_str(so.get("status")), _chk_str(so["justification"]) if so.get("justification") is not None else None)
        det = next((_chk_str(so[k]).strip() for k in ("impact_statement", "action_statement", "status_notes") if so.get(k)), "")
        for pe in so.get("products") or []:
            rp = pe if type(pe) is str else (pe.get("identifiers", {}).get("purl") or pe.get("@id"))
            cp = _canon_purl(rp)
            hm = ph.setdefault(cp, {})
            if type(pe) is dict:
                for ka, kv in (pe.get("hashes") or {}).items():
                    _merge_h(hm, *_val_digest(ka, kv))
            _rec(bp, (vid, cp, st, nj, det, {}, urls))
    return _fin_ir(ph, bp)


def _name_ver(cp: str) -> tuple[str, str]:
    body = cp[4:].split("/", 1)[1]
    p, vr = body.split("@", 1) if "@" in body else (body, "0.0.0")
    return p.split("/")[-1], vr


def _ir_dig(ph: dict, stmts: list) -> str:
    return hashlib.sha384(kernel.canonicalize_jcs({
        "inv": {k: ph[k] for k in sorted(ph)},
        "stmts": [[s[0], s[1], s[2], s[3], s[4], list(s[6])] for s in stmts],
    })).hexdigest()


def _emit_cdx16(ph: dict, stmts: list, ts_iso: str, dig: str) -> dict:
    purls = sorted({s[1] for s in stmts}, key=lambda x: x.encode("utf-16-be"))
    bmap, comps = {}, []
    for i, cp in enumerate(purls, 1):
        br, (nm, vr), hm = f"comp-{i:04d}", _name_ver(cp), ph.get(cp, {})
        bmap[cp] = br
        cd = {"bom-ref": br, "type": "library", "name": nm, "version": vr, "purl": cp}
        if hm:
            cd["hashes"] = [{"alg": _ALG_CDX[a], "content": hm[a]} for a in sorted(hm)]
        comps.append(cd)
    vout = []
    for s in stmts:
        an = {"state": _STATUS_TO_CDX[s[2]]}
        if s[3]:
            an["justification"], an["detail"] = _NORM_TO_CDX_JUST[s[3]], f"[hu-vex-justification:{s[3]}] {s[4]}".strip()
        elif s[4]:
            an["detail"] = s[4]
        ve = {"id": s[0], "analysis": an, "affects": [{"ref": bmap[s[1]]}]}
        if s[6]:
            ve["advisories"] = [{"url": u} for u in s[6]]
        vout.append(ve)
    u = dig[:32]
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": f"urn:uuid:{u[:8]}-{u[8:12]}-4{u[13:16]}-8{u[17:20]}-{u[20:32]}", "version": 1, "metadata": {"timestamp": ts_iso}, "components": comps, "vulnerabilities": vout}


def _emit_csaf20(ph: dict, stmts: list, ts_iso: str, dig: str) -> dict:
    purls = sorted({s[1] for s in stmts}, key=lambda x: x.encode("utf-16-be"))
    pmap, fpns = {}, []
    for i, cp in enumerate(purls, 1):
        pid, (nm, vr), hm = f"CSAFPID-{i:04d}", _name_ver(cp), ph.get(cp, {})
        pmap[cp] = pid
        hlp = {"purl": cp} | ({"hashes": [{"filename": nm, "file_hashes": [{"algorithm": a, "value": hm[a]} for a in sorted(hm)]}]} if hm else {})
        fpns.append({"name": f"{nm} {vr}", "product_id": pid, "product_identification_helper": hlp})
    by_v = {}
    for s in stmts:
        by_v.setdefault(s[0], []).append(s)
    vout = []
    for vid, vs in by_v.items():
        ps, fl, th, rm, urls = {}, [], [], [], set()
        for s in vs:
            pid = pmap[s[1]]
            ps.setdefault(_STATUS_TO_CSAF[s[2]], []).append(pid)
            if s[3]:
                fl.append({"label": s[3], "product_ids": [pid]})
            if s[4]:
                (rm if s[2] == "affected" else th).append({"category": "mitigation" if s[2] == "affected" else "impact", "details": s[4], "product_ids": [pid]})
            urls.update(s[6])
        vo = ({"cve": vid} if vid.startswith("CVE-") else {"title": vid, "ids": [{"system_name": "HU-VEX", "text": vid}]}) | {"product_status": ps}
        for fk, fv in (("flags", fl), ("threats", th), ("remediations", rm)):
            if fv:
                vo[fk] = fv
        if urls:
            vo["references"] = [{"summary": vid, "url": u} for u in sorted(urls)]
        vout.append(vo)
    return {
        "document": {"category": "csaf_vex", "csaf_version": "2.0", "title": "HU EU CRA Art. 14 VEX", "publisher": {"category": "vendor", "name": "Homo Universalis", "namespace": "https://homouniversalis.ai"}, "tracking": {"current_release_date": ts_iso, "id": f"HU-CRA-{dig[:16].upper()}", "initial_release_date": ts_iso, "revision_history": [{"date": ts_iso, "number": "1", "summary": "CRA Art. 14 VEX"}], "status": "final", "version": "1"}},
        "product_tree": {"full_product_names": fpns}, "vulnerabilities": vout,
    }


def _emit_ovex(ph: dict, stmts: list, ts_iso: str, dig: str) -> dict:
    out = []
    for s in stmts:
        hm = ph.get(s[1], s[5])
        po = {"@id": s[1], "identifiers": {"purl": s[1]}} | ({"hashes": {_ALG_OVEX[a]: hm[a] for a in sorted(hm)}} if hm else {})
        vo = {"name": s[0]} | ({"@id": s[6][0]} if s[6] else {}) | ({"references": list(s[6][1:])} if len(s[6]) > 1 else {})
        se = {"vulnerability": vo, "timestamp": ts_iso, "products": [po], "status": s[2]}
        if s[3]:
            se["justification"] = s[3]
        if s[4]:
            se["impact_statement" if s[2] == "not_affected" else ("action_statement" if s[2] == "affected" else "status_notes")] = s[4]
        out.append(se)
    return {"@context": "https://openvex.dev/ns/v0.2.0", "@id": f"https://homouniversalis.ai/openvex/{dig[:24]}", "author": "Homo Universalis", "timestamp": ts_iso, "version": 1, "statements": out}


def translate_cyclonedx16_to_csaf20_vex(
    source_doc,
    target_format: str = "csaf_2_0",
    *,
    source_format: str = "auto",
    timestamp_unix_s: int = 1_735_689_600,
) -> dict:
    ts = _req_int(timestamp_unix_s)
    if not (0 <= ts <= _MAX_UNIX_S):
        _stop("CLOCK_ERR")
    tf = _FMT_ALIASES.get(_chk_str(target_format).strip().lower(), "")
    sf = _chk_str(source_format).strip().lower()
    doc = _load_doc(source_doc)
    fmt = ("cdx16" if doc.get("bomFormat") == "CycloneDX" else ("csaf20" if type(doc.get("document")) is dict else ("openvex020" if "@context" in doc else ""))) if sf == "auto" else _FMT_ALIASES.get(sf, "")
    if not tf or not fmt:
        _stop("VEX_ERR")
    _, stmts = {"cdx16": _parse_cdx16, "csaf20": _parse_csaf20, "openvex020": _parse_ovex}[fmt](doc)
    uh = {s[1]: dict(s[5]) for s in stmts}
    return {"cdx16": _emit_cdx16, "csaf20": _emit_csaf20, "openvex020": _emit_ovex}[tf](uh, stmts, _iso(ts), _ir_dig(uh, stmts))


def _srp_leaves(clock: dict, cdx: dict, csaf: dict, ovex: dict) -> list[bytes]:
    return [f"HU-CRA-SRP-LEAF:{lb}:v1:".encode() + kernel.canonicalize_jcs(d) for lb, d in zip(_SRP_LEAF_LABELS, (clock, cdx, csaf, ovex))]


def build_enisa_srp_dossier_packet(
    vex_source,
    awareness_unix_s: int,
    *,
    report_type: str = "actively_exploited_vulnerability",
    submission_stage: str = "early_warning_24h",
    now_unix_s: int | None = None,
    remediated_unix_s: int | None = None,
    csirt_country_code: str = "EU",
    manufacturer_id: str = "urn:hu:manufacturer:homouniversalis",
    product_cpe_or_purl: str | None = None,
    p256_priv_key: int | bytes | None = None,
    p256_pub_key: tuple | bytes | None = None,
    ed25519_priv_key: bytes | None = None,
    ed25519_pub_key: bytes | None = None,
) -> dict:
    if (p256_priv_key is None and ed25519_priv_key is None) or submission_stage not in _VALID_STAGES or csirt_country_code not in _EU_EEA_CSIRT_CODES:
        _stop("VEX_ERR")
    mfg = _chk_str(manufacturer_id).strip()
    _scan_r14("manufacturer_id", mfg)
    clock = compute_cra_art14_deadlines(awareness_unix_s, report_type=report_type, now_unix_s=now_unix_s, remediated_unix_s=remediated_unix_s)
    ts = clock["now_unix_s"]
    cdx = translate_cyclonedx16_to_csaf20_vex(vex_source, "cyclonedx_1_6", timestamp_unix_s=ts)
    csaf = translate_cyclonedx16_to_csaf20_vex(cdx, "csaf_2_0", timestamp_unix_s=ts)
    ovex = translate_cyclonedx16_to_csaf20_vex(csaf, "openvex_0_2_0", timestamp_unix_s=ts)
    pid = _canon_purl(product_cpe_or_purl) if type(product_cpe_or_purl) is str and product_cpe_or_purl.startswith("pkg:") else (cdx["components"][0]["purl"] if product_cpe_or_purl is None else _chk_str(product_cpe_or_purl))
    leaves = _srp_leaves(clock, cdx, csaf, ovex)
    tr = kernel.build_rfc6962_sha384_tree(leaves)
    root_b, paths = tr["root"], tr["audit_paths"]
    proofs = {
        lbl: {"leaf_index": i, "leaf_sha384": tr["leaf_hashes"][i].hex(), "audit_path_sha384": [p.hex() for p in paths[i]]}
        for i, lbl in enumerate(_SRP_LEAF_LABELS)
    }
    is_self = len(leaves) == 4
    payload = {
        "protocol_id": EU_CRA_ENGINE_PROTOCOL_ID,
        "enisa_srp_schema": "EU-CRA-2024-2847-ART14-SRP-v1",
        "csirt_country_code": csirt_country_code,
        "manufacturer_id": mfg,
        "primary_product_id": pid,
        "submission_stage": submission_stage,
        "scope": {"self_assessment": is_self, "notified_body_certified": not is_self, "regulation": "Regulation (EU) 2024/2847 Article 14", "rule_14_zero_pii": is_self},
        "art14_clock": clock,
        "artifacts": {"cyclonedx_1_6": cdx, "csaf_2_0": csaf, "openvex_0_2_0": ovex},
        "merkle_bundle": {"hash_alg": "RFC6962-SHA-384", "tree_size": 4, "root_sha384": root_b.hex(), "proofs": proofs},
    }
    msg = _SRP_SIGN_DOMAIN + kernel.canonicalize_jcs(payload)
    sigs = {}
    if p256_priv_key is not None:
        psig = kernel.ecdsa_p256_sign_low_s(p256_priv_key, msg)
        entry = {"sig_hex": psig.hex()}
        if p256_pub_key is not None:
            if not kernel.ecdsa_p256_verify_low_s(p256_pub_key, msg, psig):
                _stop("SIG_ERR")
            entry["pub_hex"] = p256_pub_key.hex() if type(p256_pub_key) is bytes else ""
        sigs["ecdsa_p256_low_s"] = entry
    if ed25519_priv_key is not None:
        esig = kernel.ed25519_sign_pure(ed25519_priv_key, msg)
        if ed25519_pub_key is not None and not kernel.ed25519_verify_pure(ed25519_pub_key, msg, esig):
            _stop("SIG_ERR")
        sigs["ed25519"] = {"sig_hex": esig.hex()} | ({"pub_hex": ed25519_pub_key.hex()} if type(ed25519_pub_key) is bytes else {})
    return {"payload": payload, "payload_jcs_sha384": hashlib.sha384(msg).hexdigest(), "signatures": sigs}


def verify_enisa_srp_dossier_packet(packet, *, p256_pub_key=None, ed25519_pub_key=None) -> dict:
    doc = _load_doc(packet)
    pl, sigs, csha = doc.get("payload", {}), doc.get("signatures", {}), doc.get("payload_jcs_sha384", "")
    sc, arts, clk, mb = pl.get("scope", {}), pl.get("artifacts", {}), pl.get("art14_clock", {}), pl.get("merkle_bundle", {})
    cdx, csaf, ovex = arts.get("cyclonedx_1_6", {}), arts.get("csaf_2_0", {}), arts.get("openvex_0_2_0", {})
    scope_ok = bool(pl.get("protocol_id") == EU_CRA_ENGINE_PROTOCOL_ID and sc.get("self_assessment") is True and sc.get("notified_body_certified") is False and pl.get("csirt_country_code") in _EU_EEA_CSIRT_CODES)
    msg = _SRP_SIGN_DOMAIN + kernel.canonicalize_jcs(pl)
    digest_ok = bool(len(csha) == 96 and hmac.compare_digest(hashlib.sha384(msg).hexdigest(), csha))
    re_clk = compute_cra_art14_deadlines(clk["awareness_unix_s"], clk["report_type"], clk["now_unix_s"], remediated_unix_s=clk.get("remediated_unix_s"))
    clock_ok = bool(kernel.canonicalize_jcs(re_clk) == kernel.canonicalize_jcs(clk))
    digs = [_ir_dig({s[1]: dict(s[5]) for s in st}, st) for _, st in (_parse_cdx16(cdx), _parse_csaf20(csaf), _parse_ovex(ovex))]
    bij_ok = bool(hmac.compare_digest(digs[0], digs[1]) and hmac.compare_digest(digs[1], digs[2]))
    leaves = _srp_leaves(clk, cdx, csaf, ovex)
    rb = bytes.fromhex(mb["root_sha384"]) if len(mb.get("root_sha384", "")) == 96 else b""
    mrk_ok = bool(
        len(rb) == 48
        and hmac.compare_digest(kernel.build_rfc6962_sha384_tree(leaves)["root"], rb)
        and all(
            kernel.verify_rfc6962_sha384_inclusion(leaves[i], rb, i, 4, [bytes.fromhex(x) for x in mb["proofs"][lb]["audit_path_sha384"]])
            for i, lb in enumerate(_SRP_LEAF_LABELS)
        )
    )
    schecks = []
    if "ecdsa_p256_low_s" in sigs and p256_pub_key is not None:
        ps_hex = sigs["ecdsa_p256_low_s"].get("sig_hex", "")
        schecks.append(len(ps_hex) == 128 and kernel.ecdsa_p256_verify_low_s(p256_pub_key, msg, bytes.fromhex(ps_hex)))
    if "ed25519" in sigs:
        ep = ed25519_pub_key if ed25519_pub_key is not None else bytes.fromhex(sigs["ed25519"].get("pub_hex", ""))
        es_hex = sigs["ed25519"].get("sig_hex", "")
        schecks.append(len(ep) == 32 and len(es_hex) == 128 and kernel.ed25519_verify_pure(ep, msg, bytes.fromhex(es_hex)))
    sigs_ok = bool(schecks) and all(schecks)
    valid = bool(scope_ok and digest_ok and clock_ok and bij_ok and mrk_ok and sigs_ok)
    return {"valid": valid, "scope_ok": scope_ok, "digest_ok": digest_ok, "clock_ok": clock_ok, "bijection_ok": bij_ok, "merkle_ok": mrk_ok, "signatures_ok": sigs_ok}


def run_self_tests() -> dict:
    sample_cdx = {
        "bomFormat": "CycloneDX", "specVersion": "1.6",
        "components": [
            {"bom-ref": "c1", "type": "library", "name": "pyyaml", "version": "6.0.1", "purl": "pkg:pypi/PyYAML@6.0.1", "hashes": [{"alg": "SHA-256", "content": "a" * 64}]},
            {"bom-ref": "c2", "type": "library", "name": "core", "version": "1.2.0", "purl": "pkg:npm/%40hu/core@1.2.0", "hashes": [{"alg": "SHA-384", "content": "b" * 96}]},
        ],
        "vulnerabilities": [
            {"id": "CVE-2026-1001", "analysis": {"state": "exploitable", "detail": "Active"}, "affects": [{"ref": "c1"}], "advisories": [{"url": "https://homouniversalis.ai/advisories/CVE-2026-1001"}]},
            {"id": "CVE-2026-1002", "analysis": {"state": "not_affected", "justification": "code_not_reachable", "detail": "Off"}, "affects": [{"ref": "c2"}]},
            {"id": "CVE-2026-1003", "analysis": {"state": "resolved", "detail": "Fixed"}, "affects": [{"ref": "c2"}]},
            {"id": "GHSA-2026-abcd", "analysis": {"state": "in_triage"}, "affects": [{"ref": "c1"}]},
        ],
    }
    t0 = 1_700_000_000
    c_v = compute_cra_art14_deadlines(t0, "actively_exploited_vulnerability", now_unix_s=t0 + 86_400)
    c_i = compute_cra_art14_deadlines(1_706_745_599, "severe_incident", now_unix_s=1_706_832_000)
    csaf = translate_cyclonedx16_to_csaf20_vex(sample_cdx, "csaf_2_0", timestamp_unix_s=t0)
    ovex = translate_cyclonedx16_to_csaf20_vex(csaf, "openvex_0_2_0", timestamp_unix_s=t0)
    cdx_rt = translate_cyclonedx16_to_csaf20_vex(ovex, "cyclonedx_1_6", timestamp_unix_s=t0)
    csaf_rt = translate_cyclonedx16_to_csaf20_vex(cdx_rt, "csaf_2_0", timestamp_unix_s=t0)
    p256_pub = bytes.fromhex("046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5")
    pkt = build_enisa_srp_dossier_packet(sample_cdx, t0, now_unix_s=t0 + 3600, csirt_country_code="ES", p256_priv_key=1, p256_pub_key=p256_pub, ed25519_priv_key=_RFC8032_SEED, ed25519_pub_key=_RFC8032_PUB)
    vr = verify_enisa_srp_dossier_packet(pkt, p256_pub_key=p256_pub, ed25519_pub_key=_RFC8032_PUB)

    def _cl(d):
        return json.loads(kernel.canonicalize_jcs(d).decode("utf-8"))

    def _kl(fn) -> bool:
        try:
            fn()
            return False
        except CostZeroStopError:
            return True

    bj, bh, bs, bp = _cl(sample_cdx), _cl(sample_cdx), _cl(sample_cdx), _cl(sample_cdx)
    del bj["vulnerabilities"][1]["analysis"]["justification"]
    bh["components"].append({"bom-ref": "c1-d", "purl": "pkg:pypi/pyyaml@6.0.1", "hashes": [{"alg": "SHA-256", "content": "c" * 64}]})
    bs["vulnerabilities"][0]["advisories"] = [{"url": "https://127.0.0.1/adv"}]
    bp["vulnerabilities"][0]["analysis"]["detail"] = "user" + "@" + "example.org"
    ts, tg, tm = _cl(pkt), _cl(pkt), _cl(pkt)
    ts["payload"]["scope"]["self_assessment"] = False
    osig = tg["signatures"]["ecdsa_p256_low_s"]["sig_hex"]
    tg["signatures"]["ecdsa_p256_low_s"]["sig_hex"] = f"{osig[:64]}{(_P256_N - int(osig[64:], 16)):064x}"
    tm["payload"]["merkle_bundle"]["proofs"]["clock"]["audit_path_sha384"][0] = "f" * 96

    muts = [
        _kl(lambda: compute_cra_art14_deadlines(True)),
        _kl(lambda: translate_cyclonedx16_to_csaf20_vex('{"bomFormat":"CycloneDX","specVersion":"1.6","v":1.5}')),
        _kl(lambda: translate_cyclonedx16_to_csaf20_vex(bj)),
        _kl(lambda: translate_cyclonedx16_to_csaf20_vex(bh)),
        _kl(lambda: translate_cyclonedx16_to_csaf20_vex(bs)),
        _kl(lambda: translate_cyclonedx16_to_csaf20_vex(bp)),
        not verify_enisa_srp_dossier_packet(ts, p256_pub_key=p256_pub)["scope_ok"],
        not verify_enisa_srp_dossier_packet(tg, p256_pub_key=p256_pub)["signatures_ok"],
        not verify_enisa_srp_dossier_packet(tm, p256_pub_key=p256_pub)["merkle_ok"],
    ]
    killed = sum(1 for x in muts if x)
    all_passed = bool(
        c_v["early_warning_24h_unix_s"] == t0 + 86_400
        and c_v["sla_ratios"]["early_warning_24h"] == "1/1"
        and c_i["final_report_iso_utc"] == "2024-02-29T23:59:59Z"
        and kernel.canonicalize_jcs(csaf) == kernel.canonicalize_jcs(csaf_rt)
        and vr["valid"]
        and killed == 9
    )
    return {"protocol_id": EU_CRA_ENGINE_PROTOCOL_ID, "all_passed": all_passed, "mutants_killed": killed, "mutants_total": len(muts)}


if __name__ == "__main__":
    r = run_self_tests()
    assert r["all_passed"] is True
    print(json.dumps(r))
