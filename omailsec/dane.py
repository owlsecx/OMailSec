from __future__ import annotations

import re
from typing import Any, Dict, List, Tuple

from .finding import finding

_TLSA_USAGE = {0: "PKIX-TA", 1: "PKIX-EE", 2: "DANE-TA", 3: "DANE-EE"}
_TLSA_SEL = {0: "Cert", 1: "SPKI"}
_TLSA_MT = {0: "Full", 1: "SHA-256", 2: "SHA-512"}

def parse_tlsa(rdata: str) -> Dict[str, Any]:
    r: Dict[str, Any] = {"ok": False, "usage": None, "selector": None, "mtype": None, "data": "", "error": ""}
    parts = (rdata or "").split()
    if len(parts) < 4:
        r["error"] = "expected 4 fields"
        return r
    try:
        u, s, m = int(parts[0]), int(parts[1]), int(parts[2])
    except ValueError:
        r["error"] = "usage/selector/matching-type must be integers"
        return r
    data = "".join(parts[3:]).lower()
    r.update(usage=u, selector=s, mtype=m, data=data)
    if u not in _TLSA_USAGE:
        r["error"] = "usage " + str(u) + " out of range"
    elif s not in _TLSA_SEL:
        r["error"] = "selector " + str(s) + " out of range"
    elif m not in _TLSA_MT:
        r["error"] = "matching type " + str(m) + " out of range"
    elif not re.match(r"^[0-9a-f]+$", data) or len(data) % 2:
        r["error"] = "certificate data is not even-length hex"
    else:
        r["ok"] = True
    return r

def analyze_dane(b: Dict[str, Any]) -> Tuple[List[Dict[str, str]], Dict[str, Any]]:
    ff: List[Dict[str, str]] = []
    det: Dict[str, Any] = {"records": [], "hosts": {}, "score": 0, "present": False}
    tl = b.get("tlsa") or []
    if not tl:
        ff.append(finding("DANE001", "No TLSA records provided/found for _25._tcp.<mx>.", ""))
        return ff, det
    det["present"] = True
    good = 0
    for owner, rd in tl:
        p = parse_tlsa(rd)
        p["owner"] = owner
        det["records"].append(p)
        det["hosts"].setdefault(owner, 0)
        det["hosts"][owner] += 1
        ev = owner + " TLSA " + rd[:40]
        if not owner.startswith("_25._tcp."):
            ff.append(finding("DANE002", owner + ": SMTP TLSA owner should be _25._tcp.<mx-host>.", ev,
                              severity="low"))
        if not p["ok"]:
            ff.append(finding("DANE002", owner + ": " + p["error"] + ".", ev))
            continue
        want = {1: 64, 2: 128}.get(p["mtype"])
        if want and len(p["data"]) != want:
            ff.append(finding("DANE003", owner + ": " + _TLSA_MT[p["mtype"]] + " needs " + str(want)
                              + " hex chars, got " + str(len(p["data"])) + ".", ev))
            continue
        if p["usage"] in (0, 1):
            ff.append(finding("DANE004", owner + ": usage " + str(p["usage"]) + " ("
                              + _TLSA_USAGE[p["usage"]] + ").", ev))
        if p["mtype"] == 0 or (p["selector"] == 0 and p["usage"] == 3):
            ff.append(finding("DANE005", owner + ": " + str(p["usage"]) + " " + str(p["selector"]) + " "
                              + str(p["mtype"]) + ".", ev))
        good += 1
    for owner, n in det["hosts"].items():
        if n == 1:
            ff.append(finding("DANE007", owner + " has one TLSA record.", owner))
    mxhosts = [h for _, h in b.get("mx") or [] if h and h != "."]
    covered = {o[len("_25._tcp."):] for o in det["hosts"] if o.startswith("_25._tcp.")}
    for h in mxhosts:
        if h not in covered and covered:
            ff.append(finding("DANE001", "MX " + h + " has no TLSA while other MX hosts do — "
                              "DANE senders will fail closed only for covered hosts.", h, severity="low"))
    if b.get("dnssec") is True:
        sec = 100
    elif b.get("dnssec") is False:
        ff.append(finding("DANE006", "Resolver did not set the AD flag — TLSA will be ignored.", "",
                          severity="medium"))
        sec = 30
    else:
        ff.append(finding("DANE006", "DNSSEC status not provided.", ""))
        sec = 80
    if good and good == len(tl):
        ff.append(finding("DANE100", str(good) + " TLSA record(s) valid.", ""))
    det["score"] = int(min(sec, 100 * good / max(1, len(tl))))
    return ff, det

# ═══════════════════════════════════════════════════════════════
# BIMI
# ═══════════════════════════════════════════════════════════════
