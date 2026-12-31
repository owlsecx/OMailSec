from __future__ import annotations

import re
from typing import Any, Dict, List, Tuple

from .dkim import parse_tags
from .finding import finding

def parse_sts_policy(text: str) -> Dict[str, Any]:
    pol: Dict[str, Any] = {"version": None, "mode": None, "max_age": None, "mx": [], "errors": [],
                           "unknown": []}
    for i, raw in enumerate((text or "").replace("\r\n", "\n").split("\n"), 1):
        ln = raw.strip()
        if not ln:
            continue
        if ":" not in ln:
            pol["errors"].append("line " + str(i) + ": no 'key: value' separator")
            continue
        k, v = ln.split(":", 1)
        k = k.strip().lower()
        v = v.strip()
        if k == "version":
            pol["version"] = v
        elif k == "mode":
            pol["mode"] = v.lower()
        elif k == "max_age":
            if re.match(r"^\d{1,10}$", v):
                pol["max_age"] = int(v)
            else:
                pol["errors"].append("max_age '" + v + "' is not an integer")
        elif k == "mx":
            pol["mx"].append(v.lower().rstrip("."))
        else:
            pol["unknown"].append(k)
    return pol

def mx_matches(host: str, pattern: str) -> bool:
    host = host.lower().rstrip(".")
    pattern = pattern.lower().rstrip(".")
    if pattern.startswith("*."):
        suffix = pattern[1:]
        return host.endswith(suffix) and host.count(".") == pattern.count(".")
    return host == pattern

def analyze_mtasts(b: Dict[str, Any]) -> Tuple[List[Dict[str, str]], Dict[str, Any]]:
    ff: List[Dict[str, str]] = []
    det: Dict[str, Any] = {"present": False, "mode": None, "max_age": None, "id": None, "score": 0, "mx": []}
    dom = b.get("domain") or "<domain>"
    recs = [r for r in b.get("sts_txt") or [] if r.lower().startswith("v=stsv1")]
    if not recs:
        if b.get("sts_txt"):
            ff.append(finding("STS002", "Record does not start with v=STSv1: " + b["sts_txt"][0][:80],
                              b["sts_txt"][0]))
        ff.append(finding("STS001", "No v=STSv1 record at _mta-sts." + dom + "; inbound SMTP TLS can be "
                          "downgraded by an active attacker.", ""))
        return ff, det
    det["present"] = True
    if len(recs) > 1:
        ff.append(finding("STS002", "Multiple v=STSv1 records — senders treat MTA-STS as absent.", ""))
    pt = parse_tags(recs[0])
    sid = pt["tags"].get("id", "")
    det["id"] = sid
    if not re.match(r"^[A-Za-z0-9]{1,32}$", sid):
        ff.append(finding("STS002", "id='" + sid + "' must be 1–32 alphanumerics.", recs[0]))
    pol_text = b.get("sts_policy")
    if not pol_text:
        ff.append(finding("STS003", "Policy file not provided" +
                          (" / fetch failed" if b.get("source") in ("live", "mixed") else
                           " (paste it inside an @mta-sts-policy … @end block)") + ".", "",
                          severity="medium" if b.get("source") in ("live", "mixed") else "info"))
        det["score"] = 40
        return ff, det
    pol = parse_sts_policy(pol_text)
    det.update(mode=pol["mode"], max_age=pol["max_age"], mx=pol["mx"])
    probs = list(pol["errors"])
    if pol["version"] != "STSv1":
        probs.append("version must be STSv1 (got " + str(pol["version"]) + ")")
    if pol["mode"] not in ("enforce", "testing", "none"):
        probs.append("mode must be enforce|testing|none (got " + str(pol["mode"]) + ")")
    if pol["max_age"] is None:
        probs.append("max_age missing")
    if not pol["mx"] and pol["mode"] != "none":
        probs.append("no mx: lines")
    if pol["unknown"]:
        probs.append("unknown keys: " + ", ".join(pol["unknown"]))
    for pr in probs:
        ff.append(finding("STS007", pr + ".", ""))
    score = 0
    if pol["mode"] == "enforce":
        score = 100
        ff.append(finding("STS100", "mode: enforce.", ""))
    elif pol["mode"] == "testing":
        score = 60
        ff.append(finding("STS004", "mode: testing (failures are only reported).", ""))
    elif pol["mode"] == "none":
        score = 15
        ff.append(finding("STS005", "mode: none.", ""))
    ma = pol["max_age"]
    if ma is not None:
        if ma > 31557600:
            ff.append(finding("STS007", "max_age " + str(ma) + " exceeds 31557600.", ""))
        elif ma < 86400:
            ff.append(finding("STS006", "max_age " + str(ma) + "s (< 1 day).", "", severity="medium"))
            score -= 20
        elif ma < 604800:
            ff.append(finding("STS006", "max_age " + str(ma) + "s (< 1 week).", ""))
            score -= 10
    mxhosts = [h for _, h in b.get("mx") or [] if h and h != "."]
    if mxhosts and pol["mx"]:
        for h in mxhosts:
            if not any(mx_matches(h, pat) for pat in pol["mx"]):
                ff.append(finding("STS008", "MX '" + h + "' matches no policy pattern ("
                                  + ", ".join(pol["mx"]) + ").", h,
                                  severity="high" if pol["mode"] == "enforce" else "medium"))
                score -= 30
    if probs:
        score = min(score, 30)
    det["score"] = max(0, min(100, score))
    return ff, det

def analyze_tlsrpt(b: Dict[str, Any], sts_present: bool = False) -> Tuple[List[Dict[str, str]], Dict[str, Any]]:
    ff: List[Dict[str, str]] = []
    det: Dict[str, Any] = {"present": False, "rua": [], "score": 0}
    recs = [r for r in b.get("tlsrpt") or [] if r.lower().startswith("v=tlsrptv1")]
    if not recs:
        if b.get("tlsrpt"):
            ff.append(finding("TLSRPT002", "Record does not start with v=TLSRPTv1.", b["tlsrpt"][0][:80]))
        ff.append(finding("TLSRPT001", "No v=TLSRPTv1 record at _smtp._tls." + (b.get("domain") or "<domain>")
                          + ".", "", severity="medium" if sts_present else "low"))
        return ff, det
    if len(recs) > 1:
        ff.append(finding("TLSRPT003", str(len(recs)) + " records.", ""))
    pt = parse_tags(recs[0])
    rua = pt["tags"].get("rua", "")
    uris = [u.strip() for u in rua.split(",") if u.strip()]
    det["rua"] = uris
    if not uris:
        ff.append(finding("TLSRPT002", "rua= missing.", recs[0]))
        return ff, det
    bad = [u for u in uris if not re.match(r"^(mailto:[^@\s]+@[^@\s]+|https://\S+)$", u, re.I)]
    if bad:
        ff.append(finding("TLSRPT002", "Invalid rua URI(s): " + ", ".join(bad) + ".", recs[0]))
        det["score"] = 40
    else:
        det["present"] = True
        det["score"] = 100
        ff.append(finding("TLSRPT100", "rua=" + rua + ".", ""))
    return ff, det

# ═══════════════════════════════════════════════════════════════
# DANE / TLSA (RFC 6698 / 7671 / 7672)
# ═══════════════════════════════════════════════════════════════
