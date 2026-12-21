from __future__ import annotations

import re
from typing import Any, Dict, List, Tuple

from .dkim import parse_tags
from .finding import finding

def analyze_bimi(b: Dict[str, Any], dmarc: Dict[str, Any]) -> Tuple[List[Dict[str, str]], Dict[str, Any]]:
    ff: List[Dict[str, str]] = []
    det: Dict[str, Any] = {"present": False, "logo": "", "vmc": "", "score": 0}
    allrecs = [(s, r) for s, rr in (b.get("bimi") or {}).items() for r in rr]
    if not allrecs:
        ff.append(finding("BIMI001", "No default._bimi record.", ""))
        return ff, det
    sel, rec = allrecs[0]
    pt = parse_tags(rec)
    tags = pt["tags"]
    if tags.get("v") != "BIMI1" or (pt["order"] and pt["order"][0] != "v"):
        ff.append(finding("BIMI002", sel + "._bimi: v=BIMI1 must be first.", rec[:80]))
        return ff, det
    if "l" not in tags:
        ff.append(finding("BIMI002", sel + "._bimi: l= missing.", rec[:80]))
        return ff, det
    det["present"] = True
    logo = tags.get("l", "")
    vmc = tags.get("a", "")
    det["logo"], det["vmc"] = logo, vmc
    if not logo and not vmc:
        ff.append(finding("BIMI006", sel + "._bimi declines BIMI.", rec[:80]))
        return ff, det
    score = 100
    if logo and (not logo.lower().startswith("https://") or not re.search(r"\.svgz?(\?|$)", logo.lower())):
        ff.append(finding("BIMI003", "l=" + logo, rec[:80]))
        score -= 30
    if vmc:
        if not vmc.lower().startswith("https://") or not re.search(r"\.pem(\?|$)", vmc.lower()):
            ff.append(finding("BIMI003", "a=" + vmc, rec[:80]))
            score -= 20
    else:
        ff.append(finding("BIMI005", "No a= tag.", rec[:80]))
        score -= 25
    p = dmarc.get("p")
    enforced = (p == "reject" and dmarc.get("pct", 100) > 0) or (p == "quarantine" and dmarc.get("pct", 100) == 100)
    if not enforced:
        ff.append(finding("BIMI004", "DMARC p=" + str(p) + " pct=" + str(dmarc.get("pct")) + ".", ""))
        score = min(score, 20)
    if dmarc.get("effective_sub") == "none":
        ff.append(finding("BIMI004", "BIMI also requires sp≠none.", "", severity="low"))
    if score >= 75:
        ff.append(finding("BIMI100", "BIMI assertion record looks valid.", ""))
    det["score"] = max(0, score)
    return ff, det

# ═══════════════════════════════════════════════════════════════
# MX / DOMAIN ROLE
# ═══════════════════════════════════════════════════════════════
