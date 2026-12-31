from __future__ import annotations

from typing import Any, Dict, List

from .colours import C
from .dkim import _POLICY_RANK

_VERDICTS = [
    ("PROTECTED",           C.GREEN + C.BOLD, "Forged From: mail is rejected by DMARC-validating receivers."),
    ("MOSTLY PROTECTED",    C.GREEN,          "Forgeries are quarantined or rejected; minor gaps remain."),
    ("PARTIALLY SPOOFABLE", C.ORANGE,         "Some forged mail will still be delivered (pct / sp / softfail)."),
    ("SPOOFABLE",           C.RED,            "Receivers will deliver forged mail — no DMARC enforcement."),
    ("TRIVIALLY SPOOFABLE", C.RED + C.BOLD,   "No effective SPF/DMARC — anyone can send as this domain."),
    ("NOT DETERMINED",      C.YELLOW,         "SPF or DMARC could not be looked up, so nothing can be said."),
]

def spoof_verdict(spf: Dict[str, Any], dkim: Dict[str, Any], dmarc: Dict[str, Any]) -> Dict[str, Any]:
    p = dmarc.get("p", "missing")
    pct = dmarc.get("pct", 100)
    sp = dmarc.get("effective_sub", p)
    spf_pol = spf.get("policy", "missing")
    spf_broken = spf.get("score", 0) <= 20
    dkim_ok = dkim.get("active", 0) > 0 and dkim.get("score", 0) >= 60
    reasons: List[str] = []
    if p in ("missing", "invalid"):
        level = 4 if (spf_pol in ("missing", "pass", "neutral", "neutral (implicit)") or spf_broken) else 3
        reasons.append("no valid DMARC record")
    elif p == "none" or pct == 0:
        level = 3
        reasons.append("DMARC p=" + p + (" pct=0" if pct == 0 else "") + " (monitor only)")
    elif p == "quarantine":
        level = 1 if pct == 100 else 2
        reasons.append("DMARC quarantine" + ("" if pct == 100 else " at pct=" + str(pct)))
    else:
        level = 0 if pct == 100 else 2
        if pct < 100:
            reasons.append("DMARC reject only at pct=" + str(pct))
    if level <= 1:
        if spf_pol in ("pass", "neutral", "neutral (implicit)") or spf_broken:
            level = max(level, 1)
            reasons.append("SPF weak/broken (" + str(spf_pol) + ") — relies on DKIM alignment")
        if not dkim_ok and spf_pol != "fail":
            level = max(level, 1)
            reasons.append("no strong DKIM key observed")
    if spf_pol == "pass":
        reasons.append("SPF +all lets anyone pass SPF")
    sub_spoofable = _POLICY_RANK.get(sp, -1) < 1 or (p == "missing")
    if sp != p and _POLICY_RANK.get(sp, 0) < _POLICY_RANK.get(p, 0):
        reasons.append("subdomain policy sp=" + str(sp))
    name, clr, desc = _VERDICTS[level]
    return {"level": level, "verdict": name, "color": clr, "summary": desc, "reasons": reasons,
            "subdomains_spoofable": sub_spoofable, "spf_policy": spf_pol, "dmarc_policy": p,
            "pct": pct, "sub_policy": sp}
