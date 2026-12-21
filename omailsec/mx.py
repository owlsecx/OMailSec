from __future__ import annotations

from typing import Any, Dict, List, Tuple

from .finding import finding

def analyze_mx(b: Dict[str, Any], spf: Dict[str, Any], dmarc: Dict[str, Any]
               ) -> Tuple[List[Dict[str, str]], Dict[str, Any]]:
    ff: List[Dict[str, str]] = []
    mx = b.get("mx") or []
    det: Dict[str, Any] = {"mx": [h for _, h in mx], "null_mx": False, "role": "unknown", "score": 100}
    for pref, h in mx:
        if pref < 0:
            ff.append(finding("MX003", "Unparseable MX: " + str(h), str(h)))
    if not mx:
        ff.append(finding("MX004", "No MX data.", ""))
        det["role"] = "unknown"
    nullmx = any(h in (".", "") and pref == 0 for pref, h in mx)
    det["null_mx"] = nullmx
    if nullmx:
        det["role"] = "non-mail"
        ff.append(finding("MX001", "MX 0 . published.", "0 ."))
    rec = spf.get("record", "")
    non_sending = nullmx or rec.strip().lower() in ("v=spf1 -all", "v=spf1 ~all")
    if non_sending:
        det["role"] = "non-sending"
        missing = []
        if not rec.lower().endswith("-all"):
            missing.append("SPF -all")
        if dmarc.get("p") != "reject":
            missing.append("DMARC p=reject")
        if missing:
            ff.append(finding("MX002", "Missing: " + ", ".join(missing) + ".", ""))
            det["score"] = 40
    elif mx:
        det["role"] = "mail"
    return ff, det

# ═══════════════════════════════════════════════════════════════
# SPOOFABILITY VERDICT & GRADING
# ═══════════════════════════════════════════════════════════════
