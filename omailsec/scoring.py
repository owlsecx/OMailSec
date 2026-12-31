from __future__ import annotations

from typing import Any, Dict, List

from .colours import C
from .finding_model import _SEV_PENALTY
from .rule_registry import CATEGORIES

def _letter(score: float) -> str:
    if score >= 95: return "A+"
    if score >= 88: return "A"
    if score >= 78: return "B"
    if score >= 65: return "C"
    if score >= 50: return "D"
    if score >= 35: return "E"
    return "F"

_GRADE_COLOR = {"A+": C.GREEN + C.BOLD, "A": C.GREEN, "B": C.GREEN, "C": C.YELLOW,
                "D": C.ORANGE, "E": C.RED, "F": C.RED + C.BOLD}
_GRADE_ORDER = ["F", "E", "D", "C", "B", "A", "A+"]

def grade_color(g: str) -> str:
    return _GRADE_COLOR.get(g, C.WHITE)

def compute_grade(subscores: Dict[str, int], findings: List[Dict[str, str]],
                  verdict: Dict[str, Any]) -> Dict[str, Any]:
    total_w = sum(w for _, w in CATEGORIES.values())
    weighted = sum(subscores.get(cat, 0) * w for cat, (_, w) in CATEGORIES.items()) / float(total_w)
    penalty = 0
    for f in findings:
        if f["severity"] in ("critical", "high"):
            penalty += _SEV_PENALTY[f["severity"]] // 5
    score = max(0.0, weighted - penalty)
    caps: List[str] = []
    level = verdict.get("level", 4)
    if level == 5:
        return {"score": 0.0, "grade": "?", "caps": ["no grade: SPF or DMARC could not be looked up"]}
    cap_by_level = {0: 100, 1: 87, 2: 70, 3: 45, 4: 25}
    if score > cap_by_level[level]:
        score = float(cap_by_level[level])
        caps.append("capped by spoofability verdict (" + verdict["verdict"] + ")")
    if any(f["severity"] == "critical" for f in findings) and score > 49:
        score = 49.0
        caps.append("critical finding present")
    g = _letter(score)
    aplus_ok = (level == 0 and subscores.get("spf", 0) >= 100 and subscores.get("dkim", 0) >= 95
                and subscores.get("mtasts", 0) >= 90 and subscores.get("tlsrpt", 0) >= 100)
    if g == "A+" and not aplus_ok:
        g = "A"
        caps.append("A+ requires SPF -all, DMARC reject, DKIM ≥2048, MTA-STS enforce and TLS-RPT")
    return {"score": round(score, 1), "grade": g, "caps": caps}

# ═══════════════════════════════════════════════════════════════
# AUDIT ORCHESTRATION
# ═══════════════════════════════════════════════════════════════
