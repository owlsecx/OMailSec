from __future__ import annotations

from typing import Dict, List, Optional

from .colours import C, color
from .finding_model import _SEV_COLOR, _SEV_RANK
from .rule_registry import CATEGORIES, REF, RULES

def finding(rule: str, detail: str = "", evidence: str = "",
            severity: Optional[str] = None, extra_fix: str = "") -> Dict[str, str]:
    cat, sev, title, ref, fix = RULES.get(rule, ("misc", "info", rule, "", ""))
    if extra_fix:
        fix = (fix + " " + extra_fix).strip()
    return {"rule": rule, "category": cat, "severity": severity or sev, "title": title,
            "detail": detail, "evidence": evidence[:300], "reference": REF.get(ref, ref),
            "remediation": fix}

def sev_label(sev: str) -> str:
    s = (sev or "info").lower()
    tag = s.upper() if s != "pass" else "PASS"
    return color("[" + tag.center(8) + "]", _SEV_COLOR.get(s, C.WHITE))

def sev_at_least(sev: str, minimum: str) -> bool:
    return _SEV_RANK.get(sev, 0) >= _SEV_RANK.get(minimum, 0)

def sort_findings(ff: List[Dict[str, str]]) -> List[Dict[str, str]]:
    cats = list(CATEGORIES)
    return sorted(ff, key=lambda f: (-_SEV_RANK.get(f["severity"], 0),
                                     cats.index(f["category"]) if f["category"] in cats else 99,
                                     f["rule"]))


# ═══════════════════════════════════════════════════════════════
# RECORD BUNDLE — OFFLINE INPUT PARSING
# ═══════════════════════════════════════════════════════════════
#
# A "bundle" holds every published record for one domain:
#   spf        : [TXT strings starting v=spf1 at apex]
#   apex_txt   : [all apex TXT strings]
#   spf_rr99   : [records from the obsolete SPF RR type]
#   dmarc      : [TXT at _dmarc.<domain>]
#   dkim       : {selector: [TXT]}
#   sts_txt    : [TXT at _mta-sts.<domain>]
#   sts_policy : str  (contents of mta-sts.txt)
#   tlsrpt     : [TXT at _smtp._tls.<domain>]
#   tlsa       : [(owner, "u s m data")]
#   bimi       : {selector: [TXT]}
#   mx         : [(pref, host)]
#   foreign    : {name: [TXT]}   (records of other names; used for SPF include expansion)
#   dnssec     : None | bool     (AD flag observed on live lookup)
#   source     : "offline" | "live" | "mixed" | "demo"
