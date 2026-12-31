from __future__ import annotations

import concurrent.futures as cf
import time
from typing import Any, Dict, List, Optional

from .bimi import analyze_bimi
from .bundle import merge_bundles, new_bundle, normalize_domain
from .constants import __version__
from .dane import analyze_dane
from .dkim import analyze_dkim
from .dmarc import analyze_dmarc
from .dns import dns_tool, live_bundle
from .finding import finding, sort_findings
from .finding_model import SEVERITIES
from .mtasts import analyze_mtasts, analyze_tlsrpt
from .mx import analyze_mx
from .resolver import Resolver
from .scoring import compute_grade
from .spf import analyze_spf
from .ui_primitives import stamp
from .verdict import _VERDICTS, spoof_verdict

UNKNOWN_LEVEL = 5

# kind of lookup → (category, rule that would wrongly say "missing")
_MISSING_RULE = {"apex": ("spf", "SPF001"), "dkim": ("dkim", "DKIM001"), "dmarc": ("dmarc", "DMARC001"),
                 "sts": ("mtasts", "STS001"), "tlsrpt": ("tlsrpt", "TLSRPT001"), "tlsa": ("dane", "DANE001"),
                 "bimi": ("bimi", "BIMI001"), "mx": ("mx", "MX004")}

def _mark_unchecked(rep: Dict[str, Any], failed: set) -> None:
    """A lookup that failed must not be reported as a missing record."""
    for kind in failed:
        cat, rule = _MISSING_RULE[kind]
        if any(f["rule"] == rule for f in rep["findings"]):
            rep["findings"] = [f for f in rep["findings"] if f["rule"] != rule]
            rep["findings"].append(dict(finding("DNS001", "The records of this protocol could not be read."),
                                        category=cat))
    rep["unchecked"] = sorted(_MISSING_RULE[k][0] for k in failed)

def audit_bundle(b: Dict[str, Any], live_includes: bool = False) -> Dict[str, Any]:
    """Run every analyser over a record bundle. Never raises."""
    t0 = time.time()
    rep: Dict[str, Any] = {"tool": "OMailSec", "version": __version__, "domain": b.get("domain") or "(unnamed)",
                           "generated": stamp(), "source": b.get("source", "offline"),
                           "notes": list(b.get("notes", [])), "findings": [], "details": {}, "subscores": {}}
    analysers = []
    try:
        res = Resolver(b, live=live_includes)
        f, d = analyze_spf(b, res)
        analysers.append(("spf", f, d))
        f, d = analyze_dkim(b)
        analysers.append(("dkim", f, d))
        f, dm = analyze_dmarc(b)
        analysers.append(("dmarc", f, dm))
        f, ds = analyze_mtasts(b)
        analysers.append(("mtasts", f, ds))
        f, d = analyze_tlsrpt(b, ds.get("present", False))
        analysers.append(("tlsrpt", f, d))
        f, d = analyze_dane(b)
        analysers.append(("dane", f, d))
        f, d = analyze_bimi(b, dm)
        analysers.append(("bimi", f, d))
        f, d = analyze_mx(b, analysers[0][2], dm)
        analysers.append(("mx", f, d))
    except Exception as e:  # defensive: a parser bug must never kill an audit
        rep["notes"].append("internal analyser error: " + type(e).__name__ + ": " + str(e))
    for cat, f, d in analysers:
        rep["findings"].extend(f)
        rep["details"][cat] = d
        rep["subscores"][cat] = int(d.get("score", 0))
    det = rep["details"]
    v = spoof_verdict(det.get("spf", {}), det.get("dkim", {}), det.get("dmarc", {}))
    failed = set(b.get("failed") or [])
    _mark_unchecked(rep, failed)
    if failed & {"apex", "dmarc"}:
        name, clr, text = _VERDICTS[UNKNOWN_LEVEL]
        v = dict(v, level=UNKNOWN_LEVEL, verdict=name, color=clr, summary=text, reasons=["DNS lookup failed"],
                 subdomains_spoofable=False)
    rep["verdict"] = {k: val for k, val in v.items() if k != "color"}
    if v["level"] in (3, 4):
        rep["findings"].append(finding("SPOOF001", v["summary"] + " Reasons: " + "; ".join(v["reasons"]) + ".", ""))
    if v["subdomains_spoofable"] and v["level"] < 3:
        rep["findings"].append(finding("SPOOF002", "Effective subdomain policy: " + str(v["sub_policy"]) + ".", ""))
    # DANE / BIMI are optional extras: absent ≠ penalty beyond their small weight
    if not det.get("dane", {}).get("present"):
        rep["subscores"]["dane"] = 50
    if not det.get("bimi", {}).get("present"):
        rep["subscores"]["bimi"] = 60
    rep["findings"] = sort_findings(rep["findings"])
    rep["grade"] = compute_grade(rep["subscores"], rep["findings"], v)
    rep["counts"] = {s: sum(1 for f in rep["findings"] if f["severity"] == s) for s in SEVERITIES}
    rep["elapsed"] = round(time.time() - t0, 3)
    return rep

def audit_domains(domains: List[str], selectors: Optional[List[str]] = None,
                  progress: Optional[Any] = None) -> List[Dict[str, Any]]:
    """Live audits of several domains, four at a time, in the given order."""
    out: List[Dict[str, Any]] = []
    with cf.ThreadPoolExecutor(max_workers=4) as ex:
        for rep in ex.map(lambda d: audit_domain(d, True, None, selectors), domains):
            out.append(rep)
            if progress:
                progress(len(out), len(domains), rep["domain"])
    return out

def audit_domain(domain: str, live: bool = True, extra: Optional[Dict[str, Any]] = None,
                 selectors: Optional[List[str]] = None, progress: Optional[Any] = None) -> Dict[str, Any]:
    d = normalize_domain(domain)
    if live and dns_tool():
        b = live_bundle(d, selectors, progress)
    else:
        b = new_bundle(d)
        if live:
            b["notes"].append("live lookup requested but dig/nslookup not available — offline only")
    if extra:
        if not extra.get("domain"):
            extra["domain"] = d
        b = merge_bundles(b, extra)
    return audit_bundle(b, live_includes=live and b.get("source") in ("live", "mixed"))


# ═══════════════════════════════════════════════════════════════
# DEMO RECORD SETS (self-test)
# ═══════════════════════════════════════════════════════════════
