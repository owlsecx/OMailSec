from __future__ import annotations

from typing import Any, Dict, List, Optional

from .colours import C, color
from .finding import sev_at_least, sev_label
from .finding_model import SEVERITIES
from .rule_registry import CATEGORIES
from .scoring import grade_color
from .spf import spf_flatten_hint
from .ui_primitives import _pad, hint, info, ok, print_header, section, table, warn, wrap_print
from .verdict import _VERDICTS

def score_bar(score: float, width: int = 20) -> str:
    n = int(round(width * max(0, min(100, score)) / 100.0))
    clr = C.GREEN if score >= 80 else (C.YELLOW if score >= 55 else (C.ORANGE if score >= 35 else C.RED))
    return color("█" * n, clr) + color("░" * (width - n), C.DIM)

def render_findings(rep: Dict[str, Any], categories: Optional[List[str]] = None,
                    minimum: str = "info", show_pass: bool = True, verbose: bool = True) -> None:
    ff = [f for f in rep.get("findings", []) if not categories or f["category"] in categories]
    if not show_pass:
        ff = [f for f in ff if f["severity"] != "pass"]
    shown = [f for f in ff if f["severity"] == "pass" or sev_at_least(f["severity"], minimum)]
    if not shown:
        ok("No findings at or above '" + minimum + "'.")
        return
    cats = list(CATEGORIES)
    shown.sort(key=lambda f: cats.index(f["category"]) if f["category"] in cats else 99)
    cur = None
    for f in shown:
        if f["category"] != cur:
            cur = f["category"]
            section(CATEGORIES.get(cur, (cur.upper(), 0))[0])
        print("  │ " + sev_label(f["severity"]) + " " + color(f["rule"], C.DIM) + "  "
              + color(f["title"], C.WHITE + C.BOLD))
        if f["detail"]:
            wrap_print(f["detail"], indent=6, clr=C.WHITE)
        if verbose and f["severity"] != "pass":
            if f["evidence"] and f["evidence"] not in f["detail"]:
                wrap_print("evidence: " + f["evidence"][:160], indent=6, clr=C.DIM)
            if f["remediation"]:
                wrap_print("fix: " + f["remediation"], indent=6, clr=C.GREEN)
            if f["reference"]:
                wrap_print("ref: " + f["reference"], indent=6, clr=C.BLUE)

def render_verdict(rep: Dict[str, Any]) -> None:
    v = rep.get("verdict", {})
    lvl = v.get("level", 4)
    if lvl == 5:
        section("Spoofability Verdict")
        print("  │ " + color(" " + v["verdict"] + " ", _VERDICTS[lvl][1] + C.BOLD) + "  " + v["summary"])
        return
    clr = _VERDICTS[lvl][1]
    section("Spoofability Verdict")
    print("  │ " + color(" " + v.get("verdict", "?") + " ", clr + C.BOLD) + "  "
          + color(v.get("summary", ""), C.WHITE))
    print("  │ " + color("SPF policy   : ", C.DIM) + str(v.get("spf_policy")))
    print("  │ " + color("DMARC policy : ", C.DIM) + str(v.get("dmarc_policy")) + "  pct=" + str(v.get("pct"))
          + "  subdomains=" + str(v.get("sub_policy")))
    print("  │ " + color("Subdomains   : ", C.DIM)
          + (color("spoofable", C.RED) if v.get("subdomains_spoofable") else color("protected", C.GREEN)))
    for r in v.get("reasons", []):
        print("  │   " + color("• " + r, C.ORANGE))

def render_grade(rep: Dict[str, Any]) -> None:
    g = rep.get("grade", {})
    section("Grade")
    gl = g.get("grade", "F")
    print("  │ " + color("  " + gl + "  ", grade_color(gl) + C.BOLD) + "  score "
          + color(str(g.get("score")) + "/100", C.WHITE + C.BOLD) + "   " + rep.get("domain", ""))
    for cat, (name, w) in CATEGORIES.items():
        sc = rep.get("subscores", {}).get(cat, 0)
        print("  │ " + _pad(name, 26) + " " + score_bar(sc) + " " + str(sc).rjust(3) + color("  w" + str(w), C.DIM))
    for c in g.get("caps", []):
        print("  │ " + color("cap: " + c, C.DIM))
    cnt = rep.get("counts", {})
    print("  │ " + "  ".join(sev_label(s) + " " + str(cnt.get(s, 0)) for s in SEVERITIES))

def render_records_table(rep: Dict[str, Any]) -> None:
    det = rep.get("details", {})
    section("Published Records")
    rows = []
    spf = det.get("spf", {})
    rows.append(["SPF", spf.get("record", "") or color("missing", C.RED),
                 str(spf.get("lookups", 0)) + "/10 lookups"])
    dm = det.get("dmarc", {})
    rows.append(["DMARC", dm.get("record", "") or color("missing", C.RED), "p=" + str(dm.get("p"))
                 + (" from " + dm["inherited"] if dm.get("inherited") else "")])
    for sel, d in det.get("dkim", {}).get("selectors", {}).items():
        meta = "revoked" if d.get("revoked") else (d.get("key_type", "?") + "-" + str(d.get("bits", 0)))
        rows.append(["DKIM " + sel, d.get("record", "")[:40] + "…", meta])
    sts = det.get("mtasts", {})
    rows.append(["MTA-STS", ("id=" + str(sts.get("id"))) if sts.get("present") else color("missing", C.ORANGE),
                 "mode=" + str(sts.get("mode"))])
    tr = det.get("tlsrpt", {})
    rows.append(["TLS-RPT", ",".join(tr.get("rua", [])) or color("missing", C.ORANGE), ""])
    dn = det.get("dane", {})
    rows.append(["DANE", str(len(dn.get("records", []))) + " TLSA", ", ".join(list(dn.get("hosts", {}))[:2])])
    bi = det.get("bimi", {})
    rows.append(["BIMI", bi.get("logo", "") or "—", "VMC" if bi.get("vmc") else ""])
    rows.append(["MX", ", ".join(det.get("mx", {}).get("mx", [])[:3]) or "—", det.get("mx", {}).get("role", "")])
    names = {"spf": "SPF", "dmarc": "DMARC", "mtasts": "MTA-STS", "tlsrpt": "TLS-RPT", "dane": "DANE",
             "bimi": "BIMI", "mx": "MX"}
    unread = {names.get(c, "") for c in rep.get("unchecked") or []}
    for row in rows:
        if row[0] in unread:
            row[1:] = [color("lookup failed", C.YELLOW), ""]
    table(["Record", "Value", "Notes"], rows, max_col=58)

def render_spf_tree(rep: Dict[str, Any]) -> None:
    tree = rep.get("details", {}).get("spf", {}).get("tree", [])
    if not tree:
        return
    section("SPF Include Tree")
    for ln in tree[:60]:
        print("  │ " + color(ln, C.DIM))
    for h in spf_flatten_hint(rep["details"]["spf"]):
        hint(h)

def render_overview(reports: List[Dict[str, Any]]) -> None:
    """One line per domain."""
    section("Overview")
    table(["Domain", "Grade", "Score", "Verdict", "Crit", "High", "Med"], [
        [r["domain"], color(r["grade"]["grade"], grade_color(r["grade"]["grade"])), str(r["grade"]["score"]),
         r["verdict"]["verdict"]] + [str(r["counts"].get(s, 0)) for s in ("critical", "high", "medium")]
        for r in reports])

def render_report(rep: Dict[str, Any], minimum: str = "info", verbose: bool = True,
                  show_pass: bool = True) -> None:
    print_header("OMailSec Audit — " + rep.get("domain", ""))
    info("Source: " + rep.get("source", "") + "   Generated: " + rep.get("generated", "")
         + "   (" + str(rep.get("elapsed", 0)) + "s)")
    for n in rep.get("notes", []):
        warn(n)
    render_records_table(rep)
    render_spf_tree(rep)
    render_findings(rep, minimum=minimum, verbose=verbose, show_pass=show_pass)
    render_verdict(rep)
    render_grade(rep)
    top = top_actions(rep, 5)
    if top:
        section("Top Priority Fixes")
        for i, x in enumerate(top, 1):
            print("  │ " + str(i) + ". " + sev_label(x["severity"]) + " " + x["title"])

def top_actions(rep: Dict[str, Any], n: int = 5) -> List[Dict[str, str]]:
    out: List[Dict[str, str]] = []
    seen = set()
    for f in rep.get("findings", []):
        if f["severity"] in ("critical", "high", "medium") and f["rule"] not in seen:
            seen.add(f["rule"])
            out.append(f)
        if len(out) >= n:
            break
    return out


# ═══════════════════════════════════════════════════════════════
# EXPORTS — TXT / MARKDOWN / JSON / CSV / SARIF
# ═══════════════════════════════════════════════════════════════

def _vis(rep: Dict[str, Any], minimum: str) -> List[Dict[str, str]]:
    return [f for f in rep.get("findings", []) if f["severity"] == "pass" or sev_at_least(f["severity"], minimum)]
