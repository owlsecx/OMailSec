from __future__ import annotations

import csv
import io
import json
from pathlib import Path
from typing import Any, Dict, List

from .colours import C, color
from .constants import __author__, __version__, __website__
from .finding import sev_label, sort_findings
from .htmlkit import html_chip, html_page, html_table, html_tiles
from .ui_primitives import ok, print_header, section

# ═══════════════════════════════════════════════════════════════
# COMPARISON OF TWO REPORTS
# ═══════════════════════════════════════════════════════════════

def load_reports(path: str) -> List[Dict[str, Any]]:
    """Read a saved JSON report (one or several domains); raises ValueError / OSError."""
    try:
        doc = json.loads(Path(path).expanduser().read_text(encoding="utf-8"))
    except ValueError as e:
        raise ValueError(f"{path}: not valid JSON ({e})") from None
    reps = doc if isinstance(doc, list) else [doc]
    if not reps or not all(isinstance(r, dict) and r.get("tool") == "OMailSec" and "details" in r for r in reps):
        raise ValueError(f"{path}: not an OMailSec JSON report")
    return reps

def published(rep: Dict[str, Any]) -> Dict[str, str]:
    """The published records of a report, name → value."""
    d = rep["details"]
    out = {"SPF": d.get("spf", {}).get("record", ""), "DMARC": d.get("dmarc", {}).get("record", ""),
           "MX": ", ".join(sorted(d.get("mx", {}).get("mx", []))),
           "TLS-RPT": ", ".join(d.get("tlsrpt", {}).get("rua", []))}
    sts = d.get("mtasts", {})
    out["MTA-STS"] = f"mode={sts.get('mode')} mx={', '.join(sts.get('mx') or [])}" if sts.get("present") else ""
    for sel, k in d.get("dkim", {}).get("selectors", {}).items():
        out["DKIM " + sel] = k.get("record", "")
    tlsa: Dict[str, List[str]] = {}
    for t in d.get("dane", {}).get("records", []):
        tlsa.setdefault("TLSA " + t["owner"], []).append(f"{t['usage']} {t['selector']} {t['mtype']} {t['data'][:16]}…")
    out.update({k: ", ".join(sorted(v)) for k, v in tlsa.items()})      # DNS answers come in any order
    return {k: v for k, v in out.items() if v}

def compare_reports(old: List[Dict[str, Any]], new: List[Dict[str, Any]]) -> Dict[str, Any]:
    a, b = ({r["domain"]: r for r in x} for x in (old, new))
    domains = []
    for name in sorted(set(a) & set(b)):
        x, y = a[name], b[name]
        # what one run could not look up is neither new nor gone
        skip = set(x.get("unchecked") or []) | set(y.get("unchecked") or [])
        issues = [{(f["rule"]): f for f in r["findings"] if f["severity"] not in ("pass", "info")
                   and f["category"] not in skip} for r in (x, y)]
        px, py = published(x), published(y)
        prefix = {"spf": "SPF", "dmarc": "DMARC", "mx": "MX", "tlsrpt": "TLS-RPT", "mtasts": "MTA-STS",
                  "dkim": "DKIM", "dane": "TLSA"}
        unread = tuple(prefix[c] for c in skip if c in prefix)
        changes = [{"record": k, "old": px.get(k, ""), "new": py.get(k, "")} for k in sorted(set(px) | set(py))
                   if px.get(k) != py.get(k) and not (unread and k.startswith(unread))]
        domains.append({
            "domain": name, "old_grade": x["grade"]["grade"], "new_grade": y["grade"]["grade"],
            "old_verdict": x["verdict"]["verdict"], "new_verdict": y["verdict"]["verdict"], "records": changes,
            "added": sort_findings([f for k, f in issues[1].items() if k not in issues[0]]),
            "resolved": sort_findings([f for k, f in issues[0].items() if k not in issues[1]]),
            "unchecked": sorted(skip)})
    return {"tool": "OMailSec", "version": __version__, "type": "comparison",
            "old": old[0].get("generated", ""), "new": new[0].get("generated", ""), "domains": domains,
            "only_old": sorted(set(a) - set(b)), "only_new": sorted(set(b) - set(a))}

def is_unchanged(d: Dict[str, Any]) -> bool:
    return not (d["records"] or d["added"] or d["resolved"])

def render_diff(diff: Dict[str, Any]) -> None:
    print_header("OMailSec Comparison")
    print("  Old: " + diff["old"] + "\n  New: " + diff["new"])
    for d in diff["domains"]:
        section(f"{d['domain']}   grade {d['old_grade']} → {d['new_grade']}   {d['new_verdict']}")
        if is_unchanged(d):
            ok("No differences.")
        for c in d["records"]:
            print("  │ " + color(c["record"], C.CYAN))
            print("  │   - " + color(c["old"] or "(none)", C.RED))
            print("  │   + " + color(c["new"] or "(none)", C.GREEN))
        for key, title in (("added", "new"), ("resolved", "resolved")):
            for f in d[key]:
                print(f"  │ {title:<9}{sev_label(f['severity'])} {f['rule']}  {f['title']}")
        if d["unchecked"]:
            print(color("  │ not compared, a lookup failed: " + ", ".join(d["unchecked"]), C.YELLOW))
    for key, title in (("only_old", "Only in the old report"), ("only_new", "Only in the new report")):
        if diff[key]:
            section(title); print("  │ " + ", ".join(diff[key]))

def diff_to_txt(diff: Dict[str, Any]) -> str:
    lines = [f"OMailSec {__version__} — comparison", "Old: " + diff["old"], "New: " + diff["new"]]
    for d in diff["domains"]:
        lines += ["", f"{d['domain']}  grade {d['old_grade']} -> {d['new_grade']}  {d['new_verdict']}", "-" * 70]
        for c in d["records"]:
            lines += [c["record"], "  - " + (c["old"] or "(none)"), "  + " + (c["new"] or "(none)")]
        lines += [f"{t} [{f['severity'].upper()}] {f['rule']} {f['title']}"
                  for k, t in (("added", "NEW"), ("resolved", "RESOLVED")) for f in d[k]]
        if is_unchanged(d):
            lines.append("no differences")
    lines += [f"{t}: {', '.join(diff[k])}" for k, t in (("only_old", "Only old"), ("only_new", "Only new")) if diff[k]]
    return "\n".join(lines) + "\n"

def diff_to_md(diff: Dict[str, Any]) -> str:
    return "# OMailSec comparison\n\n```\n" + diff_to_txt(diff) + "```\n"

def diff_to_json(diff: Dict[str, Any]) -> str:
    return json.dumps(diff, indent=2)

def diff_to_csv(diff: Dict[str, Any]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["domain", "change", "item", "old", "new"])
    for d in diff["domains"]:
        w.writerow([d["domain"], "grade", "", d["old_grade"], d["new_grade"]])
        for c in d["records"]:
            w.writerow([d["domain"], "record", c["record"], c["old"], c["new"]])
        for key in ("added", "resolved"):
            for f in d[key]:
                w.writerow([d["domain"], key, f["rule"], "" if key == "added" else f["title"],
                            f["title"] if key == "added" else ""])
    return buf.getvalue()

def diff_to_html(diff: Dict[str, Any]) -> str:
    changed = [d for d in diff["domains"] if not is_unchanged(d)]
    body = html_tiles([("Domains", len(diff["domains"]), "in both reports"), ("Changed", len(changed), ""),
                       ("New findings", sum(len(d["added"]) for d in changed), ""),
                       ("Resolved", sum(len(d["resolved"]) for d in changed), "")])
    for d in diff["domains"]:
        body += f"<h2>{d['domain']} — grade {d['old_grade']} → {d['new_grade']}</h2>"
        if is_unchanged(d):
            body += "<p>No differences.</p>"
        if d["records"]:
            body += html_table(["Record", "Old", "New"], [[c["record"], c["old"] or "(none)", c["new"] or "(none)"]
                                                           for c in d["records"]])
        rows = [[t, (html_chip(f["severity"], f["severity"]), "n"), f["rule"], f["title"]]
                for k, t in (("added", "new"), ("resolved", "resolved")) for f in d[k]]
        if rows:
            body += "<p></p>" + html_table(["Change", "Severity", "Rule", "Finding"], rows)
    return html_page("OMailSec", __version__, f"{__author__} · {__website__}", "comparison",
                     [("Old", diff["old"]), ("New", diff["new"])], body)

DIFF_FORMATS = {"txt": diff_to_txt, "md": diff_to_md, "json": diff_to_json, "csv": diff_to_csv, "html": diff_to_html}
