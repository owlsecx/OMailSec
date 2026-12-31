from __future__ import annotations

import csv
import html
import io
import json
import re
import subprocess
import sys
import textwrap
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List

from .colours import C, color
from .config_store import CONFIG, _APP_DIR
from .compare import published
from .constants import __author__, __version__, __website__
from .htmlkit import html_bars, html_chip, html_page, html_search, html_table, html_tiles
from .records import recommend_records, render_records
from .rendering import _vis
from .rule_registry import CATEGORIES, REF, RULES
from .ui_primitives import err, info, ok, warn

def report_to_txt(reports: List[Dict[str, Any]], minimum: str = "info") -> str:
    out = io.StringIO()
    w = out.write
    for rep in reports:
        w("=" * 72 + "\n")
        w("OMailSec " + __version__ + " — Email-Domain Authentication Audit\n")
        w("Domain    : " + rep.get("domain", "") + "\n")
        w("Generated : " + rep.get("generated", "") + "   Source: " + rep.get("source", "") + "\n")
        g = rep.get("grade", {})
        v = rep.get("verdict", {})
        w("Grade     : " + str(g.get("grade")) + " (" + str(g.get("score")) + "/100)\n")
        w("Verdict   : " + str(v.get("verdict")) + " — " + str(v.get("summary")) + "\n")
        for r in v.get("reasons", []):
            w("            • " + r + "\n")
        w("=" * 72 + "\n\nSubscores\n")
        for cat, (name, wt) in CATEGORIES.items():
            w("  " + name.ljust(26) + str(rep.get("subscores", {}).get(cat, 0)).rjust(4) + "\n")
        spf = rep.get("details", {}).get("spf", {})
        if spf.get("tree"):
            w("\nSPF include tree (" + str(spf.get("lookups", 0)) + "/10 lookups)\n")
            for ln in spf["tree"]:
                w("  " + ln + "\n")
        w("\nFindings\n")
        for f in _vis(rep, minimum):
            w("  [" + f["severity"].upper().ljust(8) + "] " + f["rule"].ljust(10) + f["title"] + "\n")
            if f["detail"]:
                for ln in textwrap.wrap(f["detail"], 66):
                    w("        " + ln + "\n")
            if f["severity"] != "pass" and f["remediation"]:
                for ln in textwrap.wrap("Fix: " + f["remediation"], 66):
                    w("        " + ln + "\n")
            if f["severity"] != "pass" and f["reference"]:
                w("        Ref: " + f["reference"] + "\n")
        for n in rep.get("notes", []):
            w("\nNote: " + n + "\n")
        w("\nRecommended records\n")
        for ln in render_records(recommend_records(rep)).splitlines():
            w("  " + ln + "\n")
        w("\n")
    return out.getvalue()

def _md_escape(s: str) -> str:
    return str(s).replace("|", "\\|").replace("\n", " ")

def report_to_md(reports: List[Dict[str, Any]], minimum: str = "info") -> str:
    lines: List[str] = []
    for rep in reports:
        g = rep.get("grade", {})
        v = rep.get("verdict", {})
        lines += ["# OMailSec report — `" + rep.get("domain", "") + "`", "",
                  "*Generated " + rep.get("generated", "") + " · OMailSec " + __version__ + " · source: "
                  + rep.get("source", "") + "*", "", "| Grade | Score | Verdict |", "|---|---|---|",
                  "| **" + str(g.get("grade")) + "** | " + str(g.get("score")) + "/100 | "
                  + _md_escape(v.get("verdict", "")) + " |", ""]
        lines += ["- " + _md_escape(r) for r in v.get("reasons", [])] + [""]
        lines += ["## Subscores", "", "| Protocol | Score | Weight |", "|---|---:|---:|"]
        for cat, (name, wt) in CATEGORIES.items():
            lines.append("| " + name + " | " + str(rep.get("subscores", {}).get(cat, 0)) + " | " + str(wt) + " |")
        lines += ["", "## Findings", "", "| Severity | Rule | Title | Detail | Remediation | Reference |",
                  "|---|---|---|---|---|---|"]
        for f in _vis(rep, minimum):
            lines.append("| " + " | ".join([f["severity"].upper(), f["rule"]] + [_md_escape(f[k]) for k in
                         ("title", "detail", "remediation", "reference")]) + " |")
        lines += ["", "## Recommended records", "", "```dns",
                  render_records(recommend_records(rep)).rstrip(), "```", ""]
    return "\n".join(lines) + "\n"

def report_to_json(reports: List[Dict[str, Any]], minimum: str = "info") -> str:
    out = []
    for rep in reports:
        r = dict(rep)
        r["findings"] = _vis(rep, minimum)
        r["recommended_records"] = [{"owner": o, "type": t, "value": v, "why": w}
                                    for o, t, v, w in recommend_records(rep)]
        out.append(r)
    return json.dumps(out if len(out) != 1 else out[0], indent=2, default=str)

def report_to_csv(reports: List[Dict[str, Any]], minimum: str = "info") -> str:
    buf = io.StringIO()
    wr = csv.writer(buf)
    wr.writerow(["domain", "grade", "score", "verdict", "rule", "category", "severity", "title",
                 "detail", "evidence", "remediation", "reference"])
    for rep in reports:
        for f in _vis(rep, minimum):
            wr.writerow([rep.get("domain"), rep.get("grade", {}).get("grade"), rep.get("grade", {}).get("score"),
                         rep.get("verdict", {}).get("verdict"), f["rule"], f["category"], f["severity"],
                         f["title"], f["detail"], f["evidence"], f["remediation"], f["reference"]])
    return buf.getvalue()

_SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note",
                "pass": "none"}
_SARIF_SCORE = {"critical": "9.5", "high": "7.5", "medium": "5.0", "low": "3.0", "info": "0.0", "pass": "0.0"}

def report_to_sarif(reports: List[Dict[str, Any]], minimum: str = "low") -> str:
    used = sorted({f["rule"] for rep in reports for f in _vis(rep, minimum) if f["severity"] != "pass"})
    rules = []
    for rid in used:
        cat, sev, title, ref, fix = RULES.get(rid, ("misc", "info", rid, "", ""))
        rules.append({
            "id": rid, "name": re.sub(r"[^A-Za-z0-9]+", "", title.title())[:60] or rid,
            "shortDescription": {"text": title},
            "fullDescription": {"text": title + ". " + fix},
            "help": {"text": fix or title, "markdown": "**Fix:** " + (fix or title) + "\n\nRef: " + REF.get(ref, ref)},
            "defaultConfiguration": {"level": _SARIF_LEVEL.get(sev, "note")},
            "properties": {"category": cat, "tags": ["email-security", cat], "security-severity": _SARIF_SCORE[sev]},
        })
    results = []
    for rep in reports:
        dom = rep.get("domain", "")
        for f in _vis(rep, minimum):
            if f["severity"] == "pass":
                continue
            results.append({
                "ruleId": f["rule"], "level": _SARIF_LEVEL.get(f["severity"], "note"),
                "message": {"text": f["title"] + (": " + f["detail"] if f["detail"] else "")},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": "dns:" + dom}},
                               "logicalLocations": [{"name": dom, "kind": "domain",
                                                     "fullyQualifiedName": dom + "/" + f["category"]}]}],
                "properties": {"severity": f["severity"], "remediation": f["remediation"],
                               "reference": f["reference"], "evidence": f["evidence"]},
            })
    doc = {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
           "runs": [{"tool": {"driver": {"name": "OMailSec", "version": __version__,
                                         "informationUri": "https://" + __website__, "rules": rules}},
                     "results": results,
                     "properties": {"grades": {r.get("domain", ""): r.get("grade", {}).get("grade")
                                               for r in reports}}}]}
    return json.dumps(doc, indent=2)

def report_to_html(reports: List[Dict[str, Any]], minimum: str = "info") -> str:
    e = html.escape
    grade_sev = {"A+": "good", "A": "good", "B": "good", "C": "low", "D": "medium", "E": "high", "F": "critical"}
    body = ""
    if len(reports) > 1:
        body += "<h2>Domains</h2>" + html_table(["Domain", "Grade", "Score", "Verdict", "Critical", "High", "Medium"], [
            [r["domain"], (html_chip(r["grade"]["grade"], grade_sev.get(r["grade"]["grade"], "info")), "n"),
             r["grade"]["score"], r["verdict"]["verdict"]] + [r["counts"][s] for s in ("critical", "high", "medium")]
            for r in reports])
    body += html_search("Filter findings…")
    for rep in reports:
        g, v = rep["grade"], rep["verdict"]
        body += f"<h2>{e(rep['domain'])}</h2>" + html_tiles(
            [("Grade", g["grade"], f"score {g['score']}/100"), ("Verdict", v["verdict"].capitalize(), v["summary"])]
            + [(s.capitalize(), rep["counts"].get(s, 0), "findings") for s in ("critical", "high", "medium", "low")])
        body += html_bars("Protocols", [(name.split(" (")[0], rep["subscores"].get(c, 0))
                                        for c, (name, _) in CATEGORIES.items()], top=100)
        records = published(rep)
        if records:
            body += "<h2>Published records</h2>" + html_table(["Record", "Value"], [[k, (e(x), "b")] for k, x in records.items()])
        body += "<h2>Findings</h2>"
        for f in _vis(rep, minimum):
            sev = "good" if f["severity"] == "pass" else f["severity"]
            body += (f'<details class="find"><summary>{html_chip(f["severity"], sev)} {e(f["rule"])} {e(f["title"])}'
                     f'</summary><p>{e(f["detail"])}</p>'
                     + (f'<p><b>Fix:</b> {e(f["remediation"])}</p>' if f["remediation"] and f["severity"] != "pass" else "")
                     + (f'<p>{e(f["reference"])}</p>' if f["reference"] else "") + "</details>\n")
        body += ('<h2>Recommended records</h2><div class="card"><pre style="margin:0;white-space:pre-wrap;'
                 f'overflow-wrap:anywhere">{e(render_records(recommend_records(rep)))}</pre></div>')
        body += "".join(f"<p>Note: {e(n)}</p>" for n in rep.get("notes", []))
    return html_page("OMailSec", __version__, f"{__author__} · {__website__}", "email domain audit",
                     [("Generated", reports[0].get("generated", "")), ("Source", reports[0].get("source", ""))], body)

_EXPORTERS = {"txt": (report_to_txt, ".txt"), "md": (report_to_md, ".md"), "json": (report_to_json, ".json"),
              "csv": (report_to_csv, ".csv"), "sarif": (report_to_sarif, ".sarif"), "html": (report_to_html, ".html")}

def export_report(reports: List[Dict[str, Any]], fmt: str, minimum: str = "info") -> str:
    fn = _EXPORTERS.get(fmt, _EXPORTERS["txt"])[0]
    return fn(reports, minimum)

# ═══════════════════════════════════════════════════════════════
# SAVE / CLIPBOARD
# ═══════════════════════════════════════════════════════════════

def _safe_name(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]", "_", name or "report")[:60]

def offer_save(result: str, default_name: str, ask_first: bool = True) -> None:
    """Ask user where to save the result with full path control."""
    print()
    if ask_first:
        save_r = input(color("  [»] Save to file? [y/N]: ", C.YELLOW)).strip().lower()
        if save_r != "y":
            return
    print()
    print(color("  ┌─ Save Location", C.YELLOW + C.BOLD))
    _sd   = CONFIG.get("save_dir", str(_APP_DIR))
    _cwd  = str(Path.cwd())
    _home = str(Path.home())
    print(f"  {color('[1]', C.GREEN)} {color('Default directory', C.WHITE)}  "
          + color(f"({_sd})", C.DIM))
    print(f"  {color('[2]', C.GREEN)} {color('Current directory', C.WHITE)}  "
          + color(f"({_cwd})", C.DIM))
    print(f"  {color('[3]', C.GREEN)} {color('Home directory', C.WHITE)}     "
          + color(f"({_home})", C.DIM))
    print(f"  {color('[4]', C.GREEN)} {color('Custom path', C.WHITE)}        "
          + color("(enter full path)", C.DIM))
    print()
    loc_ch = input(color("  [»] Choose location [1]: ", C.CYAN)).strip() or "1"
    if loc_ch == "1":
        base_dir = Path(_sd).expanduser()
    elif loc_ch == "2":
        base_dir = Path.cwd()
    elif loc_ch == "3":
        base_dir = Path.home()
    elif loc_ch == "4":
        custom = input(color("  [»] Full save path (file or directory): ", C.CYAN)).strip().strip("'\"")
        if not custom:
            err("No path entered."); return
        custom_p = Path(custom).expanduser()
        if custom_p.suffix and not custom_p.is_dir():
            _write_file(custom_p, result)
            return
        base_dir = custom_p
    else:
        warn("Invalid choice — using default directory.")
        base_dir = Path(_sd).expanduser()
    fname_r = input(color(f"  [»] Filename [{default_name}]: ", C.CYAN)).strip()
    fname   = fname_r if fname_r else default_name
    target  = base_dir / fname
    if target.exists():
        ow = input(color(f"  [!] File exists: {target}. Overwrite? [y/N]: ", C.ORANGE)).strip().lower()
        if ow != "y":
            info("Save cancelled.")
            return
    _write_file(target, result)

def _write_file(target: Path, result: str) -> bool:
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(str(result), encoding="utf-8")
        ok(f"Saved → {color(str(target.resolve()), C.CYAN)}")
        info(f"Size: {target.stat().st_size:,} bytes")
        return True
    except PermissionError:
        err(f"Permission denied: {target}")
    except OSError as e:
        err(f"OS error saving file: {e}")
    return False

def offer_clipboard(result: str) -> None:
    if not CONFIG.get("clipboard", True):
        return
    cp = input(color("  [»] Copy to clipboard? [y/N]: ", C.YELLOW)).strip().lower()
    if cp != "y":
        return
    text = result
    try:
        if sys.platform == "darwin":
            subprocess.run("pbcopy", input=text.encode(), check=True,
                           capture_output=True, timeout=5)
        elif sys.platform.startswith("linux"):
            try:
                subprocess.run(
                    ["xclip", "-selection", "clipboard"],
                    input=text.encode(), check=True, capture_output=True, timeout=5
                )
            except (FileNotFoundError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
                try:
                    subprocess.run(
                        ["xsel", "--clipboard", "--input"],
                        input=text.encode(), check=True, capture_output=True, timeout=5
                    )
                except (FileNotFoundError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
                    subprocess.run(
                        ["wl-copy"],
                        input=text.encode(), check=True, capture_output=True, timeout=5
                    )
        elif sys.platform == "win32":
            subprocess.run("clip", input=text.encode("utf-16-le"),
                           check=True, shell=True, capture_output=True, timeout=5)
        ok("Copied to clipboard.")
    except subprocess.TimeoutExpired:
        err("Clipboard timed out.")
    except Exception as e:
        err(f"Clipboard unavailable: {e}")

def offer_export(reports: List[Dict[str, Any]], label: str = "") -> None:
    """Format picker → save chooser."""
    if not reports:
        return
    print()
    if input(color("  [»] Export report? [y/N]: ", C.YELLOW)).strip().lower() != "y":
        return
    print()
    fmts = [("1", "txt", "TXT"), ("2", "md", "Markdown"), ("3", "json", "JSON"), ("4", "csv", "CSV"),
            ("5", "sarif", "SARIF 2.1.0 (CI / code-scanning)"), ("6", "html", "HTML (one page)")]
    for k, _, name in fmts:
        print(f"  {color('[' + k + ']', C.GREEN)}  {name}")
    ch = input(color("  [»] Format [1]: ", C.CYAN)).strip() or "1"
    fmt = next((f for k, f, _ in fmts if k == ch), "txt")
    ts = datetime.now().strftime("%Y%m%d-%H%M%S")
    base = "omailsec-" + _safe_name(label or reports[0].get("domain", "report")) + "-" + ts
    data = export_report(reports, fmt, CONFIG.get("min_severity", "info"))
    offer_save(data, base + _EXPORTERS[fmt][1], ask_first=False)
    offer_clipboard(data)

# ═══════════════════════════════════════════════════════════════
# INTERACTIVE HELPERS
# ═══════════════════════════════════════════════════════════════
