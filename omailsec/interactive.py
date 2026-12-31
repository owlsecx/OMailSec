from __future__ import annotations

import concurrent.futures as cf
import ipaddress
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .audit import audit_bundle, audit_domains
from .bundle import bundle_summary, domain_list, merge_bundles, new_bundle, normalize_domain, parse_bundle, valid_domain
from .colours import C, color, no_color
from .compare import compare_reports, diff_to_html, load_reports, render_diff
from .config_store import CONFIG, _CONFIG_FILE, _DEFAULT_CONFIG, save_config
from .constants import __author__, __license__, __version__, __website__
from .demo import demo_bundle
from .dns import dns_tool, live_bundle
from .exports import _safe_name, offer_clipboard, offer_export, offer_save
from .finding import sev_label
from .finding_model import SEVERITIES
from .records import recommend_records, render_records
from .rendering import render_findings, render_grade, render_overview, render_report, render_spf_tree, render_verdict, score_bar
from .rule_registry import CATEGORIES, REF, RULES
from .ui_primitives import _pad, ask, confirm, err, hint, info, ok, print_header, progress_bar, section, table, warn

_LAST: Dict[str, Any] = {"report": None, "bundle": None}

def read_multiline(prompt: str) -> str:
    info(prompt)
    hint("Finish with a line containing only 'END' (or two empty lines). Ctrl-D also ends input.")
    lines: List[str] = []
    blanks = 0
    while True:
        try:
            ln = input(color("  │ ", C.DIM))
        except EOFError:
            break
        if ln.strip().upper() == "END":
            break
        if not ln.strip():
            blanks += 1
            if blanks >= 2:
                break
        else:
            blanks = 0
        lines.append(ln)
    return "\n".join(lines).strip()

def read_records_interactive() -> Optional[Dict[str, Any]]:
    print()
    print(f"  {color('[1]', C.GREEN)}  Paste records (zone / dig / key: value / JSON)")
    print(f"  {color('[2]', C.GREEN)}  Load records from a file")
    print(f"  {color('[B]', C.RED)}  Back")
    ch = ask("Choose", "1").upper()
    if ch == "B":
        return None
    if ch == "2":
        path = ask("Path to record file").strip("'\"")
        if not path:
            err("No path entered."); return None
        try:
            text = Path(path).expanduser().read_text(encoding="utf-8", errors="replace")
        except OSError as e:
            err("Cannot read file: " + str(e)); return None
    else:
        text = read_multiline("Paste the domain's published records:")
    if not text:
        err("Nothing provided."); return None
    b = parse_bundle(text)
    if not b["domain"]:
        b = parse_bundle(text, ask("Domain name these records belong to", "example.com"))
    return b

def _ask_domain() -> Optional[str]:
    d = normalize_domain(ask("Domain (e.g. example.com)"))
    if not d:
        err("No domain entered."); return None
    if not valid_domain(d):
        err("'" + d + "' is not a valid domain name."); return None
    return d

def _progress_cb(done: int, total: int, label: str) -> None:
    if no_color():
        return
    sys.stdout.write("\r" + progress_bar(done, total, 26, label[:34].ljust(34)))
    sys.stdout.flush()
    if done >= total:
        sys.stdout.write("\r" + " " * 80 + "\r")

def _run_with_spinner(fn: Any, *a: Any, **kw: Any) -> Any:
    t0 = time.time()
    with cf.ThreadPoolExecutor(max_workers=1) as ex:
        fut = ex.submit(fn, *a, **kw)
        frames = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"
        i = 0
        while not fut.done():
            if not no_color():
                sys.stdout.write(f"\r  {color(frames[i % len(frames)], C.CYAN)} "
                                 f"{color(f'working… {time.time()-t0:4.1f}s', C.DIM)}")
                sys.stdout.flush()
            i += 1
            time.sleep(0.1)
        if not no_color():
            sys.stdout.write("\r" + " " * 40 + "\r")
        return fut.result()

def _remember(rep: Dict[str, Any], b: Optional[Dict[str, Any]] = None) -> None:
    _LAST["report"] = rep
    if b is not None:
        _LAST["bundle"] = b

def _get_bundle_for_module() -> Optional[Dict[str, Any]]:
    """Reuse the last bundle, do a live lookup, or take pasted records."""
    print()
    opts = {"1": "Paste / load records (offline)", "2": "Live lookup (dig/nslookup, read-only)"}
    if _LAST.get("bundle"):
        opts["3"] = "Re-use last records (" + str(_LAST["bundle"].get("domain")) + ")"
    for k, v in opts.items():
        print(f"  {color('[' + k + ']', C.GREEN)}  {v}")
    ch = ask("Choose", "3" if "3" in opts else "1")
    if ch == "3" and "3" in opts:
        return _LAST["bundle"]
    if ch == "2":
        if not dns_tool():
            warn("Neither dig nor nslookup is installed — falling back to pasted records.")
            return read_records_interactive()
        d = _ask_domain()
        if not d:
            return None
        info("Querying " + d + " via " + str(dns_tool()) + " (timeout " + str(CONFIG["timeout"]) + "s/query) …")
        b = live_bundle(d, progress=_progress_cb)
        for n in b["notes"]:
            warn(n)
        return b
    return read_records_interactive()

# ═══════════════════════════════════════════════════════════════
# MODULES
# ═══════════════════════════════════════════════════════════════

def module_full_audit() -> None:
    print_header("Full Domain Audit")
    d = _ask_domain()
    if not d:
        return
    live = False
    if dns_tool() and CONFIG.get("live_lookup", True):
        live = confirm("Perform read-only live DNS lookup with " + str(dns_tool()) + "?", True)
    elif not dns_tool():
        warn("dig/nslookup not found — live lookup unavailable; using provided records.")
    extra = None
    if not live or confirm("Add / override records manually (e.g. DKIM selector, MTA-STS policy)?", False):
        text = read_multiline("Paste records for " + d + ":")
        extra = parse_bundle(text, d) if text else None
    if live:
        sels = ask("Extra DKIM selectors to probe (comma, blank = defaults)")
        sl = ([s.strip() for s in (sels + "," + str(CONFIG["probe_selectors"])).split(",") if s.strip()]
              if sels else None)
        info("Querying " + d + " …")
        b = live_bundle(d, sl, progress=_progress_cb)
        if extra:
            b = merge_bundles(b, extra)
    else:
        b = extra or new_bundle(d)
    rep = _run_with_spinner(audit_bundle, b, live)
    _remember(rep, b)
    render_report(rep, minimum=CONFIG.get("min_severity", "info"))
    offer_export([rep])

def module_offline() -> None:
    print_header("Audit Pasted / Loaded Records")
    b = read_records_interactive()
    if not b:
        return
    section("Parsed")
    table(["Record type", "#", "Value / keys"], bundle_summary(b), max_col=60)
    for n in b["notes"][:8]:
        warn(n)
    rep = audit_bundle(b, live_includes=bool(dns_tool()) and CONFIG.get("live_lookup", True)
                       and confirm("Resolve unresolved SPF includes live?", False))
    _remember(rep, b)
    render_report(rep, minimum=CONFIG.get("min_severity", "info"))
    offer_export([rep])

def _single_record_module(title: str, kind: str, cat: str) -> None:
    print_header(title)
    print(f"  {color('[1]', C.GREEN)}  Enter a single record")
    print(f"  {color('[2]', C.GREEN)}  Use full record set (paste / live / last)")
    ch = ask("Choose", "1")
    if ch == "2":
        b = _get_bundle_for_module()
        if not b:
            return
    else:
        d = normalize_domain(ask("Domain", (_LAST.get("bundle") or {}).get("domain") or "example.com"))
        examples = {"spf": "v=spf1 include:_spf.google.com -all   (+ 'include.name: v=spf1 …' lines)",
                    "dkim": "s1._domainkey." + d + " TXT \"v=DKIM1; k=rsa; p=…\"   or   dkim[s1]: v=DKIM1; …",
                    "dmarc": "v=DMARC1; p=reject; rua=mailto:dmarc@" + d,
                    "sts": "v=STSv1; id=1  +  mx: lines  +  @mta-sts-policy … @end  +  v=TLSRPTv1; rua=…",
                    "dane": "_25._tcp.mx." + d + " TLSA 3 1 1 <hex>   or   tlsa: 3 1 1 <hex>",
                    "bimi": "v=BIMI1; l=https://…/logo.svg; a=https://…/vmc.pem   (+ DMARC record)"}
        hint("Example: " + examples.get(kind, ""))
        text = read_multiline("Paste the record(s):")
        if not text:
            err("Nothing entered."); return
        b = parse_bundle(text, d)
        if kind == "dane":
            ds = ask("Is the zone DNSSEC-signed? (y/n/unknown)", "unknown").lower()
            b["dnssec"] = True if ds.startswith("y") else (False if ds.startswith("n") else None)
    rep = audit_bundle(b, live_includes=kind == "spf" and bool(dns_tool()) and CONFIG.get("live_lookup", True)
                       and b.get("source") != "offline")
    _remember(rep, b)
    cats = [cat] + (["tlsrpt"] if cat == "mtasts" else [])
    if cat == "spf":
        render_spf_tree(rep)
    render_findings(rep, cats, minimum=CONFIG.get("min_severity", "info"))
    section("Subscore")
    for c in cats:
        print("  │ " + _pad(CATEGORIES[c][0], 26) + " " + score_bar(rep["subscores"].get(c, 0)) + " "
              + str(rep["subscores"].get(c, 0)))
    if cat == "dkim":
        for sel, d2 in rep["details"]["dkim"].get("selectors", {}).items():
            info(sel + ": " + d2.get("key_type", "?") + " " + str(d2.get("bits", 0)) + "-bit"
                 + (" (testing)" if d2.get("testing") else "") + (" (revoked)" if d2.get("revoked") else ""))
    if cat == "dmarc":
        dm = rep["details"]["dmarc"]
        info("p=" + str(dm.get("p")) + "  sp=" + str(dm.get("sp")) + "  np=" + str(dm.get("np"))
             + "  pct=" + str(dm.get("pct")) + "  aspf=" + str(dm.get("aspf")) + "  adkim=" + str(dm.get("adkim")))
    offer_export([rep])

def module_verdict() -> None:
    print_header("Spoofability Verdict")
    b = _get_bundle_for_module()
    if not b:
        return
    rep = audit_bundle(b)
    _remember(rep, b)
    render_verdict(rep)
    render_grade(rep)
    section("Attack simulation (what a receiver does with a forged From:)")
    v = rep["verdict"]
    dm = rep["details"].get("dmarc", {})
    rows = [
        ["Forged From: " + rep["domain"], _sim_outcome(v["dmarc_policy"], v["pct"])],
        ["Forged From: sub." + rep["domain"], _sim_outcome(v["sub_policy"] or v["dmarc_policy"], v["pct"])],
        ["Forged From: nonexistent." + rep["domain"],
         _sim_outcome(dm.get("np") or v["sub_policy"] or v["dmarc_policy"], v["pct"])],
        ["Look-alike (rn vs m) domain", color("not covered by DMARC — use brand monitoring", C.DIM)],
    ]
    table(["Scenario", "Likely outcome"], rows, max_col=70)

def _sim_outcome(pol: Optional[str], pct: int) -> str:
    if pol in (None, "missing", "invalid"):
        return color("DELIVERED (no DMARC)", C.RED + C.BOLD)
    if pol == "none" or pct == 0:
        return color("DELIVERED (p=none, report only)", C.RED)
    if pol == "quarantine":
        return color("SPAM FOLDER" + ("" if pct == 100 else " for " + str(pct) + "%, else delivered"), C.ORANGE)
    return color("REJECTED" + ("" if pct == 100 else " for " + str(pct) + "%, else quarantined"), C.GREEN)

def module_generator() -> None:
    print_header("Hardened Record Generator")
    rep = _LAST.get("report")
    if not rep or not confirm("Use last audit (" + str(rep.get("domain")) + ")?", True):
        b = _get_bundle_for_module()
        if not b:
            return
        rep = audit_bundle(b)
        _remember(rep, b)
    text = render_records(recommend_records(rep))
    section("Recommended records for " + rep["domain"])
    for ln in text.splitlines():
        print("  │ " + (color(ln, C.DIM) if ln.startswith(";") else color(ln, C.GREEN)))
    hint("Roll out DMARC in stages: none → quarantine (pct ramp) → reject, watching rua reports.")
    offer_save(text, "omailsec-" + _safe_name(rep["domain"]) + "-records.zone")
    offer_clipboard(text)

def run_demo(which: str = "both", minimum: str = "info", verbose: bool = True) -> List[Dict[str, Any]]:
    reps = []
    for w in (["weak", "strong"] if which == "both" else [which]):
        b = demo_bundle(w)
        rep = audit_bundle(b)
        reps.append(rep)
    return reps

def demo_self_test(reps: List[Dict[str, Any]]) -> List[Tuple[str, bool]]:
    checks: List[Tuple[str, bool]] = []
    by = {r["domain"]: r for r in reps}
    w = by.get("weak-example.test")
    s = by.get("hardened-example.test")
    if w:
        rules = {f["rule"] for f in w["findings"]}
        checks += [("weak: SPF ~all detected", "SPF005" in rules),
                   ("weak: multiple SPF detected", "SPF002" in rules),
                   ("weak: ptr detected", "SPF007" in rules),
                   ("weak: lookup budget exceeded", "SPF008" in rules),
                   ("weak: DMARC p=none detected", "DMARC004" in rules),
                   ("weak: 1024-bit DKIM flagged", "DKIM003" in rules),
                   ("weak: DKIM t=y flagged", "DKIM004" in rules),
                   ("weak: verdict spoofable", w["verdict"]["level"] >= 3),
                   ("weak: grade ≤ E", w["grade"]["grade"] in ("E", "F"))]
    if s:
        rules = {f["rule"] for f in s["findings"]}
        checks += [("strong: SPF -all", "SPF100" in rules), ("strong: DMARC reject", "DMARC100" in rules),
                   ("strong: DKIM 2048", s["details"]["dkim"]["best_bits"] >= 2048),
                   ("strong: MTA-STS enforce", "STS100" in rules),
                   ("strong: verdict protected", s["verdict"]["level"] == 0),
                   ("strong: grade A or better", s["grade"]["grade"] in ("A", "A+"))]
    return checks

def module_demo() -> None:
    print_header("Demo / Self-test")
    info("Auditing built-in record sets: weak-example.test (spoofable) and hardened-example.test.")
    reps = run_demo("both")
    for rep in reps:
        render_report(rep, minimum=CONFIG.get("min_severity", "info"), verbose=False, show_pass=False)
        print()
    section("Self-test")
    checks = demo_self_test(reps)
    for name, passed in checks:
        (ok if passed else err)(name)
    print()
    (ok if all(p for _, p in checks) else warn)(str(sum(1 for _, p in checks if p)) + "/" + str(len(checks))
                                               + " self-test checks passed")
    offer_export(reps, "demo")

def module_several() -> None:
    print_header("Several Domains")
    if not dns_tool():
        warn("Neither dig nor nslookup is installed."); return
    text = ask("Domains (comma-separated) or a file with one per line")
    try:
        domains = domain_list([text])
    except (OSError, ValueError) as e:
        err(str(e)); return
    if not domains:
        err("No domains entered."); return
    reps = audit_domains(domains, None, _progress_cb)
    render_overview(reps)
    offer_export(reps, "domains")

def module_compare() -> None:
    print_header("Compare Two Reports")
    hint("Both files are JSON reports saved by OMailSec.")
    try:
        diff = compare_reports(*(load_reports(ask(t).strip("'\"")) for t in ("Older report", "Newer report")))
    except (OSError, ValueError) as e:
        err(str(e)); return
    render_diff(diff)
    if confirm("Save as HTML?", False):
        offer_save(diff_to_html(diff), "omailsec-comparison.html", ask_first=False)

def module_rules() -> None:
    print_header("Rule Catalogue")
    cat = ask("Filter category (" + "/".join(CATEGORIES) + ", blank=all)").lower()
    rows = []
    for rid, (c, sev, title, ref, fix) in RULES.items():
        if cat and c != cat:
            continue
        rows.append([rid, c, sev_label(sev), title, REF.get(ref, ref)])
    table(["Rule", "Cat", "Severity", "Title", "Reference"], rows, max_col=52)
    info(str(len(rows)) + " rules.")

def module_settings() -> None:
    while True:
        print_header("Settings")
        keys = list(_DEFAULT_CONFIG)
        for i, k in enumerate(keys, 1):
            print(f"  {color(f'[{i}]', C.GREEN)}  {k:<16} {color(str(CONFIG[k])[:60], C.CYAN)}")
        print(f"  {color('[R]', C.YELLOW)}  Reset defaults")
        print(f"  {color('[B]', C.RED)}  Back")
        ch = ask("Choose").upper()
        if ch in ("B", ""):
            return
        if ch == "R":
            CONFIG.clear(); CONFIG.update(_DEFAULT_CONFIG)
            save_config(CONFIG); ok("Defaults restored."); continue
        if not ch.isdigit() or not 1 <= int(ch) <= len(keys):
            err("Invalid choice."); continue
        k = keys[int(ch) - 1]
        cur = CONFIG[k]
        if isinstance(cur, bool):
            CONFIG[k] = not cur
        else:
            v = ask(f"New value for {k}", str(cur))
            try:
                if isinstance(cur, float):
                    nv: Any = float(v)
                    if not 1 <= nv <= 60:
                        raise ValueError("timeout must be 1–60s")
                elif isinstance(cur, int):
                    nv = int(v)
                    if not 1 <= nv <= 20:
                        raise ValueError("value must be 1–20")
                elif k == "min_severity":
                    nv = v.lower()
                    if nv not in SEVERITIES:
                        raise ValueError("one of " + ", ".join(SEVERITIES))
                elif k == "resolver":
                    nv = v.strip()
                    if nv:
                        ipaddress.ip_address(nv)
                else:
                    nv = v
                CONFIG[k] = nv
            except ValueError as e:
                err(f"Invalid value: {e}"); continue
            if k == "save_dir":
                try:
                    Path(CONFIG[k]).expanduser().mkdir(parents=True, exist_ok=True)
                    ok(f"Save dir → {Path(CONFIG[k]).expanduser().resolve()}")
                except OSError as e:
                    err(f"Cannot create directory: {e}")
        if save_config(CONFIG):
            ok(f"{k} = {CONFIG[k]}")

def module_about() -> None:
    print_header("About OMailSec")
    print()
    info(f"Version : {__version__} — Professional Edition")
    info(f"Author  : {__author__}")
    info(f"Website : {__website__}")
    info(f"License : {__license__}")
    info(f"Config  : {_CONFIG_FILE}")
    info("Resolver: " + (dns_tool() or "none (offline mode)"))
    print()
    section("Grading model (weights)")
    for cat, (name, w) in CATEGORIES.items():
        print(f"  │ {name:<26} {color('■' * w, C.CYAN)} {w}")
    print()
    hint("The grade is capped by the spoofability verdict: no DMARC enforcement ⇒ at most E.")
    hint("A+ needs SPF -all, DMARC reject (pct=100), DKIM ≥2048, MTA-STS enforce and TLS-RPT.")
    hint("OMailSec only reads PUBLISHED DNS records — it never sends mail or probes SMTP.")

# ═══════════════════════════════════════════════════════════════
# MENU
# ═══════════════════════════════════════════════════════════════
