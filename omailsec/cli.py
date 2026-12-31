from __future__ import annotations

import argparse
import ipaddress
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from .audit import audit_bundle, audit_domain, audit_domains
from .bundle import _ingest_rr, domain_list, new_bundle, normalize_domain, parse_bundle, unquote_txt, valid_domain
from .colours import set_no_color
from .compare import DIFF_FORMATS, compare_reports, load_reports, render_diff
from .config_store import CONFIG
from .constants import __version__
from .dns import dns_tool
from .exports import _EXPORTERS, export_report
from .finding import sev_at_least
from .finding_model import SEVERITIES
from .interactive import _progress_cb, demo_self_test, run_demo
from .records import recommend_records, render_records
from .rendering import render_grade, render_overview, render_report, render_verdict
from .rule_registry import REF, RULES
from .scoring import _GRADE_ORDER
from .ui_primitives import err, info, ok, print_header

_EPILOG = """examples:
  OMailSec --demo                                 audit built-in weak + hardened sets
  OMailSec --domain example.com                   live read-only lookup (dig/nslookup)
  OMailSec --domain example.com --selector s1,google --format sarif -o mail.sarif
  OMailSec --parse records.txt                    offline: zone / dig / key: value / JSON
  OMailSec --domain example.com --offline --spf "v=spf1 include:_spf.google.com ~all" \\
           --dmarc "v=DMARC1; p=none; rua=mailto:d@example.com"
  OMailSec --dkim "v=DKIM1; k=rsa; p=MIGfMA0..." --selector s1 --domain example.com
  OMailSec --parse records.txt --fail-on high     CI gate (exit 2 on high+)
  OMailSec --domains list.txt -o mail.html         every domain of a list, one page
  OMailSec -d example.com --baseline last.json    changed records, new / resolved findings
  OMailSec --compare old.json new.json -o diff.html
  OMailSec --list-rules

record formats: zone/dig lines, key: value (spf/dmarc/dkim[sel]/sts/tlsrpt/bimi/mx/tlsa), JSON,
                @mta-sts-policy … @end block

exit codes: 0 ok · 1 error or failed DNS lookups · 2 --fail-on / --min-grade threshold hit
"""

def _emit(text: str, out: Optional[str]) -> int:
    if out:
        try:
            p = Path(out).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
            print(f"[+] written {p} ({p.stat().st_size} bytes)", file=sys.stderr)
        except OSError as e:
            print(f"[ERROR] cannot write {out}: {e}", file=sys.stderr)
            return 1
    else:
        print(text)
    return 0

def _read_text_arg(v: str) -> str:
    """'-' = stdin, '@file' or existing path = file contents, else literal."""
    if v == "-":
        return sys.stdin.read()
    path = v[1:] if v.startswith("@") else v
    try:
        p = Path(path).expanduser()
        if (v.startswith("@") or ("\n" not in v and len(v) < 4096)) and p.is_file():
            return p.read_text(encoding="utf-8", errors="replace")
    except (OSError, ValueError):
        pass
    if v.startswith("@"):
        raise OSError("cannot read " + path)
    return v

def _list_rules(fmt: str) -> str:
    if fmt == "json":
        return json.dumps([{"id": k, "category": c, "severity": s, "title": t, "reference": REF.get(r, r),
                            "remediation": f} for k, (c, s, t, r, f) in RULES.items()], indent=2)
    lines = []
    for k, (c, s, t, r, f) in RULES.items():
        lines.append(k.ljust(10) + c.ljust(8) + s.ljust(9) + t + "  [" + REF.get(r, r) + "]")
    return "\n".join(lines)

def cli_main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="OMailSec", epilog=_EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter,
        description="OMailSec — email-domain authentication posture auditor "
                    "(SPF / DKIM / DMARC / MTA-STS / TLS-RPT / DANE / BIMI)")
    src = parser.add_argument_group("input")
    src.add_argument("-d", "--domain", help="domain to audit, several separated by commas (live read-only lookup unless --offline)")
    src.add_argument("--domains", metavar="FILE", help="audit every domain of a list, one per line")
    src.add_argument("--offline", action="store_true", help="never run dig/nslookup or HTTPS fetches")
    src.add_argument("--parse", metavar="FILE", help="audit records from FILE ('-' = stdin)")
    src.add_argument("--spf", metavar="REC", help="SPF TXT record value (or @file)")
    src.add_argument("--dkim", metavar="REC", action="append", help="DKIM TXT value (repeatable, pairs with --selector)")
    src.add_argument("--selector", metavar="SEL", help="DKIM selector(s), comma-separated")
    src.add_argument("--dmarc", metavar="REC", help="DMARC TXT record value")
    src.add_argument("--mta-sts", metavar="REC", help="_mta-sts TXT record value")
    src.add_argument("--mta-sts-policy", metavar="FILE", help="mta-sts.txt policy file (or literal)")
    src.add_argument("--tlsrpt", metavar="REC", help="_smtp._tls TXT record value")
    src.add_argument("--bimi", metavar="REC", help="BIMI TXT record value")
    src.add_argument("--mx", metavar="HOSTS", help="MX hosts, comma-separated ('pref host' allowed)")
    src.add_argument("--tlsa", metavar="REC", action="append", help="TLSA rdata '3 1 1 <hex>' (repeatable)")
    src.add_argument("--include", metavar="NAME=REC", action="append",
                     help="provide an included SPF record for exact lookup counting (repeatable)")
    src.add_argument("--dnssec", choices=["yes", "no"], help="declare DNSSEC status for DANE checks")
    src.add_argument("--demo", nargs="?", const="both", choices=["weak", "strong", "both"],
                     help="audit built-in sample record sets (self-test)")
    out = parser.add_argument_group("output")
    out.add_argument("--format", choices=list(_EXPORTERS), help="report format (default: by the -o name, else txt)")
    out.add_argument("--json", action="store_true", help="shortcut for --format json")
    out.add_argument("-o", "--output", help="write report to file")
    out.add_argument("--min-severity", choices=SEVERITIES, help="hide findings below this severity")
    out.add_argument("--fail-on", choices=SEVERITIES[:-1], help="exit 2 if any finding ≥ this severity")
    out.add_argument("--min-grade", metavar="G", help="exit 2 if grade is below G (A+..F)")
    out.add_argument("-g", "--grade", action="store_true", help="show verdict + grade only")
    out.add_argument("--baseline", metavar="OLD.json", help="compare this audit with an earlier JSON report")
    out.add_argument("--compare", nargs=2, metavar=("OLD.json", "NEW.json"), help="compare two JSON reports and exit")
    out.add_argument("--records", action="store_true", help="print recommended hardened records")
    out.add_argument("--list-rules", action="store_true", help="list every check and exit")
    out.add_argument("-q", "--quiet", action="store_true", help="hide passed checks and detail")
    out.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    tune = parser.add_argument_group("tuning")
    tune.add_argument("--timeout", type=float, help="per-query timeout seconds (default 5)")
    tune.add_argument("--resolver", metavar="IP", help="DNS server for dig/nslookup")
    tune.add_argument("--version", action="version", version=f"OMailSec {__version__} — Professional Edition")
    args = parser.parse_args(argv)

    if args.no_color:
        set_no_color(True)
    ext = Path(args.output or "").suffix.lower()[1:]
    fmt = "json" if args.json else args.format or (ext if ext in _EXPORTERS else "txt")
    minimum = args.min_severity or CONFIG.get("min_severity", "info")
    if args.timeout is not None:
        if not 0.5 <= args.timeout <= 60:
            parser.error("--timeout must be between 0.5 and 60")
        CONFIG["timeout"] = args.timeout
    if args.resolver:
        try:
            ipaddress.ip_address(args.resolver)
        except ValueError:
            parser.error("--resolver must be an IP address")
        CONFIG["resolver"] = args.resolver

    if args.list_rules:
        return _emit(_list_rules(fmt), args.output)

    try:
        baseline = load_reports(args.baseline) if args.baseline else None
        if args.compare:
            return _finish_diff(compare_reports(*(load_reports(x) for x in args.compare)), args, fmt)
        names = domain_list(([args.domain] if args.domain else []) + ([args.domains] if args.domains else []))
    except (OSError, ValueError) as e:
        print(f"[ERROR] {e}", file=sys.stderr)
        return 1
    if args.domains and not names:
        print(f"[ERROR] no domains in {args.domains}", file=sys.stderr)
        return 1

    reports: List[Dict[str, Any]] = []
    if len(names) > 1:
        if args.offline or not dns_tool():
            print("[ERROR] several domains need live lookups (dig or nslookup)", file=sys.stderr)
            return 1
        if _bundle_has_data(_manual_bundle(argparse.Namespace(**{**vars(args), "domain": ""}))):
            parser.error("records can only be given for a single domain")
        reports = audit_domains(names, _selectors(args),
                                _progress_cb if sys.stdout.isatty() and fmt == "txt" and not args.output else None)
    elif args.demo:
        reports = run_demo(args.demo)
        if fmt == "txt" and not args.output and not args.grade and not args.records:
            for r in reports:
                render_report(r, minimum=minimum, verbose=not args.quiet, show_pass=not args.quiet)
                print()
            checks = demo_self_test(reports)
            print_header("Self-test")
            for name, passed in checks:
                (ok if passed else err)(name)
            npass = sum(1 for _, p in checks if p)
            print()
            info(str(npass) + "/" + str(len(checks)) + " self-test checks passed")
            return _gate(args, reports)
    else:
        args.domain = names[0] if names else args.domain
        try:
            manual = _manual_bundle(args)
        except OSError as e:
            print(f"[ERROR] {e}", file=sys.stderr)
            return 1
        has_manual = _bundle_has_data(manual)
        if not args.domain and not has_manual:
            parser.print_help()
            return 0
        if args.domain and not valid_domain(normalize_domain(args.domain)):
            print(f"[ERROR] invalid domain: {args.domain}", file=sys.stderr)
            return 1
        live = bool(args.domain) and not args.offline and CONFIG.get("live_lookup", True)
        if live and not dns_tool():
            print("[!] dig/nslookup not found — continuing offline with provided records", file=sys.stderr)
            live = False
        if args.offline:
            CONFIG["fetch_mta_sts"] = False
        if live:
            prog = _progress_cb if sys.stdout.isatty() and fmt == "txt" and not args.output else None
            rep = audit_domain(args.domain, live=True, extra=manual if has_manual else None,
                               selectors=_selectors(args), progress=prog)
        else:
            if args.domain:
                manual["domain"] = normalize_domain(args.domain)
            if not manual["domain"]:
                manual["domain"] = "unnamed.invalid"
                manual["notes"].append("no domain given — use --domain for accurate checks")
            rep = audit_bundle(manual)
        reports = [rep]

    if baseline:
        return _finish_diff(compare_reports(baseline, reports), args, fmt)
    if args.records:
        return _emit("\n\n".join(render_records(recommend_records(r)) for r in reports), args.output)
    if fmt != "txt" or args.output:
        rc = _emit(export_report(reports, fmt, minimum), args.output)
        return rc or _gate(args, reports)
    if len(reports) > 1 and (args.grade or args.quiet):
        render_overview(reports)
        return _gate(args, reports)
    for rep in reports:
        if args.grade:
            print_header("OMailSec — " + rep["domain"])
            render_verdict(rep)
            render_grade(rep)
        else:
            render_report(rep, minimum=minimum, verbose=not args.quiet, show_pass=not args.quiet)
    if len(reports) > 1:
        render_overview(reports)
    return _gate(args, reports)

def _selectors(args: argparse.Namespace) -> List[str]:
    text = (args.selector or "") + "," + str(CONFIG["probe_selectors"])
    return list(dict.fromkeys(s.strip() for s in text.split(",") if s.strip()))

def _finish_diff(diff: Dict[str, Any], args: argparse.Namespace, fmt: str) -> int:
    if fmt == "sarif":
        print("[ERROR] a comparison has no SARIF format", file=sys.stderr)
        return 1
    if fmt != "txt" or args.output:
        rc = _emit(DIFF_FORMATS[fmt](diff), args.output)
    else:
        rc = 0
        render_diff(diff)
    if args.fail_on and any(sev_at_least(f["severity"], args.fail_on) for d in diff["domains"] for f in d["added"]):
        print(f"[FAIL] new finding(s) at or above '{args.fail_on}'", file=sys.stderr)
        return 2
    return rc

def _gate(args: argparse.Namespace, reports: List[Dict[str, Any]]) -> int:
    rc = 0
    for r in reports:
        if r["grade"]["grade"] == "?":
            print(f"[ERROR] {r['domain']}: DNS lookups failed, no result", file=sys.stderr)
            rc = 1
    if args.fail_on:
        hits = [f for r in reports for f in r["findings"] if f["severity"] != "pass"
                and sev_at_least(f["severity"], args.fail_on)]
        if hits:
            print(f"[FAIL] {len(hits)} finding(s) at or above '{args.fail_on}'", file=sys.stderr)
            rc = 2
    if args.min_grade:
        want = args.min_grade.upper()
        if want not in _GRADE_ORDER:
            print(f"[ERROR] unknown grade {args.min_grade}", file=sys.stderr)
            return 1
        for r in reports:
            g = r["grade"]["grade"]
            if g in _GRADE_ORDER and _GRADE_ORDER.index(g) < _GRADE_ORDER.index(want):
                print(f"[FAIL] {r['domain']}: grade {g} below required {want}", file=sys.stderr)
                rc = 2
    return rc

def _bundle_has_data(b: Dict[str, Any]) -> bool:
    return any(b.get(k) for k in ("spf", "apex_txt", "dmarc", "dkim", "sts_txt", "sts_policy", "tlsrpt",
                                  "tlsa", "bimi", "mx", "spf_rr99"))

def _manual_bundle(args: argparse.Namespace) -> Dict[str, Any]:
    b = new_bundle(args.domain or "")
    if args.parse:
        text = _read_text_arg("@" + args.parse if args.parse != "-" else "-")
        b = parse_bundle(text, args.domain or "")
    d = b["domain"]
    if args.spf:
        v = unquote_txt(_read_text_arg(args.spf).strip())
        b["spf"] = [v]
        b["apex_txt"] = [v] + [t for t in b["apex_txt"] if not t.lower().startswith("v=spf1")]
    if args.dmarc:
        b["dmarc"] = [unquote_txt(_read_text_arg(args.dmarc).strip())]
    if args.dkim:
        sels = [s.strip() for s in (args.selector or "").split(",") if s.strip()]
        for i, rec in enumerate(args.dkim):
            sel = sels[i] if i < len(sels) else ("selector" + str(i + 1) if len(args.dkim) > 1 or not sels else sels[0])
            b["dkim"][sel] = [unquote_txt(_read_text_arg(rec).strip())]
    if args.mta_sts:
        b["sts_txt"] = [unquote_txt(args.mta_sts)]
    if args.mta_sts_policy:
        b["sts_policy"] = _read_text_arg(args.mta_sts_policy)
    if args.tlsrpt:
        b["tlsrpt"] = [unquote_txt(args.tlsrpt)]
    if args.bimi:
        b["bimi"] = {"default": [unquote_txt(args.bimi)]}
    if args.mx:
        b["mx"] = []
        for h in args.mx.split(","):
            h = h.strip()
            if h:
                _ingest_rr(b, d or "@", "MX", h)
    if args.tlsa:
        host = b["mx"][0][1] if b["mx"] else ("mx." + (d or "example.com"))
        for t in args.tlsa:
            b["tlsa"].append(("_25._tcp." + host, " ".join(t.split())))
    for inc in args.include or []:
        if "=" in inc:
            name, rec = inc.split("=", 1)
            b["foreign"].setdefault(normalize_domain(name), []).append(unquote_txt(rec))
    if args.dnssec:
        b["dnssec"] = args.dnssec == "yes"
    return b

# ═══════════════════════════════════════════════════════════════
# ENTRY POINT
# ═══════════════════════════════════════════════════════════════
