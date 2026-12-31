from __future__ import annotations

import concurrent.futures as cf
import re
import shutil
import subprocess
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional, Tuple

from .bundle import _ingest_rr, _route_txt, new_bundle, unquote_txt
from .config_store import CONFIG
from .constants import __version__
from .dkim import parse_tags
from .dmarc import _org_domain, parse_report_uris

def dns_tool() -> Optional[str]:
    for t in ("dig", "nslookup"):
        if shutil.which(t):
            return t
    return None

_DNS_CACHE: Dict[Tuple[str, str], Tuple[List[str], str]] = {}

def _run(cmd: List[str], timeout: float) -> Tuple[int, str]:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL)
        return p.returncode, (p.stdout or "") + ("" if not p.stderr else "\n" + p.stderr)
    except subprocess.TimeoutExpired:
        return -2, ""
    except (OSError, ValueError):
        return -1, ""

def _parse_dig(out: str, rtype: str) -> List[str]:
    """Record data of the wanted type from the answer section of dig."""
    res: List[str] = []
    for ln in out.splitlines():
        m = re.match(r"^\S+\s+\d+\s+IN\s+" + rtype + r"\s+(.*)$", ln.strip())
        if m:
            res.append(unquote_txt(m.group(1)) if rtype == "TXT" else m.group(1))
    return res

def _parse_nslookup(out: str, rtype: str) -> List[str]:
    res: List[str] = []
    if rtype == "TXT":
        cur: List[str] = []
        collecting = False
        for ln in out.splitlines():
            if "text =" in ln:
                if cur:
                    res.append(unquote_txt(" ".join(cur)))
                cur = [ln.split("text =", 1)[1].strip()]
                collecting = True
            elif collecting and ln.strip().startswith('"'):
                cur.append(ln.strip())
            else:
                if cur:
                    res.append(unquote_txt(" ".join(cur)))
                cur = []
                collecting = False
        if cur:
            res.append(unquote_txt(" ".join(cur)))
    elif rtype == "MX":
        for m in re.finditer(r"mail exchanger = (\d+)\s+(\S+)", out):
            res.append(m.group(1) + " " + m.group(2))
    return res

def dns_query(name: str, rtype: str = "TXT", timeout: Optional[float] = None) -> Tuple[List[str], str]:
    """Return (answers, status). status ∈ ok | empty | timeout | unavailable | error."""
    key = (name.lower(), rtype)
    if key in _DNS_CACHE:
        return _DNS_CACHE[key]
    tool = dns_tool()
    t = float(timeout if timeout is not None else CONFIG.get("timeout", 5.0))
    if not tool:
        return [], "unavailable"
    server = (CONFIG.get("resolver") or "").strip()
    if tool == "dig":
        cmd = ["dig", "+noall", "+comments", "+answer", "+time=" + str(max(1, int(t))), "+tries=2", name, rtype]
        if server:
            cmd.insert(1, "@" + server)
        rc, out = _run(cmd, 2 * t + 2)
        status = re.search(r"status: (\w+)", out)
        failed = status is None or status.group(1) not in ("NOERROR", "NXDOMAIN")
        parsed = _parse_dig(out, rtype)
    else:
        cmd = ["nslookup", "-type=" + rtype, "-timeout=" + str(max(1, int(t))), name]
        if server:
            cmd.append(server)
        rc, out = _run(cmd, t + 2)
        failed = bool(re.search(r"SERVFAIL|REFUSED|FORMERR|timed out|no servers could be reached", out))
        parsed = _parse_nslookup(out, rtype) if rc in (0, 1) else []
    if rc == -2:
        r: Tuple[List[str], str] = ([], "timeout")
    elif rc == -1:
        r = ([], "unavailable")
    elif rc not in (0, 1) or failed:
        r = ([], "error")
    else:
        r = (parsed, "ok" if parsed else "empty")
        _DNS_CACHE[key] = r         # failures are tried again next time
    return r

def dnssec_ad_flag(name: str) -> Optional[bool]:
    if not shutil.which("dig"):
        return None
    t = float(CONFIG.get("timeout", 5.0))
    cmd = ["dig", "+dnssec", "+time=" + str(max(1, int(t))), "+tries=1", name, "SOA"]
    server = (CONFIG.get("resolver") or "").strip()
    if server:
        cmd.insert(1, "@" + server)
    rc, out = _run(cmd, t + 2)
    if rc != 0:
        return None
    m = re.search(r";; flags:([^;]*);", out)
    if not m:
        return None
    return " ad" in (" " + m.group(1))

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """RFC 8461 §3.3: a redirected policy counts as missing."""

    def redirect_request(self, *args: Any, **kw: Any) -> None:
        return None

def fetch_sts_policy(domain: str) -> Tuple[Optional[str], str]:
    """GET https://mta-sts.<domain>/.well-known/mta-sts.txt (read-only, stdlib)."""
    url = "https://mta-sts." + domain + "/.well-known/mta-sts.txt"
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "OMailSec/" + __version__})
        with urllib.request.build_opener(_NoRedirect).open(req, timeout=float(CONFIG.get("timeout", 5.0))) as r:
            ctype = r.headers.get("Content-Type", "")
            body = r.read(65536).decode("utf-8", "replace")
            note = "" if "text/plain" in ctype.lower() else ("content-type " + (ctype or "missing"))
            return body, note
    except urllib.error.HTTPError as e:
        return None, "HTTP " + str(e.code) + (" (senders must not follow redirects)" if 300 <= e.code < 400 else "")
    except (urllib.error.URLError, OSError, ValueError) as e:
        return None, type(e).__name__ + ": " + str(getattr(e, "reason", e))[:80]

def _find_parent_policy(b: Dict[str, Any], bad: Dict[str, List[str]]) -> None:
    """A subdomain without its own DMARC record follows its organisational domain."""
    parts = b["domain"].split(".")
    for i in range(1, len(parts) - 1):
        parent = ".".join(parts[i:])
        ans, st = dns_query("_dmarc." + parent)
        if st not in ("ok", "empty"):
            bad.setdefault("dmarc", []).append("_dmarc." + parent)
            return
        recs = [a for a in ans if a.strip().lower().startswith("v=dmarc1")]
        if recs:
            b["dmarc_parent"] = [parent, recs]
            return

def _check_report_targets(b: Dict[str, Any]) -> None:
    """RFC 7489 §7.1: a foreign report address must agree to receive the reports."""
    owner, recs = b["dmarc_parent"] or [b["domain"], b["dmarc"]]
    for rec in recs[:1]:
        tags = parse_tags(rec)["tags"]
        for u in parse_report_uris(tags.get("rua", "")) + parse_report_uris(tags.get("ruf", "")):
            if not u["ok"] or _org_domain(u["domain"]) == _org_domain(owner) or u["domain"] in b["report_auth"]:
                continue
            ans, st = dns_query(owner + "._report._dmarc." + u["domain"])
            if st in ("ok", "empty"):
                b["report_auth"][u["domain"]] = any(a.strip().lower().startswith("v=dmarc1") for a in ans)

def live_bundle(domain: str, selectors: Optional[List[str]] = None,
                progress: Optional[Any] = None) -> Dict[str, Any]:
    """Collect every relevant record for a domain via the local resolver."""
    b = new_bundle(domain)
    b["source"] = "live"
    d = b["domain"]
    tool = dns_tool()
    if not tool:
        b["source"] = "offline"
        b["notes"].append("no dig/nslookup found — live lookup skipped")
        return b
    sels = selectors or [s.strip() for s in str(CONFIG.get("probe_selectors", "")).split(",") if s.strip()]
    jobs: List[Tuple[str, str, str, str]] = [
        ("apex", "", d, "TXT"), ("dmarc", "", "_dmarc." + d, "TXT"),
        ("sts", "", "_mta-sts." + d, "TXT"), ("tlsrpt", "", "_smtp._tls." + d, "TXT"),
        ("bimi", "default", "default._bimi." + d, "TXT"), ("mx", "", d, "MX"),
    ]
    for s in sels:
        jobs.append(("dkim", s, s + "._domainkey." + d, "TXT"))
    total = len(jobs) + 2
    done = 0
    statuses: Dict[str, str] = {}
    bad: Dict[str, List[str]] = {}

    def run_job(j: Tuple[str, str, str, str]) -> Tuple[Tuple[str, str, str, str], List[str], str]:
        ans, st = dns_query(j[2], j[3])
        return j, ans, st
    with cf.ThreadPoolExecutor(max_workers=8) as ex:
        for j, ans, st in ex.map(run_job, jobs):
            done += 1
            if progress:
                progress(done, total, j[2])
            statuses[j[2] + "/" + j[3]] = st
            kind, key = j[0], j[1]
            if st not in ("ok", "empty"):
                bad.setdefault(kind, []).append(j[2])
            if kind == "mx":
                for a in ans:
                    _ingest_rr(b, d, "MX", a)
            else:
                for a in ans:
                    _route_txt(b, kind, key, a)
    if all(v in ("timeout", "error", "unavailable") for v in statuses.values()):
        b["notes"].append("all live queries failed (" + tool + ")")
    for _, host in b["mx"]:
        if host and host != ".":
            ans, st = dns_query("_25._tcp." + host, "TLSA")
            if st not in ("ok", "empty"):
                bad.setdefault("tlsa", []).append(host)
            for a in ans:
                b["tlsa"].append(("_25._tcp." + host, " ".join(a.split())))
    if not b["dmarc"] and "dmarc" not in bad:
        _find_parent_policy(b, bad)
    _check_report_targets(b)
    b["failed"] = sorted(bad)
    if bad:
        names = [n for v in bad.values() for n in v]
        b["notes"].append("DNS lookups failed, these records were NOT checked: " + ", ".join(names[:6])
                          + (" … +" + str(len(names) - 6) if len(names) > 6 else ""))
    b["dnssec"] = dnssec_ad_flag(d)
    if b["sts_txt"] and CONFIG.get("fetch_mta_sts", True):
        pol, note = fetch_sts_policy(d)
        if pol is not None:
            b["sts_policy"] = pol
        if note:
            b["notes"].append("mta-sts policy fetch: " + note)
    if progress:
        progress(total, total, "done")
    b["lookups"] = statuses
    return b
