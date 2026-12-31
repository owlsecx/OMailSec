from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?!-)([A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9])?\.)+"
                        r"[A-Za-z0-9-]{2,63}$")

def new_bundle(domain: str = "") -> Dict[str, Any]:
    return {"domain": normalize_domain(domain) if domain else "", "spf": [], "apex_txt": [],
            "spf_rr99": [], "dmarc": [], "dkim": {}, "sts_txt": [], "sts_policy": None,
            "tlsrpt": [], "tlsa": [], "bimi": {}, "mx": [], "foreign": {}, "dnssec": None,
            "source": "offline", "notes": [], "lookups": {}, "failed": [],
            "dmarc_parent": None, "report_auth": {}}

def normalize_domain(d: str) -> str:
    d = (d or "").strip().strip(".").lower()
    d = re.sub(r"^[a-z]+://", "", d)
    d = d.split("/")[0].split("@")[-1]
    return d

def valid_domain(d: str) -> bool:
    return bool(_DOMAIN_RE.match(d or ""))

def domain_list(items: List[str]) -> List[str]:
    """Domains from comma-separated text and from files with one per line."""
    names: List[str] = []
    for item in items:
        path = Path(item).expanduser()
        if item and path.is_file():
            lines = path.read_text(encoding="utf-8-sig", errors="replace").splitlines()
            names += [ln.split("#")[0] for ln in lines]
        else:
            names += item.split(",")
    out = list(dict.fromkeys(normalize_domain(n) for n in names if n.strip()))
    wrong = [n for n in out if not valid_domain(n)]
    if wrong:
        raise ValueError("invalid domain: " + ", ".join(wrong[:5]))
    return out

def unquote_txt(raw: str) -> str:
    """Join DNS TXT character-strings: '"v=spf1 ip4:1.2.3.4 " "-all"' → 'v=spf1 ip4:1.2.3.4 -all'."""
    s = (raw or "").strip()
    if '"' not in s:
        return s
    parts: List[str] = []
    buf: List[str] = []
    inq = False
    i = 0
    while i < len(s):
        ch = s[i]
        if inq:
            if ch == "\\" and i + 1 < len(s):
                nxt = s[i + 1]
                if nxt.isdigit() and i + 3 < len(s) and s[i + 1:i + 4].isdigit():
                    try:
                        buf.append(chr(int(s[i + 1:i + 4])))
                    except ValueError:
                        pass
                    i += 4
                    continue
                buf.append(nxt)
                i += 2
                continue
            if ch == '"':
                parts.append("".join(buf)); buf = []; inq = False
            else:
                buf.append(ch)
        elif ch == '"':
            inq = True
        i += 1
    if buf:
        parts.append("".join(buf))
    return "".join(parts)

def _classify_owner(owner: str, domain: str) -> Tuple[str, str]:
    """Map an owner name to (kind, key) relative to the audited domain."""
    o = normalize_domain(owner)
    if not o or o == "@":
        return "apex", ""
    if domain and o.endswith("." + domain):
        rel = o[: -(len(domain) + 1)]
    elif domain and o == domain:
        return "apex", ""
    else:
        rel = o
    if rel == "_dmarc" or rel.startswith("_dmarc"):
        return "dmarc", ""
    m = re.match(r"^([^.]+)\._domainkey(?:\.|$)", rel)
    if m:
        return "dkim", m.group(1)
    m = re.match(r"^([^.]+)\._bimi(?:\.|$)", rel)
    if m:
        return "bimi", m.group(1)
    if rel.startswith("_mta-sts"):
        return "sts", ""
    if rel.startswith("_smtp._tls"):
        return "tlsrpt", ""
    if re.match(r"^_\d+\._tcp\.", rel):
        return "tlsa", o
    if domain and (o == domain):
        return "apex", ""
    return "foreign", o

def _route_txt(b: Dict[str, Any], kind: str, key: str, value: str, owner: str = "") -> None:
    # DNS text may hold control characters; they must never reach a terminal
    v = re.sub(r"[\x00-\x1f\x7f-\x9f]", "?", value.strip())
    low = v.lower()
    if kind == "apex":
        b["apex_txt"].append(v)
        if low.startswith("v=spf1") and (len(low) == 6 or low[6] == " "):
            b["spf"].append(v)
        elif low.startswith("spf2.0"):
            b["spf_rr99"].append(v)
    elif kind == "dmarc":
        b["dmarc"].append(v)
    elif kind == "dkim":
        b["dkim"].setdefault(key or "unknown", []).append(v)
    elif kind == "bimi":
        b["bimi"].setdefault(key or "default", []).append(v)
    elif kind == "sts":
        b["sts_txt"].append(v)
    elif kind == "tlsrpt":
        b["tlsrpt"].append(v)
    elif kind == "foreign":
        b["foreign"].setdefault(key, []).append(v)

def _guess_kind_from_content(v: str) -> str:
    low = v.strip().lower()
    if low.startswith("v=spf1"):
        return "apex"
    if low.startswith("v=dmarc1"):
        return "dmarc"
    if low.startswith("v=dkim1") or re.match(r"^(k=\w+;\s*)?p=", low):
        return "dkim"
    if low.startswith("v=stsv1"):
        return "sts"
    if low.startswith("v=tlsrptv1"):
        return "tlsrpt"
    if low.startswith("v=bimi1"):
        return "bimi"
    return "apex"

_ZONE_LINE_RE = re.compile(r"^(?P<owner>\S+)\s+(?:(?P<ttl>\d+)\s+)?(?:(?:IN|CH|HS)\s+)?(?:(?P<ttl2>\d+)\s+)?"
    r"(?P<type>TXT|SPF|MX|TLSA|CNAME|A|AAAA|NS|SOA|CAA|RRSIG)\s+(?P<rdata>.*)$", re.I)

_KV_ALIASES = {
    "spf": "apex", "txt": "apex", "apex": "apex", "dmarc": "dmarc", "_dmarc": "dmarc",
    "sts": "sts", "mta-sts": "sts", "mtasts": "sts", "_mta-sts": "sts",
    "tlsrpt": "tlsrpt", "tls-rpt": "tlsrpt", "_smtp._tls": "tlsrpt",
}

def parse_bundle(text: str, domain: str = "") -> Dict[str, Any]:
    """Tolerant parser for pasted records. Never raises; unknown lines are noted."""
    b = new_bundle(domain)
    text = text or ""
    stripped = text.strip()
    if stripped.startswith("{"):
        try:
            data = json.loads(stripped)
            return bundle_from_json(data, domain)
        except (ValueError, TypeError):
            b["notes"].append("input looked like JSON but did not parse — falling back to text")
    lines = text.replace("\r\n", "\n").split("\n")
    policy_buf: Optional[List[str]] = None
    pending = ""
    for raw in lines:
        line = raw.rstrip()
        # MTA-STS policy block
        if policy_buf is not None:
            if line.strip().lower() in ("@end", "[end]", "---end---"):
                b["sts_policy"] = "\n".join(policy_buf); policy_buf = None
            else:
                policy_buf.append(line)
            continue
        s = line.strip()
        if not s or s.startswith(";") or s.startswith("#") or s.startswith("//"):
            continue
        if s.lower() in ("@mta-sts-policy", "[mta-sts-policy]", "@policy", "[mta-sts.txt]"):
            policy_buf = []
            continue
        if pending:
            s = pending + " " + s
            pending = ""
        if s.count("(") > s.count(")"):
            pending = s
            continue
        s = s.replace("(", " ").replace(")", " ")
        m = re.match(r"^(domain|zone|target)\s*(?:[:=]\s*|\s+)(\S+)$", s, re.I)
        if m:
            if not b["domain"]:
                b["domain"] = normalize_domain(m.group(2))
            continue
        # dig / zone-file style
        zm = _ZONE_LINE_RE.match(s)
        if zm:
            _ingest_rr(b, zm.group("owner"), zm.group("type").upper(), zm.group("rdata"))
            continue
        # key: value style
        km = re.match(r"^(?P<k>[A-Za-z0-9_.\-]+(?:\[[^\]]*\])?)\s*[:=]\s*(?P<v>.+)$", s)
        if km and not s.lower().startswith("v="):
            k = km.group("k").lower()
            v = unquote_txt(km.group("v"))
            sel = ""
            sm = re.match(r"^(dkim|bimi)(?:\[([^\]]*)\]|[._-](.+))?$", k)
            if sm:
                sel = (sm.group(2) or sm.group(3) or ("unknown" if sm.group(1) == "dkim" else "default"))
                _route_txt(b, sm.group(1), sel, v)
                continue
            if k in ("mx",):
                _ingest_rr(b, b["domain"] or "@", "MX", v)
                continue
            if k in ("tlsa", "dane"):
                _ingest_rr(b, "_25._tcp." + (b["mx"][0][1] if b["mx"] else "mx"), "TLSA", v)
                continue
            if k in ("tlsa_owner",):
                continue
            if k == "dnssec":
                b["dnssec"] = v.strip().lower() in ("yes", "true", "1", "ad", "signed", "on")
                continue
            if k in _KV_ALIASES:
                _route_txt(b, _KV_ALIASES[k], "", v)
                continue
            if k.startswith("include") or "." in k:
                _route_txt(b, "foreign", normalize_domain(k.split(":", 1)[-1]), v)
                continue
            b["notes"].append("unrecognised line: " + s[:80])
            continue
        # bare record — classify by content
        v = unquote_txt(s)
        kind = _guess_kind_from_content(v)
        _route_txt(b, kind, "unknown" if kind == "dkim" else ("default" if kind == "bimi" else ""), v)
    if policy_buf is not None:
        b["sts_policy"] = "\n".join(policy_buf)
    return b

def _ingest_rr(b: Dict[str, Any], owner: str, rtype: str, rdata: str) -> None:
    dom = b["domain"]
    if not dom and rtype in ("TXT", "SPF", "MX"):
        kind, _ = _classify_owner(owner, "")
        if kind == "foreign" and not owner.startswith("_"):
            dom = b["domain"] = normalize_domain(owner)
    kind, key = _classify_owner(owner, dom)
    if rtype == "TXT":
        _route_txt(b, kind, key, unquote_txt(rdata), owner)
    elif rtype == "SPF":
        b["spf_rr99"].append(unquote_txt(rdata))
    elif rtype == "MX":
        parts = rdata.split()
        if len(parts) >= 2 and parts[0].isdigit():
            b["mx"].append((int(parts[0]), normalize_domain(parts[1]) or "."))
        elif len(parts) == 1 and not parts[0].isdigit():
            b["mx"].append((10, normalize_domain(parts[0])))
        else:
            b["mx"].append((-1, rdata.strip()))
    elif rtype == "TLSA":
        b["tlsa"].append((normalize_domain(owner), " ".join(rdata.split())))
    elif rtype == "RRSIG":
        b["dnssec"] = True if b["dnssec"] is None else b["dnssec"]

def bundle_from_json(data: Any, domain: str = "") -> Dict[str, Any]:
    b = new_bundle(domain or (data.get("domain", "") if isinstance(data, dict) else ""))
    if not isinstance(data, dict):
        b["notes"].append("JSON root is not an object")
        return b

    def as_list(x: Any) -> List[str]:
        if x is None:
            return []
        return [str(i) for i in x if i is not None] if isinstance(x, list) else [str(x)]
    simple = {"spf": "apex", "txt": "apex", "dmarc": "dmarc", "mta_sts": "sts", "mta-sts": "sts",
              "sts_txt": "sts", "tlsrpt": "tlsrpt", "tls_rpt": "tlsrpt", "tls-rpt": "tlsrpt"}
    for key, kind in simple.items():
        for v in as_list(data.get(key)):
            _route_txt(b, kind, "", unquote_txt(v))
    for key, kind, dflt in (("dkim", "dkim", str(data.get("selector") or "unknown")), ("bimi", "bimi", "default")):
        val = data.get(key)
        items = val.items() if isinstance(val, dict) else [(dflt, val)]
        for sel, recs in items:
            for v in as_list(recs):
                _route_txt(b, kind, str(sel), unquote_txt(v))
    pol = data.get("mta_sts_policy") or data.get("sts_policy")
    if isinstance(pol, str):
        b["sts_policy"] = pol
    for v in as_list(data.get("mx")):
        _ingest_rr(b, b["domain"] or "@", "MX", v)
    tl = data.get("tlsa")
    host = "_25._tcp." + (b["mx"][0][1] if b["mx"] else "mx")
    for owner, recs in (tl.items() if isinstance(tl, dict) else [(host, tl)]):
        for v in as_list(recs):
            b["tlsa"].append((normalize_domain(owner), " ".join(v.split())))
    inc = data.get("includes") or data.get("foreign")
    if isinstance(inc, dict):
        for name, recs in inc.items():
            for v in as_list(recs):
                b["foreign"].setdefault(normalize_domain(name), []).append(unquote_txt(v))
    if isinstance(data.get("dnssec"), bool):
        b["dnssec"] = data["dnssec"]
    return b

def merge_bundles(base: Dict[str, Any], extra: Dict[str, Any]) -> Dict[str, Any]:
    """Overlay offline-provided records over a (live) bundle — provided data wins per record type."""
    out = dict(base)
    for k in ("spf", "apex_txt", "spf_rr99", "dmarc", "sts_txt", "tlsrpt", "tlsa", "mx"):
        if extra.get(k):
            out[k] = list(extra[k])
    for k in ("dkim", "bimi", "foreign"):
        if extra.get(k):
            d = dict(out.get(k) or {})
            d.update(extra[k])
            out[k] = d
    if extra.get("sts_policy"):
        out["sts_policy"] = extra["sts_policy"]
    if extra.get("dnssec") is not None:
        out["dnssec"] = extra["dnssec"]
    out["notes"] = list(base.get("notes", [])) + list(extra.get("notes", []))
    given = {"spf": "apex", "apex_txt": "apex", "dmarc": "dmarc", "sts_txt": "sts", "tlsrpt": "tlsrpt",
             "tlsa": "tlsa", "mx": "mx", "dkim": "dkim", "bimi": "bimi"}
    out["failed"] = [k for k in base.get("failed", []) if not any(extra.get(x) for x, y in given.items() if y == k)]
    if extra.get("dmarc"):
        out["dmarc_parent"] = None
    if base.get("source") == "live":
        out["source"] = "mixed"
    return out

def bundle_summary(b: Dict[str, Any]) -> List[List[str]]:
    rows = [
        ["SPF (apex TXT)", str(len(b["spf"])), (b["spf"][0][:60] if b["spf"] else "—")],
        ["DMARC", str(len(b["dmarc"])), (b["dmarc"][0][:60] if b["dmarc"] else "—")],
        ["DKIM selectors", str(len(b["dkim"])), ", ".join(list(b["dkim"])[:6]) or "—"],
        ["MTA-STS TXT", str(len(b["sts_txt"])), (b["sts_txt"][0][:60] if b["sts_txt"] else "—")],
        ["MTA-STS policy", "1" if b["sts_policy"] else "0", ("loaded" if b["sts_policy"] else "—")],
        ["TLS-RPT", str(len(b["tlsrpt"])), (b["tlsrpt"][0][:60] if b["tlsrpt"] else "—")],
        ["TLSA", str(len(b["tlsa"])), (b["tlsa"][0][0] if b["tlsa"] else "—")],
        ["BIMI", str(sum(len(v) for v in b["bimi"].values())), ", ".join(b["bimi"]) or "—"],
        ["MX", str(len(b["mx"])), ", ".join(h for _, h in b["mx"][:4]) or "—"],
        ["Included SPF names", str(len(b["foreign"])), ", ".join(list(b["foreign"])[:3]) or "—"],
    ]
    return rows

# ═══════════════════════════════════════════════════════════════
# OPTIONAL LIVE LOOKUP (read-only dig / nslookup)
# ═══════════════════════════════════════════════════════════════
