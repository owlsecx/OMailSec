from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Tuple

from .resolver import SPF_LOOKUP_LIMIT
from .spf import parse_spf

def recommend_records(rep: Dict[str, Any]) -> List[Tuple[str, str, str, str]]:
    """Return [(owner, type, value, why)] for a hardened posture."""
    d = rep.get("domain") or "example.com"
    det = rep.get("details", {})
    out: List[Tuple[str, str, str, str]] = []
    spf = det.get("spf", {})
    rec = spf.get("record", "")
    if rec:
        p = parse_spf(rec)
        terms = [t["raw"] for t in p["terms"]
                 if t["kind"] == "mechanism" and t["mech"] not in ("all", "ptr")
                 and not (t["mech"] in ("ip4", "ip6") and ((t["cidr4"] or 32) < 16 or (t["cidr6"] or 128) < 32))]
        seen: List[str] = []
        for t in terms:
            if t not in seen:
                seen.append(t)
        new = "v=spf1 " + " ".join(seen + ["-all"]) if seen else "v=spf1 -all"
        why = "hard-fail, ptr/duplicates/broad ranges removed"
        if spf.get("lookups", 0) > SPF_LOOKUP_LIMIT:
            why += "; STILL over 10 lookups — flatten includes"
    else:
        new = "v=spf1 mx -all"
        why = "minimal SPF (edit to list your senders; 'v=spf1 -all' if the domain never sends)"
    out.append((d, "TXT", new, why))
    dm = det.get("dmarc", {})
    rua = dm.get("rua") or ["mailto:dmarc-reports@" + d]
    rua = [u for u in rua if u.lower().startswith("mailto:")] or ["mailto:dmarc-reports@" + d]
    stage = "reject" if dm.get("p") in ("quarantine", "reject") else "quarantine"
    out.append(("_dmarc." + d, "TXT", "v=DMARC1; p=" + stage + "; sp=reject; np=reject; pct=100; rua="
                + ",".join(rua) + "; adkim=r; aspf=r",
                "enforcing policy" + ("" if stage == "reject" else " (next step: p=reject)")))
    dk = det.get("dkim", {})
    if not dk.get("active") or dk.get("score", 0) < 100:
        out.append(("<selector>._domainkey." + d, "TXT", "v=DKIM1; k=rsa; p=<2048-bit public key>",
                    "generate e.g.: openssl genrsa -out dkim.key 2048 && openssl rsa -in dkim.key -pubout"))
    sid = datetime.now().strftime("%Y%m%d") + "01"
    out.append(("_mta-sts." + d, "TXT", "v=STSv1; id=" + sid, "bump id whenever the policy changes"))
    mxs = [h for h in det.get("mx", {}).get("mx", []) if h and h != "."] or ["mx1." + d]
    pol = "version: STSv1 | mode: enforce | " + " | ".join("mx: " + h for h in mxs) + " | max_age: 1209600"
    out.append(("https://mta-sts." + d + "/.well-known/mta-sts.txt", "FILE", pol,
                "serve as text/plain over valid HTTPS (start with mode: testing)"))
    out.append(("_smtp._tls." + d, "TXT", "v=TLSRPTv1; rua=mailto:tls-reports@" + d, "TLS failure reporting"))
    for h in mxs[:3]:
        out.append(("_25._tcp." + h, "TLSA", "3 1 1 <sha256 of server SPKI>",
                    "only if zone is DNSSEC-signed; publish 2 records for rollover"))
    if det.get("mx", {}).get("null_mx") or det.get("mx", {}).get("role") == "non-sending":
        out = [(d, "TXT", "v=spf1 -all", "domain never sends mail"),
               ("_dmarc." + d, "TXT", "v=DMARC1; p=reject; sp=reject; np=reject; rua=" + ",".join(rua),
                "reject everything claiming to be from this domain"),
               ("*._domainkey." + d, "TXT", "v=DKIM1; p=", "revoke any DKIM key"),
               (d, "MX", "0 .", "null MX (RFC 7505)")]
    return out

def render_records(recs: List[Tuple[str, str, str, str]]) -> str:
    lines = []
    for owner, typ, val, why in recs:
        lines.append("; " + why)
        if typ == "TXT":
            chunks = [val[i:i + 255] for i in range(0, len(val), 255)] or [""]
            lines.append(owner + ". 3600 IN TXT " + " ".join('"' + c.replace('"', '') + '"' for c in chunks))
        elif typ == "FILE":
            lines.append("; " + owner)
            for part in val.split(" | "):
                lines.append(";   " + part)
        else:
            lines.append(owner + ". 3600 IN " + typ + " " + val)
        lines.append("")
    return "\n".join(lines)

# ═══════════════════════════════════════════════════════════════
# RENDERING
# ═══════════════════════════════════════════════════════════════
