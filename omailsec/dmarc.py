from __future__ import annotations

import re
from typing import Any, Dict, List, Tuple

from .bundle import valid_domain
from .dkim import _DMARC_TAGS, _POLICY_RANK, parse_tags
from .finding import finding

def parse_report_uris(value: str) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for raw in (value or "").split(","):
        u = raw.strip()
        if not u:
            continue
        item: Dict[str, Any] = {"raw": u, "ok": False, "addr": "", "domain": "", "size": ""}
        m = re.match(r"^mailto:([^@\s!]+)@([^\s!]+?)(?:!(\d+[kmgt]?))?$", u, re.I)
        if m:
            item.update(ok=valid_domain(m.group(2).lower()), addr=m.group(1) + "@" + m.group(2),
                        domain=m.group(2).lower(), size=m.group(3) or "")
        elif re.match(r"^https?://", u, re.I):
            item["error"] = "only mailto: URIs are widely supported"
        out.append(item)
    return out

def _org_domain(d: str) -> str:
    """Rough organisational domain (last two labels, three for common 2nd-level ccTLDs)."""
    parts = d.split(".")
    if len(parts) >= 3 and parts[-2] in ("co", "com", "net", "org", "gov", "ac", "edu") and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])

def analyze_dmarc(b: Dict[str, Any]) -> Tuple[List[Dict[str, str]], Dict[str, Any]]:
    ff: List[Dict[str, str]] = []
    det: Dict[str, Any] = {"present": False, "p": "missing", "sp": None, "np": None, "pct": 100,
                           "rua": [], "ruf": [], "aspf": "r", "adkim": "r", "score": 0,
                           "effective_sub": "missing", "record": ""}
    dom = b.get("domain", "")
    recs = [r for r in (b.get("dmarc") or []) if r.strip().lower().startswith("v=dmarc1")]
    others = [r for r in (b.get("dmarc") or []) if r not in recs]
    for o in others:
        if re.search(r"v\s*=\s*dmarc", o, re.I):
            ff.append(finding("DMARC003", "Malformed DMARC record: " + o[:80], o))
    parent = b.get("dmarc_parent") if not recs and not others else None
    if parent:
        recs = list(parent[1])
        det["inherited"] = parent[0]
        ff.append(finding("DMARC019", "No own record; the policy of " + parent[0] + " applies.", recs[0][:80]))
    if not recs:
        ff.append(finding("DMARC001", "No valid 'v=DMARC1' record at _dmarc." + (dom or "<domain>") + ".", ""))
        return ff, det
    if len(recs) > 1:
        ff.append(finding("DMARC002", str(len(recs)) + " records — RFC 7489 §6.6.3 says ignore all.",
                          " | ".join(r[:50] for r in recs)))
    rec = recs[0]
    det["record"] = rec
    det["present"] = True
    pt = parse_tags(rec)
    tags = pt["tags"]
    if not pt["order"] or pt["order"][0] != "v" or tags.get("v") != "DMARC1":
        ff.append(finding("DMARC003", "v=DMARC1 must be the first tag (case-sensitive).", rec[:80]))
    if parent and tags.get("sp", "").lower() in _POLICY_RANK:
        tags["p"] = tags["sp"]      # for its subdomains the parent's sp= counts
    p = tags.get("p", "").lower()
    if p not in _POLICY_RANK:
        if "rua" in tags and not p:
            ff.append(finding("DMARC003", "p= tag missing — record treated as p=none if rua present.", rec[:80]))
            p = "none"
        else:
            ff.append(finding("DMARC003", "Invalid or missing p= ('" + p + "').", rec[:80]))
            det["p"] = "invalid"
            det["score"] = 5
            return ff, det
    elif pt["order"][:2] != ["v", "p"] and pt["order"][0] == "v":
        ff.append(finding("DMARC013", "p= should immediately follow v=DMARC1.", rec[:80], severity="info"))
    det["p"] = p
    try:
        pct = int(tags.get("pct", "100"))
        if not 0 <= pct <= 100:
            raise ValueError
    except ValueError:
        ff.append(finding("DMARC014", "pct=" + tags.get("pct", "") + " is not 0-100.", rec[:80]))
        pct = 100
    det["pct"] = pct
    sp = tags.get("sp", "").lower() or None
    if sp and sp not in _POLICY_RANK:
        ff.append(finding("DMARC014", "sp=" + sp + " invalid.", rec[:80]))
        sp = None
    det["sp"] = sp
    np_ = tags.get("np", "").lower() or None
    if np_ and np_ not in _POLICY_RANK:
        ff.append(finding("DMARC014", "np=" + np_ + " invalid.", rec[:80]))
        np_ = None
    det["np"] = np_
    eff_sub = sp or p
    det["effective_sub"] = eff_sub
    if p == "none":
        ff.append(finding("DMARC004", "Receivers take no action on failing mail.", rec[:80]))
    elif p == "quarantine":
        ff.append(finding("DMARC005", "Failing mail goes to spam rather than being rejected.", rec[:80]))
    else:
        if pct == 0:
            ff.append(finding("DMARC018", "p=reject; pct=0.", rec[:80]))
        else:
            ff.append(finding("DMARC100", "p=reject" + ("" if pct == 100 else "; pct=" + str(pct)) + ".", ""))
    if pct < 100 and p != "none" and pct != 0:
        weaker = "quarantine" if p == "reject" else "none"
        ff.append(finding("DMARC006", "Only " + str(pct) + "% of failing mail gets p=" + p
                          + "; the rest gets " + weaker + ".", rec[:80]))
    elif pct == 0 and p == "quarantine":
        ff.append(finding("DMARC018", "p=quarantine; pct=0.", rec[:80]))
    if sp and _POLICY_RANK[sp] < _POLICY_RANK[p]:
        ff.append(finding("DMARC007", "sp=" + sp + " is weaker than p=" + p + ".", rec[:80],
                          severity="high" if sp == "none" else "medium"))
    if np_ and _POLICY_RANK[np_] < _POLICY_RANK[eff_sub]:
        ff.append(finding("DMARC015", "np=" + np_ + " weaker than subdomain policy " + eff_sub + ".", rec[:80]))
    elif np_ is None and eff_sub != "reject" and p == "reject":
        ff.append(finding("DMARC015", "No np= and subdomains not at reject.", rec[:80], severity="low"))
    # reporting
    rua = parse_report_uris(tags.get("rua", ""))
    ruf = parse_report_uris(tags.get("ruf", ""))
    det["rua"] = [u["raw"] for u in rua]
    det["ruf"] = [u["raw"] for u in ruf]
    if not rua:
        ff.append(finding("DMARC008", "Without rua you cannot see who is sending as " + (dom or "you") + ".",
                          rec[:80], severity="high" if p == "none" else "medium"))
    for u in rua + ruf:
        if not u["ok"]:
            ff.append(finding("DMARC009", "'" + u["raw"] + "'" + (" — " + u["error"] if u.get("error") else "")
                              + ".", u["raw"]))
        elif dom and _org_domain(u["domain"]) != _org_domain(dom):
            agreed = (b.get("report_auth") or {}).get(u["domain"])
            if agreed:
                continue
            if agreed is False:
                ff.append(finding("DMARC010", u["domain"] + " does not authorise reports for " + (parent[0] if parent else dom)
                                  + " — receivers will not send them.", u["raw"], severity="medium"))
                continue
            ff.append(finding("DMARC010", u["domain"] + " must authorise reports for " + dom + " via "
                              + dom + "._report._dmarc." + u["domain"] + ".", u["raw"]))
    if ruf:
        ff.append(finding("DMARC011", "ruf=" + tags.get("ruf", "") + ".", ""))
    # alignment / misc tags
    for tag in ("aspf", "adkim"):
        v = tags.get(tag, "r").lower()
        if v not in ("r", "s"):
            ff.append(finding("DMARC014", tag + "=" + v + " invalid (r|s).", rec[:80]))
            v = "r"
        det[tag] = v
    if det["aspf"] == "r" and det["adkim"] == "r" and p == "reject":
        ff.append(finding("DMARC012", "aspf=r, adkim=r (organisational-domain alignment).", ""))
    fo = tags.get("fo")
    if fo is not None:
        opts = [x.strip() for x in fo.split(":")]
        if any(o not in ("0", "1", "d", "s") for o in opts):
            ff.append(finding("DMARC014", "fo=" + fo + " (allowed 0,1,d,s).", rec[:80]))
        if not ruf:
            ff.append(finding("DMARC013", "fo= has no effect without ruf=.", rec[:80], severity="info"))
    ri = tags.get("ri")
    if ri is not None:
        try:
            riv = int(ri)
            if riv < 3600 or riv > 604800:
                ff.append(finding("DMARC017", "ri=" + ri + ".", rec[:80]))
        except ValueError:
            ff.append(finding("DMARC014", "ri=" + ri + " not an integer.", rec[:80]))
    rf = tags.get("rf")
    if rf is not None and rf.lower() not in ("afrf", "iodef"):
        ff.append(finding("DMARC014", "rf=" + rf + ".", rec[:80]))
    if tags.get("t", "").lower() == "y":
        ff.append(finding("DMARC016", "t=y.", rec[:80]))
    unk = [t for t in pt["order"] if t not in _DMARC_TAGS]
    bits = [lbl + ": " + ", ".join(v[:3]) for lbl, v in (("unknown", unk), ("duplicate", pt["dupes"]),
                                                       ("unparseable", pt["junk"])) if v]
    if bits:
        ff.append(finding("DMARC013", "; ".join(bits) + ".", rec[:80]))
    # score
    base = {"none": 25, "quarantine": 70, "reject": 100}[p]
    if p != "none":
        base = int(base * (0.4 + 0.6 * pct / 100.0)) if pct < 100 else base
    if pct == 0:
        base = 25
    if _POLICY_RANK.get(eff_sub, 0) < _POLICY_RANK[p]:
        base -= 15
    if not rua:
        base -= 10
    if len(recs) > 1:
        base = 0
    det["score"] = max(0, min(100, base))
    return ff, det


# ═══════════════════════════════════════════════════════════════
# MTA-STS (RFC 8461) & TLS-RPT (RFC 8460)
# ═══════════════════════════════════════════════════════════════
