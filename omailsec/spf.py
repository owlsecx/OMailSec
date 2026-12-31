from __future__ import annotations

import ipaddress
import re
from typing import Any, Dict, List, Optional, Tuple

from .bundle import normalize_domain, valid_domain
from .config_store import CONFIG
from .finding import finding
from .resolver import Resolver, SPF_LOOKUP_LIMIT, SPF_VOID_LIMIT, _KNOWN_INCLUDE_COST, _QUALIFIERS, _SHARED_PLATFORMS, _SPF_LOOKUP_MECHS, _SPF_MECHS, _SPF_MODIFIERS

def parse_spf(record: str) -> Dict[str, Any]:
    """Tokenise an SPF record. Tolerant: invalid terms are flagged, never raised."""
    out: Dict[str, Any] = {"raw": record, "version_ok": False, "terms": [], "errors": [], "anomalies": []}
    rec = record or ""
    if rec != rec.strip() or "  " in rec or "\t" in rec:
        out["anomalies"].append("extra whitespace")
    toks = rec.split()
    if not toks:
        out["errors"].append("empty record")
        return out
    if toks[0].lower() != "v=spf1":
        out["errors"].append("record does not start with v=spf1")
    else:
        out["version_ok"] = True
        if toks[0] != "v=spf1":
            out["anomalies"].append("version tag not lower-case")
    for tok in toks[1:]:
        t: Dict[str, Any] = {"raw": tok, "kind": "invalid", "qualifier": "+", "mech": "",
                             "value": "", "cidr4": None, "cidr6": None, "error": ""}
        body = tok
        if body[:1] in _QUALIFIERS:
            t["qualifier"] = body[0]
            body = body[1:]
        mm = re.match(r"^([A-Za-z][A-Za-z0-9_.-]*)=(.*)$", body)
        if mm and t["qualifier"] == "+" and tok[:1] not in _QUALIFIERS:
            name = mm.group(1).lower()
            t.update(kind="modifier", mech=name, value=mm.group(2))
            if name in _SPF_MODIFIERS and not mm.group(2):
                t["error"] = "modifier '" + name + "' without a domain"
            out["terms"].append(t)
            continue
        m = re.match(r"^([A-Za-z0-9]+)(?:([:/])(.*))?$", body)
        if not m:
            t["error"] = "unparseable term"
            out["terms"].append(t)
            continue
        mech = m.group(1).lower()
        sep = m.group(2) or ""
        rest = m.group(3) or ""
        t["mech"] = mech
        if mech not in _SPF_MECHS:
            t["error"] = "unknown mechanism '" + mech + "'"
            out["terms"].append(t)
            continue
        t["kind"] = "mechanism"
        val = rest if sep == ":" else ""
        cidr = ("/" + rest) if sep == "/" else ""
        if sep == ":" and mech in ("a", "mx"):
            pm = re.match(r"^(.*?)((?:/\d+)?(?://\d+)?)$", rest)
            if pm:
                val, cidr = pm.group(1), pm.group(2)
        if mech in ("ip4", "ip6"):
            if sep != ":" or not rest:
                t["error"] = mech + " requires an address"
            else:
                try:
                    net = ipaddress.ip_network(rest, strict=False)
                    if (mech == "ip4") != (net.version == 4):
                        t["error"] = "address family mismatch for " + mech
                    t["value"] = str(net)
                    t["cidr4" if mech == "ip4" else "cidr6"] = net.prefixlen
                    if "/" in rest:
                        hostpart = rest.split("/")[0]
                        try:
                            if ipaddress.ip_address(hostpart) != net.network_address:
                                out["anomalies"].append(tok + " has host bits set")
                        except ValueError:
                            pass
                except ValueError:
                    t["error"] = "invalid " + mech + " address '" + rest + "'"
            out["terms"].append(t)
            continue
        if mech == "all" and (sep or rest):
            t["error"] = "'all' takes no argument"
        if mech in ("include", "exists") and not val:
            t["error"] = mech + " requires a domain"
        t["value"] = val
        if cidr:
            cm = re.match(r"^(?:/(\d+))?(?://(\d+))?$", cidr)
            if not cm:
                t["error"] = "invalid CIDR length '" + cidr + "'"
            else:
                if cm.group(1):
                    t["cidr4"] = int(cm.group(1))
                    if t["cidr4"] > 32:
                        t["error"] = "ip4 CIDR > 32"
                if cm.group(2):
                    t["cidr6"] = int(cm.group(2))
                    if t["cidr6"] > 128:
                        t["error"] = "ip6 CIDR > 128"
        if val and "%" not in val and not valid_domain(val.rstrip(".")):
            t["error"] = t["error"] or ("invalid domain '" + val + "'")
        out["terms"].append(t)
    for t in out["terms"]:
        if t["error"]:
            out["errors"].append(t["raw"] + ": " + t["error"])
    return out

def spf_all_term(parsed: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    for t in parsed["terms"]:
        if t["kind"] == "mechanism" and t["mech"] == "all":
            return t
    return None

def spf_modifier(parsed: Dict[str, Any], name: str) -> Optional[str]:
    for t in parsed["terms"]:
        if t["kind"] == "modifier" and t["mech"] == name:
            return t["value"]
    return None

def spf_expand(name: str, record: str, resolver: Resolver, depth: int = 0,
               chain: Optional[List[str]] = None, state: Optional[Dict[str, Any]] = None
               ) -> Dict[str, Any]:
    """Recursively expand include/redirect and count DNS lookups (RFC 7208 §4.6.4)."""
    if state is None:
        state = {"lookups": 0, "void": 0, "estimated": 0, "unresolved": [], "loops": [],
                 "tree": [], "plus_all": [], "broken": [], "max_depth": 0, "ip4": 0, "ip6": 0,
                 "includes": [], "shared": []}
    chain = (chain or []) + [name]
    state["max_depth"] = max(state["max_depth"], depth)
    parsed = parse_spf(record)
    indent = "  " * depth
    state["tree"].append(indent + name + "  →  " + (record[:90] + ("…" if len(record) > 90 else "")))
    if depth > int(CONFIG.get("max_spf_depth", 10)):
        state["loops"].append(" → ".join(chain) + " (depth limit)")
        return state
    allt = spf_all_term(parsed)
    if depth > 0 and allt and allt["qualifier"] == "+":
        state["plus_all"].append(name)
    has_all = allt is not None
    for t in parsed["terms"]:
        if t["kind"] != "mechanism" and not (t["kind"] == "modifier" and t["mech"] == "redirect"):
            continue
        mech = t["mech"]
        if mech == "all":
            break                   # nothing behind 'all' is ever evaluated
        if mech in ("ip4", "ip6"):
            state[mech] += 1
            continue
        if mech == "redirect" and has_all:
            continue
        if mech in _SPF_LOOKUP_MECHS or mech == "redirect":
            state["lookups"] += 1
        if mech in ("include", "redirect") and t["value"]:
            tgt = normalize_domain(t["value"])
            if "%" in tgt:
                continue
            if mech == "include":
                state["includes"].append(tgt)
            if any(sp in tgt for sp in _SHARED_PLATFORMS):
                state["shared"].append(tgt)
            if tgt in chain:
                state["loops"].append(" → ".join(chain + [tgt]))
                continue
            recs, src = resolver.txt(tgt)
            if recs is None:
                est = _KNOWN_INCLUDE_COST.get(tgt)
                state["unresolved"].append(tgt)
                state["tree"].append(indent + "  " + tgt + "  →  (unresolved"
                                     + (", est. +" + str(est) + " lookups)" if est is not None else ")"))
                if est is not None:
                    state["lookups"] += est
                    state["estimated"] += est
                continue
            spfs = [r for r in recs if r.lower().startswith("v=spf1")]
            if not spfs:
                state["void"] += not recs
                state["broken"].append(mech + ":" + tgt + " has no SPF record")
                state["tree"].append(indent + "  " + tgt + "  →  (no SPF record — permerror)")
                continue
            if len(spfs) > 1:
                state["broken"].append(mech + ":" + tgt + " has " + str(len(spfs)) + " SPF records")
            spf_expand(tgt, spfs[0], resolver, depth + 1, chain, state)
    return state

def redirect_policy(record: str, resolver: Resolver) -> str:
    """Qualifier of the 'all' that applies after following redirect=, "" if unknown."""
    for _ in range(10):
        p = parse_spf(record)
        allt = spf_all_term(p)
        if allt:
            return allt["qualifier"]
        target = spf_modifier(p, "redirect")
        recs = resolver.txt(normalize_domain(target))[0] if target and "%" not in target else None
        spfs = [x for x in recs or [] if x.lower().startswith("v=spf1")]
        if len(spfs) != 1:
            return ""
        record = spfs[0]
    return ""

def analyze_spf(b: Dict[str, Any], resolver: Optional[Resolver] = None
                ) -> Tuple[List[Dict[str, str]], Dict[str, Any]]:
    ff: List[Dict[str, str]] = []
    det: Dict[str, Any] = {"present": False, "record": "", "policy": "missing", "lookups": 0,
                           "score": 0, "tree": [], "estimated": 0}
    resolver = resolver or Resolver(b, live=False)
    recs = list(b.get("spf") or [])
    for r in b.get("spf_rr99") or []:
        ff.append(finding("SPF023", "Found: " + r[:80], r))
    if not recs:
        # Check for near-miss records (typos) in apex TXT
        for t in b.get("apex_txt") or []:
            if re.match(r"^\s*v\s*=\s*spf", t, re.I) or t.lower().startswith("spf1"):
                ff.append(finding("SPF010", "Apex TXT looks like SPF but is malformed: " + t[:80], t))
        ff.append(finding("SPF001", "No 'v=spf1' TXT record at the apex of " + (b.get("domain") or "domain")))
        return ff, det
    det["present"] = True
    if len(recs) > 1:
        ff.append(finding("SPF002", str(len(recs)) + " SPF records found; receivers return permerror.",
                          " | ".join(r[:60] for r in recs)))
    rec = recs[0]
    det["record"] = rec
    p = parse_spf(rec)
    det["parsed"] = [{"term": t["raw"], "kind": t["kind"], "qualifier": t["qualifier"],
                      "mechanism": t["mech"], "value": t["value"], "error": t["error"]}
                     for t in p["terms"]]
    for e in p["errors"]:
        ff.append(finding("SPF010", e, rec))
    if p["anomalies"]:
        ff.append(finding("SPF026", "; ".join(p["anomalies"]), rec))
    if len(rec.encode("utf-8")) > 450:
        ff.append(finding("SPF016", "Record is " + str(len(rec)) + " bytes.", rec[:80]))
    # qualifier on all
    allt = spf_all_term(p)
    redirect = spf_modifier(p, "redirect")
    q = ""
    if allt:
        q = allt["qualifier"]
        det["policy"] = _QUALIFIERS[q]
        if q == "+":
            ff.append(finding("SPF003", "Record ends with '+all' / 'all'.", allt["raw"]))
        elif q == "?":
            ff.append(finding("SPF004", "Record ends with '?all'.", allt["raw"]))
        elif q == "~":
            ff.append(finding("SPF005", "Record ends with '~all'.", allt["raw"]))
        else:
            ff.append(finding("SPF100", "Record ends with '-all'.", allt["raw"]))
        idx = p["terms"].index(allt)
        after = [t["raw"] for t in p["terms"][idx + 1:] if t["kind"] == "mechanism"]
        if after:
            ff.append(finding("SPF013", "Ignored terms: " + " ".join(after), rec))
        if redirect:
            ff.append(finding("SPF014", "redirect=" + redirect + " never applies.", rec))
    elif redirect:
        q = redirect_policy(rec, resolver)
        det["policy"] = _QUALIFIERS[q] if q else "redirect"
        if q == "+":
            ff.append(finding("SPF003", "The target of redirect=" + redirect + " ends with '+all'.", rec))
    else:
        det["policy"] = "neutral (implicit)"
        ff.append(finding("SPF006", "Without 'all' unmatched senders get 'neutral'.", rec))
    # ptr
    for t in p["terms"]:
        if t["mech"] == "ptr" and t["kind"] == "mechanism":
            ff.append(finding("SPF007", "Term '" + t["raw"] + "'.", t["raw"]))
    # duplicates
    seen: Dict[str, int] = {}
    for t in p["terms"]:
        key = (t["mech"] + ":" + str(t["value"]).lower() + "/" + str(t["cidr4"]) + "//" + str(t["cidr6"]))
        seen[key] = seen.get(key, 0) + 1
    for key, n in seen.items():
        if n > 1 and not key.startswith("redirect") and not key.startswith("exp"):
            ff.append(finding("SPF012", key.split("/")[0] + " appears " + str(n) + " times.", rec))
    mods: Dict[str, int] = {}
    for t in p["terms"]:
        if t["kind"] == "modifier":
            mods[t["mech"]] = mods.get(t["mech"], 0) + 1
            if t["mech"] not in _SPF_MODIFIERS:
                ff.append(finding("SPF022", "Modifier '" + t["raw"] + "'.", t["raw"]))
    for mname, n in mods.items():
        if mname in _SPF_MODIFIERS and n > 1:
            ff.append(finding("SPF021", mname + "= appears " + str(n) + " times.", rec))
    # broad ranges
    for t in p["terms"]:
        if t["kind"] != "mechanism" or t["qualifier"] in ("-", "~"):
            continue
        if t["mech"] == "ip4" and t["cidr4"] is not None:
            if t["cidr4"] <= 8:
                ff.append(finding("SPF011", t["raw"] + " authorises " + format(2 ** (32 - t["cidr4"]), ",")
                                  + " addresses — effectively '+all'.", t["raw"], severity="critical"))
            elif t["cidr4"] < 16:
                ff.append(finding("SPF011", t["raw"] + " authorises " + format(2 ** (32 - t["cidr4"]), ",")
                                  + " addresses.", t["raw"]))
        if t["mech"] == "ip6" and t["cidr6"] is not None:
            if t["cidr6"] <= 16:
                ff.append(finding("SPF011", t["raw"] + " is an enormous IPv6 range.", t["raw"],
                                  severity="critical"))
            elif t["cidr6"] < 32:
                ff.append(finding("SPF011", t["raw"] + " is a very broad IPv6 range.", t["raw"]))
        if t["mech"] in ("a", "mx") and t["cidr4"] is not None and t["cidr4"] < 24:
            ff.append(finding("SPF011", t["raw"] + " widens every resolved host to a /"
                              + str(t["cidr4"]) + ".", t["raw"]))
    if any("%" in str(t["value"]) for t in p["terms"]):
        ff.append(finding("SPF020", "Record uses %{…} macros.", rec))
    # expansion / lookup budget
    st = spf_expand(b.get("domain") or "domain", rec, resolver)
    det.update(lookups=st["lookups"], void=st["void"], tree=st["tree"], estimated=st["estimated"],
               unresolved=st["unresolved"], includes=st["includes"], depth=st["max_depth"],
               ip4_terms=st["ip4"], ip6_terms=st["ip6"])
    est_note = (" (" + str(st["estimated"]) + " estimated from known providers)") if st["estimated"] else ""
    if st["lookups"] > SPF_LOOKUP_LIMIT:
        ff.append(finding("SPF008", str(st["lookups"]) + " DNS-querying terms counted" + est_note
                          + "; limit is 10.", " ".join(st["includes"][:8])))
    elif st["lookups"] >= 8:
        ff.append(finding("SPF009", str(st["lookups"]) + "/10 lookups used" + est_note + ".", ""))
    else:
        ff.append(finding("SPF101", str(st["lookups"]) + "/10 lookups used" + est_note + ".", ""))
    if st["void"] > SPF_VOID_LIMIT:
        ff.append(finding("SPF015", str(st["void"]) + " void lookups.", ""))
    elif st["void"]:
        ff.append(finding("SPF015", str(st["void"]) + " void lookup(s) — limit is 2.", "", severity="low"))
    for text in st["broken"]:
        ff.append(finding("SPF027", text + ": receivers return permerror.", text))
    for lp in st["loops"]:
        ff.append(finding("SPF017", lp, ""))
    for pa in st["plus_all"]:
        ff.append(finding("SPF025", "Included name '" + pa + "' ends with +all.", pa))
    unres = [u for u in st["unresolved"] if u not in _KNOWN_INCLUDE_COST]
    if unres:
        ff.append(finding("SPF018", "Unresolved: " + ", ".join(unres[:6])
                          + " — each may add hidden lookups.", ""))
    uniq_inc = sorted(set(st["includes"]))
    if len(uniq_inc) > 5:
        ff.append(finding("SPF019", str(len(uniq_inc)) + " distinct includes: "
                          + ", ".join(uniq_inc[:8]), ""))
    for sh in sorted(set(st["shared"])):
        ff.append(finding("SPF024", "'" + sh + "' is a shared multi-tenant sending platform.", sh))
    # score
    score = {"-": 100, "~": 75, "?": 35, "+": 0}.get(q, 60 if redirect else 30)
    if len(recs) > 1 or p["errors"] or st["lookups"] > SPF_LOOKUP_LIMIT or st["loops"] or st["broken"]:
        score = min(score, 20)
    if any(f["rule"] == "SPF011" and f["severity"] == "critical" for f in ff) or st["plus_all"]:
        score = min(score, 5)
    score -= 5 * sum(1 for f in ff if f["rule"] in ("SPF007", "SPF024", "SPF015"))
    det["score"] = max(0, min(100, score))
    return ff, det

def spf_flatten_hint(det: Dict[str, Any]) -> List[str]:
    """Advice lines to bring an SPF record back under budget."""
    out: List[str] = []
    n = det.get("lookups", 0)
    if n <= SPF_LOOKUP_LIMIT:
        return out
    need = n - SPF_LOOKUP_LIMIT
    out.append("Remove or flatten at least " + str(need) + " lookup(s).")
    for inc in det.get("includes", [])[:10]:
        if inc in _KNOWN_INCLUDE_COST and _KNOWN_INCLUDE_COST[inc] >= 2:
            out.append("'" + inc + "' costs ~" + str(_KNOWN_INCLUDE_COST[inc] + 1)
                       + " lookups — consider sending via a dedicated subdomain.")
    out.append("Replace 'a'/'mx' terms for static hosts with explicit ip4:/ip6: ranges.")
    out.append("Move marketing / bulk platforms to e.g. news.<domain> with its own SPF + DKIM.")
    return out


# ═══════════════════════════════════════════════════════════════
# TAG-LIST PARSER (DKIM / DMARC / MTA-STS / TLS-RPT / BIMI)
# ═══════════════════════════════════════════════════════════════
