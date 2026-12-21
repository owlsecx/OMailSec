from __future__ import annotations

import base64
import binascii
import re
from typing import Any, Dict, List, Tuple

from .finding import finding

def parse_tags(record: str) -> Dict[str, Any]:
    """Parse 'k=v; k2=v2' tag-lists (RFC 6376 §3.2). Tolerant of junk."""
    out: Dict[str, Any] = {"tags": {}, "order": [], "dupes": [], "junk": []}
    for part in (record or "").split(";"):
        p = part.strip()
        if not p:
            continue
        if "=" not in p:
            out["junk"].append(p)
            continue
        k, v = p.split("=", 1)
        k = k.strip().lower()
        v = re.sub(r"\s+", " ", v.strip())
        if not re.match(r"^[a-z][a-z0-9_]*$", k):
            out["junk"].append(p)
            continue
        if k in out["tags"]:
            out["dupes"].append(k)
            continue
        out["tags"][k] = v
        out["order"].append(k)
    return out

# ═══════════════════════════════════════════════════════════════
# DKIM ENGINE (RFC 6376 / 8301 / 8463)
# ═══════════════════════════════════════════════════════════════

def _der_read(buf: bytes, pos: int) -> Tuple[int, int, int]:
    """Return (tag, content_start, content_end) for the TLV at pos."""
    if pos + 2 > len(buf):
        raise ValueError("truncated DER")
    tag = buf[pos]
    ln = buf[pos + 1]
    pos += 2
    if ln & 0x80:
        n = ln & 0x7F
        if n == 0 or n > 4 or pos + n > len(buf):
            raise ValueError("bad DER length")
        ln = int.from_bytes(buf[pos:pos + n], "big")
        pos += n
    if pos + ln > len(buf):
        raise ValueError("DER length beyond buffer")
    return tag, pos, pos + ln

def _rsa_from_pkcs1(buf: bytes, start: int = 0) -> Tuple[int, int]:
    tag, s, e = _der_read(buf, start)
    if tag != 0x30:
        raise ValueError("RSAPublicKey is not a SEQUENCE")
    tag, ns, ne = _der_read(buf, s)
    if tag != 0x02:
        raise ValueError("modulus is not an INTEGER")
    n = int.from_bytes(buf[ns:ne], "big")
    tag, es, ee = _der_read(buf, ne)
    if tag != 0x02:
        raise ValueError("exponent is not an INTEGER")
    return n, int.from_bytes(buf[es:ee], "big")

_OID_RSA = bytes.fromhex("2a864886f70d010101")
_OID_ED25519 = bytes.fromhex("2b6570")

def decode_dkim_key(p: str, k: str = "rsa") -> Dict[str, Any]:
    """Decode a DKIM p= value. Returns {ok, type, bits, exponent, error}."""
    res: Dict[str, Any] = {"ok": False, "type": k, "bits": 0, "exponent": None, "error": ""}
    clean = re.sub(r"\s+", "", p or "")
    if not clean:
        res["error"] = "empty"
        return res
    try:
        raw = base64.b64decode(clean + "=" * (-len(clean) % 4), validate=True)
    except (binascii.Error, ValueError):
        res["error"] = "invalid base64"
        return res
    if k == "ed25519":
        if len(raw) == 32:
            res.update(ok=True, bits=256)
        else:
            try:
                tag, s, e = _der_read(raw, 0)
                if tag == 0x30 and _OID_ED25519 in raw[:16] and len(raw) >= 44:
                    res.update(ok=True, bits=256)
                else:
                    res["error"] = "Ed25519 key must be 32 raw bytes"
            except ValueError:
                res["error"] = "Ed25519 key must be 32 raw bytes"
        return res
    try:
        tag, s, e = _der_read(raw, 0)
        if tag != 0x30:
            raise ValueError("not a DER SEQUENCE")
        t2, s2, e2 = _der_read(raw, s)
        if t2 == 0x30:                       # SubjectPublicKeyInfo
            if _OID_RSA not in raw[s2:e2]:
                if _OID_ED25519 in raw[s2:e2]:
                    res.update(ok=True, type="ed25519", bits=256)
                    return res
                raise ValueError("unknown algorithm OID")
            t3, s3, e3 = _der_read(raw, e2)
            if t3 != 0x03:
                raise ValueError("expected BIT STRING")
            n, ex = _rsa_from_pkcs1(raw, s3 + 1)
        elif t2 == 0x02:                     # bare PKCS#1 RSAPublicKey
            n, ex = _rsa_from_pkcs1(raw, 0)
        else:
            raise ValueError("unexpected DER structure")
        res.update(ok=True, type="rsa", bits=n.bit_length(), exponent=ex)
    except ValueError as e:
        # fall back to a size estimate so truncated keys still get graded
        est = int(round(len(raw) * 8 / 1.06 / 256.0)) * 256 if raw else 0
        res.update(error=str(e), bits_estimate=est)
    return res

def analyze_dkim_record(selector: str, rec: str, domain: str = "") -> Tuple[List[Dict[str, str]], Dict[str, Any]]:
    ff: List[Dict[str, str]] = []
    pt = parse_tags(rec)
    tags = pt["tags"]
    ev = selector + "._domainkey" + ("." + domain if domain else "")
    det: Dict[str, Any] = {"selector": selector, "record": rec, "key_type": tags.get("k", "rsa").lower(),
                           "bits": 0, "testing": False, "revoked": False, "score": 0, "valid": False}
    if pt["order"] and "v" in tags and pt["order"][0] != "v":
        ff.append(finding("DKIM011", ev + ": v= is not the first tag.", rec[:80]))
    if "v" in tags and tags["v"] != "DKIM1":
        ff.append(finding("DKIM011", ev + ": v=" + tags["v"] + " (must be DKIM1).", rec[:80]))
    if pt["dupes"]:
        ff.append(finding("DKIM011", ev + ": duplicate tags " + ", ".join(pt["dupes"]) + ".", rec[:80]))
    if pt["junk"]:
        ff.append(finding("DKIM011", ev + ": unparseable fragment(s) " + ", ".join(pt["junk"][:3]) + ".",
                          rec[:80]))
    if "p" not in tags:
        ff.append(finding("DKIM006", ev + ": no p= tag present.", rec[:80]))
        return ff, det
    k = det["key_type"]
    if k not in ("rsa", "ed25519"):
        ff.append(finding("DKIM009", ev + ": k=" + k + ".", rec[:80]))
    if not tags["p"].strip():
        det["revoked"] = True
        ff.append(finding("DKIM005", ev + ": key revoked.", rec[:80]))
        return ff, det
    key = decode_dkim_key(tags["p"], k if k in ("rsa", "ed25519") else "rsa")
    if not key["ok"]:
        est = key.get("bits_estimate", 0)
        ff.append(finding("DKIM006", ev + ": " + key["error"]
                          + ((" (≈" + str(est) + "-bit by size)") if est else "") + ".", tags["p"][:60]))
        det["bits"] = est
    else:
        det["valid"] = True
        det["bits"] = key["bits"]
        det["key_type"] = key["type"]
        det["exponent"] = key.get("exponent")
    bits = det["bits"]
    if det["key_type"] == "ed25519" and det["valid"]:
        ff.append(finding("DKIM012", ev + ": Ed25519 key.", ""))
        det["score"] = 95
    elif bits:
        if bits < 1024:
            ff.append(finding("DKIM002", ev + ": RSA-" + str(bits) + ".", tags["p"][:40]))
            det["score"] = 5
        elif bits < 2048:
            ff.append(finding("DKIM003", ev + ": RSA-" + str(bits) + ".", tags["p"][:40]))
            det["score"] = 60
        else:
            ff.append(finding("DKIM100", ev + ": RSA-" + str(bits) + ".", ""))
            det["score"] = 100
            if bits > 4096:
                ff.append(finding("DKIM014", ev + ": RSA-" + str(bits) + ".", ""))
    h = [x.strip().lower() for x in tags.get("h", "").split(":") if x.strip()]
    if h:
        det["hashes"] = h
        if h == ["sha1"]:
            ff.append(finding("DKIM007", ev + ": h=" + tags["h"] + ".", rec[:80]))
            det["score"] = min(det["score"], 20)
        elif "sha1" in h:
            ff.append(finding("DKIM008", ev + ": h=" + tags["h"] + ".", rec[:80]))
        bad = [x for x in h if x not in ("sha1", "sha256")]
        if bad:
            ff.append(finding("DKIM011", ev + ": unknown hash(es) " + ", ".join(bad) + ".", rec[:80]))
    flags = [x.strip().lower() for x in tags.get("t", "").split(":") if x.strip()]
    if "y" in flags:
        det["testing"] = True
        ff.append(finding("DKIM004", ev + ": t=" + tags["t"] + ".", rec[:80]))
        det["score"] = max(0, det["score"] - 15)
    if "s" in flags:
        ff.append(finding("DKIM015", ev + ": t=" + tags["t"] + ".", ""))
    svc = [x.strip().lower() for x in tags.get("s", "").split(":") if x.strip()]
    if svc and not ({"email", "*"} & set(svc)):
        ff.append(finding("DKIM010", ev + ": s=" + tags["s"] + ".", rec[:80]))
        det["score"] = 0
    if "g" in tags:
        ff.append(finding("DKIM013", ev + ": g=" + tags["g"] + ".", ""))
    known = {"v", "g", "h", "k", "n", "p", "s", "t"}
    unk = [x for x in pt["order"] if x not in known]
    if unk:
        ff.append(finding("DKIM011", ev + ": unknown tag(s) " + ", ".join(unk) + ".", "", severity="info"))
    return ff, det

def analyze_dkim(b: Dict[str, Any]) -> Tuple[List[Dict[str, str]], Dict[str, Any]]:
    ff: List[Dict[str, str]] = []
    det: Dict[str, Any] = {"selectors": {}, "score": 0, "best_bits": 0, "active": 0}
    dom = b.get("domain", "")
    sels = b.get("dkim") or {}
    if not sels:
        ff.append(finding("DKIM001", "No DKIM key records were provided/found"
                          + (" for common selectors" if b.get("source") in ("live", "mixed") else "")
                          + ". DKIM is critical for DMARC alignment.", ""))
        return ff, det
    scores: List[int] = []
    for sel, recs in sels.items():
        if not recs:
            continue
        dk = [r for r in recs if "p=" in r.lower() or r.lower().startswith("v=dkim1")]
        if not dk:
            continue
        if len(dk) > 1:
            ff.append(finding("DKIM011", sel + ": " + str(len(dk)) + " TXT records at one selector "
                              "(verification becomes ambiguous).", ""))
        f2, d2 = analyze_dkim_record(sel, dk[0], dom)
        ff.extend(f2)
        det["selectors"][sel] = d2
        if not d2["revoked"]:
            det["active"] += 1
            scores.append(d2["score"])
            if d2["valid"] and d2["key_type"] == "rsa":
                det["best_bits"] = max(det["best_bits"], d2["bits"])
            if d2["key_type"] == "ed25519" and d2["valid"]:
                det["has_ed25519"] = True
    if det["active"] == 0:
        ff.append(finding("DKIM001", "All provided selectors are revoked or invalid.", ""))
        det["score"] = 0
    else:
        # posture is limited by the weakest active key (an attacker targets that one)
        det["score"] = min(scores) if scores else 0
        if det.get("has_ed25519") and not det["best_bits"]:
            ff.append(finding("DKIM012", "Only Ed25519 keys found — no RSA fallback selector provided.", "",
                              severity="low"))
    return ff, det

# ═══════════════════════════════════════════════════════════════
# DMARC ENGINE (RFC 7489 / 9091)
# ═══════════════════════════════════════════════════════════════

_DMARC_TAGS = {"v", "p", "sp", "np", "pct", "rua", "ruf", "fo", "aspf", "adkim", "ri", "rf", "t", "psd"}
_POLICY_RANK = {"none": 0, "quarantine": 1, "reject": 2}
