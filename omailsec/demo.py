from __future__ import annotations

import base64
from typing import Any, Dict

from .bundle import parse_bundle
from .dkim import _OID_RSA

def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b

def _der(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(content)) + content

def _der_int(v: int) -> bytes:
    raw = v.to_bytes((v.bit_length() + 8) // 8, "big")   # leading 0x00 keeps it positive
    return _der(0x02, raw)

def demo_rsa_key(bits: int, seed: int = 7) -> str:
    """Deterministic, *structurally valid* RSA SubjectPublicKeyInfo of the given size (demo only)."""
    n = (1 << (bits - 1)) | 1
    x = seed
    for i in range(0, bits - 2, 61):
        x = (x * 6364136223846793005 + 1442695040888963407) & ((1 << 64) - 1)
        n |= (x & ((1 << 61) - 1)) << i
    n |= 1 << (bits - 1)
    n &= (1 << bits) - 1
    pkcs1 = _der(0x30, _der_int(n) + _der_int(65537))
    algo = _der(0x30, _der(0x06, _OID_RSA) + b"\x05\x00")
    spki = _der(0x30, algo + _der(0x03, b"\x00" + pkcs1))
    return base64.b64encode(spki).decode("ascii")

def demo_weak_text() -> str:
    k = demo_rsa_key(1024, 11)
    return "\n".join([
        "; OMailSec demo — weak, spoofable domain",
        "domain weak-example.test",
        'weak-example.test. 300 IN TXT "v=spf1 a mx ptr include:_spf.google.com include:sendgrid.net '
        'include:spf.protection.outlook.com include:servers.mcsv.net include:mail.zendesk.com '
        'include:spf.sendinblue.com include:relay.mailchannels.net ip4:198.51.0.0/12 ~all"',
        'weak-example.test. 300 IN TXT "v=spf1 include:legacy.weak-example.test ?all"',
        '_dmarc.weak-example.test. 300 IN TXT "v=DMARC1; p=none; sp=none; pct=50; rua=dmarc@weak-example.test; '
        'ruf=mailto:forensic@reports.example.net; fo=2; aspf=x"',
        's1._domainkey.weak-example.test. 300 IN TXT "v=DKIM1; k=rsa; t=y; h=sha1; p=' + k + '"',
        'old._domainkey.weak-example.test. 300 IN TXT "v=DKIM1; k=rsa; p="',
        '_mta-sts.weak-example.test. 300 IN TXT "v=STSv1; id=2026-01"',
        "weak-example.test. 300 IN MX 10 mail.weak-example.test.",
        "weak-example.test. 300 IN MX 20 backup.otherhost.test.",
        "@mta-sts-policy",
        "version: STSv1",
        "mode: testing",
        "mx: mail.weak-example.test",
        "max_age: 3600",
        "@end",
        'default._bimi.weak-example.test. 300 IN TXT "v=BIMI1; l=http://weak-example.test/logo.png"',
        "_25._tcp.mail.weak-example.test. 300 IN TLSA 1 0 1 ABCDEF",
    ])

def demo_strong_text() -> str:
    k1 = demo_rsa_key(2048, 3)
    k2 = demo_rsa_key(2048, 5)
    ed = base64.b64encode(bytes(range(32))).decode("ascii")
    return "\n".join([
        "; OMailSec demo — hardened domain",
        "domain hardened-example.test",
        'hardened-example.test. 300 IN TXT "v=spf1 ip4:203.0.113.10 ip4:203.0.113.11 '
        'ip6:2001:db8:25::/64 include:_spf.hardened-example.test -all"',
        '_spf.hardened-example.test. 300 IN TXT "v=spf1 ip4:192.0.2.0/27 -all"',
        '_dmarc.hardened-example.test. 300 IN TXT "v=DMARC1; p=reject; sp=reject; np=reject; pct=100; '
        'rua=mailto:dmarc@hardened-example.test; adkim=s; aspf=s"',
        's2026a._domainkey.hardened-example.test. 300 IN TXT "v=DKIM1; k=rsa; h=sha256; p=' + k1 + '"',
        's2026b._domainkey.hardened-example.test. 300 IN TXT "v=DKIM1; k=rsa; p=' + k2 + '"',
        'ed2026._domainkey.hardened-example.test. 300 IN TXT "v=DKIM1; k=ed25519; p=' + ed + '"',
        '_mta-sts.hardened-example.test. 300 IN TXT "v=STSv1; id=20260115T01"',
        '_smtp._tls.hardened-example.test. 300 IN TXT "v=TLSRPTv1; rua=mailto:tlsrpt@hardened-example.test"',
        "hardened-example.test. 300 IN MX 10 mx1.hardened-example.test.",
        "hardened-example.test. 300 IN MX 20 mx2.hardened-example.test.",
        "@mta-sts-policy",
        "version: STSv1",
        "mode: enforce",
        "mx: mx1.hardened-example.test",
        "mx: *.hardened-example.test",
        "max_age: 31557600",
        "@end",
        "_25._tcp.mx1.hardened-example.test. 300 IN TLSA 3 1 1 " + "a1" * 32,
        "_25._tcp.mx1.hardened-example.test. 300 IN TLSA 3 1 1 " + "b2" * 32,
        "_25._tcp.mx2.hardened-example.test. 300 IN TLSA 3 1 1 " + "c3" * 32,
        "_25._tcp.mx2.hardened-example.test. 300 IN TLSA 2 1 1 " + "d4" * 32,
        'default._bimi.hardened-example.test. 300 IN TXT "v=BIMI1; l=https://hardened-example.test/bimi/logo.svg; '
        'a=https://hardened-example.test/bimi/vmc.pem"',
        "dnssec: yes",
    ])

def demo_bundle(which: str) -> Dict[str, Any]:
    txt = demo_weak_text() if which == "weak" else demo_strong_text()
    b = parse_bundle(txt)
    b["dnssec"] = True if which == "strong" else None
    b["notes"] = [n for n in b["notes"] if "dnssec" not in n]
    b["source"] = "demo"
    return b

# ═══════════════════════════════════════════════════════════════
# HARDENED RECORD GENERATOR
# ═══════════════════════════════════════════════════════════════
