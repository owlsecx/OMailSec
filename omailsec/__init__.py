# OMailSec — Email Authentication & Transport Security Auditor
# Audits a domain's email-security posture from DNS and policy records: SPF
# (parse + recursive include expansion with lookup counting), DKIM (selector
# discovery, tag parsing, RSA key decode from DER/PKCS#1), DMARC (policy, report
# URIs, alignment), MTA-STS, TLS-RPT, DANE/TLSA and BIMI, plus MX and a
# spoofability verdict. Works live (via dig / nslookup) or offline from pasted
# records / JSON. Findings map to severity + CWE-style references with a score
# and grade, recommended records, and TXT / MD / JSON / CSV / SARIF export.
# Standard library only.

__version__ = "2.0.0"
__author__  = "khaled.s.haddad"
__website__ = "owlsec.org"
__license__ = "GPL-3.0"
