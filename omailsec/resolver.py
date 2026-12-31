from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from .bundle import normalize_domain
from .dns import dns_query, dns_tool

class Resolver:
    """TXT resolver for SPF expansion: bundle data first, then optional live DNS."""

    def __init__(self, bundle: Dict[str, Any], live: bool = False) -> None:
        self.b = bundle
        self.live = live and dns_tool() is not None
        self.queries = 0

    def txt(self, name: str) -> Tuple[Optional[List[str]], str]:
        n = normalize_domain(name)
        if n == self.b.get("domain"):
            return list(self.b.get("apex_txt") or self.b.get("spf") or []), "bundle"
        if n in self.b.get("foreign", {}):
            return list(self.b["foreign"][n]), "bundle"
        if self.live:
            self.queries += 1
            ans, st = dns_query(n, "TXT")
            if st in ("ok", "empty"):
                return ans, "live"
        return None, "unresolved"


# ═══════════════════════════════════════════════════════════════
# SPF ENGINE (RFC 7208)
# ═══════════════════════════════════════════════════════════════

SPF_LOOKUP_LIMIT = 10
SPF_VOID_LIMIT = 2
_SPF_MECHS = ("all", "include", "a", "mx", "ptr", "ip4", "ip6", "exists")
_SPF_LOOKUP_MECHS = ("include", "a", "mx", "ptr", "exists")
_SPF_MODIFIERS = ("redirect", "exp")
_QUALIFIERS = {"+": "pass", "-": "fail", "~": "softfail", "?": "neutral"}

# Approximate *additional* nested lookups of well-known includes (used only when the
# include cannot be resolved from provided data or live DNS).  Value = nested lookups
# below the include term itself.
_KNOWN_INCLUDE_COST: Dict[str, int] = {
    "_spf.google.com": 3, "spf.protection.outlook.com": 1, "sendgrid.net": 0, "mailgun.org": 2,
    "servers.mcsv.net": 0, "amazonses.com": 0, "spf.mandrillapp.com": 0, "_spf.salesforce.com": 0,
    "mail.zendesk.com": 1, "spf.mtasv.net": 0, "_spf.mlsend.com": 0, "spf.sendinblue.com": 3,
    "spf.brevo.com": 3, "_spf.hubspotemail.net": 1, "zoho.com": 1, "zoho.eu": 1, "_spf.mailjet.com": 0,
    "mktomail.com": 0, "_spf.intercom.io": 0, "spf.messagingengine.com": 0, "_spf.protonmail.ch": 1,
    "_spf.atlassian.net": 0, "relay.mailchannels.net": 0, "_spf.elasticemail.com": 0, "spf.smtp2go.com": 0,
    "_spf.createsend.com": 0, "mail.freshdesk.com": 2, "_spf.qualtrics.com": 0,
}

# Platforms where many unrelated customers share the same sending IPs.
_SHARED_PLATFORMS = ("secureserver.net", "websitewelcome.com", "hostgator.com", "bluehost.com",
                     "hostinger", "relay.mailchannels.net", "spf.web-hosting.com",
                     "_spf.ovh", "mx.ovh.com", "spf.unoeuro.com", "one.com", "ionos",
                     "spf.siteground", "_spf.wpengine")
