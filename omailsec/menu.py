from __future__ import annotations

import sys
import time

from .colours import C, clear, color, pause, terminal_width
from .constants import __website__
from .interactive import _single_record_module, module_about, module_compare, module_demo, module_full_audit, module_generator, module_offline, module_rules, module_settings, module_several, module_verdict
from .ui_primitives import banner, err, warn

_MENU_ITEMS = [
    ("1",  C.GREEN,   "Full Domain Audit",   "all protocols, verdict, grade"),
    ("2",  C.GREEN,   "Audit Records",       "offline: paste / load published records"),
    ("3",  C.CYAN,    "SPF Analyzer",        "syntax, qualifiers, 10-lookup budget"),
    ("4",  C.CYAN,    "DKIM Analyzer",       "selector key type / length / flags"),
    ("5",  C.CYAN,    "DMARC Analyzer",      "p / sp / np / pct / rua / alignment"),
    ("6",  C.CYAN,    "MTA-STS & TLS-RPT",   "policy mode, max_age, MX coverage"),
    ("7",  C.CYAN,    "DANE / TLSA",         "TLSA parsing & validity"),
    ("8",  C.CYAN,    "BIMI",                "brand indicator + VMC prerequisites"),
    ("9",  C.MAGENTA, "Spoofability",        "verdict + forged-mail simulation"),
    ("10", C.MAGENTA, "Record Generator",    "hardened SPF / DMARC / MTA-STS"),
    ("11", C.BLUE,    "Demo / Self-test",    "built-in weak & hardened domains"),
    ("12", C.BLUE,    "Rule Catalogue",      "all checks with RFC references"),
    ("13", C.GREEN,   "Several Domains",     "one overview for a list of domains"),
    ("14", C.BLUE,    "Compare Reports",     "changed records, new and resolved findings"),
    ("S",  C.YELLOW,  "Settings",            "timeout, resolver, selectors ..."),
    ("A",  C.YELLOW,  "About",               "version & grading model"),
    ("X",  C.RED,     "Exit",                ""),
]

_DISPATCH = {
    "1":  module_full_audit,
    "2":  module_offline,
    "3":  lambda: _single_record_module("SPF Analyzer", "spf", "spf"),
    "4":  lambda: _single_record_module("DKIM Analyzer", "dkim", "dkim"),
    "5":  lambda: _single_record_module("DMARC Analyzer", "dmarc", "dmarc"),
    "6":  lambda: _single_record_module("MTA-STS & TLS-RPT", "sts", "mtasts"),
    "7":  lambda: _single_record_module("DANE / TLSA Analyzer", "dane", "dane"),
    "8":  lambda: _single_record_module("BIMI Analyzer", "bimi", "bimi"),
    "9":  module_verdict,
    "10": module_generator,
    "11": module_demo,
    "12": module_rules,
    "13": module_several,
    "14": module_compare,
    "S":  module_settings,
    "A":  module_about,
}

def main_menu() -> None:
    while True:
        clear(); banner()
        for key, clr, label, desc in _MENU_ITEMS:
            desc_s = color(f"─ {desc}", C.DIM) if desc else ""
            print(f"  {color(('['+key+']').ljust(6), clr)}{color(f'{label:<20}', C.WHITE)} {desc_s}")
        print()
        print(color("─" * min(terminal_width(), 70), C.CYAN))
        choice = input(color("[»] Select option: ", C.YELLOW)).strip().upper()
        if choice == "X":
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        fn = _DISPATCH.get(choice)
        if fn:
            clear()
            try:
                fn()
            except KeyboardInterrupt:
                warn("Operation cancelled.")
            except EOFError:
                print()
            pause()
        else:
            err(f"Unknown option '{choice}'.")
            time.sleep(1)

# ═══════════════════════════════════════════════════════════════
# CLI MODE
# ═══════════════════════════════════════════════════════════════
