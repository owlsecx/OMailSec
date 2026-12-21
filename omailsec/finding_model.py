from __future__ import annotations

from typing import Dict, List

from .colours import C

SEVERITIES: List[str] = ["critical", "high", "medium", "low", "info", "pass"]
_SEV_RANK: Dict[str, int] = {s: i for i, s in enumerate(reversed(SEVERITIES))}  # pass=0 … critical=5

_SEV_PENALTY: Dict[str, int] = {
    "critical": 30, "high": 15, "medium": 7, "low": 3, "info": 0, "pass": 0,
}

_SEV_COLOR: Dict[str, str] = {
    "critical": C.BG_RED + C.WHITE + C.BOLD, "high":     C.RED + C.BOLD, "medium":   C.ORANGE,
    "low":      C.YELLOW, "info":     C.BLUE, "pass":     C.GREEN,
}
