from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict

from .ui_primitives import err

_APP_DIR      = Path.home() / "OMailSec"
_CONFIG_FILE  = _APP_DIR / "config.json"

_COMMON_SELECTORS = ("default,selector1,selector2,google,k1,k2,s1,s2,dkim,mail,"
                     "smtp,mx,key1,key2,mandrill,everlytickey1,zoho,protonmail,protonmail2,protonmail3,"
                     "fm1,fm2,fm3,k3,pm,20230601,hostingermail-a,hostingermail-b,hostingermail-c")

_DEFAULT_CONFIG: Dict[str, Any] = {
    "timeout":          5.0,
    "resolver":         "",
    "live_lookup":      True,
    "fetch_mta_sts":    True,
    "probe_selectors":  _COMMON_SELECTORS,
    "max_spf_depth":    10,
    "min_severity":     "info",
    "save_dir":         str(_APP_DIR),
    "clipboard":        True,
}

def load_config() -> Dict[str, Any]:
    cfg = dict(_DEFAULT_CONFIG)
    try:
        if _CONFIG_FILE.exists():
            with open(_CONFIG_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                for k, v in data.items():
                    if k in cfg and isinstance(v, type(cfg[k])):
                        cfg[k] = v
                    elif k in cfg and isinstance(cfg[k], float) and isinstance(v, int):
                        cfg[k] = float(v)
    except (OSError, ValueError):
        pass
    return cfg

def save_config(cfg: Dict[str, Any]) -> bool:
    try:
        _APP_DIR.mkdir(parents=True, exist_ok=True)
        with open(_CONFIG_FILE, "w", encoding="utf-8") as f:
            json.dump(cfg, f, indent=2)
        return True
    except OSError as e:
        err(f"Could not save config: {e}")
        return False

CONFIG: Dict[str, Any] = load_config()
