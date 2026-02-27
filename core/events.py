from __future__ import annotations
from dataclasses import dataclass
from enum import Enum
from typing import Any, Optional


class Stage(str, Enum):
    PRECHECK = "precheck"
    DISCOVERY = "discovery"
    SQLI = "sqli"
    XSS = "xss"
    SSRF = "ssrf"
    REPORT = "report"
    DONE = "done"


@dataclass(frozen=True)
class ProgressEvent:
    stage: Stage
    percent: float              # 0.0 -> 100.0
    message: str
    meta: Optional[dict[str, Any]] = None