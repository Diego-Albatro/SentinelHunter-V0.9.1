import uuid
import hashlib
from dataclasses import dataclass, field
from typing import Dict, Optional


VALID_SEVERITIES = {"critical", "high", "medium", "low", "info"}


@dataclass(frozen=True)
class Finding:
    vuln_type: str
    severity: str
    parameter: str
    url: str
    confidence: float
    risk_score: float

    # NEW (optional PoC support – additive only)
    payload: Optional[str] = None
    evidence: Optional[str] = None

    id: str = field(init=False)
    fingerprint: str = field(init=False)

    def __post_init__(self):
        normalized_severity = self.severity.lower()
        if normalized_severity not in VALID_SEVERITIES:
            raise ValueError(f"Invalid severity: {self.severity}")

        object.__setattr__(self, "severity", normalized_severity.capitalize())
        object.__setattr__(self, "risk_score", float(self.risk_score))
        object.__setattr__(self, "id", str(uuid.uuid4()))

        fingerprint_raw = f"{self.vuln_type}:{self.parameter}:{self.url}"
        fingerprint_hash = hashlib.sha256(fingerprint_raw.encode()).hexdigest()
        object.__setattr__(self, "fingerprint", fingerprint_hash)

    def to_dict(self) -> Dict:
        return {
            "id": self.id,
            "type": self.vuln_type,
            "severity": self.severity,
            "parameter": self.parameter,
            "url": self.url,
            "confidence": self.confidence,
            "risk_score": self.risk_score,

            # NEW (additive)
            "payload": self.payload,
            "evidence": self.evidence,
        }