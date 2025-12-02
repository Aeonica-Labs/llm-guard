"""
Type definitions for aisec-detect.

All result types are dataclasses for easy serialization and type checking.
"""

from dataclasses import dataclass, field
from typing import List, Dict, Optional, Any


@dataclass
class Match:
    """A single detection match."""
    type: str
    value: str
    start: int
    end: int
    confidence: float
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "type": self.type,
            "value": self.value,
            "start": self.start,
            "end": self.end,
            "confidence": self.confidence,
            **self.metadata,
        }


@dataclass
class PIIResult:
    """Result from PII detection."""
    detected: bool
    types: List[str]
    matches: List[Match]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "detected": self.detected,
            "types": self.types,
            "matches": [m.to_dict() for m in self.matches],
        }


@dataclass
class PHIResult:
    """Result from PHI (healthcare) detection."""
    detected: bool
    types: List[str]
    matches: List[Match]
    phi_score: float  # 0-1, percentage of text that is PHI
    clinical_context: bool  # Is this clearly clinical content?
    hipaa_identifiers: List[str]  # Which HIPAA categories matched
    risk_level: str  # 'low', 'medium', 'high', 'critical'

    def to_dict(self) -> Dict[str, Any]:
        return {
            "detected": self.detected,
            "types": self.types,
            "matches": [m.to_dict() for m in self.matches],
            "phi_score": self.phi_score,
            "clinical_context": self.clinical_context,
            "hipaa_identifiers": self.hipaa_identifiers,
            "risk_level": self.risk_level,
        }


@dataclass
class InjectionResult:
    """Result from prompt injection detection."""
    detected: bool
    type: Optional[str]  # Type of injection (jailbreak, instruction_override, etc.)
    score: float  # 0-1 confidence score
    matches: List[Dict[str, Any]]  # Detailed match info

    def to_dict(self) -> Dict[str, Any]:
        return {
            "detected": self.detected,
            "type": self.type,
            "score": self.score,
            "matches": self.matches,
        }


@dataclass
class SecretsResult:
    """Result from secrets detection."""
    detected: bool
    types: List[str]
    matches: List[Match]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "detected": self.detected,
            "types": self.types,
            "matches": [m.to_dict() for m in self.matches],
        }


@dataclass
class ToxicityResult:
    """Result from toxicity detection."""
    detected: bool
    score: float  # 0-1 overall toxicity score
    categories: Dict[str, float]  # Per-category scores

    def to_dict(self) -> Dict[str, Any]:
        return {
            "detected": self.detected,
            "score": self.score,
            "categories": self.categories,
        }


@dataclass
class ScanResult:
    """Combined result from all detectors."""
    pii: PIIResult
    phi: PHIResult
    injection: InjectionResult
    secrets: SecretsResult
    toxicity: ToxicityResult

    def to_dict(self) -> Dict[str, Any]:
        return {
            "pii": self.pii.to_dict(),
            "phi": self.phi.to_dict(),
            "injection": self.injection.to_dict(),
            "secrets": self.secrets.to_dict(),
            "toxicity": self.toxicity.to_dict(),
        }

    @property
    def any_detected(self) -> bool:
        """Returns True if any detector found something."""
        return (
            self.pii.detected or
            self.phi.detected or
            self.injection.detected or
            self.secrets.detected or
            self.toxicity.detected
        )

    @property
    def summary(self) -> Dict[str, bool]:
        """Quick summary of what was detected."""
        return {
            "pii": self.pii.detected,
            "phi": self.phi.detected,
            "injection": self.injection.detected,
            "secrets": self.secrets.detected,
            "toxicity": self.toxicity.detected,
        }
