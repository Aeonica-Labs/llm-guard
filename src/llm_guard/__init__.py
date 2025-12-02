"""
Aeonica LLM Guard: Open-source threat detection for LLM applications.

This library provides SIGNALS, not DECISIONS.
- Detects PII, PHI, prompt injection, secrets, and toxicity
- Returns structured results with confidence scores
- What you DO with these signals is your policy

For enterprise policy enforcement, see: https://aeonica.com
"""

__version__ = "0.1.0"

from .scanner import Scanner, AsyncScanner, ScannerConfig
from .detectors.pii import PIIDetector
from .detectors.phi import PHIDetector
from .detectors.injection import InjectionDetector
from .detectors.secrets import SecretsDetector
from .detectors.toxicity import ToxicityDetector
from .detectors.base import BaseDetector
from .types import (
    ScanResult,
    PIIResult,
    PHIResult,
    InjectionResult,
    SecretsResult,
    ToxicityResult,
    Match,
)

__all__ = [
    # Main API
    "Scanner",
    "AsyncScanner",
    "ScannerConfig",
    # Detectors
    "PIIDetector",
    "PHIDetector",
    "InjectionDetector",
    "SecretsDetector",
    "ToxicityDetector",
    "BaseDetector",
    # Types
    "ScanResult",
    "PIIResult",
    "PHIResult",
    "InjectionResult",
    "SecretsResult",
    "ToxicityResult",
    "Match",
]
