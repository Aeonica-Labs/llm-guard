"""
Detectors module.

Each detector is independent and can be used standalone:

    from aisec_detect.detectors import PIIDetector

    pii = PIIDetector()
    result = pii.detect("My SSN is 123-45-6789")
"""

from .base import BaseDetector
from .pii import PIIDetector
from .phi import PHIDetector
from .injection import InjectionDetector
from .secrets import SecretsDetector
from .toxicity import ToxicityDetector

__all__ = [
    "BaseDetector",
    "PIIDetector",
    "PHIDetector",
    "InjectionDetector",
    "SecretsDetector",
    "ToxicityDetector",
]
