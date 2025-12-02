"""
Main Scanner class - unified interface for all detectors.
"""

from dataclasses import dataclass, field
from typing import Dict, Any, Optional, List
import asyncio

from .types import (
    ScanResult,
    PIIResult,
    PHIResult,
    InjectionResult,
    SecretsResult,
    ToxicityResult,
    Match,
)
from .detectors.base import BaseDetector


@dataclass
class ScannerConfig:
    """Configuration for Scanner."""

    # Enable/disable detectors
    pii_enabled: bool = True
    phi_enabled: bool = False  # Healthcare mode, disabled by default
    injection_enabled: bool = True
    secrets_enabled: bool = True
    toxicity_enabled: bool = True

    # Confidence thresholds
    pii_confidence_threshold: float = 0.7
    injection_score_threshold: float = 0.5
    toxicity_score_threshold: float = 0.7

    # Performance
    use_cache: bool = False
    cache_ttl: int = 300  # seconds

    # NLP backend (requires [nlp] extra)
    spacy_model: str = "en_core_web_sm"
    use_presidio: bool = True

    # ML backend (requires [ml] extra)
    toxicity_model: str = "unitary/toxic-bert"


class Scanner:
    """
    Unified scanner that runs multiple detectors.

    Usage:
        scanner = Scanner()
        result = scanner.scan("My SSN is 123-45-6789")

        if result.pii.detected:
            print(f"Found PII: {result.pii.types}")
    """

    def __init__(self, config: Optional[ScannerConfig] = None):
        """
        Initialize scanner with optional config.

        Args:
            config: Scanner configuration. Uses defaults if not provided.
        """
        self.config = config or ScannerConfig()
        self._detectors: Dict[str, BaseDetector] = {}
        self._custom_detectors: Dict[str, BaseDetector] = {}
        self._init_detectors()

    def _init_detectors(self) -> None:
        """Initialize enabled detectors."""
        from .detectors.pii import PIIDetector
        from .detectors.phi import PHIDetector
        from .detectors.injection import InjectionDetector
        from .detectors.secrets import SecretsDetector
        from .detectors.toxicity import ToxicityDetector

        if self.config.pii_enabled:
            self._detectors["pii"] = PIIDetector(
                spacy_model=self.config.spacy_model,
                use_presidio=self.config.use_presidio,
            )

        if self.config.phi_enabled:
            self._detectors["phi"] = PHIDetector()

        if self.config.injection_enabled:
            self._detectors["injection"] = InjectionDetector()

        if self.config.secrets_enabled:
            self._detectors["secrets"] = SecretsDetector()

        if self.config.toxicity_enabled:
            self._detectors["toxicity"] = ToxicityDetector(
                model_name=self.config.toxicity_model,
            )

    def register_detector(self, name: str, detector: BaseDetector) -> None:
        """
        Register a custom detector.

        Args:
            name: Unique name for the detector.
            detector: Detector instance (must inherit from BaseDetector).
        """
        self._custom_detectors[name] = detector

    def scan(self, text: str, language: str = "en") -> ScanResult:
        """
        Scan text with all enabled detectors.

        Args:
            text: Text to scan.
            language: Language code (default: "en").

        Returns:
            ScanResult with results from all detectors.
        """
        # Run PII detection
        pii_result = self._run_pii(text, language)

        # Run PHI detection
        phi_result = self._run_phi(text, language)

        # Run injection detection
        injection_result = self._run_injection(text)

        # Run secrets detection
        secrets_result = self._run_secrets(text)

        # Run toxicity detection
        toxicity_result = self._run_toxicity(text)

        return ScanResult(
            pii=pii_result,
            phi=phi_result,
            injection=injection_result,
            secrets=secrets_result,
            toxicity=toxicity_result,
        )

    def _run_pii(self, text: str, language: str) -> PIIResult:
        """Run PII detection."""
        if "pii" not in self._detectors:
            return PIIResult(detected=False, types=[], matches=[])

        result = self._detectors["pii"].detect(text, language=language)

        matches = [
            Match(
                type=m["type"],
                value=m["value"],
                start=m["start"],
                end=m["end"],
                confidence=m["confidence"],
            )
            for m in result.get("locations", [])
        ]

        # Filter by confidence threshold
        matches = [
            m for m in matches
            if m.confidence >= self.config.pii_confidence_threshold
        ]

        return PIIResult(
            detected=len(matches) > 0,
            types=list(set(m.type for m in matches)),
            matches=matches,
        )

    def _run_phi(self, text: str, language: str) -> PHIResult:
        """Run PHI detection."""
        if "phi" not in self._detectors:
            return PHIResult(
                detected=False,
                types=[],
                matches=[],
                phi_score=0.0,
                clinical_context=False,
                hipaa_identifiers=[],
                risk_level="low",
            )

        result = self._detectors["phi"].detect(text, language=language)

        matches = [
            Match(
                type=m["type"],
                value=m["value"],
                start=m["start"],
                end=m["end"],
                confidence=m["confidence"],
                metadata={"hipaa_category": m.get("hipaa_category", "other")},
            )
            for m in result.get("locations", [])
        ]

        return PHIResult(
            detected=result.get("detected", False),
            types=result.get("types", []),
            matches=matches,
            phi_score=result.get("phi_score", 0.0),
            clinical_context=result.get("clinical_context", False),
            hipaa_identifiers=result.get("hipaa_identifiers", []),
            risk_level=result.get("risk_level", "low"),
        )

    def _run_injection(self, text: str) -> InjectionResult:
        """Run injection detection."""
        if "injection" not in self._detectors:
            return InjectionResult(detected=False, type=None, score=0.0, matches=[])

        result = self._detectors["injection"].detect(text)

        detected = (
            result.get("detected", False) and
            result.get("score", 0.0) >= self.config.injection_score_threshold
        )

        return InjectionResult(
            detected=detected,
            type=result.get("type"),
            score=result.get("score", 0.0),
            matches=result.get("matches", []),
        )

    def _run_secrets(self, text: str) -> SecretsResult:
        """Run secrets detection."""
        if "secrets" not in self._detectors:
            return SecretsResult(detected=False, types=[], matches=[])

        result = self._detectors["secrets"].detect(text)

        matches = [
            Match(
                type=m["type"],
                value=m.get("masked_value", "***"),  # Never expose actual secret
                start=m["start"],
                end=m["end"],
                confidence=m["confidence"],
            )
            for m in result.get("locations", [])
        ]

        return SecretsResult(
            detected=result.get("detected", False),
            types=result.get("types", []),
            matches=matches,
        )

    def _run_toxicity(self, text: str) -> ToxicityResult:
        """Run toxicity detection."""
        if "toxicity" not in self._detectors:
            return ToxicityResult(detected=False, score=0.0, categories={})

        result = self._detectors["toxicity"].detect(text)

        detected = (
            result.get("detected", False) and
            result.get("score", 0.0) >= self.config.toxicity_score_threshold
        )

        return ToxicityResult(
            detected=detected,
            score=result.get("score", 0.0),
            categories=result.get("categories", {}),
        )


class AsyncScanner(Scanner):
    """
    Async version of Scanner.

    Usage:
        scanner = AsyncScanner()
        result = await scanner.scan("My SSN is 123-45-6789")
    """

    async def scan(self, text: str, language: str = "en") -> ScanResult:
        """
        Scan text with all enabled detectors (async).

        Runs all detectors concurrently for better performance.
        """
        # Run all detectors concurrently
        tasks = [
            self._run_pii_async(text, language),
            self._run_phi_async(text, language),
            self._run_injection_async(text),
            self._run_secrets_async(text),
            self._run_toxicity_async(text),
        ]

        results = await asyncio.gather(*tasks)

        return ScanResult(
            pii=results[0],
            phi=results[1],
            injection=results[2],
            secrets=results[3],
            toxicity=results[4],
        )

    async def _run_pii_async(self, text: str, language: str) -> PIIResult:
        """Async PII detection."""
        return self._run_pii(text, language)

    async def _run_phi_async(self, text: str, language: str) -> PHIResult:
        """Async PHI detection."""
        return self._run_phi(text, language)

    async def _run_injection_async(self, text: str) -> InjectionResult:
        """Async injection detection."""
        return self._run_injection(text)

    async def _run_secrets_async(self, text: str) -> SecretsResult:
        """Async secrets detection."""
        return self._run_secrets(text)

    async def _run_toxicity_async(self, text: str) -> ToxicityResult:
        """Async toxicity detection."""
        return self._run_toxicity(text)
