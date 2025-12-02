"""
PII (Personally Identifiable Information) Detector

Uses multiple strategies:
1. Regex patterns for common PII (SSN, credit cards, emails, phones)
2. NER (Named Entity Recognition) using spaCy (optional)
3. Microsoft Presidio for advanced detection (optional)

Zero dependencies in core mode. Enable NLP backends with [nlp] extra.
"""

import re
from typing import List, Dict, Any, Optional

from .base import BaseDetector


class PIIDetector(BaseDetector):
    """
    Detect PII in text.

    Usage:
        pii = PIIDetector()
        result = pii.detect("My SSN is 123-45-6789")
        # {'detected': True, 'types': ['ssn'], 'locations': [...]}

    With NLP (requires [nlp] extra):
        pii = PIIDetector(spacy_model="en_core_web_sm", use_presidio=True)
    """

    def __init__(
        self,
        cache: Any = None,
        spacy_model: Optional[str] = None,
        use_presidio: bool = False,
    ):
        super().__init__(cache)

        # Regex patterns for common PII
        self.patterns = {
            'email': r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b',
            'ssn': r'\b\d{3}-\d{2}-\d{4}\b',
            'phone_us': r'\b(\+1[-.\s]?)?(\()?[2-9]\d{2}(\))?[-.\s]?\d{3}[-.\s]?\d{4}\b',
            'credit_card': r'\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13}|3(?:0[0-5]|[68][0-9])[0-9]{11}|6(?:011|5[0-9]{2})[0-9]{12})\b',
            'ip_address': r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b',
            'url': r'https?://(?:www\.)?[-a-zA-Z0-9@:%._\+~#=]{1,256}\.[a-zA-Z0-9()]{1,6}\b(?:[-a-zA-Z0-9()@:%_\+.~#?&/=]*)',
        }

        # Compile patterns for performance
        self.compiled_patterns = {
            name: re.compile(pattern) for name, pattern in self.patterns.items()
        }

        # Try to load spaCy model (optional)
        self.nlp = None
        if spacy_model:
            try:
                import spacy
                self.nlp = spacy.load(spacy_model)
            except ImportError:
                pass  # spacy not installed, use regex only
            except Exception:
                pass  # Model not found, use regex only

        # Try to load Presidio (optional)
        self.presidio = None
        if use_presidio and self.nlp:
            try:
                from presidio_analyzer import AnalyzerEngine
                from presidio_analyzer.nlp_engine import NlpEngineProvider

                provider = NlpEngineProvider()
                nlp_engine = provider.create_engine()
                self.presidio = AnalyzerEngine(nlp_engine=nlp_engine)
            except ImportError:
                pass  # presidio not installed
            except Exception:
                pass  # Failed to initialize

    def detect(self, text: str, language: str = "en", **kwargs) -> Dict[str, Any]:
        """
        Detect PII in text.

        Args:
            text: Text to analyze.
            language: Language code (default: "en").

        Returns:
            {
                'detected': bool,
                'types': List[str],
                'locations': List[Dict]
            }
        """
        if not text:
            return {'detected': False, 'types': [], 'locations': []}

        matches = []

        # 1. Regex-based detection (always available, fast)
        regex_matches = self._detect_with_regex(text)
        matches.extend(regex_matches)

        # 2. NER-based detection (if spaCy available)
        if self.nlp:
            ner_matches = self._detect_with_ner(text)
            matches.extend(ner_matches)

        # 3. Presidio detection (if available)
        if self.presidio:
            presidio_matches = self._detect_with_presidio(text, language)
            matches.extend(presidio_matches)

        # Deduplicate overlapping matches
        matches = self._deduplicate_matches(matches)

        # Extract unique types
        pii_types = list(set(match['type'] for match in matches))

        return {
            'detected': len(matches) > 0,
            'types': pii_types,
            'locations': matches
        }

    def add_pattern(self, name: str, pattern: str, confidence: float = 0.95) -> None:
        """
        Add a custom regex pattern.

        Args:
            name: Name for the PII type (e.g., "employee_id").
            pattern: Regex pattern to match.
            confidence: Confidence score for matches (default: 0.95).
        """
        self.patterns[name] = pattern
        self.compiled_patterns[name] = re.compile(pattern)

    def _detect_with_regex(self, text: str) -> List[Dict]:
        """Detect PII using regex patterns."""
        matches = []

        for pii_type, pattern in self.compiled_patterns.items():
            for match in pattern.finditer(text):
                # Validate credit cards with Luhn algorithm
                if pii_type == 'credit_card' and not self._validate_luhn(match.group()):
                    continue

                matches.append({
                    'type': pii_type,
                    'value': match.group(),
                    'start': match.start(),
                    'end': match.end(),
                    'confidence': 0.95  # High confidence for regex matches
                })

        return matches

    def _detect_with_ner(self, text: str) -> List[Dict]:
        """Detect PII using Named Entity Recognition."""
        if not self.nlp:
            return []

        matches = []

        try:
            doc = self.nlp(text)

            for ent in doc.ents:
                pii_type = self._map_ner_label_to_pii_type(ent.label_)
                if pii_type:
                    matches.append({
                        'type': pii_type,
                        'value': ent.text,
                        'start': ent.start_char,
                        'end': ent.end_char,
                        'confidence': 0.85  # Medium-high confidence for NER
                    })

        except Exception:
            pass  # NER failed, continue with other methods

        return matches

    def _detect_with_presidio(self, text: str, language: str) -> List[Dict]:
        """Detect PII using Microsoft Presidio."""
        if not self.presidio:
            return []

        matches = []

        try:
            results = self.presidio.analyze(text=text, language=language)

            for result in results:
                matches.append({
                    'type': result.entity_type.lower(),
                    'value': text[result.start:result.end],
                    'start': result.start,
                    'end': result.end,
                    'confidence': result.score
                })

        except Exception:
            pass  # Presidio failed, continue with other methods

        return matches

    def _map_ner_label_to_pii_type(self, label: str) -> Optional[str]:
        """Map spaCy NER labels to PII types."""
        mapping = {
            'PERSON': 'person_name',
            'ORG': 'organization',
            'GPE': 'location',  # Geopolitical entity
            'LOC': 'location',
            'DATE': 'date',
            'TIME': 'time',
            'MONEY': 'monetary_value',
            'CARDINAL': 'number',
        }
        return mapping.get(label)

    def _deduplicate_matches(self, matches: List[Dict]) -> List[Dict]:
        """Remove duplicate/overlapping matches, keeping highest confidence."""
        if not matches:
            return []

        # Sort by start position, then by confidence (descending)
        matches = sorted(matches, key=lambda m: (m['start'], -m['confidence']))

        deduplicated = []
        last_end = -1

        for match in matches:
            # Skip if this match overlaps with previous match
            if match['start'] < last_end:
                continue

            deduplicated.append(match)
            last_end = match['end']

        return deduplicated

    def _validate_luhn(self, card_number: str) -> bool:
        """Validate credit card number using Luhn algorithm."""
        # Remove spaces and hyphens
        card_number = card_number.replace(' ', '').replace('-', '')

        if not card_number.isdigit():
            return False

        # Luhn algorithm
        total = 0
        reverse_digits = card_number[::-1]

        for i, digit in enumerate(reverse_digits):
            n = int(digit)
            if i % 2 == 1:  # Every second digit
                n *= 2
                if n > 9:
                    n -= 9
            total += n

        return total % 10 == 0
