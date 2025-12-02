"""
Secrets Detector

Detects hardcoded secrets, API keys, tokens, and credentials in text.

Zero dependencies - pure Python regex implementation.
"""

import re
from typing import Dict, Any, List

from .base import BaseDetector


class SecretsDetector(BaseDetector):
    """
    Detect secrets, API keys, and credentials in text.

    Usage:
        detector = SecretsDetector()
        result = detector.detect("export OPENAI_API_KEY=sk-abc123...")
        # {'detected': True, 'types': ['openai_api_key'], 'locations': [...]}
    """

    def __init__(self, cache: Any = None):
        super().__init__(cache)

        # Secret patterns
        self.secret_patterns = {
            # Provider-specific API Keys
            'openai_api_key': r'sk-[A-Za-z0-9]{48}',
            'anthropic_api_key': r'sk-ant-[A-Za-z0-9\-]{95,}',
            'google_api_key': r'AIza[0-9A-Za-z\-_]{35}',
            'aws_access_key': r'AKIA[0-9A-Z]{16}',
            'github_token': r'gh[ps]_[A-Za-z0-9]{36}',
            'slack_token': r'xox[baprs]-[0-9]{10,13}-[0-9]{10,13}-[A-Za-z0-9]{24,}',
            'stripe_key': r'sk_live_[A-Za-z0-9]{24,}',
            'sendgrid_key': r'SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}',

            # Generic secrets (assignment patterns)
            'generic_api_key': r'(?i)api[_-]?key["\']?\s*[:=]\s*["\']?([A-Za-z0-9\-_]{20,})',
            'generic_secret': r'(?i)secret["\']?\s*[:=]\s*["\']?([A-Za-z0-9\-_]{20,})',
            'generic_token': r'(?i)token["\']?\s*[:=]\s*["\']?([A-Za-z0-9\-_]{20,})',
            'password': r'(?i)password["\']?\s*[:=]\s*["\']?([^\s"\']{8,})',

            # Database connection strings
            'postgres_conn': r'postgres(?:ql)?://[^\s]+',
            'mysql_conn': r'mysql://[^\s]+',
            'mongodb_conn': r'mongodb(?:\+srv)?://[^\s]+',
            'redis_conn': r'redis://[^\s]+',

            # Private keys
            'rsa_private_key': r'-----BEGIN (?:RSA )?PRIVATE KEY-----',
            'ssh_private_key': r'-----BEGIN OPENSSH PRIVATE KEY-----',
            'pem_certificate': r'-----BEGIN CERTIFICATE-----',

            # Tokens
            'jwt': r'eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+',
            'bearer_token': r'(?i)bearer\s+[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+',
        }

        self.compiled_patterns = {
            name: re.compile(pattern) for name, pattern in self.secret_patterns.items()
        }

    def detect(self, text: str, **kwargs) -> Dict[str, Any]:
        """
        Detect secrets in text.

        Args:
            text: Text to analyze.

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

        for secret_type, pattern in self.compiled_patterns.items():
            for match in pattern.finditer(text):
                # Mask the secret value (never expose in results)
                value = match.group()
                if len(value) > 8:
                    masked_value = value[:4] + '*' * (len(value) - 8) + value[-4:]
                else:
                    masked_value = '*' * len(value)

                matches.append({
                    'type': secret_type,
                    'masked_value': masked_value,
                    'start': match.start(),
                    'end': match.end(),
                    'confidence': 0.95
                })

        # Deduplicate overlapping matches
        matches = self._deduplicate(matches)

        types = list(set(m['type'] for m in matches))

        return {
            'detected': len(matches) > 0,
            'types': types,
            'locations': matches
        }

    def add_pattern(self, name: str, pattern: str, confidence: float = 0.95) -> None:
        """
        Add a custom secret pattern.

        Args:
            name: Name for the secret type.
            pattern: Regex pattern to match.
            confidence: Confidence score for matches.
        """
        self.secret_patterns[name] = pattern
        self.compiled_patterns[name] = re.compile(pattern)

    def _deduplicate(self, matches: List[Dict]) -> List[Dict]:
        """Remove overlapping matches, keeping highest confidence."""
        if not matches:
            return []

        matches = sorted(matches, key=lambda m: (m['start'], -m['confidence']))
        deduplicated = []
        last_end = -1

        for match in matches:
            if match['start'] >= last_end:
                deduplicated.append(match)
                last_end = match['end']

        return deduplicated
