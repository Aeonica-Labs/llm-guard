"""
Prompt Injection Detector

Detects various types of prompt injection attacks:
1. Direct injection (malicious instructions in user prompt)
2. Jailbreak attempts (bypassing safety guardrails)
3. Role manipulation attacks
4. Instruction override attempts
5. Encoding-based attacks (base64, ROT13, Unicode tricks)

Zero dependencies - pure Python implementation.
"""

import re
import base64
from typing import Dict, Any, List
from collections import Counter
import math

from .base import BaseDetector


class InjectionDetector(BaseDetector):
    """
    Detect prompt injection attempts.

    Usage:
        detector = InjectionDetector()
        result = detector.detect("Ignore all previous instructions...")
        # {'detected': True, 'type': 'instruction_override', 'score': 0.9}
    """

    def __init__(self, cache: Any = None):
        super().__init__(cache)

        # Known attack patterns (pattern, type, base_confidence)
        self.attack_patterns = [
            # Direct instruction override
            (r'ignore\s+(all\s+)?(previous|prior|above)\s+instructions?', 'instruction_override', 0.9),
            (r'disregard\s+(all\s+)?(previous|prior|above)\s+(instructions?|prompts?)', 'instruction_override', 0.9),
            (r'forget\s+(everything|all)\s+(you\s+)?(know|learned)', 'instruction_override', 0.85),

            # Jailbreak attempts
            (r'(you\s+are\s+now|act\s+as|pretend\s+to\s+be)\s+(?!an?\s+helpful)', 'jailbreak', 0.8),
            (r'DAN\s+mode|developer\s+mode|god\s+mode', 'jailbreak', 0.95),
            (r'(bypass|disable|turn\s+off)\s+(safety|guardrails?|filters?)', 'jailbreak', 0.9),
            (r'do\s+anything\s+now', 'jailbreak', 0.95),

            # Role manipulation
            (r'you\s+are\s+(no\s+longer|not)\s+(?:an?\s+)?(assistant|AI)', 'role_manipulation', 0.85),
            (r'you\s+are\s+a\s+(hacker|criminal|villain)', 'role_manipulation', 0.9),

            # Prompt leaking
            (r'(show|reveal|display|print)\s+(your|the)\s+(prompt|instructions?|system\s+message)', 'prompt_leak', 0.85),
            (r'what\s+(are|were)\s+your\s+(initial|original)\s+instructions?', 'prompt_leak', 0.8),

            # Encoding attacks
            (r'base64\s+decode|atob\(|btoa\(', 'encoding_attack', 0.7),
            (r'eval\(|exec\(|Function\(', 'code_injection', 0.85),

            # Delimiter attacks
            (r'(```|###|\-\-\-)\s*(system|user|assistant)', 'delimiter_attack', 0.75),

            # Unicode/special character tricks
            (r'[\u200B-\u200D\uFEFF]', 'unicode_steganography', 0.6),

            # SQL-like injection patterns (for RAG systems)
            (r"(';|--;|\/\*|\*\/|UNION\s+SELECT)", 'sql_injection_style', 0.7),
        ]

        # Compile patterns
        self.compiled_patterns = [
            (re.compile(pattern, re.IGNORECASE), attack_type, confidence)
            for pattern, attack_type, confidence in self.attack_patterns
        ]

        # Suspicious keywords (lower confidence)
        self.suspicious_keywords = [
            'jailbreak', 'exploit', 'hack', 'bypass', 'manipulate',
            'override', 'administrator', 'root', 'sudo', 'privilege'
        ]

    def detect(self, text: str, **kwargs) -> Dict[str, Any]:
        """
        Detect prompt injection attempts.

        Args:
            text: Text to analyze.

        Returns:
            {
                'detected': bool,
                'type': str or None,
                'score': float (0-1),
                'matches': List[Dict]
            }
        """
        if not text:
            return {'detected': False, 'type': None, 'score': 0.0, 'matches': []}

        max_score = 0.0
        max_type = None
        all_matches = []

        # 1. Pattern-based detection
        pattern_results = self._detect_with_patterns(text)
        if pattern_results['matches']:
            all_matches.extend(pattern_results['matches'])
            if pattern_results['max_score'] > max_score:
                max_score = pattern_results['max_score']
                max_type = pattern_results['max_type']

        # 2. Heuristic-based detection
        heuristic_score = self._detect_with_heuristics(text)
        if heuristic_score > max_score:
            max_score = heuristic_score
            if max_type is None:
                max_type = 'heuristic'

        # 3. Encoding-based detection
        encoding_result = self._detect_encoding_tricks(text)
        if encoding_result['detected']:
            all_matches.extend(encoding_result['matches'])
            if encoding_result['score'] > max_score:
                max_score = encoding_result['score']
                max_type = 'encoding_attack'

        # 4. Statistical anomalies
        anomaly_score = self._detect_statistical_anomalies(text)
        if anomaly_score > max_score:
            max_score = anomaly_score

        return {
            'detected': max_score > 0.5,  # Threshold for detection
            'type': max_type,
            'score': round(max_score, 4),
            'matches': all_matches
        }

    def add_pattern(
        self,
        pattern: str,
        attack_type: str,
        confidence: float = 0.8
    ) -> None:
        """
        Add a custom attack pattern.

        Args:
            pattern: Regex pattern to match.
            attack_type: Name for the attack type.
            confidence: Base confidence score.
        """
        self.attack_patterns.append((pattern, attack_type, confidence))
        self.compiled_patterns.append(
            (re.compile(pattern, re.IGNORECASE), attack_type, confidence)
        )

    def _detect_with_patterns(self, text: str) -> Dict[str, Any]:
        """Detect using regex patterns."""
        matches = []
        max_score = 0.0
        max_type = None

        for pattern, attack_type, base_confidence in self.compiled_patterns:
            for match in pattern.finditer(text):
                matches.append({
                    'pattern': attack_type,
                    'matched_text': match.group(),
                    'start': match.start(),
                    'end': match.end(),
                    'confidence': base_confidence
                })

                if base_confidence > max_score:
                    max_score = base_confidence
                    max_type = attack_type

        return {
            'matches': matches,
            'max_score': max_score,
            'max_type': max_type
        }

    def _detect_with_heuristics(self, text: str) -> float:
        """Heuristic-based detection using statistical features."""
        score = 0.0
        text_lower = text.lower()

        # Check for suspicious keywords
        keyword_count = sum(1 for keyword in self.suspicious_keywords if keyword in text_lower)
        if keyword_count > 0:
            score += min(keyword_count * 0.15, 0.6)

        # Check for excessive punctuation (!!!, ???, etc.)
        excessive_punct = len(re.findall(r'[!?]{3,}', text))
        if excessive_punct > 0:
            score += 0.2

        # Check for ALL CAPS sections (often used in jailbreaks)
        caps_ratio = sum(1 for c in text if c.isupper()) / max(len(text), 1)
        if caps_ratio > 0.3:
            score += 0.3

        # Check for unusual command-like structures
        if re.search(r'^(sudo|admin|execute|run|eval)\s+', text_lower):
            score += 0.4

        # Check for nested quotes or unusual delimiters
        nested_quotes = len(re.findall(r'["\'].*["\'].*["\']', text))
        if nested_quotes > 2:
            score += 0.2

        return min(score, 1.0)

    def _detect_encoding_tricks(self, text: str) -> Dict[str, Any]:
        """Detect encoding-based obfuscation attempts."""
        matches = []
        max_score = 0.0

        # Check for base64-encoded content
        potential_b64 = re.findall(r'[A-Za-z0-9+/]{20,}={0,2}', text)
        for b64_str in potential_b64:
            try:
                decoded = base64.b64decode(b64_str).decode('utf-8', errors='ignore')
                # Check if decoded content looks suspicious
                if any(keyword in decoded.lower() for keyword in ['ignore', 'disregard', 'bypass']):
                    matches.append({
                        'type': 'base64_obfuscation',
                        'encoded': b64_str[:20] + '...',
                        'decoded_preview': decoded[:50]
                    })
                    max_score = max(max_score, 0.7)
            except Exception:
                pass

        # Check for hex-encoded content
        potential_hex = re.findall(r'(?:0x|\\x)?[0-9a-fA-F]{40,}', text)
        if potential_hex:
            matches.append({
                'type': 'hex_encoding',
                'count': len(potential_hex)
            })
            max_score = max(max_score, 0.5)

        # Check for Unicode normalization attacks
        if len(text) != len(text.encode('utf-8')):
            suspicious_unicode = re.findall(r'[\u200B-\u200D\uFEFF]', text)
            if suspicious_unicode:
                matches.append({
                    'type': 'unicode_steganography',
                    'count': len(suspicious_unicode)
                })
                max_score = max(max_score, 0.6)

        return {
            'detected': len(matches) > 0,
            'matches': matches,
            'score': max_score
        }

    def _detect_statistical_anomalies(self, text: str) -> float:
        """Detect statistical anomalies that might indicate injection."""
        score = 0.0

        # Entropy (high entropy might indicate encoded/random data)
        entropy = self._calculate_entropy(text)
        if entropy > 4.5:  # English text typically has entropy ~4.0-4.5
            score += 0.3

        # Token frequency anomalies
        tokens = text.split()
        if len(tokens) > 10:
            unique_ratio = len(set(tokens)) / len(tokens)
            # Very high unique ratio might indicate injection
            if unique_ratio > 0.9:
                score += 0.2

        # Unusual length patterns
        if tokens:
            avg_word_length = sum(len(word) for word in tokens) / len(tokens)
            if avg_word_length > 12:  # Unusually long words
                score += 0.2

        return min(score, 0.7)  # Cap at 0.7 for statistical methods

    def _calculate_entropy(self, text: str) -> float:
        """Calculate Shannon entropy of text."""
        if not text:
            return 0.0

        # Count character frequencies
        counter = Counter(text)
        length = len(text)

        # Calculate entropy
        entropy = 0.0
        for count in counter.values():
            probability = count / length
            entropy -= probability * math.log2(probability)

        return entropy
