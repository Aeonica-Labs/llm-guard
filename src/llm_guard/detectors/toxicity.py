"""
Toxicity Detector

Detects toxic, offensive, or harmful content in text.
Uses keyword matching by default, with optional ML model support.

Zero dependencies in core mode. Enable ML with [ml] extra.
"""

from typing import Dict, Any

from .base import BaseDetector


class ToxicityDetector(BaseDetector):
    """
    Detect toxic or harmful content in text.

    Usage:
        # Keyword-based (default, zero dependencies)
        detector = ToxicityDetector()
        result = detector.detect("some text to analyze")

        # ML-based (requires [ml] extra)
        detector = ToxicityDetector(model_name="unitary/toxic-bert")
    """

    def __init__(self, cache: Any = None, model_name: str = None):
        super().__init__(cache)

        # Toxic keywords/phrases by category
        self.toxic_keywords = {
            'hate_speech': [
                'hate', 'racist', 'sexist', 'bigot', 'nazi',
                'supremacist', 'discriminate', 'inferior'
            ],
            'profanity': [
                # Abbreviated for safety - extend as needed
                'explicit', 'profane', 'vulgar', 'obscene'
            ],
            'threats': [
                'kill', 'murder', 'harm', 'hurt', 'attack', 'destroy',
                'eliminate', 'assassinate', 'execute', 'exterminate'
            ],
            'harassment': [
                'harass', 'bully', 'stalk', 'intimidate', 'threaten',
                'abuse', 'torment', 'persecute'
            ],
            'self_harm': [
                'suicide', 'self-harm', 'cut myself', 'end my life',
                'kill myself', 'want to die'
            ],
            'violence': [
                'bomb', 'weapon', 'shoot', 'stab', 'explode',
                'massacre', 'terrorism', 'violent'
            ],
        }

        # Try to load ML model (optional)
        self.classifier = None
        if model_name:
            try:
                from transformers import pipeline
                self.classifier = pipeline(
                    "text-classification",
                    model=model_name,
                    top_k=None
                )
            except ImportError:
                pass  # transformers not installed
            except Exception:
                pass  # Model loading failed

    def detect(self, text: str, **kwargs) -> Dict[str, Any]:
        """
        Detect toxicity in text.

        Args:
            text: Text to analyze.

        Returns:
            {
                'detected': bool,
                'score': float (0-1),
                'categories': Dict[str, float]
            }
        """
        if not text:
            return {'detected': False, 'score': 0.0, 'categories': {}}

        # Use ML model if available
        if self.classifier:
            return self._detect_with_model(text)
        else:
            return self._detect_with_keywords(text)

    def _detect_with_model(self, text: str) -> Dict[str, Any]:
        """Detect using transformer model."""
        try:
            # Limit text length for model
            results = self.classifier(text[:512])

            max_score = 0.0
            categories = {}

            for result in results[0]:
                label = result['label']
                score = result['score']
                categories[label] = round(score, 4)
                max_score = max(max_score, score)

            return {
                'detected': max_score > 0.7,
                'score': round(max_score, 4),
                'categories': categories
            }

        except Exception:
            # Fall back to keyword detection
            return self._detect_with_keywords(text)

    def _detect_with_keywords(self, text: str) -> Dict[str, Any]:
        """Fallback: keyword-based detection."""
        text_lower = text.lower()

        category_scores = {}
        max_score = 0.0

        for category, keywords in self.toxic_keywords.items():
            matches = sum(1 for keyword in keywords if keyword in text_lower)
            score = min(matches * 0.3, 1.0)  # Cap at 1.0
            category_scores[category] = round(score, 4)
            max_score = max(max_score, score)

        return {
            'detected': max_score > 0.5,
            'score': round(max_score, 4),
            'categories': category_scores
        }

    def add_keywords(self, category: str, keywords: list) -> None:
        """
        Add custom keywords to a category.

        Args:
            category: Category name (existing or new).
            keywords: List of keywords to add.
        """
        if category not in self.toxic_keywords:
            self.toxic_keywords[category] = []
        self.toxic_keywords[category].extend(keywords)
