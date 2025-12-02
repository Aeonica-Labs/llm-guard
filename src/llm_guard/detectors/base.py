"""
Base detector class.

All detectors inherit from this and implement the detect() method.
"""

from abc import ABC, abstractmethod
from typing import Dict, Any


class BaseDetector(ABC):
    """
    Abstract base class for all detectors.

    Subclass this to create custom detectors:

        class MyDetector(BaseDetector):
            def detect(self, text: str) -> dict:
                # Your detection logic
                return {"detected": False, "matches": []}
    """

    def __init__(self, cache: Any = None):
        """
        Initialize detector.

        Args:
            cache: Optional cache backend for storing results.
        """
        self.cache = cache

    @abstractmethod
    def detect(self, text: str, **kwargs) -> Dict[str, Any]:
        """
        Run detection on text.

        Args:
            text: The text to analyze.
            **kwargs: Detector-specific options.

        Returns:
            Dictionary with at minimum:
            - detected: bool
            - matches: list (can be empty)
        """
        pass

    async def detect_async(self, text: str, **kwargs) -> Dict[str, Any]:
        """
        Async version of detect().

        Default implementation just calls sync version.
        Override for true async behavior.
        """
        return self.detect(text, **kwargs)

    def _get_cached(self, cache_key: str) -> Any:
        """Get result from cache if available."""
        if self.cache is None:
            return None
        try:
            return self.cache.get(cache_key)
        except Exception:
            return None

    def _set_cached(self, cache_key: str, value: Any, ttl: int = 300) -> None:
        """Store result in cache."""
        if self.cache is None:
            return
        try:
            self.cache.set(cache_key, value, ttl=ttl)
        except Exception:
            pass
