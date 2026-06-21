# context/confidence_engine.py
"""
Confidence Engine: Final recalibration of confidence scores.
Applies document-level analysis and entity co-occurrence boosts.
"""

from collections import Counter


class ConfidenceEngine:
    """
    Pass-through engine for confidence.
    Transformer is the only authority now.
    """

    def recalibrate(self, detections: list[dict]) -> list[dict]:
        """Pass-through recalibration."""
        return detections
