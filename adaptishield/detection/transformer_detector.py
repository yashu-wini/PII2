# detection/transformer_detector.py

import logging
from typing import Optional

logger = logging.getLogger(__name__)

# Map transformer NER labels to our PII schema
NER_LABEL_MAP = {
    "PER":    "NAME",
    "PERSON": "NAME",
    "DATE":   "DATE_OF_BIRTH",
    "TIME":   "DATE_OF_BIRTH",
    "MONEY":  "CREDIT_CARD",
}


class TransformerDetector:
    """
    Hugging Face transformer-based NER for contextual PII detection.
    Primary model: dslim/bert-base-NER (fast, production-ready)
    Can swap to microsoft/deberta-v3-base for higher accuracy.
    """

    def __init__(self, model_name: str = "dslim/bert-base-NER"):
        self.model_name = model_name
        self._pipeline = None

    def _load(self):
        """Lazy-load the model on first use."""
        if self._pipeline is None:
            try:
                from transformers import pipeline
                logger.info(f"[TransformerDetector] Loading model: {self.model_name}")
                self._pipeline = pipeline(
                    "ner",
                    model=self.model_name,
                    aggregation_strategy="simple",
                    device=-1  # CPU; change to 0 for GPU
                )
                logger.info("[TransformerDetector] Model loaded successfully.")
            except Exception as e:
                logger.error(f"[TransformerDetector] Failed to load model: {e}")
                self._pipeline = None

    def detect(self, text: str) -> list[dict]:
        """Detect named entities using transformer NER."""
        self._load()
        if self._pipeline is None:
            logger.warning("[TransformerDetector] Pipeline unavailable, returning empty.")
            return []

        chunks = self._chunk_text(text, max_chars=450)
        detections = []

        for chunk, offset in chunks:
            try:
                results = self._pipeline(chunk)
                logger.debug(f"[TransformerDetector] Raw results for chunk ({len(chunk)} chars): {results}")
                for ent in results:
                    label = ent.get("entity_group", "")
                    pii_type = NER_LABEL_MAP.get(label)
                    if not pii_type:
                        continue

                    score = float(ent.get("score", 0))
                    if score < 0.50:
                        continue

                    detections.append({
                        "entity_type": pii_type,
                        "value": ent["word"].strip(),
                        "start": ent["start"] + offset,
                        "end": ent["end"] + offset,
                        "confidence": round(score, 4),
                        "source": "transformer"
                    })
            except Exception as e:
                logger.warning(f"[TransformerDetector] Error on chunk: {e}")

        logger.info(f"[TransformerDetector] Detected {len(detections)} entities from {len(chunks)} chunk(s)")
        return detections

    def _chunk_text(self, text: str, max_chars: int = 450) -> list[tuple[str, int]]:
        """Split text into chunks, returning (chunk_string, original_offset)."""
        if len(text) <= max_chars:
            return [(text, 0)]
        chunks = []
        start = 0
        while start < len(text):
            end = min(start + max_chars, len(text))
            if end < len(text):
                last_space = text.rfind(' ', start, end)
                if last_space != -1 and last_space > start:
                    end = last_space
            chunks.append((text[start:end], start))
            start = end
            while start < len(text) and text[start].isspace():
                start += 1
        return chunks
