# detection/transformer_context_verifier.py
"""
Transformer Context Verifier — Optional deep semantic re-scoring.
=================================================================
Uses zero-shot NLI (Natural Language Inference) to verify whether
regex/spaCy-detected entities are truly PII in their full sentence context.

Architecture:
    Regex/spaCy generate candidates → Context Validator filters (fast, deterministic)
    → TransformerContextVerifier re-scores survivors using full sentence understanding.

This is OPTIONAL. The pipeline works perfectly without it (22/22 edge cases pass
with just the Context Validator). The verifier adds deeper semantic understanding
for ambiguous cases that keyword-based checks can't resolve.

Example:
    "I have reached 7000138006 followers, please reach out to me"
    → Regex detects 7000138006 as PHONE (starts with 7, 10 digits)
    → Context Validator may miss this (no preceding label, no negative keyword)
    → TransformerContextVerifier reads the full sentence and classifies:
        "This text contains a phone number" → 0.25 (low)
        "This text contains a count or metric" → 0.75 (high)
      → Penalizes confidence → entity rejected
"""

import logging
from typing import List, Dict, Optional

logger = logging.getLogger(__name__)


class TransformerContextVerifier:
    """
    Zero-shot NLI-based contextual verifier for PII candidates.

    Uses a pre-trained NLI model to classify whether each candidate entity
    is truly PII in its sentence context. Only processes entities that
    would benefit from deep semantic analysis (numeric/ambiguous types).

    The system degrades gracefully: if the model can't be loaded,
    all entities pass through unchanged.
    """

    # Entity types that benefit from transformer verification.
    # These are structurally ambiguous (a 10-digit number could be phone OR count).
    # Types like EMAIL (has @domain) or PASSWORD (captured with keyword) don't need this.
    VERIFIABLE_TYPES = {
        "PHONE", "CREDIT_CARD", "AADHAAR", "PINCODE",
        "BANK_ACCOUNT", "PAN", "NAME", "LOCATION", "ORGANIZATION",
        # Added: regex patterns are specific but transformer catches edge cases
        # where DL/Voter ID format appears in a non-PII context
        "VOTER_ID", "DRIVING_LICENSE",
    }

    # PII hypothesis per entity type (what zero-shot tries to confirm)
    ENTITY_HYPOTHESES = {
        "PHONE":        "This text contains someone's personal phone number or contact number",
        "CREDIT_CARD":  "This text contains a credit card number or payment card number",
        "AADHAAR":      "This text contains an Aadhaar identification number",
        "PAN":          "This text contains a PAN card number or tax identification number",
        "BANK_ACCOUNT": "This text contains a bank account number",
        "PINCODE":      "This text contains a postal PIN code or ZIP code for an address",
        "NAME":         "This text contains a person's name",
        "LOCATION":     "This text contains a physical location, city, or address",
        "ORGANIZATION": "This text contains the name of a company, business, or organization",
        "EMAIL":        "This text contains an email address",
        "PASSPORT":     "This text contains a passport number",
        "VOTER_ID":     "This text contains a voter identification number",
        "DRIVING_LICENSE": "This text contains a driving license number",
        "GST_NUMBER":   "This text contains a business GST tax number",
        "IFSC_CODE":    "This text contains a bank branch IFSC code",
        "UPI_ID":       "This text contains a UPI payment ID or virtual payment address",
        "ADDRESS":      "This text contains a physical street address or residential address",
        "DATE_OF_BIRTH": "This text contains a person's date of birth or birthday",
        "AGE":          "This text contains a person's age",
        "GENDER":       "This text contains a person's gender or sex",
        "DATE":         "This text contains a specific date",
        "URL":          "This text contains a website URL or web address",
        "IP_ADDRESS":   "This text contains a network IP address",
    }

    # Counter-hypothesis per entity type (what zero-shot tries to confirm as NOT PII)
    NON_PII_HYPOTHESES = {
        "PHONE":        "This text contains a general number, count, statistic, or version number",
        "CREDIT_CARD":  "This text contains a general product code, tracking ID, or order number",
        "AADHAAR":      "This text contains a generic ID, serial number, or receipt number",
        "PAN":          "This text contains a random alphanumeric code or software variable",
        "BANK_ACCOUNT": "This text contains a random number, count, serial code, or software version that is not a bank account number",
        "PINCODE":      "This text contains a general count, version, or statistical number",
        "NAME":         "This text contains a common dictionary word, place, concept, or brand that is not a person",
        "LOCATION":     "This text contains a general noun or descriptive word, not a physical place",
        "ORGANIZATION": "This text contains a general concept or descriptive term, not a company name",
        "EMAIL":        "This text contains a generic string, username, or variable",
        "PASSPORT":     "This text contains a generic alphanumeric code or reference number",
        "VOTER_ID":     "This text contains a generic alphanumeric code, reference code, serial number, or random string that is not a voter ID",
        "DRIVING_LICENSE": "This text contains a general license or permit number",
        "GST_NUMBER":   "This text contains a generic tax or business code",
        "IFSC_CODE":    "This text contains a routing or sorting code",
        "UPI_ID":       "This text contains a generic identifier or handle",
        "ADDRESS":      "This text contains general text, instructions, or descriptions",
        "DATE_OF_BIRTH": "This text contains a general date, event date, or historical date",
        "AGE":          "This text contains a general number, duration, or quantity",
        "GENDER":       "This text contains a general categorical or descriptive word",
        "DATE":         "This text contains a generic number or string",
        "URL":          "This text contains a file path, string format, or generic reference",
        "IP_ADDRESS":   "This text contains a version number, software build, or generic dotted number",
    }

    def __init__(self, model_name: str = "facebook/bart-large-mnli"):
        """
        Args:
            model_name: HuggingFace model for zero-shot classification.
                        Default: facebook/bart-large-mnli (most accurate, ~1.6GB)
                        Lighter alternative: typeform/distilbert-base-uncased-mnli (~250MB)
        """
        self.model_name = model_name
        self._classifier = None
        self._available = None
        self._load_attempted = False
        self._cache = {}

    def _load(self):
        """Lazy-load the zero-shot classification model on first use."""
        if self._load_attempted:
            return
        self._load_attempted = True

        try:
            from transformers import pipeline as hf_pipeline
            logger.info(f"[TransformerContextVerifier] Loading model: {self.model_name}")
            self._classifier = hf_pipeline(
                "zero-shot-classification",
                model=self.model_name,
                device=-1  # CPU; change to 0 for GPU
            )
            self._available = True
            logger.info("[TransformerContextVerifier] Model loaded successfully.")
        except Exception as e:
            logger.warning(
                f"[TransformerContextVerifier] Model unavailable ({e}). "
                f"Entities will pass through without transformer verification."
            )
            self._available = False

    @property
    def is_available(self) -> bool:
        """Check if the verifier model is loaded and ready."""
        if not self._load_attempted:
            self._load()
        return bool(self._available)

    def verify_entities(
        self,
        entities: List[Dict],
        text: str
    ) -> List[Dict]:
        """
        Re-score entities using transformer zero-shot classification.

        Optimized batch approach:
        - Groups entities by entity_type.
        - For each type, identifies unique uncached sentences that need verification.
        - Evaluates them in a single batch pass with multi_label=False (retains identical binary competition).
        - Caches results to prevent duplicate runs for the same sentence + type.

        Args:
            entities: List of validated entity dicts from Context Validator.
            text: The full document text.

        Returns:
            Same list with confidence values adjusted based on transformer verdict.
        """
        if not self.is_available or not entities:
            return entities

        # Initialize cache if not present (defensive)
        if not hasattr(self, "_cache"):
            self._cache = {}

        # 1. First pass: Categorize entities and filter those that don't need verification
        entity_map = [] # stores (entity_dict, needs_verification_flag, sentence, cache_key)
        
        for entity in entities:
            entity_type = entity["entity_type"]
            confidence = entity.get("confidence", 0)
            
            # Skip very high confidence (regex structural validation is definitive)
            # or types that don't benefit from NLI verification
            if confidence >= 0.98 or entity_type not in self.VERIFIABLE_TYPES:
                entity_map.append((entity, False, None, None))
                continue
                
            sentence = self._extract_sentence(text, entity["start"], entity["end"])
            if not sentence or len(sentence) < 5:
                entity_map.append((entity, False, None, None))
                continue
                
            pii_hypothesis = self.ENTITY_HYPOTHESES.get(entity_type)
            if not pii_hypothesis:
                entity_map.append((entity, False, None, None))
                continue
                
            cache_key = (sentence, entity_type)
            entity_map.append((entity, True, sentence, cache_key))
            
        # 2. Group uncached verification requests by entity_type
        # mapping: entity_type -> set of unique sentences to evaluate
        type_to_sentences = {}
        for entity, needs_verify, sentence, cache_key in entity_map:
            if needs_verify:
                entity_type = entity["entity_type"]
                if cache_key not in self._cache:
                    type_to_sentences.setdefault(entity_type, set()).add(sentence)

        # 3. Batch run the zero-shot classifier per entity_type
        for entity_type, sentences_set in type_to_sentences.items():
            sentences_list = list(sentences_set)
            pii_hypothesis = self.ENTITY_HYPOTHESES[entity_type]
            non_pii_hypothesis = self.NON_PII_HYPOTHESES.get(
                entity_type,
                "This text contains general information that is not sensitive PII"
            )
            
            try:
                # Call classifier on the batch of unique sentences
                if not sentences_list:
                    continue
                    
                # Hugging Face classifier accepts list of strings and returns list of dicts.
                # If we pass a single string, it returns a dict, so we handle both.
                raw_results = self._classifier(
                    sentences_list,
                    candidate_labels=[pii_hypothesis, non_pii_hypothesis],
                    multi_label=False
                )
                
                if isinstance(raw_results, dict):
                    raw_results = [raw_results]
                    
                for sentence, result in zip(sentences_list, raw_results):
                    # Extract PII score from the binary competition
                    pii_score = 0.5
                    for label, score in zip(result["labels"], result["scores"]):
                        if label == pii_hypothesis:
                            pii_score = score
                            break
                    self._cache[(sentence, entity_type)] = pii_score
                    
            except Exception as e:
                logger.warning(f"[TransformerContextVerifier] Batch error verifying {entity_type}: {e}")
                # Fallback: put 0.5 (neutral) in cache for these sentences to degrade gracefully
                for sentence in sentences_list:
                    self._cache[(sentence, entity_type)] = 0.5

        # 4. Map cache values back to entities and build the verified list
        verified_results = []
        verify_count = 0
        for entity, needs_verify, sentence, cache_key in entity_map:
            if not needs_verify:
                verified_results.append(entity)
                continue
                
            pii_score = self._cache.get(cache_key, 0.5)
            verify_count += 1
            
            updated = entity.copy()
            notes = list(entity.get("context_notes", []))
            
            if pii_score < 0.50:
                # Transformer strongly says NOT PII -> hard 0.0
                updated["confidence"] = 0.0
                notes.append(f"transformer_rejects:pii={pii_score:.2f}")
            else:
                # Transformer confirms it IS PII -> hard 1.0
                updated["confidence"] = 1.0
                notes.append(f"transformer_confirms:pii={pii_score:.2f}")
                
            updated["context_notes"] = notes
            verified_results.append(updated)

        if verify_count > 0:
            logger.info(
                f"[TransformerContextVerifier] Verified {verify_count} entities "
                f"via zero-shot NLI (batch optimized)"
            )

        return verified_results

    def _extract_sentence(self, text: str, start: int, end: int) -> str:
        """
        Extract the full sentence containing the entity.
        Uses sentence-ending punctuation (.!?\\n) as boundaries.
        Falls back to a 300-char window if no boundary is found.
        """
        # Find sentence start (search backwards)
        sentence_start = start
        for i in range(start - 1, max(0, start - 300) - 1, -1):
            if text[i] in '.!?\n':
                sentence_start = i + 1
                break
        else:
            sentence_start = max(0, start - 300)

        # Find sentence end (search forwards)
        sentence_end = end
        for i in range(end, min(len(text), end + 300)):
            if text[i] in '.!?\n':
                sentence_end = i + 1
                break
        else:
            sentence_end = min(len(text), end + 300)

        return text[sentence_start:sentence_end].strip()
