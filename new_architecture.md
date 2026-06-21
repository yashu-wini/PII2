# AdaptiShield — Complete System Architecture

---

## Pipeline Overview (End to End)

```
Raw Input (text / PDF / DOCX / CSV)
        │
        ▼
[Stage 1]  Ingestion & Cleaning
        │
        ▼
[Stage 2]  Detection  ──► Regex + spaCy + Transformer (NER) → Fusion Engine
        │
        ▼
[Stage 3]  Context Validation  ──► Keyword signals + label analysis + negative context
        │
        ▼
[Stage 3.5] Transformer Context Verifier (optional NLI re-scoring)
        │
        ▼
[Stage 4]  Sensitivity Classification  ──► Evidence-backed risk scores
        │
        ▼
[Stage 4.5] Quasi-Identifier Correlation  ──► Re-identification risk
        │
        ▼
[Stage 5]  Anonymization  ──► MASK / TOKENIZE / REDACT / PSEUDONYMIZE
        │
        ▼
[Stage 6]  AES-256-GCM Encryption
        │
        ▼
[Stage 7]  Audit Logging → PostgreSQL
```

---

## `configs/pii_config.py` — Entity Definitions

Single source of truth. Evidence-backed risk formula:
```
Risk Weight = 0.3×ExposureFrequency + 0.3×FraudImpact + 0.2×RegulatorySeverity + 0.2×AbuseLikelihood
```

| Entity | Final Weight | Level | Anonymization |
|---|---|---|---|
| CREDIT_CARD | 91.5 | CRITICAL | REDACT |
| AADHAAR | 86.9 | CRITICAL | REDACT |
| PAN | 82.0 | CRITICAL | REDACT |
| PASSPORT | 74.5 | HIGH | TOKENIZE |
| DRIVING_LICENSE | 58.5 | HIGH | TOKENIZE |
| EMAIL | 67.5 | HIGH | TOKENIZE |
| NAME | 49.4 | MEDIUM | PSEUDONYMIZE |
| VOTER_ID | 47.0 | MEDIUM | TOKENIZE |
| GST_NUMBER | 43.5 | MEDIUM | TOKENIZE |
| BANK_ACCOUNT | varies | HIGH | REDACT |

**ANONYMIZATION_POLICY:** LOW→MASK, MEDIUM→PSEUDONYMIZE, HIGH→TOKENIZE, CRITICAL→REDACT

### INDIAN_PII_PATTERNS (Regex)
| Entity | Pattern | Example |
|---|---|---|
| AADHAAR | `\b[2-9]\d{3}\s?\d{4}\s?\d{4}\b` | 2345 6789 0123 |
| PAN | `\b[A-Z]{5}[0-9]{4}[A-Z]\b` | ABCDE1234F |
| VOTER_ID | `\b[A-Z]{3}[0-9]{7}\b` | ABC1234567 |
| DRIVING_LICENSE | `\b[A-Z]{2}[0-9]{2}\s?[0-9]{11,15}\b` | KA012011000123456 |
| PASSPORT | `\b[A-PR-WY][1-9]\d\s?\d{4}[1-9]\b` | K1234567 |
| IFSC_CODE | `\b[A-Z]{4}0[A-Z0-9]{6}\b` | HDFC0001234 |
| GST_NUMBER | `\b\d{2}[A-Z]{5}\d{4}[A-Z][A-Z\d]Z[A-Z\d]\b` | 29ABCDE1234F1Z5 |
| UPI_ID | `[\w.\-]+@(ybl|upi|paytm|...)` | priya@upi |
| PINCODE | `\b[1-9][0-9]{5}\b` | 560001 |

### GENERIC_PII_PATTERNS (Regex)
| Entity | Key detail |
|---|---|
| EMAIL | `[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}` |
| PHONE | Indian: `[6-9]\d{9}`, also US format |
| CREDIT_CARD | Visa/MC/Amex/RuPay prefix patterns |
| BANK_ACCOUNT | **Label-anchored**: `(?:account|a/c|acct)\s*...\s*([0-9]{9,18})` |
| PASSWORD | **Label-anchored**: `\b(?:password|passwd|pwd)\b\s*...\s*(\S+)` |
| USERNAME | **Label-anchored**: `\b(?:username|user|login|handle|profile)\b\s*...\s*(\S+)` |

> `id` intentionally removed from USERNAME keywords — it matched inside `confidential`, `confidence`, `identifier`.

---

## `detection/regex_detector.py` — Regex Detector

**Algorithm:** Compiled pattern scan with 3-tier priority to control span ownership.

```
Tier 1 (first): VOTER_ID, DRIVING_LICENSE, GST_NUMBER, PASSPORT, PAN, IFSC_CODE, UPI_ID
Tier 2 (second): All GENERIC patterns (EMAIL, PHONE, BANK_ACCOUNT, CREDIT_CARD, PASSWORD, USERNAME)
Tier 3 (last): AADHAAR, PINCODE  ← most ambiguous, must not steal labeled spans
```

**Why order matters:** BANK_ACCOUNT's label-anchored regex runs before bare AADHAAR, so `account 998877665544` is correctly claimed by BANK_ACCOUNT, not AADHAAR.

**Overlap dedup:** A span `(start, end)` once claimed blocks all overlapping spans.

**Per-entity validation (`_validate()`):**
| Entity | Check | Result |
|---|---|---|
| AADHAAR | Exactly 12 digits; no spaces → lower confidence | 0.90 / 0.35 |
| PAN | Fullmatch `[A-Z]{5}\d{4}[A-Z]` | 0.95 |
| CREDIT_CARD | Luhn algorithm | 0.80 |
| PHONE | ≥10 digits after stripping | 0.88 |
| IP_ADDRESS | All octets 0-255; rejects 0.0.0.0, subnet masks | 0.60–0.75 |
| PASSWORD | Must have digit or special char | 0.55–0.95 |
| PINCODE | Low confidence, context decides | 0.50 |
| Default | Pass-through | 0.85 |

---

## `detection/transformer_detector.py` — Transformer NER

**Model:** `dslim/bert-base-NER` (BERT fine-tuned on CoNLL-2003)  
**Algorithm:** HuggingFace `pipeline("ner", aggregation_strategy="simple")`  
**Lazy-loaded.** Chunks text at 450 chars on word boundaries.  
**Label map:** `PER/PERSON→NAME`, `DATE/TIME→DATE_OF_BIRTH`, `MONEY→CREDIT_CARD`  
**Min threshold:** 0.50 — entities below dropped immediately.  
**Primary value:** NAME detection. Cannot detect Indian-specific IDs (no training data).

---

## `detection/spacy_detector.py` — spaCy NER

**Model:** `en_core_web_lg` → fallback to `md` → `sm`  
**Algorithm:** CNN + transition-based statistical NER  
**Fixed confidence:** 0.78 (spaCy gives no per-entity scores)  
**Label map:** `PERSON→NAME`, `DATE→DATE_OF_BIRTH`, `MONEY→CREDIT_CARD`  
**Skipped:** `CARDINAL` (numbers), `NORP` (nationalities)  
**Primary value:** Names, dates, orgs — better Indian name recall than BERT.

---

## `detection/fusion_engine.py` — Fusion Engine

**Algorithm:** Span-based overlap grouping + source priority merge.

1. Sort all detections by start position
2. Group all detections with overlapping spans
3. Per group: source priority `transformer > regex > spacy`; winning source's entity_type wins
4. `final_confidence = max(all confidences in group)` — agreement only helps, never hurts
5. Source field = `"regex+spacy"` / `"transformer+regex"` etc.

---

## `context/context_validator.py` — Context Validator

Fast, deterministic false-positive filter. Runs before the slow NLI verifier.

**Step 1 — Preceding label analysis** (50-char window)  
Finds `LABEL: VALUE` patterns. If label matches a positive keyword → boost ×1.15.  
If label found but doesn't match (for LABEL_SENSITIVE types) → conf = 0.0 HARD REJECT.

**LABEL_SENSITIVE types:** AADHAAR, CREDIT_CARD, PHONE, BANK_ACCOUNT, PINCODE, IP_ADDRESS, PAN

**Step 2 — Positive context** (120-char window) → ×1.10 boost  
**Step 3 — Negative context** (35-char prefix) → conf = 0.0 HARD REJECT

Key negative keywords added recently:
- PHONE: added `"reference"`, `"generic"`, `"refund ref"`, `"txn"`

**Step 3.5 — Following-word analysis** (LABEL_SENSITIVE only)  
If word after entity ∈ `{followers, rupees, users, views, items, records, ...}` → HARD REJECT  
Catches: `"9988776655 rupees"`, `"7000138006 followers"`

**Step 4 — Entity-specific validation:**
| Entity | Rule |
|---|---|
| NAME | Single word → ×0.75; all-caps short → ×0.50; public figures → 0.0 |
| PAN | No tax keywords in context → ×0.25 |
| AADHAAR | conf≤0.40 + no Aadhaar keywords → 0.0 (blocks bank account false positives) |
| PHONE | Decimal prefix (version number) → ×0.15 |
| BANK_ACCOUNT | No financial keywords → ×0.40 |
| DATE_OF_BIRTH | DOB keywords present → ×1.15 |
| PASSWORD | Plain word after "password:" → ×0.25 |
| PINCODE | No address keywords → ×0.30 |

**Step 5:** Contextual PII (NAME, DATE, LOCATION...) without any structured PII in document → ×0.20  
**Step 6:** Single detector + no context → ×0.70; multi-detector → ×1.05  
**Step 7:** STRUCTURED + regex source → threshold 0.25; else → 0.30

---

## `detection/transformer_context_verifier.py` — NLI Verifier

**Model:** `facebook/bart-large-mnli` (~1.6GB)  
**Algorithm:** Zero-shot NLI classification  
**Skips:** entities with confidence ≥ 0.98

**VERIFIABLE_TYPES:**
```
PHONE, CREDIT_CARD, AADHAAR, PINCODE, BANK_ACCOUNT, PAN,
NAME, LOCATION, ORGANIZATION,
VOTER_ID, DRIVING_LICENSE   ← recently added
```

For each entity, extracts full sentence and classifies:
- `pii_score ≥ 0.50` → confidence = 1.0 (hard confirm)
- `pii_score < 0.50` → confidence = 0.0 (hard reject)

**NOT verified:** GST_NUMBER, IFSC_CODE, EMAIL, UPI_ID, PASSPORT — formats uniquely identify them.

---

## `context/confidence_engine.py` — Confidence Engine

**Current state:** Pure pass-through. Returns detections unchanged.  
Transformer context verifier is now the sole confidence authority.

---

## `context/quasi_identifier_engine.py` — Quasi-ID Engine

**Research basis:** Rocher et al. (2025) — combinations of non-sensitive fields can uniquely re-identify individuals even after individual anonymization.

**Algorithm:**  
1. Collect unique entity types present in document  
2. Check each CORRELATION_RULE (frozenset of entity types)  
3. Superset deduplication: if rule A is a proper subset of rule B, drop A  
4. Sum surviving scores → add to base risk score

**Key rules:**
| Combination | Score |
|---|---|
| AADHAAR + PAN + NAME | 80.0 (CRITICAL) |
| PAN + BANK_ACCOUNT + NAME | 75.0 (CRITICAL) |
| EMAIL + PASSWORD | 70.0 (CRITICAL) |
| NAME + DOB + PINCODE | 65.0 (CRITICAL) |
| AADHAAR + NAME | 60.0 (CRITICAL) |
| BANK_ACCOUNT + IFSC_CODE | 60.0 (CRITICAL) |
| NAME + PHONE | 35.0 (HIGH) |

`adjusted_risk = min(100, base_risk + total_correlation_score)`

---

## `sensitivity/sensitivity_classifier.py` — Sensitivity Classifier

```python
# Per-entity
weight = 0.3×EF + 0.3×FI + 0.2×RS + 0.2×AL
score = weight × 100
level = CRITICAL(≥70) / HIGH(≥40) / MEDIUM(≥20) / LOW

# Document-level
risk_score = (sum(effective_scores) / (n_entities × 100)) × 100
```

---

## `anonymization/masking.py` — Adaptive Anonymizer

| Strategy | When | Example |
|---|---|---|
| MASK | LOW | `priya@gmail.com` → `p***@gmail.com` |
| PSEUDONYMIZE | MEDIUM | `HDFC0001234` → `IFSC_CODE_PSEUDO_001_3EBCD3` |
| TOKENIZE | HIGH | `ABC1234567` → `VOTER_ID_TOKEN_A550F12C` |
| REDACT | CRITICAL | `2345 6789 0123` → `[AADHAAR_REDACTED]` |
| GENERALIZE | quasi-IDs | `27` → `25-30`; `560001` → `5600XX`; `12/05/2026` → `05/2026` |
| K_ANONYMIZE | quasi-IDs | Delegates to GeneralizationEngine |

**Tokenization:** SHA-256 of value → first 8 hex chars → `ENTITY_TOKEN_XXXXXXXX`  
Same input always produces same token (deterministic, reversible via stored map).

**Text replacement:** Applied in **reverse position order** so earlier replacements don't shift offsets.

---

## `security/aes_encryptor.py`

**Algorithm:** AES-256-GCM  
- 256-bit random key per pipeline instance  
- 96-bit random nonce per call  
- Provides confidentiality + integrity (authentication tag)  
- Decryption gated behind JWT admin role in API

---

## `api/main.py` — FastAPI API

| Endpoint | Auth | Description |
|---|---|---|
| `GET /` | None | Dashboard HTML |
| `POST /auth/login` | None | Returns JWT |
| `POST /analyze/text` | None | Analyze raw text |
| `POST /analyze/file` | None | Upload file |
| `GET /logs/recent` | None | Audit logs |
| `POST /decrypt` | JWT admin | Decrypt payload |

Pipeline config: `use_spacy=True, use_context_verifier=True, use_transformer=False`

---

## Entity Detection Responsibility Matrix

| Entity | Regex | spaCy | Transformer NER | NLI Verifier |
|---|---|---|---|---|
| AADHAAR | Primary | ❌ | ❌ | Verifies |
| PAN | Primary | ❌ | ❌ | Verifies |
| VOTER_ID | Primary | ❌ | ❌ | Verifies (new) |
| DRIVING_LICENSE | Primary | ❌ | ❌ | Verifies (new) |
| GST_NUMBER | Primary | ❌ | ❌ | Skipped (unique format) |
| PASSPORT | Primary | ❌ | ❌ | Skipped |
| IFSC_CODE | Primary | ❌ | ❌ | Skipped |
| EMAIL | Primary | ❌ | ❌ | Skipped |
| PHONE | Primary | ❌ | ❌ | Verifies |
| CREDIT_CARD | Primary | ❌ | ❌ | Verifies |
| BANK_ACCOUNT | Primary | ❌ | ❌ | Verifies |
| UPI_ID | Primary | ❌ | ❌ | Skipped |
| NAME | ❌ | Primary | Secondary | Verifies |
| LOCATION | ❌ | Primary | Secondary | Verifies |
| ORGANIZATION | ❌ | Primary | Secondary | Verifies |
| DATE_OF_BIRTH | ❌ | Primary | Secondary | Skipped |
| PINCODE | Primary | ❌ | ❌ | Verifies |

---

## Algorithms Reference

| Component | Algorithm |
|---|---|
| Regex Detection | Compiled regex, O(n×p) |
| spaCy NER | CNN + transition-based parser |
| Transformer NER | BERT fine-tuned NER (CoNLL-2003) |
| NLI Verification | BART-large zero-shot classification |
| Fusion | Span overlap grouping, source priority |
| Context Validation | Keyword lookup, regex label detection |
| Risk Scoring | Weighted sum (EF/FI/RS/AL), 0-100 normalized |
| Quasi-ID Correlation | Subset matching, superset deduplication |
| Tokenization | SHA-256 deterministic, first 8 hex |
| Pseudonymization | Counter + SHA-256, reversible |
| Generalization | Precision reduction by entity type |
| k-Anonymity | Equivalence class generalization |
| Encryption | AES-256-GCM, 96-bit nonce |
