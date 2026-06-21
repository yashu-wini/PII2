import sys
sys.path.insert(0, 'c:/Users/Yashaswini/Downloads/PII final/adaptishield/adaptishield')

text = (
    "Transaction amount 9988776655 rupees was refunded successfully while refund reference "
    "9988776655 is only a generic idUSERNAME_TOKEN_5E4016AE Passport number [PASSPORT_REDACTED] "
    "and GST number 29ABCDE1234F1Z5 were submitted during onboarding while voter ID "
    "USERNAME_TOKEN_A550F12C and driving license DRIVING_LICENSE_TOKEN_CDCF96D6 are pending verification."
)

# ── Stage 1: Raw regex scan ─────────────────────────────────────────────
from configs.pii_config import INDIAN_PII_PATTERNS, GENERIC_PII_PATTERNS
import re

print("=== RAW REGEX SCAN (before any validation) ===")
all_patterns = {**GENERIC_PII_PATTERNS, **INDIAN_PII_PATTERNS}
for name, pat in all_patterns.items():
    matches = list(re.finditer(pat, text))
    if matches:
        for m in matches:
            print(f"  [{name}] => '{m.group()}' at ({m.start()},{m.end()})")
print()

# ── Stage 2: RegexDetector (with _validate()) ──────────────────────────
from detection.regex_detector import RegexDetector
rd = RegexDetector()
dets = rd.detect(text)
print("=== REGEX DETECTOR OUTPUT (after _validate()) ===")
for d in dets:
    print(f"  {d['entity_type']} => '{d['value']}' conf={d['confidence']}")
print()

# ── Stage 3: ContextValidator (what gets rejected and why) ────────────
from context.context_validator import ContextValidator
cv = ContextValidator()
cv.structured_pii_found = True  # simulate structured PII already found

print("=== CONTEXT VALIDATOR RESULTS ===")
for d in dets:
    result = cv.validate(d, text)
    status = "PASS" if result["context_valid"] else "REJECT"
    print(f"  [{status}] {d['entity_type']} => '{d['value']}'")
    print(f"         conf={result['confidence']}  notes={result['context_notes']}")
    print(f"         context_window='{result['context_window'][:80]}'")
print()

# ── Stage 4: Full pipeline ─────────────────────────────────────────────
from pipeline import AdaptiShieldPipeline
p = AdaptiShieldPipeline(use_transformer=False, use_spacy=False, use_context_verifier=False, encrypt_output=False, log_results=False)
res = p.process_text(text)
print("=== FINAL PIPELINE ENTITIES ===")
for e in res["entities"]:
    print(f"  {e['entity_type']} => '{e['original_value']}'  conf={e['confidence']}  level={e['sensitivity_level']}")
