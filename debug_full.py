import sys, re
sys.path.insert(0, 'c:/Users/Yashaswini/Downloads/PII final/adaptishield/adaptishield')

text = (
    "Customer Priya Sharma account 998877665544 IFSC HDFC0001234 and phone 9988112233 should remain confidential. "
    "Google announced layoffs yesterday but that sentence should not increase the confidence of unrelated PII elsewhere in the document. "
    "Reach yash_2004 on insta or ping admin_yt for collab details and dont contact the dummy account sample_account_2024 because it is only test data. "
    "Transaction amount 9988776655 rupees was refunded successfully while refund reference 9988776655 is only a generic identifier. "
    "Passport number K1234567 and GST number 29ABCDE1234F1Z5 were submitted during onboarding while voter ID ABC1234567 and driving license KA012011000123456 are pending verification."
)

# Stage 1: Raw regex — shows WHAT matches and WHERE (before overlap dedup)
from configs.pii_config import INDIAN_PII_PATTERNS, GENERIC_PII_PATTERNS
print("=" * 70)
print("STAGE 1 — RAW REGEX (no dedup, no validation)")
print("=" * 70)
all_patterns = {**GENERIC_PII_PATTERNS, **INDIAN_PII_PATTERNS}
for name, pat in all_patterns.items():
    for m in re.finditer(pat, text, re.IGNORECASE):
        grp = m.group(1) if m.lastindex else m.group()
        print(f"  [{name}] '{grp}'  span=({m.start()},{m.end()})")
print()

# Stage 2: RegexDetector — shows what survives _validate() AND dedup
from detection.regex_detector import RegexDetector
rd = RegexDetector()
dets = rd.detect(text)
print("=" * 70)
print("STAGE 2 — REGEX DETECTOR (after _validate() + overlap dedup)")
print("=" * 70)
for d in dets:
    print(f"  [{d['entity_type']}] '{d['value']}'  conf={d['confidence']}  span=({d['start']},{d['end']})")
print()

# Stage 3: Context validator
from context.context_validator import ContextValidator
cv = ContextValidator()
cv.structured_pii_found = True
print("=" * 70)
print("STAGE 3 — CONTEXT VALIDATOR")
print("=" * 70)
for d in dets:
    r = cv.validate(d, text)
    status = "PASS" if r["context_valid"] else "REJECT"
    print(f"  [{status}]  [{d['entity_type']}] '{d['value']}'  conf={r['confidence']}  notes={r['context_notes']}")
print()

# Stage 4: Full pipeline — final anonymized output
from pipeline import AdaptiShieldPipeline
p = AdaptiShieldPipeline(use_transformer=False, use_spacy=False, use_context_verifier=False, encrypt_output=False, log_results=False)
res = p.process_text(text)
print("=" * 70)
print("STAGE 4 — FINAL ANONYMIZED OUTPUT")
print("=" * 70)
print(res["anonymized_text"])
print()
print("--- Entities ---")
for e in res["entities"]:
    print(f"  [{e['sensitivity_level']}] {e['entity_type']} '{e['original_value']}' → '{e['anonymized_value']}'  conf={e['confidence']}")
