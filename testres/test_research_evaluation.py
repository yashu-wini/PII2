#!/usr/bin/env python3
"""
AdaptiShield Research Evaluation and Performance Profiler
==========================================================
Evaluates the AdaptiShield PII detection, context validation, NLI verifier,
and anonymization stages against the evaluation corpus. Generates paper-ready
metrics, speed profiles, and exports JSON, CSV, and TXT reports.

Usage:
    python -X utf8 test_research_evaluation.py
"""

import os
import sys
import time
import json
import csv
import hashlib
from datetime import datetime

# ─── 1. Path Adjustment ──────────────────────────────────────────
base_dir = os.path.dirname(os.path.abspath(__file__))

# Locate package directory by checking where pipeline.py resides
pkg_dirs_to_check = [
    os.path.join(base_dir, "adaptishield", "adaptishield"),
    os.path.join(base_dir, "adaptishield"),
    base_dir,
]
pkg_dir = None
for d in pkg_dirs_to_check:
    if os.path.exists(os.path.join(d, "pipeline.py")):
        pkg_dir = d
        break
if not pkg_dir:
    pkg_dir = os.path.join(base_dir, "adaptishield", "adaptishield")

if pkg_dir not in sys.path:
    sys.path.insert(0, pkg_dir)

try:
    from adaptishield.pipeline import AdaptiShieldPipeline
except ImportError:
    try:
        from adaptishield.pipeline import AdaptiShieldPipeline
    except ImportError as e:
        print(f"Error importing AdaptiShieldPipeline from pkg_dir '{pkg_dir}': {e}")
        sys.exit(1)

# ─── 2. Define Expected Entities Mapping ─────────────────────────
# Format: list of tuples (entity_type, original_value)
EXPECTED_ENTITIES = {
    "A": [
        ("PHONE", "9876543210"),
        ("PHONE", "9123456789"),
        ("PHONE", "9988007766"),
        ("PHONE", "9776600554")
    ],
    "B": [],
    "C": [
        ("PAN", "ABCDE1234F"),
        ("PAN", "ABCDE1234F"),
        ("PAN", "PQRST5678K")
    ],
    "D": [],
    "E": [
        ("AADHAAR", "2345 6789 0123"),
        ("AADHAAR", "3456 7890 1234"),
        ("AADHAAR", "4567 8901 2345")
    ],
    "F": [],
    "G": [
        ("EMAIL", "rahul@gmail.com"),
        ("EMAIL", "priya.mehta@yahoo.com"),
        ("EMAIL", "helpdesk@company.in")
    ],
    "H": [
        ("USERNAME", "noobmaster69"),
        ("USERNAME", "yash_2004"),
        ("USERNAME", "tushar_3030"),
        ("USERNAME", "kingkiller007")
    ],
    "I": [],
    "J": [],
    "K": [
        ("PHONE", "9876543210"),
        ("EMAIL", "priya@gmail.com")
    ],
    "L": [
        ("PAN", "ABCDE1234F"),
        ("AADHAAR", "2345 6789 0123"),
        ("BANK_ACCOUNT", "123456789012"),
        ("IFSC", "HDFC0001234"),
        ("EMAIL", "rahul@gmail.com"),
        ("PASSWORD", "Rahul@123")
    ],
    "M": [
        ("BANK_ACCOUNT", "123456789012"),
        ("IFSC", "HDFC0001234"),
        ("UPI", "rahul@ybl"),
        ("PAN", "ABCDE1234F")
    ],
    "N": [
        ("PASSWORD", "Rahul@123"),
        ("PASSWORD", "Admin@456"),
        ("PASSWORD", "Secret@789")
    ],
    "O": [],
    "P": [
        ("PAN", "ABCDE1234F"),
        ("PHONE", "9988007766"),
        ("EMAIL", "rahul@gmail.com")
    ],
    "Q": [
        ("USERNAME", "noobmaster69"),
        ("EMAIL", "support@example.com")
    ],
    "R": [
        ("PHONE", "+91-9876543210"),
        ("PHONE", "(987)6543210"),
        ("EMAIL", "first.last+test@gmail.com"),
        ("UPI", "user@paytm"),
        ("IFSC", "SBIN0001234"),
        ("GST", "29ABCDE1234F1Z5"),
        ("VOTER_ID", "ABC1234567")
    ]
}

FALLBACK_CORPUS_TEXTS = {
    "A": "Call me at 9876543210 tomorrow. My alternate number is 9123456789. Reach customer support on 9988007766. Emergency contact: 9776600554.",
    "B": "Order ID 9988776655 was shipped yesterday. I have 9876543210 followers on Instagram. Reference number 9123456789 has been generated. Transaction ID 9988007766 was successful. Version 9.1234567890 released today. Population count is 9876543210.",
    "C": "Employee Rahul Sharma PAN number is ABCDE1234F. Tax record contains PAN ABCDE1234F. Customer PAN: PQRST5678K.",
    "D": "Product code ABCDE1234F was printed on the box. Coupon code ABCDE1234F can be redeemed. Game key ABCDE1234F unlocked the level.",
    "E": "Aadhaar number is 2345 6789 0123. UID number 3456 7890 1234 belongs to customer. KYC document contains Aadhaar 4567 8901 2345.",
    "F": "Tracking number 234567890123 was generated. Inventory ID 345678901234 entered database. Reference code 456789012345 issued.",
    "G": "Email Rahul at rahul@gmail.com. Contact Priya via priya.mehta@yahoo.com. Support email is helpdesk@company.in.",
    "H": "Discord username is noobmaster69. Gaming handle is yash_2004. Instagram handle is tushar_3030. Profile username: kingkiller007.",
    "I": "Narendra Modi visited Chennai. Sachin Tendulkar attended the event. Elon Musk announced a new project. Sundar Pichai spoke at a conference.",
    "J": "Google launched Gemini updates. Apple released a new iPhone. Microsoft announced AI investments. OpenAI published a research paper.",
    "K": "Rahul Sharma can be reached at 9876543210. Priya Mehta email is priya@gmail.com. Arjun Reddy lives in Bengaluru and is 27 years old. Name Rahul Sharma, DOB 12/05/1999, PIN 560001.",
    "L": "Rahul Sharma PAN ABCDE1234F Aadhaar 2345 6789 0123. Name Rahul Sharma, Account 123456789012, IFSC HDFC0001234. Email rahul@gmail.com Password Rahul@123.",
    "M": "Account holder Rahul Sharma. Account number 123456789012. IFSC HDFC0001234. UPI rahul@ybl. PAN ABCDE1234F.",
    "N": "Password: Rahul@123. passwd = Admin@456. pwd is Secret@789.",
    "O": "The word password appears in documentation. Password policy was updated yesterday. The password field is mandatory.",
    "P": "Rahul Sharma PAN number is ABCDE1234F and can be contacted at 9988007766. His email is rahul@gmail.com. Order ID 9988776655 was generated yesterday and should not be classified as a phone number. He currently has 9876543210 followers on Instagram. Google announced Gemini updates while Narendra Modi attended an event in Chennai.",
    "Q": "Apple launched a new device. The event attracted 9876543210 viewers worldwide. Tracking ID 123456789012 was generated. Discord username noobmaster69 joined the stream. Contact support at support@example.com.",
    "R": "Call me at +91-9876543210. Phone: (987)6543210. Email: first.last+test@gmail.com. UPI: user@paytm. IFSC: SBIN0001234. GST: 29ABCDE1234F1Z5. Passport: K1234567. Driving License: KA012011000123456. Voter ID: ABC1234567."
}

# ─── 3. Normalization Helpers ────────────────────────────────────
def normalize_type(t: str) -> str:
    """Normalize input/expected entity types for pipeline comparison."""
    t = t.upper().strip()
    mapping = {
        "UPI": "UPI_ID",
        "GST": "GST_NUMBER",
        "IFSC": "IFSC_CODE"
    }
    return mapping.get(t, t)

def denormalize_type(t: str) -> str:
    """Denormalize back to the user's requested output format."""
    t = t.upper().strip()
    mapping = {
        "UPI_ID": "UPI",
        "GST_NUMBER": "GST",
        "IFSC_CODE": "IFSC"
    }
    return mapping.get(t, t)

def normalize_val(v: str, entity_type: str = None) -> str:
    """Normalize value to avoid minor formatting, punctuation, or spacing issues."""
    v = v.strip().lower()
    # Strip leading/trailing common punctuation (like trailing dots or parens)
    import re
    v = re.sub(r'^[^\w\+]+|[^\w]+$', '', v)
    
    # Entity-specific normalization to resolve prefix/suffix formatting mismatch
    if entity_type:
        norm_t = normalize_type(entity_type)
        if norm_t == "PHONE":
            digits = re.sub(r'\D', '', v)
            if len(digits) >= 10:
                return digits[-10:]
            return digits
        elif norm_t in ("AADHAAR", "BANK_ACCOUNT", "CREDIT_CARD"):
            return re.sub(r'\D', '', v)
            
    return "".join(v.split())

# ─── 4. Load Corpus from PDF ─────────────────────────────────────
def load_corpus_pdf() -> dict:
    """Attempts to dynamically load and parse the AdaptiShield Evaluation Corpus PDF."""
    pdf_paths_to_check = [
        os.path.join(base_dir, "AdaptiShield Evaluation Corpus.pdf"),
        os.path.join(base_dir, "..", "AdaptiShield Evaluation Corpus.pdf"),
        os.path.join(base_dir, "adaptishield", "AdaptiShield Evaluation Corpus.pdf"),
    ]
    pdf_path = None
    for path in pdf_paths_to_check:
        if os.path.exists(path):
            pdf_path = path
            break
            
    corpus = {}
    if not pdf_path:
        print(f"⚠️  PDF file 'AdaptiShield Evaluation Corpus.pdf' not found. Using pre-extracted text fallback.")
        for k, v in FALLBACK_CORPUS_TEXTS.items():
            corpus[k] = {
                "header": f"Category {k}",
                "text": v
            }
        return corpus

    try:
        import pdfplumber
        print(f"📖 Loading evaluation corpus from: {pdf_path}")
        with pdfplumber.open(pdf_path) as pdf:
            full_text = ""
            for page in pdf.pages:
                page_text = page.extract_text()
                if page_text:
                    full_text += page_text + "\n"
        
        # Split by category headers like "Category A — Valid Phone Numbers"
        parts = import_re_split(full_text)
        
        for i in range(1, len(parts), 2):
            header = parts[i].strip()
            content = parts[i+1].strip() if i+1 < len(parts) else ""
            
            # Remove page numbers and empty lines
            lines = [line.strip() for line in content.split("\n")]
            clean_lines = [l for l in lines if l not in ("1", "2", "3", "") and not l.isdigit()]
            clean_content = " ".join(clean_lines)
            
            # Find category letter (A-R)
            import re
            m = re.match(r'Category\s+([A-R])', header)
            if m:
                cat_letter = m.group(1)
                corpus[cat_letter] = {
                    "header": header,
                    "text": clean_content
                }
        
        # Verify all categories loaded
        missing = [c for c in EXPECTED_ENTITIES.keys() if c not in corpus]
        if missing:
            print(f"⚠️  Some categories could not be parsed from PDF: {missing}. Filling with fallback.")
            for c in missing:
                corpus[c] = {
                    "header": f"Category {c}",
                    "text": FALLBACK_CORPUS_TEXTS[c]
                }
                
    except Exception as e:
        print(f"⚠️  Failed to parse PDF due to error: {e}. Falling back to pre-extracted text.")
        for k, v in FALLBACK_CORPUS_TEXTS.items():
            corpus[k] = {
                "header": f"Category {k}",
                "text": v
            }
            
    return corpus

def import_re_split(text: str) -> list:
    import re
    # Matches Category A to R followed by a separator and header title
    return re.split(r'(Category\s+[A-R]\s+[\u2014\u2013-]\s+[^\n\r]+)', text)

# ─── 5. Main Execution & Metrics Collection ──────────────────────
def main():
    print("==========================================================")
    print("🛡️  AdaptiShield Evaluation & Research Profiler")
    print("==========================================================")
    
    # Load corpus
    corpus = load_corpus_pdf()
    
    # Initialize pipeline
    print("Initializing AdaptiShield Pipeline...")
    pipeline = AdaptiShieldPipeline(
        use_transformer=False,
        use_spacy=True,
        use_context_verifier=True,
        encrypt_output=True,
        log_results=False
    )
    
    # Timing state dictionary
    stage_times = {
        "regex": 0.0,
        "spacy": 0.0,
        "transformer_verification": 0.0,
        "anonymization": 0.0
    }
    
    # Hook decorators (monkey-patching stages dynamically without modifying production code)
    def wrap_regex(original):
        def wrapper(*args, **kwargs):
            t0 = time.perf_counter()
            res = original(*args, **kwargs)
            t1 = time.perf_counter()
            stage_times["regex"] += (t1 - t0) * 1000
            return res
        return wrapper
        
    def wrap_spacy(original):
        def wrapper(*args, **kwargs):
            t0 = time.perf_counter()
            res = original(*args, **kwargs)
            t1 = time.perf_counter()
            stage_times["spacy"] += (t1 - t0) * 1000
            return res
        return wrapper
        
    def wrap_verifier(original):
        def wrapper(*args, **kwargs):
            t0 = time.perf_counter()
            res = original(*args, **kwargs)
            t1 = time.perf_counter()
            stage_times["transformer_verification"] += (t1 - t0) * 1000
            return res
        return wrapper
        
    def wrap_anonymize_methods(original_anonymize, original_apply):
        def anonymize_wrapper(*args, **kwargs):
            t0 = time.perf_counter()
            res = original_anonymize(*args, **kwargs)
            t1 = time.perf_counter()
            stage_times["anonymization"] += (t1 - t0) * 1000
            return res
            
        def apply_wrapper(*args, **kwargs):
            t0 = time.perf_counter()
            res = original_apply(*args, **kwargs)
            t1 = time.perf_counter()
            stage_times["anonymization"] += (t1 - t0) * 1000
            return res
            
        return anonymize_wrapper, apply_wrapper

    # Apply wrappers
    pipeline.regex_detector.detect = wrap_regex(pipeline.regex_detector.detect)
    if pipeline.spacy_detector:
        pipeline.spacy_detector.detect = wrap_spacy(pipeline.spacy_detector.detect)
    if pipeline.context_verifier:
        pipeline.context_verifier.verify_entities = wrap_verifier(pipeline.context_verifier.verify_entities)
    
    anon_wrapper, apply_wrapper = wrap_anonymize_methods(pipeline.anonymizer.anonymize, pipeline.anonymizer.apply_to_text)
    pipeline.anonymizer.anonymize = anon_wrapper
    pipeline.anonymizer.apply_to_text = apply_wrapper

    # ── Pre-compute expected anonymized values using a distinct clean pipeline ──
    print("Pre-building expected anonymized values...")
    expected_builder = AdaptiShieldPipeline(
        use_transformer=False,
        use_spacy=False,
        use_context_verifier=False,
        encrypt_output=False,
        log_results=False
    )
    
    test_cases = []
    for cat_letter, expected in EXPECTED_ENTITIES.items():
        case_text = corpus[cat_letter]["text"]
        expected_anon = []
        for exp_type, exp_val in expected:
            dummy_det = {
                "entity_type": normalize_type(exp_type),
                "value": exp_val
            }
            classified = expected_builder.sensitivity_classifier.classify_entity(dummy_det)
            anonymized = expected_builder.anonymizer.anonymize(classified)
            expected_anon.append(anonymized["anonymized_value"])
            
        test_cases.append({
            "category": cat_letter,
            "header": corpus[cat_letter]["header"],
            "text": case_text,
            "expected_entities": expected,
            "expected_entity_types": list(set(normalize_type(t) for t, _ in expected)),
            "expected_entity_count": len(expected),
            "expected_anonymized_entities": expected_anon
        })

    # Metrics aggregation variables
    total_tp = 0
    total_fp = 0
    total_fn = 0
    
    # Entity-wise metrics target (using user-facing type names)
    target_entity_types = [
        "PHONE", "EMAIL", "PAN", "AADHAAR", "USERNAME", "PASSWORD",
        "BANK_ACCOUNT", "IFSC", "GST", "UPI", "VOTER_ID"
    ]
    entity_counts = {t: {"tp": 0, "fp": 0, "fn": 0} for t in target_entity_types}
    
    document_rows = []
    false_positives_list = []
    false_negatives_list = []
    
    risk_scores = []
    highest_risk_doc = {"score": -1.0, "category": "", "header": "", "text": "", "level": "LOW"}
    lowest_risk_doc = {"score": 101.0, "category": "", "header": "", "text": "", "level": "CRITICAL"}
    
    print("Running pipeline evaluations on test cases...")
    total_start = time.perf_counter()
    
    for case in test_cases:
        cat = case["category"]
        header = case["header"]
        text = case["text"]
        expected = case["expected_entities"]
        
        # Execute pipeline
        t0 = time.perf_counter()
        result = pipeline.process_text(text, document_name=f"Category_{cat}")
        t_elapsed = (time.perf_counter() - t0) * 1000 # ms
        
        # Collect detected entities that survived (are not rejected or ignored) and belong to target categories
        target_types_norm = {normalize_type(t) for t in target_entity_types}
        detected = []
        for e in result["entities"]:
            if e.get("sensitivity_level") != "IGNORED" and e.get("anonymized_value") != "REJECTED/IGNORED":
                if normalize_type(e["entity_type"]) in target_types_norm:
                    detected.append((e["entity_type"], e["original_value"]))
                
        # Compare expected vs detected using normalizations
        expected_norm = [(normalize_type(t), normalize_val(v, t), t, v) for t, v in expected]
        detected_norm = [(normalize_type(t), normalize_val(v, t), t, v) for t, v in detected]
        
        tp_local = []
        fp_local = []
        fn_local = list(expected_norm)
        
        for det_type_norm, det_val_norm, det_type_orig, det_val_orig in detected_norm:
            match_idx = -1
            for idx, (exp_type_norm, exp_val_norm, exp_type_orig, exp_val_orig) in enumerate(fn_local):
                if det_type_norm == exp_type_norm and det_val_norm == exp_val_norm:
                    match_idx = idx
                    break
            
            if match_idx != -1:
                tp_local.append((det_type_orig, det_val_orig))
                fn_local.pop(match_idx)
            else:
                fp_local.append((det_type_orig, det_val_orig))
                
        tp_count = len(tp_local)
        fp_count = len(fp_local)
        fn_count = len(fn_local)
        
        total_tp += tp_count
        total_fp += fp_count
        total_fn += fn_count
        
        # Document risk analytics
        risk_info = result["risk_analysis"]
        r_score = risk_info["risk_score"]
        r_level = risk_info["risk_level"]
        risk_scores.append(r_score)
        
        if r_score > highest_risk_doc["score"]:
            highest_risk_doc = {
                "score": r_score,
                "category": cat,
                "header": header,
                "text": text,
                "level": r_level
            }
        if r_score < lowest_risk_doc["score"]:
            lowest_risk_doc = {
                "score": r_score,
                "category": cat,
                "header": header,
                "text": text,
                "level": r_level
            }
            
        # Collect entity sensitivity values for average sensitivity
        validated_entities = [e for e in result["entities"] if e.get("sensitivity_level") != "IGNORED" and e.get("anonymized_value") != "REJECTED/IGNORED"]
        avg_sensitivity = sum(e.get("effective_score", 0) for e in validated_entities) / len(validated_entities) if validated_entities else 0.0
        
        # Word density
        words = text.split()
        density = len(validated_entities) / len(words) if words else 0.0
        
        # Save per-document details
        document_rows.append({
            "category": cat,
            "header": header,
            "expected_count": len(expected),
            "detected_count": len(validated_entities),
            "tp": tp_count,
            "fp": fp_count,
            "fn": fn_count,
            "final_risk_score": round(r_score, 2),
            "assigned_risk_level": r_level,
            "density": round(density, 4),
            "average_entity_sensitivity": round(avg_sensitivity, 2),
            "runtime_ms": round(t_elapsed, 2)
        })
        
        # Record false positive examples
        for t, v in fp_local:
            false_positives_list.append({
                "document": text,
                "detected_entity": v,
                "detected_type": denormalize_type(t)
            })
            
        # Record false negative examples
        for _, _, t, v in fn_local:
            false_negatives_list.append({
                "document": text,
                "expected_entity": v,
                "missed_type": denormalize_type(t)
            })
            
        # Update entity-wise metrics counts
        # Match TP
        for t, _ in tp_local:
            user_t = denormalize_type(t)
            if user_t in entity_counts:
                entity_counts[user_t]["tp"] += 1
        # Match FP
        for t, _ in fp_local:
            user_t = denormalize_type(t)
            if user_t in entity_counts:
                entity_counts[user_t]["fp"] += 1
        # Match FN
        for _, _, t, _ in fn_local:
            user_t = denormalize_type(t)
            if user_t in entity_counts:
                entity_counts[user_t]["fn"] += 1

    total_elapsed_ms = (time.perf_counter() - total_start) * 1000
    n_docs = len(test_cases)
    
    # ─── 6. Calculate System-Level Aggregates ────────────────────────
    precision = total_tp / (total_tp + total_fp) if (total_tp + total_fp) > 0 else 1.0
    recall = total_tp / (total_tp + total_fn) if (total_tp + total_fn) > 0 else 1.0
    f1 = (2 * precision * recall) / (precision + recall) if (precision + recall) > 0 else 0.0
    
    avg_runtime_ms = total_elapsed_ms / n_docs
    docs_per_second = n_docs / (total_elapsed_ms / 1000.0)
    
    # ─── 7. Export Outputs ──────────────────────────────────────────
    # A. JSON SUMMARY
    summary_dict = {
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "speed_metrics": {
            "total_execution_time": round(total_elapsed_ms, 2),
            "average_execution_time_per_document": round(avg_runtime_ms, 2),
            "documents_processed_per_second": round(docs_per_second, 2),
            "regex_stage_time": round(stage_times["regex"], 2),
            "spacy_stage_time": round(stage_times["spacy"], 2),
            "transformer_verification_time": round(stage_times["transformer_verification"], 2),
            "anonymization_time": round(stage_times["anonymization"], 2)
        },
        "risk_metrics": {
            "average_risk_score": round(sum(risk_scores) / len(risk_scores), 2) if risk_scores else 0.0,
            "highest_risk_document": {
                "category": highest_risk_doc["category"],
                "header": highest_risk_doc["header"],
                "risk_score": highest_risk_doc["score"],
                "risk_level": highest_risk_doc["level"],
                "text": highest_risk_doc["text"]
            },
            "lowest_risk_document": {
                "category": lowest_risk_doc["category"],
                "header": lowest_risk_doc["header"],
                "risk_score": lowest_risk_doc["score"],
                "risk_level": lowest_risk_doc["level"],
                "text": lowest_risk_doc["text"]
            }
        },
        "entity_wise_metrics": {}
    }
    
    for user_t in target_entity_types:
        counts = entity_counts[user_t]
        tp, fp, fn_ = counts["tp"], counts["fp"], counts["fn"]
        ep = tp / (tp + fp) if (tp + fp) > 0 else 1.0
        er = tp / (tp + fn_) if (tp + fn_) > 0 else 1.0
        ef = (2 * ep * er) / (ep + er) if (ep + er) > 0 else 0.0
        summary_dict["entity_wise_metrics"][user_t] = {
            "precision": round(ep, 4),
            "recall": round(er, 4),
            "f1": round(ef, 4),
            "tp": tp,
            "fp": fp,
            "fn": fn_
        }
        
    with open("evaluation_summary.json", "w", encoding="utf-8") as f:
        json.dump(summary_dict, f, indent=2)
        
    # B. CSV REPORT
    csv_headers = [
        "category", "header", "expected_count", "detected_count", "tp", "fp", "fn",
        "final_risk_score", "assigned_risk_level", "density", "average_entity_sensitivity", "runtime_ms"
    ]
    with open("evaluation_report.csv", "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=csv_headers)
        writer.writeheader()
        writer.writerows(document_rows)
        
    # C. TXT REPORT (Paper-ready human readable format)
    report_lines = []
    report_lines.append("========================================================================")
    report_lines.append("RESEARCH EVALUATION REPORT: ADAPTISHIELD PRIVACY INTELLIGENCE SYSTEM")
    report_lines.append("========================================================================")
    report_lines.append(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    report_lines.append(f"Total Test Documents Processed: {n_docs}")
    report_lines.append("")
    report_lines.append("1. EXECUTIVE SYSTEM-LEVEL PERFORMANCE")
    report_lines.append("------------------------------------------------------------------------")
    report_lines.append(f"Precision            : {precision:.4f} ({precision*100:.2f}%)")
    report_lines.append(f"Recall               : {recall:.4f} ({recall*100:.2f}%)")
    report_lines.append(f"F1 Score             : {f1:.4f} ({f1*100:.2f}%)")
    report_lines.append(f"Total True Positives : {total_tp}")
    report_lines.append(f"Total False Positives: {total_fp}")
    report_lines.append(f"Total False Negatives: {total_fn}")
    report_lines.append("")
    report_lines.append("2. PIPELINE LATENCY AND SPEED PROFILE")
    report_lines.append("------------------------------------------------------------------------")
    report_lines.append(f"Total Execution Time                 : {total_elapsed_ms:.2f} ms")
    report_lines.append(f"Average Document Latency             : {avg_runtime_ms:.2f} ms")
    report_lines.append(f"Throughput (documents processed/sec) : {docs_per_second:.2f} doc/sec")
    report_lines.append("")
    report_lines.append("Stage-level Profiling Breakdowns (Cumulative):")
    report_lines.append(f" - Regex Stage Time             : {stage_times['regex']:.2f} ms")
    report_lines.append(f" - spaCy NER Stage Time         : {stage_times['spacy']:.2f} ms")
    report_lines.append(f" - Transformer Context Verifier : {stage_times['transformer_verification']:.2f} ms")
    report_lines.append(f" - Anonymization Stage Time     : {stage_times['anonymization']:.2f} ms")
    report_lines.append("")
    report_lines.append("3. ENTITY-SPECIFIC PERFORMANCE METRICS")
    report_lines.append("------------------------------------------------------------------------")
    report_lines.append(f"{'Entity Type':<16} | {'TP':<4} | {'FP':<4} | {'FN':<4} | {'Precision':<10} | {'Recall':<10} | {'F1 Score':<10}")
    report_lines.append("-" * 72)
    for user_t in target_entity_types:
        metrics = summary_dict["entity_wise_metrics"][user_t]
        report_lines.append(
            f"{user_t:<16} | {metrics['tp']:<4} | {metrics['fp']:<4} | {metrics['fn']:<4} | "
            f"{metrics['precision']:<10.4f} | {metrics['recall']:<10.4f} | {metrics['f1']:<10.4f}"
        )
    report_lines.append("")
    report_lines.append("4. RISK ANALYTICS AND DISTRIBUTIONS")
    report_lines.append("------------------------------------------------------------------------")
    report_lines.append(f"Average Document Risk Score : {summary_dict['risk_metrics']['average_risk_score']:.2f}")
    report_lines.append(f"Highest Risk Document Score : {highest_risk_doc['score']:.2f} (Level: {highest_risk_doc['level']})")
    report_lines.append(f"  Snippet: \"{highest_risk_doc['text'][:120]}...\"")
    report_lines.append(f"Lowest Risk Document Score  : {lowest_risk_doc['score']:.2f} (Level: {lowest_risk_doc['level']})")
    report_lines.append(f"  Snippet: \"{lowest_risk_doc['text'][:120]}...\"")
    report_lines.append("")
    report_lines.append("5. FALSE POSITIVE ERROR SAMPLES")
    report_lines.append("------------------------------------------------------------------------")
    if false_positives_list:
        for idx, fp_item in enumerate(false_positives_list, 1):
            report_lines.append(f"[{idx}] Document: \"{fp_item['document']}\"")
            report_lines.append(f"    Detected Entity: \"{fp_item['detected_entity']}\"")
            report_lines.append(f"    Detected Type  : {fp_item['detected_type']}")
            report_lines.append("")
    else:
        report_lines.append("No False Positives detected in the corpus.")
        report_lines.append("")
    report_lines.append("6. FALSE NEGATIVE ERROR SAMPLES")
    report_lines.append("------------------------------------------------------------------------")
    if false_negatives_list:
        for idx, fn_item in enumerate(false_negatives_list, 1):
            report_lines.append(f"[{idx}] Document: \"{fn_item['document']}\"")
            report_lines.append(f"    Expected Entity: \"{fn_item['expected_entity']}\"")
            report_lines.append(f"    Missed Type    : {fn_item['missed_type']}")
            report_lines.append("")
    else:
        report_lines.append("No False Negatives detected in the corpus.")
        report_lines.append("")
    report_lines.append("========================================================================")
    
    with open("evaluation_report.txt", "w", encoding="utf-8") as f:
        f.write("\n".join(report_lines) + "\n")
        
    # ─── 8. Print Console Summary ────────────────────────────────────
    print("\n" + "="*40)
    print("ADAPTISHIELD EVALUATION SUMMARY")
    print("="*40)
    print(f"Total Documents: {n_docs}")
    print(f"Precision:       {precision:.4f}")
    print(f"Recall:          {recall:.4f}")
    print(f"F1:              {f1:.4f}")
    print(f"Avg Runtime:     {avg_runtime_ms:.2f} ms")
    print(f"Documents/sec:   {docs_per_second:.2f}")
    print(f"False Positives: {total_fp}")
    print(f"False Negatives: {total_fn}")
    print("="*40)
    print("Generated summary report: evaluation_summary.json")
    print("Generated CSV metrics:   evaluation_report.csv")
    print("Generated paper report:   evaluation_report.txt")
    print("="*40 + "\n")

if __name__ == "__main__":
    main()
