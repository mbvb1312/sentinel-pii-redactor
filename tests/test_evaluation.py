from __future__ import annotations

import json
from pathlib import Path

from evaluation.run_evaluation import score_cases
from pii_redactor import TextAnalyzer


def test_gold_dataset_is_reproducible() -> None:
    payload = json.loads(Path("evaluation/gold_cases.json").read_text(encoding="utf-8"))
    results = score_cases(payload["cases"], TextAnalyzer(config_path="config/default.json"))
    assert results["dataset_cases"] >= 70
    assert results["overall"]["precision"] >= 0.95
    assert results["overall"]["recall"] >= 0.95
    assert results["case_exact_match_accuracy"] >= 0.90
    assert set(results["per_type"]) == {
        "ADDRESS", "CREDIT_CARD", "DATE_OF_BIRTH", "EMAIL", "IP_ADDRESS",
        "ORGANIZATION", "PERSON", "PHONE", "SSN",
    }
