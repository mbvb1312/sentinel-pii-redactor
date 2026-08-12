"""Reproducible exact-span evaluation for the redaction analyzer."""

from __future__ import annotations

import argparse
import hashlib
import json
from collections import Counter, defaultdict
from pathlib import Path

from pii_redactor import EntityType, TextAnalyzer


REQUIRED_TYPES = {
    EntityType.PERSON.value,
    EntityType.EMAIL.value,
    EntityType.PHONE.value,
    EntityType.ORGANIZATION.value,
    EntityType.ADDRESS.value,
    EntityType.SSN.value,
    EntityType.CREDIT_CARD.value,
    EntityType.DATE_OF_BIRTH.value,
    EntityType.IP_ADDRESS.value,
}


def expected_spans(case: dict) -> set[tuple[str, int, int]]:
    expected: set[tuple[str, int, int]] = set()
    text = case["text"]
    cursor_by_value: dict[str, int] = defaultdict(int)
    for entity in case["entities"]:
        value = entity["value"]
        start = text.index(value, cursor_by_value[value])
        end = start + len(value)
        cursor_by_value[value] = end
        expected.add((entity["type"], start, end))
    return expected


def score_cases(cases: list[dict], analyzer: TextAnalyzer) -> dict:
    texts = [case["text"] for case in cases]
    results = analyzer.analyze_many(texts)
    overall = Counter()
    per_type: dict[str, Counter] = {entity_type: Counter() for entity_type in sorted(REQUIRED_TYPES)}
    errors: list[dict] = []
    exact_cases = 0

    for case, detections in zip(cases, results, strict=True):
        expected = expected_spans(case)
        predicted = {
            (d.entity_type.value, d.start, d.end)
            for d in detections
            if d.entity_type.value in REQUIRED_TYPES
        }
        true_positive = expected & predicted
        false_positive = predicted - expected
        false_negative = expected - predicted
        if predicted == expected:
            exact_cases += 1
        overall.update(tp=len(true_positive), fp=len(false_positive), fn=len(false_negative))
        for entity_type in REQUIRED_TYPES:
            exp_t = {item for item in expected if item[0] == entity_type}
            pred_t = {item for item in predicted if item[0] == entity_type}
            per_type[entity_type].update(
                tp=len(exp_t & pred_t),
                fp=len(pred_t - exp_t),
                fn=len(exp_t - pred_t),
            )
        if false_positive or false_negative:
            errors.append({
                "case_id": case["id"],
                "false_positives": [list(item) for item in sorted(false_positive)],
                "false_negatives": [list(item) for item in sorted(false_negative)],
            })

    def metrics(counter: Counter) -> dict:
        tp, fp, fn = counter["tp"], counter["fp"], counter["fn"]
        precision = tp / (tp + fp) if tp + fp else 1.0
        recall = tp / (tp + fn) if tp + fn else 1.0
        f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
        return {
            "tp": tp,
            "fp": fp,
            "fn": fn,
            "precision": round(precision, 4),
            "recall": round(recall, 4),
            "f1": round(f1, 4),
        }

    return {
        "dataset_cases": len(cases),
        "dataset_sha256": hashlib.sha256(
            json.dumps(cases, sort_keys=True, ensure_ascii=False).encode("utf-8")
        ).hexdigest(),
        "model": analyzer.nlp_model,
        "definitions": {
            "precision": "TP / (TP + FP), exact entity type and character span",
            "recall": "TP / (TP + FN), exact entity type and character span",
            "f1": "Harmonic mean of precision and recall",
            "accuracy": "Strict case-level exact-match accuracy; every expected and predicted span in a case must agree",
        },
        "overall": metrics(overall),
        "case_exact_match_accuracy": round(exact_cases / len(cases), 4),
        "exact_match_cases": exact_cases,
        "per_type": {key: metrics(value) for key, value in per_type.items()},
        "errors": errors,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--dataset", type=Path, default=Path("evaluation/gold_cases.json"))
    parser.add_argument("--output", type=Path, default=Path("evaluation/results.json"))
    parser.add_argument("--no-ner", action="store_true")
    args = parser.parse_args()
    payload = json.loads(args.dataset.read_text(encoding="utf-8"))
    analyzer = TextAnalyzer(use_spacy=not args.no_ner, config_path="config/default.json")
    results = score_cases(payload["cases"], analyzer)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(results, indent=2), encoding="utf-8")
    print(json.dumps(results, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
