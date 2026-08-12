"""Recall-oriented audit against anonymized labels from the supplied prospectus."""

from __future__ import annotations

import argparse
import hashlib
import json
from collections import Counter
from pathlib import Path

from pii_redactor import DocxRedactor, TextAnalyzer


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("input", type=Path, help="Supplied Red Herring Prospectus DOCX")
    parser.add_argument("--labels", type=Path, default=Path("evaluation/prospectus_coverage_labels.json"))
    parser.add_argument("--output", type=Path, default=Path("evaluation/prospectus_coverage_results.json"))
    args = parser.parse_args()

    labels_payload = json.loads(args.labels.read_text(encoding="utf-8"))
    source_bytes = args.input.read_bytes()
    source_hash = hashlib.sha256(source_bytes).hexdigest()
    if source_hash != labels_payload["source_sha256"]:
        raise SystemExit("Input hash does not match the labelled assignment document")

    package = DocxRedactor._read_package(source_bytes)
    _, blocks = DocxRedactor._load_content(package)
    texts = [block.text for block in blocks]
    analyzer = TextAnalyzer(config_path="config/default.json")
    predicted = analyzer.analyze_many(texts)
    predicted = DocxRedactor(analyzer)._propagate_consistency(texts, predicted)
    predictions_by_block = {
        (block.part, block.index): {(item.entity_type.value, item.start, item.end) for item in detections}
        for block, detections in zip(blocks, predicted, strict=True)
    }
    hashes_by_block = {
        (block.part, block.index): hashlib.sha256(block.text.encode("utf-8")).hexdigest()
        for block in blocks
    }

    totals: Counter[str] = Counter()
    found: Counter[str] = Counter()
    misses: list[dict] = []
    for label in labels_payload["labels"]:
        key = (label["part"], label["paragraph_index"])
        if hashes_by_block.get(key) != label["text_sha256"]:
            raise SystemExit(f"Text hash mismatch at {key}")
        expected = (label["type"], label["start"], label["end"])
        totals[label["type"]] += 1
        if expected in predictions_by_block.get(key, set()):
            found[label["type"]] += 1
        else:
            misses.append({
                "part": label["part"],
                "paragraph_index": label["paragraph_index"],
                "type": label["type"],
                "start": label["start"],
                "end": label["end"],
            })

    total = sum(totals.values())
    tp = sum(found.values())
    results = {
        "dataset": labels_payload["dataset"],
        "scope": labels_payload["scope"],
        "model": analyzer.nlp_model,
        "labels": total,
        "detected": tp,
        "coverage_recall": round(tp / total, 4) if total else 1.0,
        "per_type": {
            entity_type: {
                "labels": totals[entity_type],
                "detected": found[entity_type],
                "recall": round(found[entity_type] / totals[entity_type], 4),
            }
            for entity_type in sorted(totals)
        },
        "misses": misses,
        "privacy_note": "No original entity values are stored in labels or results.",
    }
    args.output.write_text(json.dumps(results, indent=2), encoding="utf-8")
    print(json.dumps(results, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
