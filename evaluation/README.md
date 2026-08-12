# Evaluation methodology

The evaluator uses **exact entity type and character-span matching**. A prediction is a true positive only when both the category and the start/end offsets equal the gold annotation.

## Metrics

- Precision = TP / (TP + FP)
- Recall = TP / (TP + FN)
- F1 = 2 x Precision x Recall / (Precision + Recall)
- Accuracy = strict case-level exact match; a case is correct only if its complete predicted set equals its complete expected set

Token-level “true negatives” dominate normal documents and can inflate conventional accuracy, so strict case accuracy is reported instead.

## Dataset A: controlled gold set

`gold_cases.json` contains 76 cases and 66 positive entity spans covering all nine required categories. It also includes 20 hard-negative cases covering ordinary dates, order/CIN/reference numbers, invalid cards, malformed IPs, legal terms, headings, and short extensions.

Final frozen-set result:

- Precision: 1.0000
- Recall: 1.0000
- F1: 1.0000
- Strict case accuracy: 1.0000 (76/76)

## Dataset B: supplied-prospectus coverage audit

`prospectus_coverage_labels.json` contains 69 manually reviewed labels from the supplied prospectus: 20 people, 20 organizations, 12 emails, 10 phones, and 7 addresses.

To avoid creating a second PII dataset, the file does not contain original values. It stores the source hash, OOXML part, paragraph index, paragraph hash, category, and offsets. The runner reconstructs spans only when it receives the exact supplied document.

Final coverage result:

- Recall: 1.0000 (69/69)
- This audit does **not** estimate precision; Dataset A supplies the precision test.
- SSNs, cards, DOBs, and IPs were not observed in the reviewed prospectus sample and are covered by Dataset A.

## Reproduce

```bash
python evaluation/run_evaluation.py
python evaluation/run_prospectus_coverage.py "Red Herring Prospectus.docx"
python -m pytest
```

## Interpretation

The reported 100% values are results on the included frozen datasets, not a claim of universal accuracy. Likely failure modes include PII embedded in images, uncommon name formats, fragmented text in unusual OOXML objects, incomplete addresses without context, and ambiguous organization/common-noun phrases.
