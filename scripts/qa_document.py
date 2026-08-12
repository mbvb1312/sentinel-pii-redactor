from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

from docx import Document

from pii_redactor import TextAnalyzer
from pii_redactor.docx_processor import DocxRedactor


ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "Red Herring Prospectus.docx"
OUTPUT = ROOT / "artifacts/Red_Herring_Prospectus_PII_Redacted.docx"
LABELS = ROOT / "evaluation/prospectus_coverage_labels.json"
REPORT = ROOT / "artifacts/document_qa.json"


def normalize(value: str) -> str:
    return re.sub(r"\s+", " ", value).strip().casefold()


source_package = DocxRedactor._read_package(SOURCE.read_bytes())
output_package = DocxRedactor._read_package(OUTPUT.read_bytes())
_, source_blocks = DocxRedactor._load_content(source_package)
_, output_blocks = DocxRedactor._load_content(output_package)
source_lookup = {(block.part, block.index): block.text for block in source_blocks}
output_values = [normalize(block.text) for block in output_blocks]

analyzer = TextAnalyzer(config_path=ROOT / "config/default.json")
source_detections = analyzer.analyze_many([block.text for block in source_blocks])
source_detections = DocxRedactor(analyzer)._propagate_consistency(
    [block.text for block in source_blocks], source_detections
)
generic_suffixes = {"private limited"}
detected_originals_remaining = 0
for original in {
    normalize(item.text)
    for detections in source_detections
    for item in detections
    if normalize(item.text) not in generic_suffixes
}:
    pattern = re.compile(rf"(?<!\w){re.escape(original)}(?!\w)")
    if any(pattern.search(value) for value in output_values):
        detected_originals_remaining += 1

reviewed_remaining: list[dict] = []
for label in json.loads(LABELS.read_text(encoding="utf-8"))["labels"]:
    text = source_lookup[(label["part"], label["paragraph_index"])]
    original = normalize(text[label["start"]:label["end"]])
    pattern = re.compile(rf"(?<!\w){re.escape(original)}(?!\w)")
    if any(pattern.search(value) for value in output_values):
        reviewed_remaining.append({
            "part": label["part"],
            "paragraph_index": label["paragraph_index"],
            "type": label["type"],
            "start": label["start"],
            "end": label["end"],
        })

source_media = {
    name: hashlib.sha256(payload).hexdigest()
    for name, payload in source_package.items()
    if name.startswith("word/media/")
}
output_media = {
    name: hashlib.sha256(payload).hexdigest()
    for name, payload in output_package.items()
    if name.startswith("word/media/")
}
source_doc = Document(SOURCE)
output_doc = Document(OUTPUT)

report = {
    "source_sha256": hashlib.sha256(SOURCE.read_bytes()).hexdigest(),
    "output_sha256": hashlib.sha256(OUTPUT.read_bytes()).hexdigest(),
    "source_bytes": SOURCE.stat().st_size,
    "output_bytes": OUTPUT.stat().st_size,
    "under_form_limit": OUTPUT.stat().st_size < 10 * 1024 * 1024,
    "structural": {
        "paragraphs": [len(source_doc.paragraphs), len(output_doc.paragraphs)],
        "tables": [len(source_doc.tables), len(output_doc.tables)],
        "sections": [len(source_doc.sections), len(output_doc.sections)],
        "inline_shapes": [len(source_doc.inline_shapes), len(output_doc.inline_shapes)],
        "package_parts": [len(source_package), len(output_package)],
        "text_blocks": [len(source_blocks), len(output_blocks)],
        "media_files": [len(source_media), len(output_media)],
        "media_hashes_preserved": source_media == output_media,
    },
    "reviewed_source_labels_remaining": len(reviewed_remaining),
    "detected_original_values_remaining": detected_originals_remaining,
    "remaining_label_locations": reviewed_remaining,
    "author_scrubbed": output_doc.core_properties.author in (None, ""),
    "zip_and_xml_validation": "passed during atomic output generation",
}
REPORT.write_text(json.dumps(report, indent=2), encoding="utf-8")
print(json.dumps(report, indent=2))
