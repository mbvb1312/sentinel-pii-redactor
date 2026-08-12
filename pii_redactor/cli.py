"""Command-line interface for the PII redaction tool."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .analyzer import TextAnalyzer
from .docx_processor import DocxRedactor, InvalidDocxError
from .mapping import ReplacementMapper


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pii-redact",
        description="Replace PII in a DOCX with deterministic fake alternatives.",
    )
    parser.add_argument("input", type=Path, help="Source .docx file")
    parser.add_argument("output", type=Path, help="Destination .docx file")
    parser.add_argument("--seed", default="scaler-pii-redaction-v1", help="Consistency seed")
    parser.add_argument("--config", type=Path, help="Optional reviewed entity/allowlist JSON")
    parser.add_argument("--audit-json", type=Path, help="Write a PII-free audit summary")
    parser.add_argument("--no-ner", action="store_true", help="Disable optional spaCy NER")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        analyzer = TextAnalyzer(use_spacy=not args.no_ner, config_path=args.config)
        redactor = DocxRedactor(analyzer, ReplacementMapper(args.seed))
        stats = redactor.redact(args.input, args.output, audit_path=args.audit_json)
    except (OSError, ValueError, InvalidDocxError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(stats.safe_dict(), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
