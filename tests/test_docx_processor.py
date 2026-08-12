from __future__ import annotations

import json
import zipfile
from pathlib import Path

import pytest
from docx import Document

from pii_redactor import DocxRedactor, ReplacementMapper, TextAnalyzer
from pii_redactor.docx_processor import InvalidDocxError


def build_fixture(path: Path) -> None:
    doc = Document()
    paragraph = doc.add_paragraph("Contact Person: ")
    first = paragraph.add_run("Rashi ")
    first.bold = True
    paragraph.add_run("Patil; Email: rashi.patil@example.com")
    doc.add_paragraph("Rashi Patil approved the request. Phone: +91 98765 43210")
    table = doc.add_table(rows=2, cols=2)
    table.cell(0, 0).text = "Company"
    table.cell(0, 1).text = "Address"
    table.cell(1, 0).text = "Acme Data Private Limited"
    table.cell(1, 1).text = "12 Example Road, Pune - 411001, Maharashtra, India"
    doc.sections[0].header.paragraphs[0].text = "Email: rashi.patil@example.com"
    doc.sections[0].footer.paragraphs[0].text = "IP: 192.0.2.5"
    doc.core_properties.author = "Rashi Patil"
    doc.save(path)


def document_text(path: Path) -> str:
    doc = Document(path)
    values = [paragraph.text for paragraph in doc.paragraphs]
    for table in doc.tables:
        values.extend(cell.text for row in table.rows for cell in row.cells)
    for section in doc.sections:
        values.extend(paragraph.text for paragraph in section.header.paragraphs)
        values.extend(paragraph.text for paragraph in section.footer.paragraphs)
    return "\n".join(values)


def test_redacts_across_runs_tables_headers_and_footers(tmp_path: Path) -> None:
    source = tmp_path / "source.docx"
    output = tmp_path / "redacted.docx"
    audit = tmp_path / "audit.json"
    build_fixture(source)
    before = Document(source)
    processor = DocxRedactor(TextAnalyzer(use_spacy=False), ReplacementMapper("fixture"))
    stats = processor.redact(source, output, audit_path=audit)
    after = Document(output)
    text = document_text(output)

    assert "Rashi Patil" not in text
    assert "rashi.patil@example.com" not in text
    assert "+91 98765 43210" not in text
    assert "Acme Data Private Limited" not in text
    assert "12 Example Road" not in text
    assert "192.0.2.5" not in text
    assert len(before.paragraphs) == len(after.paragraphs)
    assert len(before.tables) == len(after.tables)
    assert stats.replacements >= 7
    assert stats.unique_entities >= 6
    assert output.is_file()


def test_consistent_mentions_get_same_replacement(tmp_path: Path) -> None:
    source = tmp_path / "source.docx"
    output = tmp_path / "redacted.docx"
    build_fixture(source)
    DocxRedactor(TextAnalyzer(use_spacy=False), ReplacementMapper("same-seed")).redact(source, output)
    doc = Document(output)
    first_mention = doc.paragraphs[0].text.split("Contact Person: ", 1)[1].split(";", 1)[0]
    assert first_mention in doc.paragraphs[1].text


def test_original_is_not_modified(tmp_path: Path) -> None:
    source = tmp_path / "source.docx"
    output = tmp_path / "redacted.docx"
    build_fixture(source)
    before = source.read_bytes()
    DocxRedactor(TextAnalyzer(use_spacy=False)).redact(source, output)
    assert source.read_bytes() == before


def test_audit_contains_no_raw_pii(tmp_path: Path) -> None:
    source = tmp_path / "source.docx"
    output = tmp_path / "redacted.docx"
    audit = tmp_path / "audit.json"
    build_fixture(source)
    DocxRedactor(TextAnalyzer(use_spacy=False)).redact(source, output, audit_path=audit)
    payload = audit.read_text(encoding="utf-8")
    assert "Rashi" not in payload
    assert "98765" not in payload
    assert "@example.com" not in payload
    parsed = json.loads(payload)
    assert parsed["stats"]["replacements"] > 0


def test_output_is_valid_zip_and_xml(tmp_path: Path) -> None:
    source = tmp_path / "source.docx"
    output = tmp_path / "redacted.docx"
    build_fixture(source)
    DocxRedactor(TextAnalyzer(use_spacy=False)).redact(source, output)
    with zipfile.ZipFile(output) as archive:
        assert archive.testzip() is None
        assert "word/document.xml" in archive.namelist()


def test_core_author_is_scrubbed(tmp_path: Path) -> None:
    source = tmp_path / "source.docx"
    output = tmp_path / "redacted.docx"
    build_fixture(source)
    DocxRedactor(TextAnalyzer(use_spacy=False)).redact(source, output)
    assert Document(output).core_properties.author in (None, "")


def test_rejects_non_docx_payload(tmp_path: Path) -> None:
    source = tmp_path / "fake.docx"
    source.write_bytes(b"not a zip")
    with pytest.raises(InvalidDocxError):
        DocxRedactor(TextAnalyzer(use_spacy=False)).redact(source, tmp_path / "out.docx")


def test_refuses_in_place_overwrite(tmp_path: Path) -> None:
    source = tmp_path / "source.docx"
    build_fixture(source)
    with pytest.raises(ValueError, match="different files"):
        DocxRedactor(TextAnalyzer(use_spacy=False)).redact(source, source)
