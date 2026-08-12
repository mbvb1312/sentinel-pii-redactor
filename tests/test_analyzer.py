from __future__ import annotations

import pytest

from pii_redactor import EntityType, TextAnalyzer
from pii_redactor.mapping import ReplacementMapper


@pytest.fixture(scope="module")
def analyzer() -> TextAnalyzer:
    return TextAnalyzer(use_spacy=True, config_path="config/default.json")


def types_and_text(analyzer: TextAnalyzer, text: str) -> set[tuple[str, str]]:
    return {(item.entity_type.value, item.text) for item in analyzer.analyze(text)}


def test_all_nine_required_types(analyzer: TextAnalyzer) -> None:
    text = (
        "Contact Person: Rashi Patil; Email: rashi@example.com; Telephone: +91 98765 43210; "
        "Company: Acme Data Private Limited; Registered Office: 12 Example Road, Pune - 411001, India; "
        "DOB: 12/05/1998; SSN 123-45-6789; card 4111 1111 1111 1111; IP 192.0.2.4"
    )
    detected = {item.entity_type for item in analyzer.analyze(text)}
    assert {
        EntityType.PERSON,
        EntityType.EMAIL,
        EntityType.PHONE,
        EntityType.ORGANIZATION,
        EntityType.ADDRESS,
        EntityType.DATE_OF_BIRTH,
        EntityType.SSN,
        EntityType.CREDIT_CARD,
        EntityType.IP_ADDRESS,
    } <= detected


@pytest.mark.parametrize(
    "text",
    [
        "The offer closes on December 18, 2025.",
        "Corporate Identity Number U28129PN1979PLC141032",
        "Order 9876543210 is ready.",
        "Invalid card 4111 1111 1111 1112",
        "Invalid IP 999.999.999.999",
        "The Companies Act, 2013 applies.",
        "Reference 123-45-6789-00 is not an SSN.",
    ],
)
def test_precision_guardrails(analyzer: TextAnalyzer, text: str) -> None:
    assert analyzer.analyze(text) == []


def test_dob_requires_birth_context(analyzer: TextAnalyzer) -> None:
    assert ("DATE_OF_BIRTH", "01/09/2000") in types_and_text(analyzer, "DOB: 01/09/2000")
    assert ("DATE_OF_BIRTH", "01/09/2000") not in types_and_text(analyzer, "Meeting date: 01/09/2000")


def test_parenthesized_phone_keeps_full_span(analyzer: TextAnalyzer) -> None:
    detections = analyzer.analyze("Call (415) 555-0136 now")
    phone = next(item for item in detections if item.entity_type is EntityType.PHONE)
    assert phone.text == "(415) 555-0136"


def test_sentence_final_email_and_ip(analyzer: TextAnalyzer) -> None:
    found = types_and_text(analyzer, "Use person@example.com. Then connect to 203.0.113.9.")
    assert ("EMAIL", "person@example.com") in found
    assert ("IP_ADDRESS", "203.0.113.9") in found


def test_two_byline_names(analyzer: TextAnalyzer) -> None:
    found = types_and_text(analyzer, "The report was signed by Ananya Iyer and Kabir Bose.")
    assert ("PERSON", "Ananya Iyer") in found
    assert ("PERSON", "Kabir Bose") in found


def test_mapper_is_deterministic_and_safe() -> None:
    first = ReplacementMapper("seed-A")
    second = ReplacementMapper("seed-A")
    name_a = first.replacement_for(EntityType.PERSON, "Rashi Patil")
    name_b = second.replacement_for(EntityType.PERSON, "rashi  patil")
    assert name_a == name_b
    assert name_a != "Rashi Patil"
    assert first.replacement_for(EntityType.EMAIL, "real@private.test").endswith("@example.com")
    assert first.replacement_for(EntityType.IP_ADDRESS, "10.1.2.3").startswith("203.0.113.")
    assert first.replacement_for(EntityType.SSN, "123-45-6789").startswith("000-")


def test_mapper_changes_with_seed() -> None:
    a = ReplacementMapper("seed-A").replacement_for(EntityType.PERSON, "Rashi Patil")
    b = ReplacementMapper("seed-B").replacement_for(EntityType.PERSON, "Rashi Patil")
    assert a != b
