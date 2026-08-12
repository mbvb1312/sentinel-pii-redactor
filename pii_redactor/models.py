"""Core data models for the PII redaction pipeline."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any


class EntityType(StrEnum):
    PERSON = "PERSON"
    EMAIL = "EMAIL"
    PHONE = "PHONE"
    ORGANIZATION = "ORGANIZATION"
    ADDRESS = "ADDRESS"
    SSN = "SSN"
    CREDIT_CARD = "CREDIT_CARD"
    DATE_OF_BIRTH = "DATE_OF_BIRTH"
    IP_ADDRESS = "IP_ADDRESS"
    AADHAAR = "AADHAAR"
    PAN = "PAN"


ENTITY_PRIORITY: dict[EntityType, int] = {
    EntityType.EMAIL: 100,
    EntityType.CREDIT_CARD: 95,
    EntityType.SSN: 95,
    EntityType.AADHAAR: 95,
    EntityType.PAN: 95,
    EntityType.IP_ADDRESS: 90,
    EntityType.PHONE: 85,
    EntityType.DATE_OF_BIRTH: 80,
    EntityType.ADDRESS: 75,
    EntityType.PERSON: 65,
    EntityType.ORGANIZATION: 60,
}


@dataclass(frozen=True, slots=True)
class Detection:
    """A PII span in one text block.

    The original text is deliberately excluded from :meth:`safe_dict` so audit
    logs can be shared without becoming a second PII leak.
    """

    entity_type: EntityType
    start: int
    end: int
    text: str
    confidence: float
    source: str

    def __post_init__(self) -> None:
        if self.start < 0 or self.end <= self.start:
            raise ValueError(f"Invalid span: {self.start}:{self.end}")
        if self.text == "":
            raise ValueError("Detection text cannot be empty")

    @property
    def length(self) -> int:
        return self.end - self.start

    def safe_dict(self) -> dict[str, Any]:
        return {
            "entity_type": self.entity_type.value,
            "start": self.start,
            "end": self.end,
            "length": self.length,
            "confidence": round(self.confidence, 3),
            "source": self.source,
        }


@dataclass(slots=True)
class RedactionStats:
    blocks_scanned: int = 0
    replacements: int = 0
    unique_entities: int = 0
    by_type: dict[str, int] = field(default_factory=dict)
    unique_by_type: dict[str, int] = field(default_factory=dict)
    by_source: dict[str, int] = field(default_factory=dict)
    parts_modified: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    nlp_model: str = "not loaded"

    def safe_dict(self) -> dict[str, Any]:
        return {
            "blocks_scanned": self.blocks_scanned,
            "replacements": self.replacements,
            "unique_entities": self.unique_entities,
            "by_type": dict(sorted(self.by_type.items())),
            "unique_by_type": dict(sorted(self.unique_by_type.items())),
            "by_source": dict(sorted(self.by_source.items())),
            "parts_modified": sorted(self.parts_modified),
            "warnings": self.warnings,
            "nlp_model": self.nlp_model,
        }
