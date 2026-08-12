"""Deterministic, privacy-safe fake value generation."""

from __future__ import annotations

import hashlib
import hmac
import re
import unicodedata
from datetime import date

from .models import EntityType


FIRST_NAMES = (
    "Aarav", "Aditi", "Ananya", "Arjun", "Diya", "Ishaan", "Kabir", "Kavya",
    "Meera", "Mira", "Neel", "Nisha", "Rhea", "Rohan", "Saanvi", "Tara",
    "Vihaan", "Vikram", "Zoya", "Dev",
)
LAST_NAMES = (
    "Arora", "Bose", "Chandra", "Desai", "Iyer", "Joshi", "Kapoor", "Khanna",
    "Malhotra", "Mehta", "Menon", "Nair", "Patel", "Rao", "Sen", "Shah",
    "Sharma", "Singh", "Verma", "Yadav",
)
COMPANY_STEMS = (
    "Asterline", "Blue Harbor", "Cedar Peak", "Clearbrook", "Evercrest",
    "Harborstone", "Juniper Works", "Northwind", "Orchid Valley", "Silverline",
    "Solstice", "Summit Forge", "Trillium", "Vertex Grove", "Westbridge",
)
STREETS = (
    "Example Road", "Prototype Avenue", "Sample Street", "Test Garden Lane",
    "Demo Park Road", "Reference Boulevard", "Sandbox Cross Road",
)
CITIES = (
    ("Sample City", "Maharashtra", "400000"),
    ("Demo Nagar", "Karnataka", "560000"),
    ("Testpur", "Tamil Nadu", "600000"),
    ("Prototype City", "Telangana", "500000"),
)
def canonicalize(value: str) -> str:
    value = unicodedata.normalize("NFKC", value)
    value = re.sub(r"\s+", " ", value).strip()
    return value.casefold()


class ReplacementMapper:
    """Create stable fake alternatives without exposing originals in logs."""

    def __init__(self, seed: str = "scaler-pii-redaction-v1") -> None:
        self._seed = seed.encode("utf-8")
        self._mapping: dict[tuple[EntityType, str], str] = {}
        self._reverse: set[tuple[EntityType, str]] = set()

    def _number(self, entity_type: EntityType, original: str, counter: int = 0) -> int:
        message = f"{entity_type.value}|{canonicalize(original)}|{counter}".encode("utf-8")
        digest = hmac.new(self._seed, message, hashlib.sha256).digest()
        return int.from_bytes(digest[:8], "big")

    def replacement_for(self, entity_type: EntityType, original: str) -> str:
        key = (entity_type, canonicalize(original))
        if key in self._mapping:
            return self._mapping[key]

        counter = 0
        while counter < 1_000:
            candidate = self._generate(entity_type, original, self._number(entity_type, original, counter))
            reverse_key = (entity_type, canonicalize(candidate))
            if reverse_key not in self._reverse:
                self._mapping[key] = candidate
                self._reverse.add(reverse_key)
                return candidate
            counter += 1
        # Collisions are preferable to a non-terminating privacy pipeline. In
        # practice the scalable generators below make this guard unreachable.
        candidate = self._generate(entity_type, original, self._number(entity_type, original, counter))
        self._mapping[key] = candidate
        return candidate

    def _generate(self, entity_type: EntityType, original: str, number: int) -> str:
        if entity_type is EntityType.PERSON:
            return f"{FIRST_NAMES[number % len(FIRST_NAMES)]} {LAST_NAMES[(number // 23) % len(LAST_NAMES)]}"
        if entity_type is EntityType.EMAIL:
            return f"user{number % 1_000_000:06d}@example.com"
        if entity_type is EntityType.PHONE:
            return f"+91 00000 {number % 100_000:05d}"
        if entity_type is EntityType.ORGANIZATION:
            suffix = "Private Limited" if "private" in original.casefold() else "Limited"
            return f"{COMPANY_STEMS[number % len(COMPANY_STEMS)]} {number % 100_000:05d} {suffix}"
        if entity_type is EntityType.ADDRESS:
            city, state, pin = CITIES[(number // 17) % len(CITIES)]
            return f"{100 + number % 800}, {STREETS[number % len(STREETS)]}, {city} - {pin}, {state}, India"
        if entity_type is EntityType.SSN:
            return f"000-{10 + number % 90:02d}-{number % 10_000:04d}"
        if entity_type is EntityType.CREDIT_CARD:
            return _test_card(number)
        if entity_type is EntityType.DATE_OF_BIRTH:
            year = 1980 + number % 21
            month = 1 + (number // 31) % 12
            day = 1 + (number // 397) % 28
            generated = date(year, month, day)
            if re.search(r"\d{4}[-/]\d{1,2}[-/]\d{1,2}", original):
                return generated.strftime("%Y-%m-%d")
            if re.search(r"\d{1,2}[-/]\d{1,2}[-/]\d{4}", original):
                return generated.strftime("%d/%m/%Y")
            return generated.strftime("%B %d, %Y")
        if entity_type is EntityType.IP_ADDRESS:
            return f"203.0.113.{1 + number % 254}"
        if entity_type is EntityType.AADHAAR:
            return f"0000 0000 {number % 10_000:04d}"
        if entity_type is EntityType.PAN:
            return f"AAAAA{number % 10_000:04d}A"
        return "[REDACTED]"

    @property
    def unique_count(self) -> int:
        return len(self._mapping)

    def unique_counts_by_type(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for entity_type, _ in self._mapping:
            counts[entity_type.value] = counts.get(entity_type.value, 0) + 1
        return counts

    def internal_items(self) -> list[tuple[EntityType, str, str]]:
        """Return in-memory mappings for document relationship patching.

        Callers must never persist or log the original values.
        """

        return [
            (entity_type, original, replacement)
            for (entity_type, original), replacement in self._mapping.items()
        ]


def _test_card(number: int) -> str:
    """Generate a Luhn-valid 16-digit test value in Stripe's 424242 family."""

    first_fifteen = f"424242{number % 1_000_000_000:09d}"
    digits = [int(value) for value in first_fifteen]
    for check_digit in range(10):
        candidate = digits + [check_digit]
        checksum = 0
        parity = len(candidate) % 2
        for index, digit in enumerate(candidate):
            if index % 2 == parity:
                digit *= 2
                if digit > 9:
                    digit -= 9
            checksum += digit
        if checksum % 10 == 0:
            raw = first_fifteen + str(check_digit)
            return " ".join(raw[index:index + 4] for index in range(0, 16, 4))
    raise AssertionError("Unable to compute Luhn check digit")
