"""Hybrid regex, context, gazetteer, and optional spaCy PII detection."""

from __future__ import annotations

import ipaddress
import json
import re
from pathlib import Path
from typing import Iterable, Iterator, Sequence

from .mapping import canonicalize
from .models import Detection, ENTITY_PRIORITY, EntityType


EMAIL_RE = re.compile(r"(?<![\w.+-])[A-Z0-9._%+-]+@[A-Z0-9](?:[A-Z0-9.-]*[A-Z0-9])?\.[A-Z]{2,}(?![\w-])", re.I)
IP_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\d)")
SSN_RE = re.compile(r"(?<![\d-])(?!000|666|9\d\d)\d{3}[- ](?!00)\d{2}[- ](?!0000)\d{4}(?![\d-])")
AADHAAR_RE = re.compile(r"(?<!\d)(?!0|1)(\d{4})[ -]?(\d{4})[ -]?(\d{4})(?!\d)")
PAN_RE = re.compile(r"(?<![A-Z0-9])[A-Z]{5}\d{4}[A-Z](?![A-Z0-9])")
CARD_RE = re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)")
PHONE_RE = re.compile(r"(?<![\w])(?:\+?\s?\d{1,3}[\s().-]*)?(?:\(?\d[\s().-]*){7,13}\d(?![\w])")

DATE_VALUE = r"(?:\d{1,2}[/-]\d{1,2}[/-]\d{2,4}|\d{4}[/-]\d{1,2}[/-]\d{1,2}|(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|Jul(?:y)?|Aug(?:ust)?|Sep(?:tember)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)\s+\d{1,2},?\s+\d{4})"
DOB_RE = re.compile(rf"\b(?:date\s+of\s+birth|birth\s+date|d\.?o\.?b\.?|born\s+on)\s*[:\-]?\s*(?P<value>{DATE_VALUE})", re.I)

ORG_SUFFIX_RE = re.compile(
    r"(?<![\w])(?:[A-Z][A-Za-z0-9&.'()/-]*|[A-Z]{2,}|of|and|the|&)(?:\s+(?:[A-Z][A-Za-z0-9&.'()/-]*|[A-Z]{2,}|of|and|the|&)){0,10}?\s+"
    r"(?:Private\s+Limited|PRIVATE\s+LIMITED|Pvt\.?\s+Ltd\.?|PVT\.?\s+LTD\.?|Limited|LIMITED|Ltd\.?|LTD\.?|LLP|L\.L\.P\.|Corporation|CORPORATION|Corp\.?|CORP\.?|Incorporated|INCORPORATED|Inc\.?|INC\.?|Securities(?!\s+(?:Limited|Ltd))|SECURITIES(?!\s+(?:LIMITED|LTD))|Industries(?!\s+(?:Limited|Ltd))|INDUSTRIES(?!\s+(?:LIMITED|LTD))|Associates|ASSOCIATES|Advisors|ADVISORS|Consultants|CONSULTANTS|Bank(?!\s+(?:Limited|Ltd))|BANK(?!\s+(?:LIMITED|LTD))|Trust(?!\s+(?:Limited|Ltd))|TRUST(?!\s+(?:LIMITED|LTD))|LLC|L\.L\.C\.|PLC|P\.L\.C\.|Co\.|AB)(?!\w)",
)
ADDRESS_LABEL_RE = re.compile(
    r"\b(?:registered|corporate|residential|permanent|mailing|postal|office)\s+(?:office|address)\s*[:\-]\s*"
    r"(?P<value>(?:[^;\n]{8,220}?\bIndia\b|[^;\n]{8,220}?\b\d{3}\s?\d{3}\b(?:[^;\n]{0,45})?|[^;\n]{8,220}$))",
    re.I,
)
ADDRESS_GENERAL_RE = re.compile(
    r"(?<!\w)(?:Flat|Plot|House|Unit|Office|Building|Survey|Shop|No\.?|\d{1,4}[A-Za-z]?[/,-]|"
    r"\d{1,4}\s+(?:[A-Za-z][A-Za-z.-]*\s+){0,4}(?:Road|Street|Lane|Marg|Avenue|Boulevard)|"
    r"\d{1,4}(?:,\s*|\s+))"
    r"\s*(?:No\.?\s*)?[A-Za-z0-9/-]*[^;\n]{6,190}?\b\d{3}\s?\d{3}\b(?:[^;\n]{0,45}\bIndia\b)?",
    re.I,
)
PERSON_LABEL_RE = re.compile(
    r"\b(?:contact\s+person|name\s+of\s+(?:the\s+)?(?:director|promoter)|director|promoter|company\s+secretary|chief\s+financial\s+officer|managing\s+director|chair(?:man|person))s?\s*[:\-]\s*"
    r"(?P<value>[^;\n]{3,180}?)(?=\s+(?:telephone|tel\.?|email|e-mail|website|sebi|address)\s*:|;|$)",
    re.I,
)
PERSON_BYLINE_RE = re.compile(
    r"\b(?i:signed|prepared|submitted|reviewed|approved)\s+(?i:by)\s+"
    r"(?P<value>[A-Z][A-Za-z.'-]+(?:\s+[A-Z][A-Za-z.'-]+){1,3}"
    r"(?:\s+(?i:and)\s+[A-Z][A-Za-z.'-]+(?:\s+[A-Z][A-Za-z.'-]+){1,3})?)"
)
PERSON_ROLE_RE = re.compile(
    r"\b(?i:director|promoter|chair(?:man|person)|officer|secretary)\s+"
    r"(?i:is|was|named)\s+"
    r"(?P<value>[A-Z][A-Za-z.'-]+(?:\s+(?:[A-Z][A-Za-z.'-]+|[A-Z]\.)){1,3})"
)
PERSON_ACTION_RE = re.compile(
    r"(?:^|[.!?]\s+)(?P<value>[A-Z][A-Za-z.'-]+"
    r"(?:\s+(?:[A-Z][A-Za-z.'-]+|[A-Z]\.)){1,3})"
    r"(?=\s+(?i:joined|serves|was\s+appointed|has\s+joined|is\s+serving)\b)",
    re.MULTILINE,
)
NAME_TOKEN_RE = re.compile(r"\b(?:[A-Z][A-Za-z.'-]{1,}|[A-Z]{2,})(?:\s+(?:[A-Z][A-Za-z.'-]{1,}|[A-Z]{2,})){1,4}\b")

DEFAULT_ALLOWLIST = {
    "government of india", "reserve bank of india", "securities and exchange board of india",
    "registrar of companies", "companies act", "income tax act", "national stock exchange",
    "bombay stock exchange", "stock exchanges", "republic of india", "united states of america",
    "international financial reporting standards", "indian generally accepted accounting principles",
    "SEBI", "RBI", "BSE", "NSE", "RoC", "Government", "Company", "Our Company",
}
NAME_STOPWORDS = {
    "Contact Person", "Company Secretary", "Managing Director", "Chief Financial Officer",
    "Registered Office", "Corporate Office", "Red Herring Prospectus", "Book Running Lead Managers",
    "Offer Price", "Equity Shares", "Private Limited", "Public Limited",
}
PERSON_NEGATIVE_TOKENS = {
    "facility", "rate", "office", "officer", "shares", "company", "committee",
    "board", "capital", "report", "prospectus", "price", "offer", "data", "terms",
    "information", "documents", "statements", "investors", "financial", "business",
    "regulations", "research", "government", "trust", "authority", "centre", "center",
    "shareholder", "shareholders", "managerial", "personnel", "transfer", "mutual", "funds",
    "taluka", "bidder", "bidders", "amount", "complex", "east", "west", "broker", "agents",
    "agent", "newspaper", "branch", "park", "schedule", "acknowledgement", "defaulter",
    "participant", "participants", "account", "conditioning", "operational", "margin", "cagr",
    "electricals", "apartment", "chambers", "hospital", "showroom", "bhavan", "floor", "road",
    "marg", "lane", "huf", "goods", "tax", "registrar", "registration", "number", "secondary",
    "individual", "circulated", "daily", "marathi", "depository", "voltaic", "insurance",
    "kilometers", "jyoti", "volt-amperes", "suraksha", "measures", "gymkhana", "colony", "bo",
    "invalid", "ip",
    "anchor", "investor", "promoter", "designated", "stock", "exchange", "analytics", "care",
}
ORG_SIGNAL_TOKENS = {
    "limited", "ltd", "llp", "corporation", "corp", "incorporated", "inc", "bank",
    "securities", "industries", "industry", "associates", "advisors", "consultants",
    "trust", "wealth", "insurance", "analytics", "advisory", "technologies", "technology",
    "switchgear",
    "transformer", "transformers", "copper", "motors", "electric", "engineering",
    "enterprises", "holdings", "ventures", "partners", "llc", "plc", "ab",
}
ORG_CONTEXT_RE = re.compile(
    r"\b(?:company|firm|bank|lender|customer|supplier|vendor|auditor|underwriter|registrar|"
    r"book\s+running\s+lead\s+manager|lead\s+manager|law\s+firm|trust)\b",
    re.I,
)


def _luhn_valid(candidate: str) -> bool:
    digits = [int(c) for c in candidate if c.isdigit()]
    if not 13 <= len(digits) <= 19 or len(set(digits)) == 1:
        return False
    checksum = 0
    parity = len(digits) % 2
    for index, digit in enumerate(digits):
        if index % 2 == parity:
            digit *= 2
            if digit > 9:
                digit -= 9
        checksum += digit
    return checksum % 10 == 0


def _digits(value: str) -> str:
    return "".join(c for c in value if c.isdigit())


class TextAnalyzer:
    """Detect required assignment categories with precision-oriented rules."""

    def __init__(
        self,
        *,
        use_spacy: bool = True,
        config_path: str | Path | None = None,
        nlp=None,
    ) -> None:
        self.allowlist = {canonicalize(v) for v in DEFAULT_ALLOWLIST}
        self.gazetteer: list[tuple[EntityType, str]] = []
        self.nlp = nlp
        self.nlp_model = "not loaded"
        if config_path:
            self._load_config(Path(config_path))
        if self.nlp is None and use_spacy:
            self._load_spacy()

    def _load_config(self, path: Path) -> None:
        payload = json.loads(path.read_text(encoding="utf-8"))
        self.allowlist.update(canonicalize(v) for v in payload.get("allowlist", []))
        for entry in payload.get("entities", []):
            value = str(entry["value"]).strip()
            if value:
                self.gazetteer.append((EntityType(entry["type"]), value))

    def _load_spacy(self) -> None:
        try:
            import spacy

            self.nlp = spacy.load(
                "en_core_web_sm",
                disable=["parser", "lemmatizer", "textcat"],
            )
            self.nlp.max_length = 2_000_000
            self.nlp_model = "en_core_web_sm"
        except Exception:
            self.nlp = None
            self.nlp_model = "unavailable; rules and gazetteer active"

    def analyze(self, text: str, nlp_doc=None) -> list[Detection]:
        if not text.strip():
            return []
        detections: list[Detection] = []
        detections.extend(self._structured(text))
        detections.extend(self._organizations(text))
        detections.extend(self._addresses(text))
        detections.extend(self._labelled_people(text))
        detections.extend(self._gazetteer(text))
        if nlp_doc is None and self.nlp is not None:
            nlp_doc = self.nlp(text)
        if nlp_doc is not None:
            detections.extend(self._nlp(text, nlp_doc))
        return resolve_overlaps(detections)

    def analyze_many(self, texts: Sequence[str]) -> list[list[Detection]]:
        if self.nlp is None:
            return [self.analyze(text) for text in texts]
        docs = self.nlp.pipe(texts, batch_size=32)
        return [self.analyze(text, doc) for text, doc in zip(texts, docs, strict=True)]

    def _structured(self, text: str) -> Iterator[Detection]:
        for match in EMAIL_RE.finditer(text):
            yield self._d(EntityType.EMAIL, match, 0.995, "regex.email")
        for match in IP_RE.finditer(text):
            try:
                ipaddress.ip_address(match.group(0))
            except ValueError:
                continue
            yield self._d(EntityType.IP_ADDRESS, match, 0.99, "regex.ipv4")
        for match in SSN_RE.finditer(text):
            yield self._d(EntityType.SSN, match, 0.99, "regex.ssn_validated")
        for match in PAN_RE.finditer(text):
            context = text[max(0, match.start() - 18):match.start()].casefold()
            if "pan" in context or "permanent account" in context:
                yield self._d(EntityType.PAN, match, 0.98, "regex.pan_context")
        for match in AADHAAR_RE.finditer(text):
            context = text[max(0, match.start() - 24):match.start()].casefold()
            if "aadhaar" in context or "aadhar" in context:
                yield self._d(EntityType.AADHAAR, match, 0.98, "regex.aadhaar_context")
        for match in CARD_RE.finditer(text):
            value = match.group(0).strip()
            if _luhn_valid(value):
                start = match.start() + len(match.group(0)) - len(match.group(0).lstrip())
                yield Detection(EntityType.CREDIT_CARD, start, start + len(value), value, 0.99, "regex.card_luhn")
        for match in PHONE_RE.finditer(text):
            value = match.group(0).strip()
            digits = _digits(value)
            context = text[max(0, match.start() - 24):min(len(text), match.end() + 8)].casefold()
            has_phone_context = bool(re.search(r"\b(?:tel(?:ephone)?|phone|mobile|contact|call)\b", context))
            looks_indian = digits.startswith("91") and 11 <= len(digits) <= 12
            looks_mobile = len(digits) == 10 and digits[0] in "6789"
            has_formatting = value.startswith("+") or bool(re.search(r"[() -]", value))
            if not 10 <= len(digits) <= 15:
                continue
            if _luhn_valid(value) and not has_phone_context:
                continue
            if not (has_phone_context or looks_indian or (looks_mobile and has_formatting)):
                continue
            leading = len(match.group(0)) - len(match.group(0).lstrip())
            start = match.start() + leading
            yield Detection(EntityType.PHONE, start, start + len(value), value, 0.94, "regex.phone_context")
        for match in DOB_RE.finditer(text):
            start, end = match.span("value")
            yield Detection(EntityType.DATE_OF_BIRTH, start, end, text[start:end], 0.98, "regex.dob_context")

    def _organizations(self, text: str) -> Iterator[Detection]:
        for match in ORG_SUFFIX_RE.finditer(text):
            raw = match.group(0)
            trimmed = raw.strip(" ,.;:")
            start = match.start() + len(raw) - len(raw.lstrip(" ,.;:"))
            value = re.sub(r"^(?:and|the|of|company|formerly)\s+", "", trimmed, flags=re.I)
            start += len(trimmed) - len(value)
            lowered = canonicalize(value)
            if (
                lowered in self.allowlist
                or len(value) < 5
                or value.startswith(("India)", "Private Limited"))
                or any(term in lowered for term in (
                    "foreign ownership", "restated financial", "financial information",
                    "proposed capital", "ministry of ", "government of india",
                    "registrar of companies", "offer for sale", "life insurance companies",
                    "offer escrow", "public offer account", "escrow collection", "refund bank",
                    "cash and bank", "bank balances", "marine insurance", "transit insurance",
                    "life insurance companies", "mutual funds", "u.s. securities",
                    "united states securities", "securities contracts", "securities and exchange board",
                    "regulatory and development authority", "national electric mobility mission",
                    "securities transaction tax", "long term bank", "short term bank", "state insurance",
                    "corporation finance department", "stock exchanges for uploading",
                ))
                or lowered in {"securities", "family trust", "state bank", "reserve bank", "india limited"}
            ):
                continue
            yield Detection(EntityType.ORGANIZATION, start, start + len(value), value, 0.92, "regex.organization_suffix")

    def _addresses(self, text: str) -> Iterator[Detection]:
        for pattern, source, confidence in (
            (ADDRESS_LABEL_RE, "regex.address_label", 0.97),
            (ADDRESS_GENERAL_RE, "regex.address_postcode", 0.91),
        ):
            for match in pattern.finditer(text):
                if "value" in match.groupdict():
                    start, end = match.span("value")
                else:
                    start, end = match.span()
                raw_value = text[start:end]
                if source == "regex.address_postcode":
                    labelled_at = re.search(
                        r"(?:(?:registered|corporate|residential|mailing|permanent)\s+)?office"
                        r"(?:\s+of\s+our\s+company)?(?:\s+located)?\s+at\s+",
                        raw_value,
                        re.I,
                    )
                    if labelled_at:
                        start += labelled_at.end()
                        raw_value = raw_value[labelled_at.end():]
                    elif not re.search(
                        r"\b(?:flat|plot|house|unit|office|building|survey|shop|floor|road|marg|street|"
                        r"tower|wing|complex|colony|lane|nagar|park|centre|center|housing|society)\b",
                        raw_value[:100],
                        re.I,
                    ):
                        continue
                value = raw_value.strip(" ,.;")
                start += len(raw_value) - len(raw_value.lstrip(" ,.;"))
                if len(value) >= 8:
                    yield Detection(EntityType.ADDRESS, start, start + len(value), value, confidence, source)

    def _labelled_people(self, text: str) -> Iterator[Detection]:
        labelled_matches = (
            list(PERSON_LABEL_RE.finditer(text))
            + list(PERSON_BYLINE_RE.finditer(text))
            + list(PERSON_ROLE_RE.finditer(text))
            + list(PERSON_ACTION_RE.finditer(text))
        )
        for labelled in labelled_matches:
            segment_start, segment_end = labelled.span("value")
            segment = re.split(
                r"\b(?:SEBI|registration|telephone|tel|email|e-mail|website)\b",
                text[segment_start:segment_end],
                maxsplit=1,
                flags=re.I,
            )[0].split(",", 1)[0]
            for match in NAME_TOKEN_RE.finditer(segment):
                value = match.group(0).strip()
                tokens = {token.casefold().strip(".") for token in value.split()}
                if canonicalize(value) in self.allowlist or value in NAME_STOPWORDS or tokens & PERSON_NEGATIVE_TOKENS:
                    continue
                start = segment_start + match.start()
                yield Detection(EntityType.PERSON, start, start + len(value), value, 0.96, "regex.person_label")

    def _gazetteer(self, text: str) -> Iterator[Detection]:
        for entity_type, value in self.gazetteer:
            for match in re.finditer(rf"(?<!\w){re.escape(value)}(?!\w)", text, re.I):
                yield self._d(entity_type, match, 0.995, "gazetteer.reviewed")

    def _nlp(self, text: str, doc) -> Iterator[Detection]:
        for entity in doc.ents:
            value = entity.text.strip(" ,.;:()[]")
            trim_left = len(entity.text) - len(entity.text.lstrip(" ,.;:()[]"))
            start = entity.start_char + trim_left
            end = start + len(value)
            canonical = canonicalize(value)
            if not value or canonical in self.allowlist:
                continue
            if entity.label_ == "PERSON":
                tokens = re.findall(r"[A-Za-z][A-Za-z.'-]+", value)
                lowered_tokens = {token.casefold().strip(".") for token in tokens}
                if (
                    len(tokens) < 2
                    or len(tokens) > 5
                    or value in NAME_STOPWORDS
                    or " - " in value
                    or lowered_tokens & PERSON_NEGATIVE_TOKENS
                    or not re.fullmatch(r"[A-Za-z.'\s-]+", value)
                    or any(token and not token[0].isupper() for token in tokens)
                ):
                    continue
                yield Detection(EntityType.PERSON, start, end, value, 0.86, "spacy.person")
            elif entity.label_ == "ORG":
                if len(value) < 4 or value.casefold() in {"sebi", "rbi", "bse", "nse", "roc"}:
                    continue
                tokens = {token.casefold().strip(".,()") for token in value.split()}
                context = text[max(0, start - 45):min(len(text), end + 20)]
                has_signal = bool(tokens & ORG_SIGNAL_TOKENS)
                if len(value.split()) == 1 and not value.isupper():
                    continue
                if not has_signal or any(term in canonical for term in (
                    "red herring prospectus", "financial statements", "financial data",
                    "key financial", "capital expenditure", "promoter selling shareholders",
                    "promoter group", "board of directors", "corporate office", "net proceeds",
                    "offer for sale", "designated stock exchange", "government of india",
                    "ministry of ", "registrar of companies", "quality control",
                )):
                    continue
                yield Detection(EntityType.ORGANIZATION, start, end, value, 0.82, "spacy.organization")

    @staticmethod
    def _d(entity_type: EntityType, match: re.Match[str], confidence: float, source: str) -> Detection:
        return Detection(entity_type, match.start(), match.end(), match.group(0), confidence, source)


def resolve_overlaps(detections: Iterable[Detection]) -> list[Detection]:
    """Keep the strongest non-overlapping interpretation of each span."""

    ordered = sorted(
        detections,
        key=lambda d: (-d.confidence, -ENTITY_PRIORITY[d.entity_type], -d.length, d.start),
    )
    selected: list[Detection] = []
    for candidate in ordered:
        if any(candidate.start < kept.end and kept.start < candidate.end for kept in selected):
            continue
        selected.append(candidate)
    return sorted(selected, key=lambda d: (d.start, d.end))
