"""Layout-preserving DOCX pseudonymization at the OOXML text-node level."""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import tempfile
import zipfile
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote, unquote

from lxml import etree

from .analyzer import TextAnalyzer, resolve_overlaps
from .mapping import ReplacementMapper, canonicalize
from .models import Detection, ENTITY_PRIORITY, EntityType, RedactionStats


W_NS = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
XML_NS = "http://www.w3.org/XML/1998/namespace"
REL_NS = "http://schemas.openxmlformats.org/package/2006/relationships"
CP_NS = "http://schemas.openxmlformats.org/package/2006/metadata/core-properties"
DC_NS = "http://purl.org/dc/elements/1.1/"
NS = {"w": W_NS}
CONTENT_PART_RE = re.compile(
    r"^word/(?:document|header\d*|footer\d*|footnotes|endnotes|comments)\.xml$"
)
MAX_PACKAGE_MEMBERS = 10_000
MAX_UNCOMPRESSED_BYTES = 100 * 1024 * 1024


@dataclass(slots=True)
class _Block:
    part: str
    index: int
    paragraph: etree._Element
    text_nodes: list[etree._Element]
    text: str
    owner: list[int]


class InvalidDocxError(ValueError):
    pass


class DocxRedactor:
    """Analyze a Word package, replace PII, and retain its OOXML structure."""

    def __init__(
        self,
        analyzer: TextAnalyzer | None = None,
        mapper: ReplacementMapper | None = None,
    ) -> None:
        self.analyzer = analyzer or TextAnalyzer()
        self.mapper = mapper or ReplacementMapper()

    def redact(
        self,
        input_path: str | Path,
        output_path: str | Path,
        *,
        audit_path: str | Path | None = None,
    ) -> RedactionStats:
        source = Path(input_path).resolve()
        destination = Path(output_path).resolve()
        if source == destination:
            raise ValueError("Input and output must be different files")
        if source.suffix.casefold() != ".docx" or destination.suffix.casefold() != ".docx":
            raise ValueError("Only .docx input and output files are supported")
        if not source.is_file():
            raise FileNotFoundError(source)

        destination.parent.mkdir(parents=True, exist_ok=True)
        source_bytes = source.read_bytes()
        package = self._read_package(source_bytes)
        trees, blocks = self._load_content(package)
        texts = [block.text for block in blocks]
        results = self.analyzer.analyze_many(texts)
        results = self._propagate_consistency(texts, results)

        stats = RedactionStats(
            blocks_scanned=len(blocks),
            nlp_model=self.analyzer.nlp_model,
        )
        type_counter: Counter[str] = Counter()
        source_counter: Counter[str] = Counter()
        modified_parts: set[str] = set()

        for block, detections in zip(blocks, results, strict=True):
            if not detections:
                continue
            replacements: list[tuple[Detection, str]] = []
            for detection in detections:
                replacement = self.mapper.replacement_for(detection.entity_type, detection.text)
                replacements.append((detection, replacement))
                type_counter[detection.entity_type.value] += 1
                source_counter[detection.source] += 1
            self._rewrite_nodes(block.text_nodes, block.text, replacements, block.owner)
            stats.replacements += len(replacements)
            modified_parts.add(block.part)

        for part, tree in trees.items():
            package[part] = etree.tostring(
                tree,
                xml_declaration=True,
                encoding="UTF-8",
                standalone=True,
            )

        self._patch_relationships(package)
        self._scrub_core_properties(package)
        stats.by_type = dict(type_counter)
        stats.by_source = dict(source_counter)
        stats.unique_entities = self.mapper.unique_count
        stats.unique_by_type = self.mapper.unique_counts_by_type()
        stats.parts_modified = sorted(modified_parts)
        stats.warnings = [
            "Text embedded in raster images, charts, or unsupported embedded objects requires manual review."
        ]

        output_bytes = self._write_package(package)
        self._validate_package(output_bytes)
        self._atomic_write(destination, output_bytes)

        if audit_path:
            audit = {
                "tool": "Sentinel PII Redaction Tool",
                "tool_version": "1.0.0",
                "generated_at_utc": datetime.now(timezone.utc).isoformat(),
                "input_sha256": hashlib.sha256(source_bytes).hexdigest(),
                "output_sha256": hashlib.sha256(output_bytes).hexdigest(),
                "privacy_note": "This report intentionally excludes original and replacement values.",
                "stats": stats.safe_dict(),
            }
            Path(audit_path).write_text(json.dumps(audit, indent=2), encoding="utf-8")
        return stats

    @staticmethod
    def _read_package(data: bytes) -> dict[str, bytes]:
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as archive:
                members = archive.infolist()
                if len(members) > MAX_PACKAGE_MEMBERS:
                    raise InvalidDocxError("DOCX contains too many package members")
                if sum(member.file_size for member in members) > MAX_UNCOMPRESSED_BYTES:
                    raise InvalidDocxError("DOCX expands beyond the safe processing limit")
                if any(member.flag_bits & 0x1 for member in members):
                    raise InvalidDocxError("Encrypted DOCX packages are not supported")
                bad = archive.testzip()
                if bad:
                    raise InvalidDocxError(f"Corrupt member: {bad}")
                names = archive.namelist()
                if "word/document.xml" not in names or "[Content_Types].xml" not in names:
                    raise InvalidDocxError("File is not a valid WordprocessingML package")
                return {name: archive.read(name) for name in names}
        except (zipfile.BadZipFile, RuntimeError) as exc:
            raise InvalidDocxError("The uploaded file is not a valid DOCX package") from exc

    @staticmethod
    def _load_content(package: dict[str, bytes]) -> tuple[dict[str, etree._Element], list[_Block]]:
        parser = etree.XMLParser(resolve_entities=False, no_network=True, remove_blank_text=False)
        trees: dict[str, etree._Element] = {}
        blocks: list[_Block] = []
        for part in sorted(package):
            if not CONTENT_PART_RE.match(part):
                continue
            tree = etree.fromstring(package[part], parser=parser)
            trees[part] = tree
            for index, paragraph in enumerate(tree.xpath(".//w:p", namespaces=NS)):
                nodes = paragraph.xpath(".//w:t", namespaces=NS)
                node_indexes = {id(node): position for position, node in enumerate(nodes)}
                fragments: list[str] = []
                owner: list[int] = []
                last_text_index = 0
                for element in paragraph.iter():
                    if element.tag == f"{{{W_NS}}}t":
                        value = element.text or ""
                        last_text_index = node_indexes[id(element)]
                        fragments.append(value)
                        owner.extend([last_text_index] * len(value))
                    elif element.tag == f"{{{W_NS}}}tab" and nodes:
                        fragments.append("\t")
                        owner.append(last_text_index)
                    elif element.tag in {f"{{{W_NS}}}br", f"{{{W_NS}}}cr"} and nodes:
                        fragments.append("\n")
                        owner.append(last_text_index)
                text = "".join(fragments)
                if nodes and text:
                    blocks.append(_Block(part, index, paragraph, nodes, text, owner))
        return trees, blocks

    def _propagate_consistency(
        self,
        texts: list[str],
        results: list[list[Detection]],
    ) -> list[list[Detection]]:
        """Once an entity is recognized, replace identical mentions everywhere."""

        catalogue: dict[str, Detection] = {}
        for detections in results:
            for detection in detections:
                if detection.entity_type in {
                    EntityType.PERSON,
                    EntityType.ORGANIZATION,
                    EntityType.ADDRESS,
                } and len(canonicalize(detection.text)) >= 5:
                    key = canonicalize(detection.text)
                    previous = catalogue.get(key)
                    if previous is None or (
                        detection.confidence,
                        ENTITY_PRIORITY[detection.entity_type],
                        detection.length,
                    ) > (
                        previous.confidence,
                        ENTITY_PRIORITY[previous.entity_type],
                        previous.length,
                    ):
                        catalogue[key] = detection

        if not catalogue:
            return results
        entries = sorted(catalogue.values(), key=lambda item: len(item.text), reverse=True)
        exemplar_by_key = {canonicalize(item.text): item for item in entries}
        alternatives = []
        for item in entries:
            escaped = re.escape(item.text)
            escaped = re.sub(r"(?:\\\ |\\\t|\\\n)+", r"\\s+", escaped)
            alternatives.append(escaped)
        combined = re.compile(
            r"(?<!\w)(?:" + "|".join(alternatives) + r")(?!\w)",
            re.I,
        )
        propagated: list[list[Detection]] = []
        for text, existing in zip(texts, results, strict=True):
            additions: list[Detection] = list(existing)
            for match in combined.finditer(text):
                exemplar = exemplar_by_key.get(canonicalize(match.group(0)))
                if exemplar is None:
                    continue
                additions.append(
                    Detection(
                        exemplar.entity_type,
                        match.start(),
                        match.end(),
                        match.group(0),
                        min(0.78, exemplar.confidence),
                        "document.consistent_mention",
                    )
                )
            propagated.append(resolve_overlaps(additions))
        return propagated

    @staticmethod
    def _rewrite_nodes(
        nodes: list[etree._Element],
        original: str,
        replacements: list[tuple[Detection, str]],
        owner: list[int] | None = None,
    ) -> None:
        """Rewrite spans while leaving unaffected characters in their original runs."""

        if owner is None:
            owner = []
            for node_index, node in enumerate(nodes):
                owner.extend([node_index] * len(node.text or ""))
        if len(owner) != len(original):
            raise InvalidDocxError("OOXML text-node ownership mismatch")

        by_start = {detection.start: (detection, replacement) for detection, replacement in replacements}
        output = [list() for _ in nodes]
        position = 0
        while position < len(original):
            pair = by_start.get(position)
            if pair:
                detection, replacement = pair
                output[owner[position]].append(replacement)
                position = detection.end
                continue
            output[owner[position]].append(original[position])
            position += 1

        for node, fragments in zip(nodes, output, strict=True):
            value = "".join(fragments)
            node.text = value
            if value.startswith(" ") or value.endswith(" "):
                node.set(f"{{{XML_NS}}}space", "preserve")
            else:
                node.attrib.pop(f"{{{XML_NS}}}space", None)

    def _patch_relationships(self, package: dict[str, bytes]) -> None:
        parser = etree.XMLParser(resolve_entities=False, no_network=True, remove_blank_text=False)
        mappings = [
            (entity_type, original, replacement)
            for entity_type, original, replacement in self.mapper.internal_items()
            if entity_type in {EntityType.EMAIL, EntityType.PHONE, EntityType.ADDRESS}
        ]
        if not mappings:
            return
        for part, payload in list(package.items()):
            if not part.startswith("word/_rels/") or not part.endswith(".rels"):
                continue
            root = etree.fromstring(payload, parser=parser)
            changed = False
            for relationship in root.findall(f"{{{REL_NS}}}Relationship"):
                target = relationship.get("Target")
                if not target:
                    continue
                decoded = unquote(target)
                replaced = decoded
                for _, original, replacement in mappings:
                    replaced = re.sub(re.escape(original), replacement, replaced, flags=re.I)
                if replaced != decoded:
                    relationship.set("Target", quote(replaced, safe=":/?&=#@+;%"))
                    changed = True
            if changed:
                package[part] = etree.tostring(root, xml_declaration=True, encoding="UTF-8", standalone=True)

    @staticmethod
    def _scrub_core_properties(package: dict[str, bytes]) -> None:
        part = "docProps/core.xml"
        if part not in package:
            return
        parser = etree.XMLParser(resolve_entities=False, no_network=True, remove_blank_text=False)
        root = etree.fromstring(package[part], parser=parser)
        targets = (
            f"{{{DC_NS}}}creator",
            f"{{{CP_NS}}}lastModifiedBy",
            f"{{{CP_NS}}}keywords",
            f"{{{DC_NS}}}subject",
        )
        for tag in targets:
            node = root.find(tag)
            if node is not None:
                node.text = ""
        package[part] = etree.tostring(root, xml_declaration=True, encoding="UTF-8", standalone=True)

    @staticmethod
    def _write_package(package: dict[str, bytes]) -> bytes:
        output = io.BytesIO()
        with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as archive:
            for name, payload in package.items():
                archive.writestr(name, payload)
        return output.getvalue()

    @classmethod
    def _validate_package(cls, output: bytes) -> None:
        package = cls._read_package(output)
        parser = etree.XMLParser(resolve_entities=False, no_network=True)
        for name, payload in package.items():
            if name.endswith((".xml", ".rels")):
                try:
                    etree.fromstring(payload, parser=parser)
                except etree.XMLSyntaxError as exc:
                    raise InvalidDocxError(f"Generated invalid XML in {name}") from exc

    @staticmethod
    def _atomic_write(destination: Path, payload: bytes) -> None:
        handle, temp_name = tempfile.mkstemp(prefix=f".{destination.stem}-", suffix=".docx", dir=destination.parent)
        try:
            with os.fdopen(handle, "wb") as stream:
                stream.write(payload)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temp_name, destination)
        finally:
            if os.path.exists(temp_name):
                os.unlink(temp_name)
