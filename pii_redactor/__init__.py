"""Privacy-first DOCX pseudonymization toolkit."""

from .analyzer import TextAnalyzer
from .docx_processor import DocxRedactor
from .mapping import ReplacementMapper
from .models import Detection, EntityType, RedactionStats

__all__ = [
    "Detection",
    "DocxRedactor",
    "EntityType",
    "RedactionStats",
    "ReplacementMapper",
    "TextAnalyzer",
]

__version__ = "1.0.0"
