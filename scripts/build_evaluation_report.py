from __future__ import annotations

import json
from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    BaseDocTemplate,
    Frame,
    KeepTogether,
    PageTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
)


ROOT = Path(__file__).resolve().parents[1]
RESULTS = json.loads((ROOT / "evaluation/results.json").read_text(encoding="utf-8"))
COVERAGE = json.loads((ROOT / "evaluation/prospectus_coverage_results.json").read_text(encoding="utf-8"))
AUDIT = json.loads((ROOT / "artifacts/redaction_audit.json").read_text(encoding="utf-8"))["stats"]
QA = json.loads((ROOT / "artifacts/document_qa.json").read_text(encoding="utf-8"))
OUTPUT = ROOT / "output/pdf/Evaluation_Strategy_and_Metrics_Report.pdf"
OUTPUT.parent.mkdir(parents=True, exist_ok=True)

NAVY = colors.HexColor("#12243A")
INDIGO = colors.HexColor("#4F46E5")
GREEN = colors.HexColor("#147D64")
MUTED = colors.HexColor("#5E6B78")
PALE = colors.HexColor("#F4F6FA")
GRID = colors.HexColor("#D9E0E8")
WHITE = colors.white


class ReportDoc(BaseDocTemplate):
    def __init__(self, filename: str):
        super().__init__(
            filename,
            pagesize=A4,
            leftMargin=18 * mm,
            rightMargin=18 * mm,
            topMargin=20 * mm,
            bottomMargin=18 * mm,
            title="PII Redaction Tool - Evaluation Strategy and Metrics",
            author="PII Redaction Tool",
            subject="Exact-span and real-document coverage evaluation",
        )
        frame = Frame(self.leftMargin, self.bottomMargin, self.width, self.height, id="normal")
        self.addPageTemplates(PageTemplate(id="report", frames=[frame], onPage=self.draw_page))

    @staticmethod
    def draw_page(canvas, doc):
        canvas.saveState()
        canvas.setStrokeColor(GRID)
        canvas.line(doc.leftMargin, 14 * mm, A4[0] - doc.rightMargin, 14 * mm)
        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(MUTED)
        canvas.drawString(doc.leftMargin, 9 * mm, "Sentinel PII | Evaluation Report")
        canvas.drawRightString(A4[0] - doc.rightMargin, 9 * mm, f"Page {doc.page}")
        canvas.restoreState()


styles = getSampleStyleSheet()
styles.add(ParagraphStyle(name="Eyebrow", fontName="Helvetica-Bold", fontSize=8, leading=10,
                          textColor=INDIGO, spaceAfter=5, tracking=1.2))
styles.add(ParagraphStyle(name="ReportTitle", fontName="Helvetica-Bold", fontSize=23, leading=27,
                          textColor=NAVY, spaceAfter=8))
styles.add(ParagraphStyle(name="Subtitle", fontName="Helvetica", fontSize=10.5, leading=15,
                          textColor=MUTED, spaceAfter=14))
styles.add(ParagraphStyle(name="H1x", fontName="Helvetica-Bold", fontSize=14, leading=17,
                          textColor=NAVY, spaceBefore=9, spaceAfter=5))
styles.add(ParagraphStyle(name="H2x", fontName="Helvetica-Bold", fontSize=11.5, leading=15,
                          textColor=INDIGO, spaceBefore=8, spaceAfter=5))
styles.add(ParagraphStyle(name="Bodyx", fontName="Helvetica", fontSize=9, leading=12.2,
                          textColor=NAVY, spaceAfter=4))
styles.add(ParagraphStyle(name="Smallx", fontName="Helvetica", fontSize=7.8, leading=10.5,
                          textColor=MUTED, spaceAfter=4))
styles.add(ParagraphStyle(name="MetricNumber", fontName="Helvetica-Bold", fontSize=18, leading=21,
                          textColor=GREEN, alignment=TA_CENTER))
styles.add(ParagraphStyle(name="MetricLabel", fontName="Helvetica", fontSize=7.5, leading=9,
                          textColor=MUTED, alignment=TA_CENTER))
styles.add(ParagraphStyle(name="Callout", fontName="Helvetica", fontSize=9, leading=13,
                          textColor=colors.HexColor("#164132"), backColor=colors.HexColor("#EAF6F1"),
                          borderColor=colors.HexColor("#B9DDCF"), borderWidth=0.7, borderPadding=8,
                          spaceBefore=4, spaceAfter=9))
styles.add(ParagraphStyle(name="TableHeader", fontName="Helvetica-Bold", fontSize=7.8, leading=9.5,
                          textColor=WHITE, alignment=TA_LEFT))


def P(text: str, style: str = "Bodyx") -> Paragraph:
    return Paragraph(text, styles[style])


def metric(value: str, label: str) -> Table:
    table = Table([[P(value, "MetricNumber")], [P(label, "MetricLabel")]], colWidths=[40 * mm])
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), PALE),
        ("BOX", (0, 0), (-1, -1), 0.6, GRID),
        ("TOPPADDING", (0, 0), (-1, 0), 7),
        ("BOTTOMPADDING", (0, -1), (-1, -1), 7),
        ("LEFTPADDING", (0, 0), (-1, -1), 5),
        ("RIGHTPADDING", (0, 0), (-1, -1), 5),
    ]))
    return table


story = [
    P("SCALER AI LABS ASSIGNMENT", "Eyebrow"),
    P("PII Redaction Tool", "ReportTitle"),
    P("Evaluation Strategy and Metrics Report | Sentinel PII | Generated from reproducible local test artefacts", "Subtitle"),
    P(
        "<b>Executive result.</b> The controlled exact-span set achieved 100% precision, recall and F1 "
        "across all nine required PII types. A separate, anonymized review of the supplied prospectus "
        "achieved 100% coverage recall on 69 labels. These are frozen-set results, not a claim of universal accuracy.",
        "Callout",
    ),
]

overall = RESULTS["overall"]
metrics = Table(
    [[
        metric(f"{overall['precision'] * 100:.0f}%", "Exact-span precision"),
        metric(f"{overall['recall'] * 100:.0f}%", "Exact-span recall"),
        metric(f"{overall['f1'] * 100:.0f}%", "Exact-span F1"),
        metric(f"{RESULTS['case_exact_match_accuracy'] * 100:.0f}%", "Strict case accuracy"),
    ]],
    colWidths=[42 * mm] * 4,
    hAlign="LEFT",
)
metrics.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "TOP"), ("LEFTPADDING", (0, 0), (-1, -1), 0),
                             ("RIGHTPADDING", (0, 0), (-1, -1), 3)]))
story += [metrics, Spacer(1, 5 * mm)]

story += [P("1. Objective and decision policy", "H1x")]
story += [P(
    "The evaluation asks two questions: (1) does the detector identify the correct PII category at the exact "
    "character span, and (2) does it avoid changing ordinary legal, financial, date, and identifier content? "
    "Structured values use validation-first rules; names and organizations use conservative NLP/context rules. "
    "Document-level propagation is applied only after a higher-confidence mention is found."
)]
story += [P(
    "The nine scored categories are full names, email addresses, phone numbers, company names, physical/mailing "
    "addresses, SSNs, credit-card numbers, dates of birth, and IP addresses. PAN and Aadhaar recognizers are bonus "
    "features and are intentionally excluded from the assignment score.",
)]

story += [P("2. Dataset A - controlled exact-span gold set", "H1x")]
story += [P(
    f"The frozen set contains <b>{RESULTS['dataset_cases']} cases</b> and <b>{overall['tp']} labelled entity spans</b>. "
    "It covers every required type and includes 20 hard negatives: ordinary dates, order/CIN/reference numbers, "
    "malformed IP addresses, invalid cards, legal terms, document headings, and short telephone extensions."
)]

rows = [[P("PII type", "TableHeader"), P("TP", "TableHeader"), P("FP", "TableHeader"), P("FN", "TableHeader"),
         P("Precision", "TableHeader"), P("Recall", "TableHeader"), P("F1", "TableHeader")]]
for entity_type, values in RESULTS["per_type"].items():
    rows.append([
        P(entity_type.replace("_", " ").title(), "Smallx"),
        str(values["tp"]), str(values["fp"]), str(values["fn"]),
        f"{values['precision']:.2f}", f"{values['recall']:.2f}", f"{values['f1']:.2f}",
    ])
table = Table(rows, colWidths=[39 * mm, 14 * mm, 14 * mm, 14 * mm, 24 * mm, 24 * mm, 20 * mm], repeatRows=1)
table.setStyle(TableStyle([
    ("BACKGROUND", (0, 0), (-1, 0), NAVY), ("TEXTCOLOR", (0, 0), (-1, 0), WHITE),
    ("FONTNAME", (0, 1), (-1, -1), "Helvetica"), ("FONTSIZE", (0, 1), (-1, -1), 8),
    ("ALIGN", (1, 1), (-1, -1), "CENTER"), ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
    ("GRID", (0, 0), (-1, -1), 0.45, GRID), ("ROWBACKGROUNDS", (0, 1), (-1, -1), [WHITE, PALE]),
    ("TOPPADDING", (0, 0), (-1, -1), 3.5), ("BOTTOMPADDING", (0, 0), (-1, -1), 3.5),
]))
story += [table, Spacer(1, 3 * mm)]
story += [P(
    "A prediction is a true positive only when both entity type and start/end character offsets match. "
    "Token-level true-negative accuracy is not used because non-PII tokens dominate long documents and make the number misleading."
)]

story += [P("3. Dataset B - supplied-prospectus coverage audit", "H1x")]
story += [P(
    f"The reviewed sample contains <b>{COVERAGE['labels']} labels</b>: 20 people, 20 organizations, 12 emails, "
    "10 phones, and 7 addresses. The label file stores hashes, OOXML locations, categories, and offsets only; it "
    f"does not duplicate the original PII. Coverage recall was <b>{COVERAGE['coverage_recall'] * 100:.0f}% "
    f"({COVERAGE['detected']}/{COVERAGE['labels']})</b>."
)]
coverage_rows = [[P("Observed type", "TableHeader"), P("Labels", "TableHeader"), P("Detected", "TableHeader"), P("Recall", "TableHeader")]]
for entity_type, values in COVERAGE["per_type"].items():
    coverage_rows.append([P(entity_type.title(), "Smallx"), str(values["labels"]), str(values["detected"]), f"{values['recall']:.2f}"])
coverage_table = Table(coverage_rows, colWidths=[60 * mm, 32 * mm, 32 * mm, 32 * mm], repeatRows=1)
coverage_table.setStyle(TableStyle([
    ("BACKGROUND", (0, 0), (-1, 0), INDIGO), ("TEXTCOLOR", (0, 0), (-1, 0), WHITE),
    ("ALIGN", (1, 1), (-1, -1), "CENTER"), ("GRID", (0, 0), (-1, -1), 0.45, GRID),
    ("ROWBACKGROUNDS", (0, 1), (-1, -1), [WHITE, PALE]), ("TOPPADDING", (0, 0), (-1, -1), 3.5),
    ("BOTTOMPADDING", (0, 0), (-1, -1), 3.5),
]))
story += [coverage_table, P(
    "SSNs, cards, DOBs and IPs were not observed in the reviewed prospectus sample, so Dataset A supplies their "
    "test coverage. Dataset B is recall-oriented and does not independently estimate precision."
)]

story += [P("4. End-to-end prospectus run", "H1x")]
run_rows = [
    [P("Text blocks scanned", "Smallx"), f"{AUDIT['blocks_scanned']:,}"],
    [P("Replacement occurrences", "Smallx"), f"{AUDIT['replacements']:,}"],
    [P("Unique entities", "Smallx"), f"{AUDIT['unique_entities']:,}"],
    [P("Top-level paragraphs preserved", "Smallx"), f"{QA['structural']['paragraphs'][0]} -> {QA['structural']['paragraphs'][1]}"],
    [P("Tables preserved", "Smallx"), f"{QA['structural']['tables'][0]} -> {QA['structural']['tables'][1]}"],
    [P("Sections preserved", "Smallx"), f"{QA['structural']['sections'][0]} -> {QA['structural']['sections'][1]}"],
    [P("Media files preserved", "Smallx"), f"{QA['structural']['media_files'][0]} -> {QA['structural']['media_files'][1]} (hashes unchanged)"],
    [P("Output size", "Smallx"), f"{QA['output_bytes'] / (1024 * 1024):.2f} MB (below 10 MB form limit)"],
]
run_table = Table(run_rows, colWidths=[64 * mm, 96 * mm])
run_table.setStyle(TableStyle([
    ("GRID", (0, 0), (-1, -1), 0.45, GRID), ("BACKGROUND", (0, 0), (0, -1), PALE),
    ("VALIGN", (0, 0), (-1, -1), "MIDDLE"), ("FONTSIZE", (1, 0), (1, -1), 8.5),
    ("TOPPADDING", (0, 0), (-1, -1), 3.5), ("BOTTOMPADDING", (0, 0), (-1, -1), 3.5),
]))
story += [run_table]

story += [P("5. Error analysis and tradeoffs", "H1x")]
tradeoffs = [
    ("False-positive control", "Ordinary dates are not DOBs without birth context; long numbers are not cards without Luhn validity; phone candidates need context or plausible international/mobile shape."),
    ("Company ambiguity", "Public authorities and common regulatory/legal phrases are allowlisted. This improves precision but can miss unusual companies without a legal or industry signal."),
    ("Recall strategy", "After a high-confidence person/company/address is detected, identical mentions are propagated across the document, including whitespace variations."),
    ("Privacy of evaluation", "The real-document label file omits original values. The audit log contains counts and hashes only."),
]
for title, body in tradeoffs:
    story.append(KeepTogether([P(title, "H2x"), P(body)]))

story += [P("6. Limitations and release gate", "H1x")]
story += [P(
    "Text inside raster images, charts, SmartArt, equations, or unsupported embedded objects can survive. NER can "
    "miss uncommon names or confuse domain phrases. In a high-risk release, automated redaction must be followed by "
    "searches for known originals and a full visual review. The reported results apply to the frozen evaluation files "
    "in this repository and should be refreshed after any detector-policy change."
)]
story += [P("Reproduction commands", "H2x")]
story += [P(
    "<font name='Courier'>python evaluation/run_evaluation.py<br/>"
    "python evaluation/run_prospectus_coverage.py &quot;Red Herring Prospectus.docx&quot;<br/>"
    "python -m pytest</font>",
    "Smallx",
)]

doc = ReportDoc(str(OUTPUT))
doc.build(story)
print(OUTPUT)
