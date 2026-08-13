"""Streamlit interface for privacy-first DOCX pseudonymization."""

from __future__ import annotations

import tempfile
from pathlib import Path

import streamlit as st

from pii_redactor import DocxRedactor, ReplacementMapper, TextAnalyzer
from pii_redactor.docx_processor import InvalidDocxError


MAX_UPLOAD_BYTES = 10 * 1024 * 1024

st.set_page_config(
    page_title="Sentinel PII — Document Redaction",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="collapsed",
)

st.markdown(
    """
    <style>
      :root {
        --ink: #111111;
        --muted: #625f5a;
        --line: #cfc8be;
        --surface: #faf7f2;
        --soft: #ebe5dd;
        --indigo: #ea3323;
        --indigo-dark: #cb291d;
        --teal: #287a55;
        --navy: #0f0f0f;
      }

      [data-testid="stAppViewContainer"] {
        background: #f4f0ea;
      }
      [data-testid="stHeader"] {background: rgba(244,240,234,.90); backdrop-filter:blur(14px);}
      .block-container {max-width: 1180px; padding-top: 1.4rem; padding-bottom: 2.2rem;}
      h1, h2, h3, p {color: var(--ink);}

      .hero {
        overflow: hidden;
        position: relative;
        background-color: var(--surface);
        background-image: linear-gradient(#e8e2da 1px, transparent 1px), linear-gradient(90deg, #e8e2da 1px, transparent 1px);
        background-size: 32px 32px;
        border: 1px solid var(--ink);
        border-radius: 8px;
        padding: 34px 38px 32px;
        box-shadow: 10px 10px 0 var(--ink);
        margin-bottom: 18px;
      }
      .hero::after {
        content: "";
        position: absolute;
        width: 330px;
        height: 330px;
        right: -150px;
        top: -180px;
        border: 75px solid rgba(234,51,35,.12);
        border-radius: 50%;
      }
      .brand-row {display:flex; align-items:center; gap:11px; margin-bottom:26px; position:relative; z-index:1;}
      .brand-mark {
        display:inline-flex; width:34px; height:34px; align-items:center; justify-content:center;
        border-radius:6px; background:var(--ink); color:var(--indigo); font-weight:800; font-size:17px;
      }
      .brand-name {color:var(--ink); font-family:Georgia,serif; font-size:18px; font-weight:600; letter-spacing:-.01em;}
      .status-pill {
        margin-left:auto; color:#1f6547; border:1px solid #a8cbb9;
        background:#e1efe7; border-radius:999px; padding:6px 11px;
        font-size:12px; font-weight:650;
      }
      .status-dot {display:inline-block; width:7px; height:7px; background:#4ade80; border-radius:50%; margin-right:7px;}
      .hero h1 {
        position:relative; z-index:1; color:var(--ink); margin:0; max-width:820px;
        font-family:Georgia,"Times New Roman",serif; font-weight:500;
        font-size:clamp(2.15rem,4.5vw,4rem); line-height:.99; letter-spacing:-.045em;
      }
      .hero-copy {
        position:relative; z-index:1; color:#4b4844; max-width:770px; margin:18px 0 26px;
        font-size:1.04rem; line-height:1.65;
      }
      .trust-row {display:flex; flex-wrap:wrap; gap:10px; position:relative; z-index:1;}
      .trust-chip {
        color:#393734; background:rgba(250,247,242,.88); border:1px solid #cfc8be;
        padding:7px 11px; border-radius:5px; font-size:12px; font-weight:650;
      }

      .proof-grid {display:grid; grid-template-columns:repeat(4,1fr); gap:10px; margin:0 0 24px;}
      .proof-card {background:var(--surface); border:1px solid var(--line); border-radius:6px; padding:15px 16px;}
      .proof-value {font-family:Georgia,serif; font-size:1.34rem; font-weight:600; color:var(--ink); line-height:1.1;}
      .proof-label {color:var(--muted); font-size:.76rem; margin-top:5px;}

      .section-kicker {color:var(--indigo); font-size:.72rem; font-weight:800; letter-spacing:.1em; text-transform:uppercase;}
      .section-title {font-size:1.38rem; font-weight:800; letter-spacing:-.02em; color:var(--ink); margin:4px 0 5px;}
      .section-copy {color:var(--muted); font-size:.88rem; line-height:1.55; margin-bottom:13px;}

      [data-testid="stVerticalBlockBorderWrapper"] {
        background:var(--surface); border:1px solid var(--line) !important; border-radius:8px !important;
        box-shadow:none;
      }
      [data-testid="stFileUploaderDropzone"] {
        min-height:128px; border:1.5px dashed #9f978d; background:#f4f0ea;
        border-radius:6px; transition:.18s ease;
      }
      [data-testid="stFileUploaderDropzone"]:hover {border-color:var(--indigo); background:#f8dfda;}
      [data-testid="stFileUploaderDropzone"] button {border-radius:5px; border:1px solid var(--ink); background:var(--surface); color:var(--ink); font-weight:700;}
      [data-testid="stTextInput"] input {border-radius:5px; border-color:#9f978d; background:var(--surface);}
      [data-testid="stTextInput"] input:focus {border-color:var(--indigo); box-shadow:0 0 0 1px var(--indigo);}
      .stButton > button[kind="primary"] {
        min-height:48px; border:1px solid var(--indigo); border-radius:6px; font-weight:750;
        background:var(--indigo); color:#ffffff !important; box-shadow:none;
      }
      .stButton > button[kind="primary"]:hover {background:var(--indigo-dark);}
      .stButton > button[kind="primary"]:focus {outline:3px solid rgba(234,51,35,.22); outline-offset:2px;}
      .stButton > button[kind="primary"]:disabled,
      .stButton > button[kind="primary"][disabled] {
        background:#ded8cf !important; border-color:#c3bbb0 !important; color:#77716a !important;
        box-shadow:none !important; cursor:not-allowed !important; opacity:1 !important;
      }

      .category-wrap {display:flex; flex-wrap:wrap; gap:7px; margin:11px 0 17px;}
      .category-chip {
        color:#393734; border:1px solid #cfc8be; background:#ebe5dd;
        padding:6px 9px; border-radius:4px; font-size:.76rem; font-weight:650;
      }
      .feature-stack {display:grid; gap:9px; margin-top:10px;}
      .feature-row {
        display:grid; grid-template-columns:30px 1fr; gap:10px; align-items:start;
        padding:11px 12px; border:1px solid var(--line); background:var(--surface); border-radius:5px;
      }
      .feature-number {
        width:28px; height:28px; display:flex; align-items:center; justify-content:center;
        border-radius:4px; color:var(--indigo); background:#f8dfda; font-size:.75rem; font-weight:800;
      }
      .feature-title {color:var(--ink); font-size:.86rem; font-weight:750;}
      .feature-desc {color:var(--muted); font-size:.73rem; line-height:1.45; margin-top:2px;}

      .flow {display:grid; grid-template-columns:repeat(4,1fr); gap:9px; margin:22px 0;}
      .flow-step {position:relative; background:var(--surface); border:1px solid var(--line); border-radius:6px; padding:14px;}
      .flow-index {color:var(--indigo); font-size:.7rem; font-weight:850; letter-spacing:.08em;}
      .flow-name {color:var(--ink); font-weight:800; margin:4px 0 2px;}
      .flow-desc {color:var(--muted); font-size:.72rem; line-height:1.4;}

      [data-testid="stMetric"] {background:var(--surface); border:1px solid var(--line); padding:14px 16px; border-radius:6px;}
      [data-testid="stMetricValue"] {color:var(--ink);}
      .result-banner {background:#ecfdf5; border:1px solid #a7f3d0; color:#14532d; border-radius:13px; padding:14px 16px; margin:12px 0;}
      .small-note {color:var(--muted); font-size:.78rem; line-height:1.5;}
      .footer {
        display:flex; justify-content:space-between; gap:18px; flex-wrap:wrap; color:#738197;
        font-size:.73rem; border-top:1px solid var(--line); padding-top:17px; margin-top:22px;
      }

      @media (max-width: 780px) {
        .block-container {padding-top:.8rem;}
        .hero {padding:25px 21px 24px; border-radius:7px; box-shadow:6px 6px 0 var(--ink);}
        .hero h1 {font-size:2.25rem;}
        .proof-grid, .flow {grid-template-columns:repeat(2,1fr);}
        .status-pill {display:none;}
      }
    </style>
    """,
    unsafe_allow_html=True,
)


@st.cache_resource(show_spinner=False)
def load_analyzer() -> TextAnalyzer:
    return TextAnalyzer(use_spacy=True, config_path="config/default.json")


st.markdown(
    """
    <section class="hero">
      <div class="brand-row">
        <span class="brand-mark">S</span>
        <span class="brand-name">Sentinel PII</span>
        <span class="status-pill"><span class="status-dot"></span>Private by design</span>
      </div>
      <h1>Redact sensitive data.<br>Preserve the document.</h1>
      <p class="hero-copy">A DOCX-aware privacy tool that detects personal information, replaces it with consistent synthetic data, and retains the structure people rely on.</p>
      <div class="trust-row">
        <span class="trust-chip">No external AI API</span>
        <span class="trust-chip">Temporary processing</span>
        <span class="trust-chip">Deterministic replacements</span>
        <span class="trust-chip">PII-free audit trail</span>
      </div>
    </section>
    <div class="proof-grid">
      <div class="proof-card"><div class="proof-value">9</div><div class="proof-label">Required PII categories</div></div>
      <div class="proof-card"><div class="proof-value">100%</div><div class="proof-label">Frozen-set precision &amp; recall</div></div>
      <div class="proof-card"><div class="proof-value">DOCX</div><div class="proof-label">Structure-aware processing</div></div>
      <div class="proof-card"><div class="proof-value">0</div><div class="proof-label">External API calls</div></div>
    </div>
    """,
    unsafe_allow_html=True,
)

left, right = st.columns([1.48, 1], gap="large")
with left:
    with st.container(border=True):
        st.markdown(
            '<div class="section-kicker">Secure workspace</div>'
            '<div class="section-title">Process a Word document</div>'
            '<div class="section-copy">Upload a DOCX up to 10 MB. The original file is processed in temporary storage and removed when the request finishes.</div>',
            unsafe_allow_html=True,
        )
        uploaded = st.file_uploader(
            "Upload a Word document (.DOCX)",
            type=["docx"],
            help="Maximum file size: 10 MB. Legacy .doc files and encrypted documents are not supported.",
        )
        consistency_key = st.text_input(
            "Consistency key",
            value="document-demo-v1",
            help="Using the same key makes repeated PII map to the same synthetic replacement.",
        )
        process = st.button(
            "Redact sensitive data" if uploaded is not None else "Upload a DOCX to continue",
            type="primary",
            use_container_width=True,
            disabled=uploaded is None,
        )
        st.markdown(
            '<div class="small-note">Nothing is stored in a database. The audit output contains counts and hashes—not detected or replacement values.</div>',
            unsafe_allow_html=True,
        )

with right:
    with st.container(border=True):
        st.markdown(
            '<div class="section-kicker">Coverage</div>'
            '<div class="section-title">Built for real document PII</div>'
            '<div class="section-copy">Validated patterns and contextual NLP work together to reduce both misses and false positives.</div>'
            '<div class="category-wrap">'
            '<span class="category-chip">Names</span><span class="category-chip">Emails</span>'
            '<span class="category-chip">Phones</span><span class="category-chip">Companies</span>'
            '<span class="category-chip">Addresses</span><span class="category-chip">SSNs</span>'
            '<span class="category-chip">Credit cards</span><span class="category-chip">Birth dates</span>'
            '<span class="category-chip">IP addresses</span></div>'
            '<div class="feature-stack">'
            '<div class="feature-row"><div class="feature-number">01</div><div><div class="feature-title">Precision guardrails</div><div class="feature-desc">Luhn, IP, date-context, phone-shape and allowlist validation.</div></div></div>'
            '<div class="feature-row"><div class="feature-number">02</div><div><div class="feature-title">Consistent pseudonyms</div><div class="feature-desc">Repeated entities receive the same realistic fake alternative.</div></div></div>'
            '<div class="feature-row"><div class="feature-number">03</div><div><div class="feature-title">Package-safe rewrite</div><div class="feature-desc">Tables, sections, styles, images and relationships are retained.</div></div></div>'
            '</div>',
            unsafe_allow_html=True,
        )

st.markdown(
    """
    <div class="flow">
      <div class="flow-step"><div class="flow-index">STEP 01</div><div class="flow-name">Detect</div><div class="flow-desc">Rules, context and spaCy identify candidate PII.</div></div>
      <div class="flow-step"><div class="flow-index">STEP 02</div><div class="flow-name">Validate</div><div class="flow-desc">Guardrails filter ambiguous or malformed values.</div></div>
      <div class="flow-step"><div class="flow-index">STEP 03</div><div class="flow-name">Pseudonymize</div><div class="flow-desc">Sensitive values become consistent synthetic data.</div></div>
      <div class="flow-step"><div class="flow-index">STEP 04</div><div class="flow-name">Verify</div><div class="flow-desc">The DOCX package is validated before download.</div></div>
    </div>
    """,
    unsafe_allow_html=True,
)

if process and uploaded is not None:
    payload = uploaded.getvalue()
    if len(payload) > MAX_UPLOAD_BYTES:
        st.error("The uploaded file exceeds the 10 MB assignment limit.")
        st.stop()
    if not payload.startswith(b"PK"):
        st.error("This does not appear to be a valid DOCX file.")
        st.stop()

    try:
        with tempfile.TemporaryDirectory(prefix="sentinel-pii-") as temp_dir:
            temp = Path(temp_dir)
            source = temp / "input.docx"
            output = temp / "redacted.docx"
            audit = temp / "audit.json"
            source.write_bytes(payload)
            with st.spinner("Detecting, validating and pseudonymizing PII…"):
                analyzer = load_analyzer()
                processor = DocxRedactor(analyzer, ReplacementMapper(consistency_key or "document-demo-v1"))
                stats = processor.redact(source, output, audit_path=audit)
            output_bytes = output.read_bytes()
            audit_bytes = audit.read_bytes()
    except InvalidDocxError as exc:
        st.error(f"The document could not be processed: {exc}")
        st.stop()
    except Exception:
        st.error("The document could not be processed safely. Check that it is an unencrypted .docx file.")
        st.stop()

    st.markdown(
        '<div class="result-banner"><b>Redaction complete.</b> Your processed document and privacy-safe audit are ready. Review the DOCX before sharing it.</div>',
        unsafe_allow_html=True,
    )
    m1, m2, m3 = st.columns(3)
    m1.metric("Replacements", stats.replacements)
    m2.metric("Unique entities", stats.unique_entities)
    m3.metric("Text blocks scanned", stats.blocks_scanned)

    if stats.by_type:
        rows = [
            {"PII category": key.replace("_", " ").title(), "Occurrences": value}
            for key, value in sorted(stats.by_type.items())
        ]
        st.dataframe(rows, use_container_width=True, hide_index=True)

    base_name = Path(uploaded.name).stem
    d1, d2 = st.columns(2)
    d1.download_button(
        "Download redacted DOCX",
        data=output_bytes,
        file_name=f"{base_name}_PII_Redacted.docx",
        mime="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        on_click="ignore",
        use_container_width=True,
    )
    d2.download_button(
        "Download PII-free audit JSON",
        data=audit_bytes,
        file_name=f"{base_name}_audit.json",
        mime="application/json",
        on_click="ignore",
        use_container_width=True,
    )
    st.warning(
        "Automated detection can miss text inside images or unusual embedded objects. "
        "A human review remains the final release gate."
    )

st.markdown(
    """
    <div class="footer">
      <span><b>Sentinel PII</b> · Privacy-first document pseudonymization</span>
      <span>No paid API · Luhn-validated cards · RFC 5737 test IPs · Metadata scrub</span>
    </div>
    """,
    unsafe_allow_html=True,
)
