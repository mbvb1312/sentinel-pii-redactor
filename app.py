"""Streamlit interface for privacy-first DOCX pseudonymization."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

import streamlit as st

from pii_redactor import DocxRedactor, ReplacementMapper, TextAnalyzer
from pii_redactor.docx_processor import InvalidDocxError


MAX_UPLOAD_BYTES = 10 * 1024 * 1024

st.set_page_config(
    page_title="Sentinel PII",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="collapsed",
)

st.markdown(
    """
    <style>
      .block-container {max-width: 1050px; padding-top: 2.5rem;}
      [data-testid="stMetric"] {background:#f7f9fc; border:1px solid #e1e7ef;
        padding:14px 16px; border-radius:12px;}
      .privacy-card {background:#eef7f3; border:1px solid #bfdccf; padding:16px 18px;
        border-radius:12px; color:#153c2e; margin:8px 0 20px;}
      .eyebrow {color:#4f46e5; font-weight:700; letter-spacing:.09em;
        text-transform:uppercase; font-size:.8rem;}
      .small-muted {color:#5f6b7a; font-size:.92rem;}
    </style>
    """,
    unsafe_allow_html=True,
)


@st.cache_resource(show_spinner=False)
def load_analyzer() -> TextAnalyzer:
    return TextAnalyzer(use_spacy=True, config_path="config/default.json")


st.markdown('<div class="eyebrow">Local-first document privacy</div>', unsafe_allow_html=True)
st.title("Sentinel PII Redaction Tool")
st.write(
    "Replace sensitive data in Word documents with consistent, realistic fake alternatives "
    "while preserving the original DOCX structure."
)
st.markdown(
    '<div class="privacy-card"><b>Privacy design:</b> processing happens in temporary storage, '
    'the document is not retained by the application, and audit summaries never contain the detected values.</div>',
    unsafe_allow_html=True,
)

left, right = st.columns([1.55, 1], gap="large")
with left:
    uploaded = st.file_uploader(
        "Upload a Word document",
        type=["docx"],
        help="Maximum file size: 10 MB. Legacy .doc files are not supported.",
    )
    consistency_key = st.text_input(
        "Consistency key",
        value="document-demo-v1",
        help="The same key and same PII produce the same fake replacement.",
    )
    process = st.button("Redact PII", type="primary", use_container_width=True, disabled=uploaded is None)

with right:
    st.subheader("Detected categories")
    st.markdown(
        "Names · Emails · Phones · Companies · Addresses · SSNs · Credit cards · "
        "Birth dates · IP addresses"
    )
    st.caption("Bonus recognizers: PAN and Aadhaar when an explicit label is present.")
    st.subheader("How it works")
    st.markdown("1. Detect  →  2. Validate  →  3. Pseudonymize  →  4. Verify")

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
            with st.spinner("Analyzing and pseudonymizing the document…"):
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

    st.success("Redaction completed. Review the output before sharing it.")
    m1, m2, m3 = st.columns(3)
    m1.metric("Replacements", stats.replacements)
    m2.metric("Unique entities", stats.unique_entities)
    m3.metric("Text blocks scanned", stats.blocks_scanned)

    if stats.by_type:
        rows = [{"PII category": key.replace("_", " ").title(), "Occurrences": value}
                for key, value in sorted(stats.by_type.items())]
        st.dataframe(rows, use_container_width=True, hide_index=True)

    base_name = Path(uploaded.name).stem
    d1, d2 = st.columns(2)
    d1.download_button(
        "Download redacted DOCX",
        data=output_bytes,
        file_name=f"{base_name}_PII_Redacted.docx",
        mime="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        use_container_width=True,
    )
    d2.download_button(
        "Download PII-free audit JSON",
        data=audit_bytes,
        file_name=f"{base_name}_audit.json",
        mime="application/json",
        use_container_width=True,
    )
    st.warning(
        "Automated detection can miss text inside images or unusual embedded objects. "
        "A human review remains the final release gate."
    )

st.divider()
st.markdown(
    '<span class="small-muted">No paid API · Deterministic replacements · Luhn-validated cards · '
    'RFC 5737 test IPs · PII-free audit logs</span>',
    unsafe_allow_html=True,
)
