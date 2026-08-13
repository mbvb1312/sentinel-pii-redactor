# Sentinel PII Redaction Tool

Privacy-first DOCX pseudonymization for enterprise documents. Sentinel detects personally identifiable information (PII), replaces it with deterministic fake alternatives, preserves the Word package structure, and emits a PII-free audit summary.

> Assignment: PII Redaction Tool - Scaler AI Labs

[![Tests](https://github.com/mbvb1312/sentinel-pii-redactor/actions/workflows/test.yml/badge.svg)](https://github.com/mbvb1312/sentinel-pii-redactor/actions/workflows/test.yml)
[![Live demo](https://img.shields.io/badge/live%20demo-Render-EA3323)](https://sentinel-pii-redactor.onrender.com)
[![Python 3.12](https://img.shields.io/badge/Python-3.12-111111)](https://www.python.org/)

## Reviewer quick links

| Review item | Link |
|---|---|
| Live application | [Open Sentinel PII](https://sentinel-pii-redactor.onrender.com) |
| Evaluation strategy and metrics | [Open the two-page PDF](output/pdf/Evaluation_Strategy_and_Metrics_Report.pdf) |
| Final processed document | [Download the redacted DOCX](artifacts/Red_Herring_Prospectus_PII_Redacted.docx) |
| Reproducible metrics | [Controlled results](evaluation/results.json) · [Prospectus coverage](evaluation/prospectus_coverage_results.json) |
| Automated verification | [GitHub Actions](https://github.com/mbvb1312/sentinel-pii-redactor/actions/workflows/test.yml) |

The fastest review path is: open the live application, upload a DOCX containing synthetic PII, run redaction, inspect the occurrence summary, and download both the processed DOCX and PII-free audit JSON. No API key, account, or paid service is required.

## Why this solution stands out

- **Hybrid detection:** validated regular expressions, contextual rules, a reviewed allowlist, optional spaCy NER, and document-level consistency propagation.
- **Pseudonymization, not masking:** a repeated person, company, email, phone, or address receives the same realistic fake value throughout a run.
- **Precision guardrails:** Luhn validation for card numbers, IP validation, birth-date context, phone context, and protected legal/financial terms reduce false positives.
- **DOCX-aware:** scans paragraphs, tables, headers, footers, footnotes, endnotes, and comments at the OOXML text-node layer.
- **Layout conscious:** only text nodes and relevant hyperlink targets are changed; tables, sections, images, styles, and package parts are retained.
- **Privacy safe:** no paid API, no document content in logs, temporary web-app processing, metadata scrubbing, and PII-free audit files.
- **Reproducibly evaluated:** an exact-span gold set plus a reviewed, anonymized coverage audit on the supplied prospectus.

## Results

| Evaluation | Scope | Precision | Recall | F1 / Accuracy |
|---|---:|---:|---:|---:|
| Controlled exact-span gold set | 76 cases, 66 labelled entities, all 9 required types | 100% | 100% | F1 100%; strict case accuracy 100% |
| Supplied prospectus coverage audit | 69 reviewed labels across 5 types observed in the document | Not estimated by this recall-only audit | 100% | Coverage recall 100% |

The controlled set includes 20 hard-negative cases such as ordinary dates, order numbers, CIN values, malformed IPs, invalid cards, and legal terms. These are frozen, local results for the included dataset; they are not a claim of universal production accuracy. See [evaluation/README.md](evaluation/README.md) and [evaluation/results.json](evaluation/results.json).

The final prospectus run produced **592 replacements for 219 unique entities across 4,254 text blocks**. Automated structural QA confirmed the same 1,006 top-level paragraphs, 76 tables, 85 sections, 7 inline shapes, 168 package parts, and 8 unchanged media files.

## Architecture

```mermaid
flowchart LR
    A[DOCX upload] --> B[Safe ZIP and OOXML validation]
    B --> C[Text blocks from body, tables, headers and footers]
    C --> D[Regex and validation rules]
    C --> E[Context rules]
    C --> F[spaCy NER]
    D --> G[Overlap and allowlist policy]
    E --> G
    F --> G
    G --> H[Document-level consistency propagation]
    H --> I[Deterministic fake-value mapper]
    I --> J[Layout-preserving OOXML rewrite]
    J --> K[Metadata scrub and package validation]
    K --> L[Redacted DOCX]
    K --> M[PII-free audit JSON]
```

## Required PII types

| Type | Detection strategy | Safe replacement strategy |
|---|---|---|
| Full names | Context labels + conservative spaCy PERSON | Deterministic synthetic name |
| Email addresses | Regex | Reserved `example.com` address |
| Phone numbers | Regex + context/format validation | Reserved-looking Indian test number |
| Company names | Legal suffix rules + guarded spaCy ORG | Deterministic synthetic company |
| Addresses | Address labels + postal-code/address cues | Synthetic Indian test address |
| SSNs | Valid-shape regex with invalid-area guards | `000` test namespace |
| Credit cards | Candidate regex + Luhn validation | Generated Luhn-valid test value |
| Dates of birth | Date pattern only with birth context | Synthetic adult date |
| IP addresses | Candidate regex + `ipaddress` validation | RFC 5737 `203.0.113.0/24` test value |

Bonus contextual recognizers are included for PAN and Aadhaar values, but only when an explicit label is present.

## Quick start

Python 3.11 or newer is recommended. The deployment and CI use Python 3.12.

```powershell
# Windows PowerShell
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

```bash
# Linux / macOS
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

Run the command-line tool:

```bash
python -m pii_redactor "input.docx" "redacted.docx" \
  --config config/default.json \
  --audit-json redaction_audit.json
```

Run the web application:

```bash
streamlit run app.py
```

Then open `http://localhost:8501`.

## Web application

The Streamlit interface accepts a DOCX up to 10 MB and returns:

1. A pseudonymized DOCX.
2. A count-only audit JSON containing hashes, categories, sources, and warnings without original or replacement values.

Uploaded files are handled inside a temporary directory that is removed at the end of the request. The application does not require credentials or call an external model API.

## Evaluation reproduction

```bash
python -m evaluation.run_evaluation
python -m evaluation.run_prospectus_coverage "Red Herring Prospectus.docx"
python -m pytest
```

The controlled gold-set evaluation and tests run directly from this public repository. The prospectus coverage command additionally requires the supplied original assignment DOCX, which is intentionally excluded from Git to prevent publishing unredacted data.

- `gold_cases.json` contains exact-span labels for all required categories and difficult non-PII examples.
- `prospectus_coverage_labels.json` stores only source hash, part, paragraph index, text hash, type, and character offsets. It intentionally excludes original PII values.
- Accuracy is strict case-level exact match: every expected and predicted entity span in a case must agree.

## Deployment

### Render

1. Push this repository to GitHub.
2. In Render, choose **New > Blueprint**.
3. Select the repository; Render reads `render.yaml` and `Dockerfile`.
4. After deployment, verify `/_stcore/health` and complete one sample upload/download.

### Streamlit Community Cloud

1. Create an app from this repository.
2. Select `app.py` as the entry point.
3. Use Python 3.12 if prompted.
4. Confirm that the model wheel in `requirements.txt` installs successfully.

## Security and privacy decisions

- Rejects invalid, encrypted, excessively expanded, or oversized DOCX packages.
- Disables XML network/entity resolution.
- Never overwrites the source file.
- Uses atomic output writes.
- Does not place original/replacement values in audit JSON.
- Scrubs author and last-modified-by metadata.
- Uses collision-resistant keyed mapping for deterministic replacements.
- Uses test namespaces for emails, IPs, SSNs, and cards.

See [SECURITY.md](SECURITY.md) for the threat model.

## Known limitations

- Text inside raster images, charts, SmartArt, equations, or unsupported embedded objects requires manual review.
- NER models can miss uncommon names or classify domain phrases incorrectly. The policy deliberately favors precision and uses document-level propagation after a high-confidence mention is found.
- “Company name” is context-dependent in public filings. This solution treats named commercial entities and trusts as sensitive while allowlisting public authorities and common regulatory/legal terms.
- All dates are not birth dates. A date is classified as DOB only when birth context is present.
- A final human review remains necessary before releasing a high-risk document.

## Repository structure

```text
pii_redactor/                  detection, mapping, and DOCX processing
evaluation/                    gold data, anonymized coverage labels, metrics
tests/                         analyzer, package, privacy, and evaluation tests
config/default.json            allowlist and optional reviewed entities
app.py                         Streamlit upload/download interface
Dockerfile / render.yaml       cloud deployment
output/pdf/                    generated evaluation report
artifacts/                     final redacted DOCX and PII-free QA summaries
```

## Original-document policy

The supplied assignment and unredacted prospectus are excluded through `.gitignore` and `.dockerignore`. Do not commit the source prospectus or a resume to a public repository.

## License

MIT - see [LICENSE](LICENSE).
