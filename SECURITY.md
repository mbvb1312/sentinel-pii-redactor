# Security and privacy model

## Protected assets

- Unredacted document contents
- Original-to-replacement mappings
- Personal metadata in the Word package
- Uploaded files and temporary processing data

## Controls

- Processing is local to the application process; no model API is called.
- Uploads are limited to 10 MB in the UI.
- DOCX packages are validated as ZIP/WordprocessingML, capped at 10,000 members and 100 MB expanded size, and rejected if encrypted.
- XML parsers disable network access and external entity resolution.
- The source is never overwritten; output is written atomically.
- Audit records contain counts, categories, sources, hashes, and warnings only.
- Core author/last-modified metadata is cleared.
- Temporary web-app directories are automatically removed.
- Test replacements use reserved/non-routable namespaces where available.

## Residual risks

- Text inside images or unsupported embedded objects may survive.
- A false negative can expose PII; a false positive can alter legitimate content.
- Application-host logs, reverse proxies, or cloud-provider diagnostics must not be configured to record uploaded payloads.
- A public demo should be treated as a demonstration service, not as an approved processor for confidential production data.

## Release checklist

1. Verify the input is a copy.
2. Run automated redaction.
3. Inspect the audit summary.
4. Search for known original entities.
5. Visually review the generated document.
6. Share only the redacted output.
