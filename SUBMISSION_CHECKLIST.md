# Google Form submission checklist

Do not press Submit until every item below is complete.

## Form answers

| Google Form field | What to provide |
|---|---|
| Full Name | Your legal/full name exactly as shown on your resume |
| Email | Your active application email |
| Contact | Your active phone number |
| College Name | Select **IIIT Sricity** if this is your institution |
| Resume | Your current resume PDF, under 10 MB |
| Name of the assignment | `PII Redaction Tool` |
| Github Link | URL of the public repository created from this folder |
| Vercel/Netlify/Render/Railway or any cloud service | Public Render or Streamlit deployment URL |
| Evaluation strategy and metric Doc | Upload `output/pdf/Evaluation_Strategy_and_Metrics_Report.pdf` |
| Output PII processed docx file | Upload `artifacts/Red_Herring_Prospectus_PII_Redacted.docx` |
| Original work declaration | Confirm only after reviewing, running, and understanding the submission |

## Before publishing GitHub

- [ ] Keep `Red Herring Prospectus.docx` out of the repository.
- [ ] Keep `Enterprise Data - Assignment.docx` out of the repository.
- [ ] Keep your resume out of the repository.
- [ ] Confirm the repository is public / anyone with the link can view.
- [ ] Open the repository in an incognito window.
- [ ] Confirm README renders, including the architecture diagram.
- [ ] Confirm `artifacts/Red_Herring_Prospectus_PII_Redacted.docx` downloads.
- [ ] Confirm `output/pdf/Evaluation_Strategy_and_Metrics_Report.pdf` opens.

## Before sharing the cloud URL

- [ ] Open the URL in an incognito window without signing in.
- [ ] Upload a small test DOCX containing fake PII.
- [ ] Confirm the page reports detection counts.
- [ ] Download and open the result.
- [ ] Confirm the health URL returns `ok`: `https://YOUR-APP/_stcore/health`.
- [ ] Do not upload your resume or confidential personal documents to the demo.

## Final form verification

- [ ] Every link opens without requesting access.
- [ ] Uploaded resume is under 10 MB.
- [ ] Evaluation PDF is the final two-page version.
- [ ] Redacted DOCX is approximately 1.8 MB and opens in Word.
- [ ] Assignment name is exactly `PII Redaction Tool`.
- [ ] Personal name, email, phone, and college are correct.
- [ ] You have reviewed the README's limitations and can explain the architecture.
- [ ] You—not an automated agent—press the final Submit button.
