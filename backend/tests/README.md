# PhishLens backend tests

This is an offline pytest suite. Nothing here loads a model or touches
the network. `conftest.py` stubs torch, transformers and lime when they
are not installed, the endpoint tests patch the text agent with a fixed
score, and the reputation tests replace every threat-intel tier with an
in-process fake. Tests that need an optional dependency (Tesseract,
OpenCV, scikit-learn, skops) skip themselves when it is missing.

The files fall into five groups:

- **Endpoints and requests** (`test_extension_backend.py`,
  `test_middleware.py`, `test_proxy_secret.py`, `test_result_cache.py`,
  `test_feedback.py`, `test_metadata_model_off.py`,
  `test_analysis_log.py`): the API as a client sees it, with its limits,
  errors, typed hints, rate limits, proxy secret, caches, the trust
  paths and the optional analysis log.
- **Scoring** (`test_fusion.py`, `test_auth_headers.py`,
  `test_feature_extraction.py`, `test_impersonation_and_links.py`,
  `test_signed_mailers.py`, `test_language.py`, `test_text_normalize.py`,
  `test_redaction.py`): the verdict rules, SPF, DKIM and DMARC parsing,
  the features and the text handling that feed them.
- **Models and their loading** (`test_text_model.py`,
  `test_model_cache.py`, `test_structured_agents.py`, `test_rf_agent.py`,
  `test_agent_io.py`): the text agent and the Random Forest agents with
  stand-ins for torch, transformers and LIME, the start without Hugging
  Face, the skops format and the rule fallbacks.
- **Attachments and threat intel** (`test_attachment_analysis.py`,
  `test_pdf_links.py`, `test_office_analysis.py`,
  `test_archive_analysis.py`, `test_ocr.py`, `test_reputation.py`,
  `test_reputation_clients.py`): PDF, HTML, Office files, archives, OCR
  and QR codes, then the reputation cascade, its cache and its clients
  against fake servers.
- **Evasion and repository checks** (`test_bypass_*.py`, and
  `test_benchmark.py`, `test_build_extension.py`, `test_site_*.py`,
  `test_readme_anchors.py`): every way we found to make a phishing email
  look safer, grouped by topic (sender, html, text, urls, attachments,
  office), and checks that the scripts, the built site and the docs
  stay consistent. The JSON files in `tests/fixtures/` are shared with
  the extension's tests through `conftest.shared_cases`.

To run them locally:

```bash
cd backend
python -m venv .venv && source .venv/bin/activate
pip install pytest pytest-cov fastapi httpx prometheus-fastapi-instrumentator \
            numpy pandas beautifulsoup4 pdfplumber pypdfium2 pillow pytesseract \
            opencv-python-headless reportlab scikit-learn joblib skops rarfile py7zr defusedxml \
            slowapi
pytest -q --cov=. --cov-config=.coveragerc
```

The extension has its own tests at the repository root.
`node --test tests/extension/*.test.js` covers the library code, the
background worker, the mail-page scripts and the website's form with no
dependencies (a small fake DOM, `tests/extension/fake_dom.js`), and
`npx playwright test --config tests/ui/playwright.config.js` covers the
popup.
