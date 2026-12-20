# PhishShield — Real-Time Phishing & Lookalike Brand Shield

A real-time **Chromium (Manifest V3) browser extension** and **FastAPI + Machine Learning backend** that detects phishing, typosquatting, brand impersonation, and credential-harvesting login pages as you browse, displaying explainable risk verdicts and reasons.

Live API Demo (Swagger UI): https://phishshield-api-hz0t.onrender.com/docs (First request may take some time. Most powerful warriors are patience and time.)

## Architecture

```mermaid
flowchart LR
    A["Webpage DOM (content.js)"] -->|URL, title, password field, form domains| B["Service Worker (background.js)"]
    B -->|POST /analyze (6s timeout)| C["FastAPI Backend (backend/main.py)"]
    C --> D["Rule Engine (url_analyzer.py)"]
    C --> E["Random Forest ML (predictor.py)"]
    D --> F["Hybrid Scorer + Guardrails"]
    E --> F
    F -->|risk_score, verdict, reasons| B
    B -->|Badge + Tab Storage| G["Extension Popup (popup.html)"]
    B -->|Alert Response| A
```

## Key Features

- **Hybrid Detection Engine:** Combines deterministic security heuristics with a Random Forest classifier trained on live **OpenPhish** feeds and **Tranco Top 1M** benign domains, using a shared 14-feature lexical/entropy extractor (`ml_features.py`) across training and inference.
- **Lookalike & Tradecraft Detection:** Catches Punycode/IDN homographs (`xn--`), leet-speak typosquatting (`paypa1`, `g00gle`) via Levenshtein edit distance, token-aware brand impersonation (avoiding substring false positives like `snapple.com`), subdomain deception (`paypal.com.evil.xyz`), public raw-IP hosts, `@` redirects, and high-abuse TLDs.
- **Live DOM & Page-Title Inspection:** Flags password fields served over HTTP, `<form>` elements submitting credentials to external registrable domains (while allowing legitimate same-org subdomains like `accounts.google.com`), and non-official pages whose `<title>` references protected brands with login/credential intent.
- **Hardened MV3 Extension & API:** Uses XSS-safe DOM rendering (`textContent`), MV3 background service-worker messaging with a 6-second `AbortController` timeout, automatic `chrome.storage.local` cleanup on closed tabs, and Pydantic request size limits.

## Benchmark Results

Evaluated end-to-end (`python -m benchmarks.benchmark`) on **180 unseen URLs** from a held-out 20% stratified split (300 OpenPhish phishing + 600 Tranco benign URLs):

| Metric | Result |
| :--- | :--- |
| **Precision** | 100.00% |
| **Recall** | 95.00% |
| **F1 Score** | 97.44% |
| **False Positive Rate** | 0.00% (0 FP / 120 benign) |
| **Average Latency** | 6.59 ms |
| **p95 Latency** | 6.87 ms |

## Quick Start (https://phishshield-api-hz0t.onrender.com/docs)

{The /extension folder already points to the live Render API—skip straight to Step 2 to try it immediately, or follow Steps 1, 3, and 4 to run/retrain locally.}

### 1. Backend & ML Setup
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# Optional: refresh dataset & retrain model
python -m backend.ml.collect_data
python -m backend.ml.train

# Start API server
uvicorn backend.main:app --reload --port 8000
```

### 2. Load the Chromium Extension
1. Open `chrome://extensions` in Chromium/Chrome.
2. Enable **Developer mode** (top right).
3. Click **Load unpacked** and select the `extension/` folder.

### 3. Run Tests & Benchmarks
```bash
pytest -v
python -m benchmarks.benchmark
```

### 4. Run Backend with Docker
```bash
docker build -t phishshield-api .
docker run -p 8000:8000 phishshield-api
```

## Known Limitations & Future Work

- **Trusted-Platform Abuse & Shorteners:** Phishing pages hosted on legitimate shared domains (e.g., `sites.google.com`, `github.io`, `netlify.app`) or behind URL shorteners (`bit.ly`) can evade domain-level checks without redirect expansion and per-subdomain exclusions.
- **Dataset Scale & Signals:** The baseline model is trained on 900 URLs; future iterations can scale the corpus and add live WHOIS/RDAP domain-age checks, TLS certificate inspection, and perceptual favicon/logo hashing.
- **SPA Navigation:** Single-page apps that change routes via `history.pushState` without reloading are only scanned on initial load unless re-triggered via `chrome.tabs.onUpdated`.
