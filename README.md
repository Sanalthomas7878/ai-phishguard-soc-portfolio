# AI PhishGuard & Autonomous SOC/SOAR Portfolio

An end-to-end **Browser-to-SOC Threat Detection, Behavioral ML, and Cross-Domain SOAR** portfolio combining real-time client-side browser defense (**Project 1: AI PhishGuard v2.1**) with an autonomous telemetry correlation, anomaly detection, and active containment console (**Project 2: Autonomous SOC & Kill-Chain SOAR Engine**).

---

## End-to-End Architecture

```mermaid
flowchart LR
  subgraph P1["Project 1: AI PhishGuard v2.1 (Endpoint & Browser Sensor)"]
    EXT["Chrome MV3 Extension<br/>MAIN-world Hook + content.js + popup"]
    API["FastAPI Server (127.0.0.1:8000)<br/>Tranco Top-100K + RandomForest + Brand/DOM Rules"]
    EXT -->|"POST /analyze (URL, pageTitle, DOM signals)"| API
    EXT -->|"POST /telemetry (ClickFix, Masked DLP)"| API
  end

  LOGS[("shared_logs/threat_logs.json<br/>Live Multi-Vector Telemetry")]
  AUTH[("project2-soc-triage-soar/sample_auth.log<br/>Linux SSH + Endpoint EDR Telemetry")]

  API -->|"Phishing / ClickFix / Masked DLP Alerts"| LOGS

  subgraph P2["Project 2: Autonomous SOC & SOAR Engine"]
    PARSER["soc_engine.py<br/>Unified Parser + MITRE Mapper"]
    IF["Isolation Forest ML<br/>login_hour, failure_velocity, ip_entropy"]
    KCC["Cross-Domain Kill-Chain Correlator<br/>Campaign Risk Elevation"]
    SOAR["Active SOAR Generator<br/>ufw/iptables + Cloudflare WAF + STIX 2.1"]
    UI["Streamlit + Plotly SOC Console (localhost:8501)<br/>Triage State + .md/.pdf Incident Reports"]
    PARSER --> IF --> KCC --> SOAR --> UI
  end

  LOGS --> PARSER
  AUTH --> PARSER
```

---

## MITRE ATT&CK Coverage

| MITRE ID | Technique | Tactic | Telemetry Source | Detection & Defense Mechanism |
| :--- | :--- | :--- | :--- | :--- |
| **T1566.002** | Spearphishing Link | Initial Access | PhishGuard Chrome MV3 (`POST /analyze`) | Tranco Top-100K allowlist + `url_model.joblib` (`RandomForest`) + brand-impersonation & DOM credential-harvesting rules + red block overlay |
| **T1204.002** | User Execution: Malicious File (ClickFix) | Execution | PhishGuard `MAIN`-world hook + `copy` listener (`POST /telemetry`) | Intercepts `navigator.clipboard.writeText` & `copy` events for `powershell`, `cmd.exe`, `mshta`, `curl `, `wget `, `bash -c`, `sh -c`, `osascript`, `base64 -d`, `Invoke-Expression`, `IEX`; overwrites clipboard with `BLOCKED BY AI PHISHGUARD` |
| **T1567** | Exfiltration Over Web Service (GenAI DLP) | Exfiltration | PhishGuard `paste` listener (`POST /telemetry`) | Local browser regex scan across `<input>`, `<textarea>`, and `contenteditable` fields for AWS keys, GitHub tokens, `sk-` API keys, Private Keys, Indian PAN/Aadhaar; blocks paste via `e.preventDefault()` and logs masked-only alerts |
| **T1110.001** | Brute Force: Password Guessing | Credential Access | `sample_auth.log` (`sshd`) | Burst aggregation (`>= 5` failed SSH attempts per source IP/host window) + failure velocity scoring |
| **T1078** | Valid Accounts (Off-Hours / Low-and-Slow) | Defense Evasion / Persistence | `sample_auth.log` (`sshd`) | Unsupervised `IsolationForest` (`StandardScaler` + `IsolationForest`) trained on `login_hour`, `failure_velocity`, and `ip_entropy` |
| **T1071.001** | Application Layer Protocol: Web Protocols | Command & Control | `sample_auth.log` (`phishguard-edr`) | Post-ClickFix outbound C2 beacon correlation (`OUTBOUND_C2_BEACON`) linked with `T1204.002` |

---

## Project 1: AI PhishGuard v2.1 (`project1-ai-phishguard/`)

### Tranco Top-100K + Anti-False-Positive Calibration
Early evaluation of `PhiUSIIL_Phishing_URL_Dataset.csv` revealed dataset artifacts (`URLSimilarityIndex == 100.0` for 100% of legitimate rows, and legitimate URLs uniformly formatted as `https://www.<domain>` root pages). To eliminate false positives on real websites while catching impersonation attacks:

1. **Leak-Free Training ([`train_model.py`](project1-ai-phishguard/backend/train_model.py))**:
   - Excludes raw identifiers (`FILENAME`, `URL`, `Domain`, `TLD`, `Title`) and `URLSimilarityIndex`, deduplicates by `URL` (`235,370` unique rows), and evaluates with domain-grouped splits (`GroupShuffleSplit` and 3-fold `StratifiedGroupKFold` by `Domain`).
   - **`model.joblib`** (`HistGradientBoosting`, 49 non-leaked PhiUSIIL features): Holdout F1 `0.99993`, ROC-AUC `1.00000`.
   - **`url_model.joblib`** (`RandomForest`, 19 `URL_LEXICAL_COLS`): Retrained using **Tranco Top 100,000** genuine domains (with realistic `www.`, subdomain, path, and query templates) as the legitimate class (`1`) against PhiUSIIL phishing URLs (`0`) using the shared `extract_url_lexical_features()` function — Holdout F1 `0.98875`, ROC-AUC `0.99854`.
2. **Tranco Top-100K Fast-Path & Unranked Scoring Cap ([`api_server.py`](project1-ai-phishguard/backend/api_server.py))**:
   - Caches `Tranco(cache=True).list().top(100000)` (with an embedded global & Indian domain fallback when offline) and extracts registrable root domains (e.g., `m.youtube.com -> youtube.com`, handling multi-part suffixes such as `.co.in`, `.co.uk`).
   - Verified Top-100K domains immediately return `risk_score: 0`, `is_phishing: false`, and `reasons: ["Verified Top-100K Genuine Domain"]`.
   - For unranked domains, standalone URL ML lexical risk is capped at **25 points max** so normal smaller websites never reach the `65`-point block threshold. Blocking (`risk_score >= 65`) requires concrete phishing indicators:
     - **Brand-impersonation mismatch** in URL or `pageTitle` (Google, YouTube, Microsoft, Office365, Apple, PayPal, Amazon, SBI, HDFC, ICICI, Axis, Kotak, GitHub, LinkedIn, Paytm, PhonePe, Razorpay) on an unofficial domain.
     - **High-risk TLDs** (`.xyz`, `.top`, `.tk`, `.ml`, `.click`, `.icu`, etc.), **raw IPv4 URLs**, **punycode `xn--`**, or **cross-origin form actions**.
     - **Phishing keyword-stuffed hostnames/subdomains** (e.g., `hdfc-kyc-verify-login.xyz`, `login-verify-...`).
3. **Always-On ClickFix & GenAI DLP Shields ([`content.js`](project1-ai-phishguard/extension/content.js), [`main_world_hook.js`](project1-ai-phishguard/extension/main_world_hook.js))**:
   - Both **ClickFix Clipboard Shield (`T1204.002`)** and **GenAI DLP Secret Guard (`T1567`)** remain active across **all websites regardless of Tranco domain rank** (including `chatgpt.com`, `claude.ai`, `gemini.google.com`, and local pages).

### Setup & Run (Project 1)

```bash
cd project1-ai-phishguard/backend
python3 -m venv venv
./venv/bin/pip install -r requirements.txt

# Optional: retrain models (requires PhiUSIIL_Phishing_URL_Dataset.csv in backend/)
# ./venv/bin/python train_model.py

# Start FastAPI server on http://127.0.0.1:8000
./venv/bin/python api_server.py
```

**Load the Chrome MV3 Extension:**
1. Open `chrome://extensions`, enable **Developer mode**, click **Load unpacked**, and select `project1-ai-phishguard/extension/`.
2. *(Optional for local `file://` testing)* Enable **Allow access to file URLs** on the extension card and open [`test_phishing.html`](project1-ai-phishguard/test_phishing.html) or [`test_clickfix_dlp.html`](project1-ai-phishguard/test_clickfix_dlp.html).

**Quick API Verification:**
```bash
# Genuine Top-100K domain -> risk_score: 0, is_phishing: false
curl -s -X POST http://127.0.0.1:8000/analyze \
  -H "Content-Type: application/json" \
  -d '{"url":"https://www.youtube.com"}'

# Brand-impersonating high-risk TLD with password field -> risk_score >= 75, is_phishing: true
curl -s -X POST http://127.0.0.1:8000/analyze \
  -H "Content-Type: application/json" \
  -d '{"url":"http://hdfc-kyc-verify-login.xyz","hasPasswordField":true}'
```

---

## Project 2: Autonomous SOC & Cross-Domain Kill-Chain SOAR (`project2-soc-triage-soar/`)

1. **Multi-Vector Log Ingestion & Seeding ([`log_generator.py`](project2-soc-triage-soar/log_generator.py))**:
   - Generates `sample_auth.log` containing business-hours SSH baseline logins, a rapid SSH brute-force burst (`T1110.001`), a low-and-slow off-hours valid login (`T1078`), and simulated post-ClickFix outbound C2 beacons (`T1071.001`) while preserving live browser alerts in `shared_logs/threat_logs.json`.
2. **Behavioral ML, Kill-Chain Correlation & SOAR Engine ([`soc_engine.py`](project2-soc-triage-soar/soc_engine.py))**:
   - **Isolation Forest Anomaly Detector**: Fits `StandardScaler` + `IsolationForest(contamination=0.05)` over `login_hour`, `failure_velocity`, and `ip_entropy` to isolate low-and-slow off-hours compromises (`T1078`) without false positives on normal business-hour SSH logins.
   - **Cross-Domain Kill-Chain Correlator**: Links related browser and host alerts (e.g., `T1204.002 -> T1567 -> T1071.001` and `T1566.002 -> T1110.001 / T1078`) into multi-stage campaigns with elevated **Campaign Risk Scores**.
   - **Active SOAR Containment Generator**: Produces ready-to-execute `ufw`/`iptables` block & account-lock commands, Cloudflare WAF Custom Rule JSON, and deterministic **STIX 2.1 IOC Bundles**, alongside persistent analyst triage states in `triage_state.json` and Tier-1 `.md`/`.pdf` (`fpdf2`) incident reports.
3. **Dark-Mode SOC Console ([`dashboard.py`](project2-soc-triage-soar/dashboard.py))**:
   - Interactive Streamlit + Plotly console featuring KPI cards, Correlated Attack Kill-Chain panels, MITRE ATT&CK & Isolation Forest visualizations, cross-domain attack timeline, filterable Alert Investigation & SOAR Containment Queue, 1-click `.md`/`.pdf` report downloads, and a **Simulate Multi-Stage Attack** button.

### Setup & Run (Project 2)

```bash
cd project2-soc-triage-soar
python3 -m venv venv
./venv/bin/pip install -r requirements.txt

# Seed sample_auth.log (preserves live alerts in ../shared_logs/threat_logs.json)
./venv/bin/python log_generator.py

# Launch Streamlit SOC Console on http://localhost:8501
./venv/bin/streamlit run dashboard.py --server.port 8501 --server.address localhost
```

---

## Repository Structure

```text
soc-portfolio/
├── README.md
├── .gitignore
├── shared_logs/
│   └── threat_logs.json                  # Live browser & DLP threat telemetry bus
├── project1-ai-phishguard/
│   ├── backend/
│   │   ├── train_model.py                # PhiUSIIL + Tranco Top-100K training pipeline
│   │   ├── api_server.py                 # FastAPI v2.1 scoring & telemetry API
│   │   ├── model.joblib                  # 49-feature HistGradientBoosting pipeline
│   │   ├── url_model.joblib              # 19-feature Tranco-calibrated RandomForest pipeline
│   │   ├── model_metadata.json           # CV/holdout metrics & exact feature schemas
│   │   └── requirements.txt
│   ├── extension/                        # Chrome Manifest V3 extension
│   │   ├── manifest.json
│   │   ├── main_world_hook.js            # MAIN-world clipboard.writeText ClickFix hook
│   │   ├── content.js                    # Phishing DOM, ClickFix, & GenAI DLP engines
│   │   ├── background.js                 # Service worker routing to /analyze & /telemetry
│   │   ├── popup.html
│   │   └── popup.js
│   ├── test_phishing.html                # Microsoft 365 SSO phishing simulation
│   └── test_clickfix_dlp.html            # Fake CAPTCHA ClickFix & GenAI DLP test lab
└── project2-soc-triage-soar/
    ├── .streamlit/config.toml            # Dark-mode SOC theme configuration
    ├── log_generator.py                  # Linux SSH & endpoint C2 log seeder + simulator
    ├── soc_engine.py                     # Isolation Forest, Kill-Chain Correlator, SOAR, PDF/MD
    ├── dashboard.py                      # Streamlit + Plotly dark-mode SOC console
    ├── sample_auth.log                   # Generated SSH & endpoint beacon telemetry
    ├── triage_state.json                 # Persistent analyst triage decisions
    └── requirements.txt
```
