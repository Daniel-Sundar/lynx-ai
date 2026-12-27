# LYNX AI

### Intelligent Cyber Threat Detection & Autonomous Defense Platform

> **Detect. Understand. Predict. Defend.**

LYNX AI is a full-stack, AI-powered Security Operations Center (SOC) platform built for defensive cybersecurity triage, explainable threat scoring, incident response management, and safe educational simulation.

---

## Key Features & Pages

| Module | Route | Capabilities |
|---|---|---|
| **SOC Command Center** | `/` | Live KPIs, 10-day detection timeline, severity & category charts, recent events, AI model health, synthetic-data toggle |
| **AI Threat Scanner** | `/scanner` | Unified multi-signal scan (URL + Email/Text) & safe plain-text file indicator extraction (`.txt`, `.eml`, `.csv`, `.json`, `.log`, `.md`) |
| **Email Intelligence** | `/email` | Fine-tuned **DistilBERT** phishing email classification with urgency, impersonation, credential-theft, and sender cues |
| **URL Intelligence** | `/url` | SSRF-safe lexical **XGBoost** phishing URL classification with native **TreeSHAP** feature contributions (never fetches submitted URLs) |
| **Threat Intelligence** | `/intelligence` | Optional authorized integrations for URLhaus, PhishTank, and VirusTotal; honest `not_configured`/`disabled_by_config` states |
| **Threat Relationship Graph** | `/graph` | Interactive **React Flow** graph visualizing stored relationships across incidents, emails, URLs, domains, IPs, and events |
| **Behavioral Monitoring** | `/behavior` | Authorized activity log ingestion & **Isolation Forest** anomaly scoring with z-score baseline deviations and triage workflow |
| **Incident Management** | `/incidents` | Full CRUD (`New`, `Investigating`, `Contained`, `Resolved`, `False Positive`), analyst assignment, notes, and audit trail |
| **AI Security Copilot** | `/copilot` | Evidence-grounded assistant supporting Gemini, OpenAI, local LLMs, and deterministic fallback with prompt-injection defense |
| **Cyber Defense Simulator** | `/simulator` | 5 safe educational synthetic tabletop scenarios evaluated using loaded AI models on RFC 2606 / RFC 5737 data |
| **Reports & Analytics** | `/reports` | Branded **PDF** (ReportLab) and structured **JSON** report generation and authenticated download |
| **Settings & Status** | `/settings` | Profile preferences, risk weights, provider configuration status (never exposes secrets), ML evaluation metrics, and audit log |

---

## Technology Stack

- **Frontend:** React 18, TypeScript, Vite, Tailwind CSS, Lucide React, Framer Motion, React Router, TanStack Query, React Hook Form, Zod, Recharts, React Flow (`@xyflow/react`), Vitest, ESLint
- **Backend:** Python 3.11+ (tested on 3.14.7), FastAPI, Pydantic v2, SQLAlchemy 2, Alembic, SQLite (local dev default) / PostgreSQL (Docker Compose), JWT + refresh-token rotation, Argon2id (`argon2-cffi`), HTTPX, ReportLab, Pytest
- **AI / ML:** PyTorch (CUDA 12.6 tested on RTX 3050 6GB; CPU-compatible default), Hugging Face Transformers & Datasets, XGBoost (native TreeSHAP `pred_contribs`), Scikit-learn, Pandas, NumPy, Joblib, SHAP, Matplotlib, Seaborn

---

## Actual Trained Model Results

All three core models have been trained, evaluated on untouched test splits, saved locally, loaded into `AIModelManager`, and verified via live smoke inference. Full details live in [`backend/reports/model_training_report.md`](backend/reports/model_training_report.md).

| Model | Dataset | Hardware | Accuracy | Precision | Recall | F1 | ROC-AUC |
|---|---|---|---|---|---|---|---|
| **`url_detector`** (XGBoost `v1.1.0-debiased`) | UCI PhiUSIIL (`235,370` deduplicated URLs, 22 debiased canonical host features) | CPU (`hist`) | `0.8478` | `0.9254` | `0.7000` | `0.7971` | `0.8754` |
| **`email_detector`** (DistilBERT `v1.0.0`) | `drorrabin/phishing_emails-data` (`16,000` stratified unique emails: 11,200 / 2,400 / 2,400) | RTX 3050 6GB (`fp16`) | `0.9979` | `0.9972` | `0.9982` | `0.9977` | `0.99998` |
| **`anomaly_detector`** (Isolation Forest `v1.0.0`) | Synthetic Authorized Activity Baseline (`4,000` train / `1,000` labeled test — *synthetic*) | CPU | `0.9670` | `0.8584` | `1.0000` | `0.9238` | `1.0000` |

> **Important ML Bias Audit Finding (UCI PhiUSIIL):**  
> During smoke testing, an initial raw-URL XGBoost model achieved `0.9980` F1 on PhiUSIIL's test split **but** falsely flagged `https://docs.python.org/3/library/urllib.parse.html` as `99.99%` phishing. Our dataset audit revealed a severe collection bias in PhiUSIIL: **100%** of legitimate rows use `https://www.` and **0%** contain path slashes, whereas phishing rows contain paths (`59.7%`).  
> Switching to **22 `www.`-stripped canonical host features** eliminated the shortcut artifact: `https://github.com/fastapi/fastapi` scores `19.79` (`legitimate`) and `https://www.wikipedia.org/wiki/Cybersecurity` scores `19.13` (`legitimate`), while `http://198.51.100.42/secure-login/verify-account.php` scores `99.97` (`phishing`) and `http://paypal-verify-account.top/login` scores `99.89` (`phishing`).

---

## Explainable Risk Engine

`backend/app/ai/risk_engine.py` combines available normalized signals (`0–100`):

```text
Risk = 0.35(URL) + 0.30(Email) + 0.20(Threat Intelligence) + 0.15(Behavior)
```

- Missing or unavailable signals are **excluded** and weights are re-normalized across available signals — missing evidence is **never** treated as zero risk.
- Severity bands (configurable): `0–24` Low, `25–49` Moderate, `50–74` High, `75–100` Critical.
- Risk severity, model confidence, and evidence strength (`limited` / `moderate` / `strong`) are reported separately.

---

## Security Architecture

- **Authentication:** Argon2id password hashing, short-lived JWT access tokens, rotating hashed refresh tokens revoked on logout, RBAC (`admin`, `analyst`, `viewer`), audit logging.
- **SSRF & URL Safety:** Submitted suspicious URLs are **never** automatically visited or fetched. Private, loopback, link-local, multicast, and reserved IPs are blocked before any optional outbound threat-intel lookup.
- **Safe File Handling:** Allowlist of plain-text extensions (`.txt`, `.eml`, `.csv`, `.json`, `.log`, `.md`), 5 MB size cap, binary magic-byte rejection (`MZ`, `\x7fELF`, ZIP, etc.), null-byte checks. Uploaded files are never executed.
- **Prompt-Injection Defense:** AI Copilot wraps untrusted email/URL/log context inside `<UNTRUSTED_EVIDENCE>` boundaries and flags instruction-override patterns.
- **API Hardening:** Security headers (`X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`), CORS allowlist, sliding-window rate limiting, body-size limits, secrets strictly in backend env vars.

---

## Installation & Running Locally

### Prerequisites
- Python 3.11+ (tested on Python 3.14.7)
- Node.js 20+ and npm (tested on Node v24.19.0 / npm 11.17.0)
- Optional: NVIDIA GPU + CUDA PyTorch wheel for faster DistilBERT fine-tuning
- Optional: Docker & Docker Compose for PostgreSQL production deployment

### 1. Backend Setup

```bash
cd backend
python -m venv .venv
```

Activate the virtual environment:

- **Windows PowerShell:**
  ```powershell
  .venv\Scripts\Activate.ps1
  ```
- **Linux / macOS:**
  ```bash
  source .venv/bin/activate
  ```

Install dependencies and initialize environment & database:

```bash
python -m pip install --upgrade pip
pip install -r requirements.txt
cp .env.example .env    # On Windows PowerShell: Copy-Item .env.example .env
alembic upgrade head
```

### 2. Train AI Models (Optional if artifacts already exist)

Train all three models together:

```bash
python -m app.ai.train_all
```

Or train each model individually:

```bash
python -m app.ai.url_detector.train
python -m app.ai.email_detector.train
python -m app.ai.anomaly_detector.train
```

To rebuild the unified report from existing per-model JSON reports:

```bash
python scripts/rebuild_training_report.py
```

### 3. Start Backend Server

```bash
uvicorn app.main:app --reload --port 8000
```

- API Root: `http://127.0.0.1:8000`
- Health Check: `http://127.0.0.1:8000/health`
- Interactive OpenAPI Docs: `http://127.0.0.1:8000/docs`

### 4. Start Frontend Development Server

In a second terminal:

```bash
cd frontend
npm install
npm run dev
```

- Web Application: `http://localhost:5173` (proxies `/api` and `/health` to `http://127.0.0.1:8000`)

### Demo Credentials (seeded automatically when `SEED_DEMO_DATA=true`)

| Role | Email | Password |
|---|---|---|
| Analyst | `analyst@lynxai.dev` | `LynxAnalyst!2026ChangeMe` |
| Admin | `admin@lynxai.dev` | `LynxAdmin!2026ChangeMe` |

> Change these credentials in `backend/.env` before any shared or production deployment.

---

## Docker Compose (PostgreSQL Production Stack)

```bash
# Set SECRET_KEY and POSTGRES_PASSWORD in a root .env file first
export SECRET_KEY="$(python -c 'import secrets; print(secrets.token_urlsafe(48))')"
docker compose up --build -d
```

- Frontend (Nginx): `http://localhost:8080`
- Backend API: `http://localhost:8000`
- Pre-trained model weights are mounted read-only from `./backend/app/ai/*/model` rather than baked into container images.

---

## Running Automated Tests

```bash
# Backend pytest suite (15 tests covering auth, SSRF, ML inference, files, incidents, copilot, reports)
cd backend
.venv/Scripts/python.exe -m pytest -v tests/test_lynx_api.py

# Frontend typecheck, lint, unit tests, and production build
cd frontend
npm run typecheck
npm run lint
npm run test
npm run build
```

---

## Hackathon Presentation Overview

- **Problem:** Individuals, startups, and campus IT teams face phishing URLs, AI-generated social engineering emails, and anomalous account events without enterprise SOC budgets or explainable triage tools.
- **Solution:** LYNX AI integrates three genuine, locally hosted ML/NLP models (XGBoost, DistilBERT, Isolation Forest) with an explainable multi-signal Risk Engine, interactive Threat Relationship Graph, incident lifecycle management, evidence-grounded Copilot, and safe defense simulator — usable with zero paid API keys.
- **Judge Demo Flow (3 Minutes):**
  1. Sign in via the **Demo Analyst Account** button on `/login`.
  2. Explore live metrics and synthetic walkthrough records on **Overview** (toggle *Real Data Only*).
  3. Scan a suspicious URL on **URL Intelligence** and inspect **TreeSHAP** contributions.
  4. Analyze a phishing email on **Email Intelligence** using **DistilBERT**.
  5. Score an off-hours authentication burst in **Behavioral Monitoring** (**Isolation Forest**).
  6. Trace correlated indicators in the **Threat Relationship Graph**.
  7. Run a tabletop scenario in the **Cyber Defense Simulator**, ask the **AI Copilot**, escalate an **Incident**, and download a **PDF Report**.
- **Known Limitations:**
  - Canonical host-only URL classification ignores path lures hosted on legitimate platforms (e.g., compromised repos/forms) — combine with path cues and threat intelligence.
  - DistilBERT fine-tuned on a stratified 16,000-email subset of `drorrabin/phishing_emails-data` (`max_length=256`); urgent legitimate emails may still elevate risk scores.
  - Isolation Forest is trained and benchmarked on **synthetic** authorized activity logs; enterprise deployments must re-baseline on real authorized telemetry.
  - External threat-intelligence providers (URLhaus, PhishTank, VirusTotal) and LLM APIs (Gemini, OpenAI) require optional API keys in `backend/.env`.
  - Docker Compose configuration is included, though Docker Desktop was not installed in the build environment to run a container build test.
- **Future Improvements:** CIC-IDS2017 network intrusion model, probability calibration (Platt/isotonic scaling), Playwright end-to-end browser tests, WebSocket push alert stream, and Redis-backed distributed rate limiting.

---

## License

MIT License — see [`LICENSE`](LICENSE).
