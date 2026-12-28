# LYNX AI

### Intelligent Cyber Threat Detection & Autonomous Defense Platform

> **Detect. Understand. Predict. Defend.**

LYNX AI works like a security analyst for individuals, schools, startups and small businesses. It checks suspicious links, messages, files and account activity, explains the likely attack and what usually comes next, connects related findings, and responds by opening incidents and maintaining a blocklist.

---

## Key Features & Pages

| Page | Route | What it does |
|---|---|---|
| **Home** | `/` | One box for a link, message, file or security log. It works out which one it is and never opens the link |
| **Result** | `/check/:id` | A plain answer, buttons (block or undo, report, "I already clicked it", ask), what to do and why. Scores, **XGBoost**/**DistilBERT** evidence and limits are under *Technical details* |
| **History** | `/history` | Past checks, with word search and four filters |
| **Cases** | `/incidents` | Problems to look into: start, mark as solved, false alarm, assign, notes and change log |
| **Blocked sites** * | `/defense` | Block, unblock, approve or ignore. Automatic, ask-first or off, plus a feed for DNS filters and firewalls |
| **Get help** | `/copilot` | Answers in plain language from saved checks. Uses Gemini, OpenAI or a local LLM when configured, built-in guidance otherwise |
| **Practice** | `/simulator` | 5 made-up attacks scored by the real models |
| **Settings** | `/settings` | Your details, text size, people (administrators), and technical information |
| *More tools* * | `/stats` `/scanner` `/intelligence` `/graph` `/behavior` `/reports` | Statistics, link and message checked together, address look-up (URLhaus, PhishTank, VirusTotal when configured), connections map, account activity (**Isolation Forest**), PDF/JSON reports |

\* Analysts and administrators only. The search box at the top finds checks, cases and pages, and checks a pasted link.

---

## Colours

Mostly white, then red and green, each as one flat tone. Gold is used for two things only: "suspicious" (or high urgency) labels, and the thin marker on the current page. They are defined once in `frontend/tailwind.config.js`, and colours outside that list do not exist in the build. Red marks danger, green marks safe and the main buttons. Every result also has its own icon and words, so nobody has to rely on colour.

---

## Technology Stack

- **Frontend:** React 18, TypeScript, Vite, Tailwind CSS, Lucide React, React Router, TanStack Query, React Hook Form, Zod, Recharts, React Flow (`@xyflow/react`), Vitest, ESLint
- **Backend:** Python 3.11+ (tested on 3.13), FastAPI, Pydantic v2, SQLAlchemy 2, Alembic, SQLite (local dev default) / PostgreSQL (Docker Compose), JWT + refresh-token rotation, Argon2id (`argon2-cffi`), HTTPX, ReportLab, Pytest
- **AI / ML:** PyTorch (CUDA 12.6 tested on RTX 3050 6GB; CPU-compatible default), Hugging Face Transformers & Datasets, XGBoost (native TreeSHAP `pred_contribs`), Scikit-learn, Pandas, NumPy, Joblib, SHAP, Matplotlib, Seaborn

---

## Model Results

Measured on data kept out of training. Full report: [`backend/reports/model_training_report.md`](backend/reports/model_training_report.md).

| Model | Training data | Accuracy | Precision | Recall | F1 | ROC-AUC |
|---|---|---|---|---|---|---|
| Links (`url_detector`, XGBoost) | UCI PhiUSIIL, Cisco Umbrella, two Kaggle link lists | 0.815 | 0.953 | 0.430 | 0.592 | 0.815 |
| Messages (`email_detector`, DistilBERT) | Six public email collections, a Kaggle 300k collection, synthetic templates of modern fraud | 0.964 | 0.976 | 0.956 | 0.966 | 0.989 |
| Account activity (`anomaly_detector`, Isolation Forest) | Synthetic activity only | 0.967 | 0.858 | 1.000 | 0.924 | 1.000 |

The link row is the model alone. With the domain rules the app uses, 34% of unseen phishing sites are flagged and 61% get at least a caution. On the harder Kaggle links it is 30% and 46%.

### Security logs (`log_detector`)

Upload one of these on **Home**. The app recognises the file by its columns, or by the request lines of a web server log, and picks the matching model.

| File | Training data | Accuracy | Precision | Recall | F1 | ROC-AUC | False alarms |
|---|---|---|---|---|---|---|---|
| Network traffic (`cic_flow`) | CIC-IDS2017, corrected CIC-IDS2017 and CSE-CIC-IDS2018 | 0.998 | 0.987 | 0.997 | 0.992 | 1.000 | 0.2% |
| Smart-device traffic (`iot_flow`) | CIC-IoT2023 | 0.954 | 0.999 | 0.951 | 0.974 | 0.993 | 0.8% |
| Network traffic, UNSW columns (`unsw_flow`) | UNSW-NB15 | 0.917 | 0.950 | 0.886 | 0.917 | 0.977 | 5.0% |
| Connection records, KDD columns (`nsl_kdd`) | NSL-KDD | 0.818 | 0.968 | 0.705 | 0.815 | 0.967 | 3.1% |
| Website visits (`web`) | Two SQL injection sets, one XSS set, ordinary web addresses | 0.998 | 0.992 | 0.995 | 0.993 | 0.999 | 0.1% |
| Server activity (`host_log`) | BETH | 0.910 | 0.971 | 0.921 | 0.945 | 0.937 | 14.5% |
| Memory scan tables (`memory_scan`) | CIC-MalMem-2022 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 0.1% |
| Android app tables (`android_app`) | Drebin-215 | 0.969 | 0.956 | 0.912 | 0.934 | 0.992 | 1.3% |

A file is judged as a whole: as many flagged rows as the model normally gets wrong give "probably fine", clearly more give a warning.

### Known limitations

- **Links:** many phishing sites are not flagged from the address alone. A hacked but otherwise normal website looks safe. A low score never proves that a link is safe.
- **Emails:** on 94 messages written by hand and never trained on, 36 of 44 fraud messages were flagged, and so were 4 of 50 ordinary ones. Requests to change bank details that carry no link or pressure are often missed. The cut-off was chosen on these messages and the table's own test data, so both figures are slightly optimistic. Ordinary mail from the Kaggle collection was wrongly flagged 38% of the time by version 2.0.0 and 2% now.
- **Network logs come from laboratories.** A model trained on the 2018 network and tested on the 2017 one caught 69% of attack rows with 2.0% false alarms: scans 73%, DDoS 65%, password guessing 42%, botnet 1%. Expect that on a new network, not the table.
- **Smart devices:** password guessing, web attacks and scans are caught less than half the time.
- **NSL-KDD** is traffic from 1998 and is only useful for coursework files. **Drebin** holds apps from 2010 to 2012.
- **Memory scans** came from a few near-identical virtual machines, so that score is far too optimistic for real computers.
- The log models read tables made by CICFlowMeter, VolMemLyzer and similar tools. They do not read packet captures, programs, APK files or memory dumps.
- **Activity:** tested on synthetic data only.
- English only. Scores are not probabilities.
- **Licences:** the [email collection](https://github.com/rokibulroni/Phishing-Email-Dataset) states no licence, and several Kaggle and CIC/UNSW sets are for research. Check each dataset's page before commercial use.

---

## How a Scan Works

1. **Detect.** The link, message, file or activity is scored from 0 to 100. Links inside messages and files are checked too.
2. **Understand.** The likely attack is named and explained, with the evidence. Earlier findings that share a website, sender, account or IP address are listed.
3. **Predict.** "What usually happens next" comes from a written playbook with MITRE ATT&CK references (`app/services/playbook.py`). It is not a machine-learned forecast.
4. **Defend.** See Autonomous Defense below.

```text
Risk = 0.35(URL) + 0.30(Email) + 0.20(Threat Intelligence) + 0.15(Behavior)
       but never below 85% of the strongest suspicious signal (50 or more)
```

- Signals that were not supplied are left out and the weights re-normalised.
- If a model cannot run, the scan fails with "Not checked". It is never shown as low risk.
- Severity bands: `0-24` Low, `25-49` Moderate, `50-74` High, `75-100` Critical.

---

## Autonomous Defense

| Mode | What happens |
|---|---|
| **Automatic** (default) | Opens incidents, and blocks a dangerous website when a rule or the message agrees with the model. Everything else waits for a person. |
| **Ask first** | Suggests blocks. A person approves each one. |
| **Off** | Scores and explains only. |

- Every block can be undone, and an undone or dismissed block is not repeated.
- Well-known domains cannot be blocked. On shared hosting only the exact link is blocked.
- Senders, accounts and source IPs from activity logs are only suggested.
- Scans by viewers can only suggest blocks.

**What it does not do:** LYNX AI does not control your network by itself. Its own scans use the blocklist immediately. To stop people opening a site, set `BLOCKLIST_FEED_TOKEN` and subscribe your DNS filter or firewall to:

```text
https://<your-server>/api/v1/defense/feed/hosts?token=<token>    # Pi-hole, AdGuard Home
https://<your-server>/api/v1/defense/feed/domains?token=<token>
https://<your-server>/api/v1/defense/feed/ips?token=<token>      # firewalls
```

---

## Security Architecture

- **Authentication:** Argon2id password hashing, short-lived JWT access tokens, rotating hashed refresh tokens revoked on logout, audit logging. New sign-ups are `viewer`: they can scan and see only their own results. `analyst` handles incidents and blocks. `admin` also manages people (Settings).
- **Demo accounts:** Exist only while `SEED_DEMO_DATA=true`, which is refused when `APP_ENV=production`. Turning it off disables demo accounts that still use the public passwords.
- **SSRF & URL Safety:** Submitted suspicious URLs are **never** automatically visited or fetched. Private, loopback, link-local, multicast, and reserved IPs are blocked before any optional outbound threat-intel lookup.
- **Safe File Handling:** Allowlist of plain-text extensions (`.txt`, `.eml`, `.csv`, `.json`, `.log`, `.md`), 25 MB size cap for security logs (`MAX_LOG_UPLOAD_SIZE_MB`) and 5 MB for everything else, binary magic-byte rejection (`MZ`, `\x7fELF`, ZIP, etc.), null-byte checks. Uploaded files are never executed.
- **Prompt-Injection Defense:** AI Copilot wraps untrusted content inside `<UNTRUSTED_EVIDENCE>`, escapes it so it cannot close that tag, and flags instruction-override patterns.
- **API Hardening:** Security headers (`X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`), CORS allowlist, sliding-window rate limiting, body-size limits, secrets strictly in backend env vars.

---

## Installation & Running Locally

### Prerequisites
- Python 3.11+ (tested on Python 3.13)
- Node.js 22+ and npm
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

Train everything:

```bash
python -m app.ai.train_all
```

Or train each model individually:

```bash
python -m app.ai.url_detector.train
python -m app.ai.email_detector.train
python -m app.ai.anomaly_detector.train
python -m app.ai.log_detector.prepare   # once, reads the archives
python -m app.ai.log_detector.train     # or add names, for example: web nsl_kdd
```

The Kaggle archives go in `backend/datasets/kaggle/<owner>_<dataset>.zip`. The names are in `log_detector/prepare.py`, `log_detector/train.py`, `log_detector/web.py`, `url_detector/train.py` and `email_detector/train.py`. The two link lists and the Kaggle mail are optional, the log sets are not. The archives are about 13 GB and are not part of this project.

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

> These passwords are public. For real use set `SEED_DEMO_DATA=false`, `BOOTSTRAP_ADMIN_EMAIL` and `BOOTSTRAP_ADMIN_PASSWORD`.

---

## Docker Compose (PostgreSQL Production Stack)

```bash
# All five are required (or put them in a root .env file)
export POSTGRES_PASSWORD="choose-a-database-password"
export BOOTSTRAP_ADMIN_EMAIL="you@example.org"
export BOOTSTRAP_ADMIN_PASSWORD="three-random-words"
export APP_ENV=production
export SECRET_KEY="$(python -c 'import secrets; print(secrets.token_urlsafe(48))')"
docker compose up --build -d
```

- Frontend (Nginx): `http://localhost:8080`
- Backend API: `http://localhost:8000` (this machine only)
- Pre-trained model weights are mounted read-only from `./backend/app/ai/*/model` rather than baked into container images.

---

## Running Automated Tests

```bash
# Backend (all trained models must be present)
cd backend
python -m pytest tests

# Frontend typecheck, lint, unit tests, and production build
cd frontend
npm run typecheck
npm run lint
npm run test
npm run build
```

---

## Hackathon Presentation Overview

- **Problem:** Individuals, startups, and campus IT teams face phishing URLs, AI-generated social engineering emails, and anomalous account events without a security team.
- **Solution:** LYNX AI runs its own locally hosted models for links, messages, account activity and security logs (XGBoost, DistilBERT, Isolation Forest, logistic regression) with an explainable multi-signal Risk Engine, interactive Threat Relationship Graph, incident lifecycle management, evidence-grounded Copilot, and safe defense simulator — usable with zero paid API keys.
- **Judge Demo Flow (3 Minutes):**
  1. On `/login`, choose **Try the demo account** and sign in.
  2. Paste `http://paypa1-secure-login.top/verify` into the box on **Home**. Show the answer and the automatic block, then press **Undo**.
  3. Press **I already clicked it**, then open **Technical details** to show the evidence and **TreeSHAP** values.
  4. Press **Check something else** and paste a scam message. Report it, open the **Case** and mark it as solved.
  5. Type `paypa1` in the search box at the top.
  6. Ask **Get help** a question, try a **Practice** attack, and under **More tools** show **Statistics**, **Connections** and **Reports**.
- **Known Limitations:** see *Model Results* above. The Docker images were not test-built.
- **Future Improvements:** Probability calibration (Platt/isotonic scaling), Playwright end-to-end browser tests, WebSocket push alert stream, and Redis-backed distributed rate limiting.

---

## License

MIT License — see [`LICENSE`](LICENSE).
