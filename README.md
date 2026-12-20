# CanaryGrid — AI Deception Honeypot

![Tests](https://github.com/zuber0708/canarygrid-ai-honeypot/actions/workflows/tests.yml/badge.svg)
![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-009688?logo=fastapi&logoColor=white)
![scikit-learn](https://img.shields.io/badge/scikit--learn-F7931E?logo=scikitlearn&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-ready-2496ED?logo=docker&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-green)

**CanaryGrid is a deception-based cybersecurity system that traps attackers with fake assets, then uses machine learning to classify their intent, score risk and map behaviour to MITRE ATT&CK.**

Instead of only blocking known attacks, CanaryGrid creates a believable decoy surface — a fake admin login, `.env` file, database backup, internal API and planted canary tokens. Every interaction becomes behavioural evidence. A Random Forest model analyses the request and the wider session to infer whether the actor is performing reconnaissance, attacking credentials, exploiting the application, exfiltrating data, or simply visiting normally.

> **Core idea:** real users should never touch the decoys. When someone does, CanaryGrid turns that interaction into a high-fidelity security signal.

![CanaryGrid architecture](docs/architecture.svg)

## Why this project is different

Most student security projects scan a system or classify a static dataset. CanaryGrid combines four ideas in one working product:

1. **Cyber deception** — fake credentials, files, APIs and canary tokens designed to be discovered.
2. **Behavioural AI** — request-level and session-level features classify attacker intent.
3. **Threat intelligence context** — each prediction includes confidence, risk, explanation and MITRE ATT&CK mapping.
4. **SOC-style investigation** — live timeline, session ranking, intent distribution and downloadable incident reports.

## Features

### Decoy surface

- Fake internal portal and administrator login
- Decoy `/.env`, `/backup.sql`, `/.git/config` targets and internal configuration API
- Fake user-directory API
- Search, file-download and network-tool endpoints that safely capture attack payloads
- Four planted canary tokens representing cloud keys, database backups, internal API keys and sensitive documents
- Catch-all route that records probing of unknown paths

### AI intent classification

The model classifies each event into one of five intents:

| Intent | Meaning | MITRE ATT&CK |
|---|---|---|
| `benign` | Normal-looking visitor behaviour | — |
| `reconnaissance` | Scanning and discovery of exposed resources | T1595 Active Scanning |
| `credential_attack` | Brute force or credential stuffing | T1110 Brute Force |
| `exploitation` | SQLi, XSS, traversal or command-injection behaviour | T1190 Exploit Public-Facing Application |
| `data_exfiltration` | Accessing secrets, backups or planted canaries | T1041 Exfiltration Over C2 Channel |

### Behavioural feature engineering

Each prediction uses 18 features, including:

- Sensitive-path score and canary-token trigger
- Payload length and Shannon entropy
- SQL injection, XSS, path-traversal and command-injection indicators
- Bot and known-scanner User-Agent signals
- Login-attempt and common-password indicators
- Session event count, unique paths, login attempts and sensitive hits
- Rapid-request behaviour

### Investigation dashboard

- Live event timeline with explanations
- Highest-risk attacker sessions
- Intent distribution
- Planted-canary inventory
- One-click safe attack simulations:
  - Reconnaissance
  - Credential attack
  - Exploitation
  - Canary exfiltration
  - Benign visitor
- HTML and JSON incident-report downloads
- Model-card metrics and feature importance

### Privacy and safety by design

- All decoy organisations, credentials and documents are synthetic.
- Submitted passwords are **never stored in plaintext**.
- Only password length, common-password status and a one-way fingerprint are retained.
- Raw payloads are not stored; CanaryGrid stores length, entropy and attack-pattern indicators.
- Forwarded IP headers are ignored unless the operator explicitly trusts a proxy.
- Optional `CANARYGRID_ADMIN_TOKEN` protects the dashboard and API.
- Docker image runs as a non-root user.

## Model performance

The classifier is trained at startup from a deterministic synthetic honeypot-session dataset so the repository is reproducible without committing a binary model file.

| Metric | Result |
|---|---:|
| Synthetic sessions | 4,500 |
| Behavioural features | 18 |
| Accuracy | 96.8% |
| Macro F1 | 96.8% |

> These metrics demonstrate the ML pipeline on synthetic data. They are **not** a claim of production detection accuracy against real attackers.

Inspect the full model card, confusion matrix and feature importance:

```bash
python scripts/train_model.py
# or, while the server is running:
curl http://localhost:8000/api/model
```

## Quick start

### Local

```bash
git clone https://github.com/zuber0708/canarygrid-ai-honeypot.git
cd canarygrid-ai-honeypot
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --reload
```

Open:

- Decoy portal: <http://localhost:8000/>
- Investigation dashboard: <http://localhost:8000/dashboard>
- API documentation: <http://localhost:8000/docs>

### Docker

```bash
docker compose up --build
```

Then open <http://localhost:8000/dashboard> and run an attack simulation.

## Demo flow

1. Open the dashboard.
2. Click **Reconnaissance** and watch the session probe sensitive paths.
3. Click **Credential attack** and inspect repeated login behaviour.
4. Click **Exploitation** to generate SQLi, XSS, traversal and command-injection indicators.
5. Click **Canary exfiltration** and observe the critical risk score when planted tokens are accessed.
6. Download the HTML incident report.

A generated example is available in [`docs/sample-report.json`](docs/sample-report.json).

## API

| Method | Endpoint | Purpose |
|---|---|---|
| `GET` | `/health` | Service health |
| `GET` | `/dashboard` | Investigation dashboard |
| `GET` | `/api/stats` | Event, session and canary statistics |
| `GET` | `/api/events` | Recent classified events |
| `GET` | `/api/sessions` | Highest-risk sessions |
| `GET` | `/api/model` | Model metrics and feature importance |
| `POST` | `/api/simulate/{scenario}` | Run a safe synthetic attack scenario |
| `GET` | `/api/report.json` | JSON incident report |
| `GET` | `/api/report.html` | Downloadable HTML incident report |
| `DELETE` | `/api/events` | Clear captured events |
| `GET` | `/canary/{token_id}` | Trigger a planted canary token |

## Architecture

```text
Attacker / simulator
        │
        ▼
Decoy surface ── fake login, .env, backup, APIs, canary tokens
        │
        ▼
Feature engineering ── request + session behaviour
        │
        ▼
Random Forest intent classifier
        │
        ├── intent + confidence
        ├── risk score + explanation
        └── MITRE ATT&CK mapping
        │
        ▼
SQLite event store ── dashboard, sessions, timeline, reports
```

## Project structure

```text
canarygrid-ai-honeypot/
├── app/
│   ├── features.py      # Feature engineering, synthetic data, ML classifier
│   ├── main.py          # FastAPI decoys, dashboard and API routes
│   ├── report.py        # HTML incident report
│   ├── simulator.py     # Safe attack scenarios
│   └── storage.py       # SQLite event/session storage
├── docs/
│   ├── architecture.svg
│   └── sample-report.json
├── scripts/
│   └── train_model.py   # Print model card and evaluation metrics
├── static/              # Dashboard CSS and JavaScript
├── templates/           # Dashboard template
├── tests/               # Automated tests
├── Dockerfile
├── docker-compose.yml
└── SECURITY.md
```

## Testing

```bash
pip install -r requirements-dev.txt
pytest -q
```

The test suite verifies model metrics, exploitation classification, password non-storage, canary triggering, attack simulation, dashboard rendering and report generation. GitHub Actions runs the suite on Python 3.11 and 3.12.

## Configuration

| Environment variable | Purpose |
|---|---|
| `CANARYGRID_DB` | SQLite database path |
| `CANARYGRID_ADMIN_TOKEN` | Optional token required in the `X-Admin-Token` header for dashboard/API access |
| `CANARYGRID_TRUST_PROXY` | Set to `1` only behind a trusted reverse proxy to use `X-Forwarded-For` |

## Limitations and future work

- The current model is trained on synthetic behaviour; real deployment would require labelled honeypot telemetry and continuous evaluation.
- CanaryGrid is an HTTP deception lab, not a full network honeypot for SSH, SMB, RDP or database protocols.
- Future versions could add protocol honeypots, GeoIP/ASN enrichment, threat-intelligence feeds, alert webhooks, graph-based session analysis and adaptive decoy generation.
- A public honeypot can attract hostile traffic and should be isolated from production systems.

## Author

Built by **Zuber**, a final-year CSE student interested in cybersecurity, machine learning and secure software development.

- GitHub: [@zuber0708](https://github.com/zuber0708)
- LinkedIn: [Mohammad Zuber S M](https://www.linkedin.com/in/mohammadzuber-s-m-0b03a633b/)

## License

MIT — see [`LICENSE`](LICENSE).
