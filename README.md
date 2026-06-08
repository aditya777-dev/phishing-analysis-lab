<div align="center">

# Phishing Analysis Lab

**Automated phishing email triage — from raw `.eml` to scored threat report in one pipeline.**

[![Python](https://img.shields.io/badge/Python-3.11-blue?logo=python)](https://python.org)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.136-009688?logo=fastapi)](https://fastapi.tiangolo.com)
[![React](https://img.shields.io/badge/React-18-61DAFB?logo=react)](https://react.dev)
[![Docker](https://img.shields.io/badge/Docker-Compose-2496ED?logo=docker)](https://docker.com)
[![License](https://img.shields.io/badge/License-MIT-green)](LICENSE)

</div>

---

## Overview

This lab project builds a full-stack phishing analysis platform that accepts a raw email file, extracts every observable (headers, URLs, attachments), enriches them against public threat-intel APIs, detonates suspicious files inside an isolated CAPEv2 sandbox, and produces a composite risk score with a downloadable STIX 2.1 bundle.

Everything runs as a set of Docker services — no manual setup required beyond a `.env` file.

---

<h2>Architecture</h2>

```
Browser (React) ──► FastAPI :9000 ──► Celery Workers ──► Analysis Modules
                        │                    │
                        │            ┌───────┴──────────┐
                        │            │                  │
                        │       URL Analyzer      Sandbox Detonator
                        │     (Playwright +      (CAPEv2 + YARA +
                        │    VirusTotal /          seccomp)
                        │    URLScan /
                        │    AbuseIPDB)
                        │
                   PostgreSQL ◄── Alembic migrations
                   Redis (task broker)
```

<table>
<tr>
  <th>Service</th>
  <th>Container</th>
  <th>Role</th>
</tr>
<tr>
  <td><b>FastAPI</b></td>
  <td><code>pa-api :9000</code></td>
  <td>REST layer — upload, status, report, STIX endpoints</td>
</tr>
<tr>
  <td><b>Celery Worker</b></td>
  <td><code>pa-worker</code></td>
  <td>Async task executor (4 concurrent workers)</td>
</tr>
<tr>
  <td><b>React Frontend</b></td>
  <td><code>pa-frontend :3000</code></td>
  <td>Analyst dashboard — upload, monitor, review results</td>
</tr>
<tr>
  <td><b>PostgreSQL 15</b></td>
  <td><code>pa-postgres :5432</code></td>
  <td>Persistent store for submissions, results, reports</td>
</tr>
<tr>
  <td><b>Redis 7</b></td>
  <td><code>pa-redis :6379</code></td>
  <td>Celery broker + result backend</td>
</tr>
</table>

---

<h2>Features</h2>

<details>
<summary><b>Email Parsing & Header Heuristics</b></summary>

- Parses raw `.eml` files — headers, body (HTML + plain text), and attachments
- SPF / DKIM / DMARC validation via `pyspf` and `dkimpy`
- Heuristic flags: Reply-To mismatch, display-name spoofing, urgency keywords, anchor-text domain mismatch, suspicious TLDs

</details>

<details>
<summary><b>URL Analysis</b></summary>

- Headless Chromium (Playwright) captures final redirect chain and screenshots
- VirusTotal URL scan — positives contribute directly to risk score
- URLScan.io verdict lookup
- AbuseIPDB confidence score per resolved IP
- WHOIS domain age check (domains < 30 days old are weighted heavily)

</details>

<details>
<summary><b>Attachment Sandbox</b></summary>

- Files submitted to a CAPEv2 instance running inside a seccomp-restricted container
- YARA rules detect: suspicious TLD URLs, PowerShell downloaders, malicious macros
- CAPE behavioral signatures parsed and scored
- SHA-256 deduplication before detonation

</details>

<details>
<summary><b>Threat Scoring</b></summary>

Composite integer score built from weighted signals:

| Signal | Points |
|---|---|
| SPF fail | 20 |
| DKIM fail | 20 |
| DMARC fail | 15 |
| Reply-To / display-name spoof | 15 each |
| VirusTotal positives | 25 – 50 |
| Domain age < 30 days | 15 |
| URLScan malicious verdict | 35 |
| AbuseIPDB confidence ≥ 25 | up to 25 |
| YARA rule hit | 30 per rule |
| CAPE behavioral signatures | up to 40 |

**Verdicts:** `clean` (< 25) · `suspicious` (25 – 49) · `malicious` (≥ 50)

</details>

<details>
<summary><b>IOC Export</b></summary>

- IOC collector normalises all indicators (IPs, URLs, file hashes, domains)
- STIX 2.1 bundle serialised via `stix2` library
- HTML and PDF report generation
- All artefacts served as static files from the API

</details>

---

<h2>Quick Start</h2>

### 1. Clone and configure

```bash
git clone https://github.com/aditya777-dev/phishing-analysis-lab.git
cd phishing-analysis-lab
cp .env.example .env   # fill in your API keys
```

### 2. `.env` variables

```env
DATABASE_URL=postgresql://pa:pa_secret@localhost:5432/phishing_analysis
REDIS_URL=redis://localhost:6379/0
VT_API_KEY=<your VirusTotal API key>
ABUSEIPDB_API_KEY=<your AbuseIPDB key>
URLSCAN_API_KEY=<your URLScan key>
```

### 3. Start all services

```bash
docker compose up --build
```

Migrations run automatically on first start. The stack is healthy when you see `pa-api` log `Application startup complete`.

| Endpoint | URL |
|---|---|
| Frontend | http://localhost:3000 |
| API docs | http://localhost:9000/docs |

### 4. Run without Docker (development)

```bash
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt
playwright install chromium

alembic upgrade head
uvicorn api.main:app --reload --port 9000 &
celery -A ingestion.tasks worker --include=ingestion.url_tasks,ingestion.report_tasks --loglevel=info
```

---

<h2>API Reference</h2>

<table>
<tr><th>Method</th><th>Path</th><th>Description</th></tr>
<tr>
  <td><code>POST</code></td>
  <td><code>/upload</code></td>
  <td>Upload a <code>.eml</code> file. Returns <code>submission_id</code> and queued task IDs.</td>
</tr>
<tr>
  <td><code>GET</code></td>
  <td><code>/submissions</code></td>
  <td>List all submissions with score and verdict.</td>
</tr>
<tr>
  <td><code>GET</code></td>
  <td><code>/submission/{id}</code></td>
  <td>Full result for one submission — URL analysis, flags, score.</td>
</tr>
<tr>
  <td><code>POST</code></td>
  <td><code>/report/{id}</code></td>
  <td>Trigger report generation (async Celery task).</td>
</tr>
<tr>
  <td><code>GET</code></td>
  <td><code>/report/{id}</code></td>
  <td>Fetch report metadata and download paths (HTML, PDF, STIX).</td>
</tr>
</table>

Interactive docs available at `/docs` (Swagger UI) and `/redoc`.

---

<h2>Project Structure</h2>

```
phishing-analysis-lab/
├── api/                    # FastAPI app — routes, models, schemas
├── ingestion/              # Email loader, parser, Celery tasks, scoring
├── analysis/               # URL analyzer, IOC collector, STIX exporter, report builder
├── sandbox/                # CAPEv2 detonator + YARA rules
├── alembic/                # Database migrations (5 phases)
├── frontend/               # React 18 + TypeScript + Tailwind dashboard
├── tests/                  # pytest suite — ingestion, URL, sandbox, scoring, reporting
├── docker-compose.yml
├── Dockerfile              # API + worker image
├── Dockerfile.sandbox      # Isolated sandbox image with seccomp profile
├── seccomp-default.json    # Sandbox syscall allowlist
└── requirements.txt
```

---

<h2>Testing</h2>

```bash
source venv/bin/activate
pytest tests/ -v
```

Test modules cover: email ingestion, URL analysis, sandbox detonation, threat scoring, and report generation. A real `.eml` fixture is included at `tests/fixtures/test_phishing.eml` for end-to-end smoke tests.

---

<h2>Lab Report</h2>

The full implementation walkthrough — environment setup, design decisions, API design, and phase-by-phase notes — is documented in [`Phishing_Analysis_Lab_Report.docx`](Phishing_Analysis_Lab_Report.docx). The pipeline architecture is also available as an SVG flowchart: [`phishing_analysis_project_flowchart.svg`](phishing_analysis_project_flowchart.svg).

---

<div align="center">
<sub>Built on Ubuntu 24.04 LTS · VMware Virtual Platform · June 2026</sub>
</div>
