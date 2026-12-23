# SentinelAgent

**Cybersecurity Incident Detection, Investigation & Response System** — a local-first SOC platform built with FastAPI, SQLAlchemy, PostgreSQL/SQLite, and React/TypeScript.

SentinelAgent combines real-time synthetic telemetry streaming, hybrid rule-based + statistical/ML detection, evidence-backed investigations, AI incident report generation (Groq primary with Gemini fallback), Resend email escalation to an admin, Chronicle-style multi-lane timelines, source-IP classification/geo mapping, approval-gated response playbooks, an authorized Nmap network port scanner, and a SHA-256 hash-linked audit trail.

---

## Key Features

### 1. Live Event Monitoring & Hybrid Detection
- Real-time event ingestion (`POST /api/v1/events/ingest`) and continuous synthetic live simulator (`Start / Stop Live Simulation`).
- Server-Sent Events (SSE) live stream (`GET /api/v1/stream/events`) with automatic reconnect, time-window filters (`5m`, `15m`, `1h`, `24h`), severity distribution chart, and terminal-style event feed.
- Hybrid detection engine combining deterministic rules (high-risk actions, SSH brute-force bursts, privileged usernames, event severity) with 5-minute baseline statistical/ML anomaly scoring. Automatically deduplicates and opens/updates incidents.

### 2. Incidents, Investigation & Two-Person Response Workflow
- Synthetic SSH attack simulator (`brute_force`, `credential_stuffing`, `low_and_slow`, `benign_only`) for demo/testing.
- Evidence-based investigation records with curated local MITRE ATT&CK references (`T1110`, etc.).
- Two-person approval workflow: analysts propose actions, a **different** approver or admin approves, simulates execution into an integrity-hashed blocklist ledger, verifies, replays simulated traffic, and reconciles incident status.
- Similar historical incident matching (local-history fallback using title-token overlap, severity, and source IP).
- Database-backed SOC metrics and incident report exports in **JSON**, **Markdown**, and **CSV**.

### 3. AI Incident Reports (Groq & Gemini)
- Generates structured JSON incident reports (`AIReportPayload`) strictly from database evidence (detections, normalized events, investigation, and MITRE references).
- Uses **Groq Cloud** as the primary provider (default model: `openai/gpt-oss-120b` via `httpx`) and **Google Gemini** as the automatic fallback (default model: `gemini-3.5-flash-lite` via `httpx`), with secret-redacted HTTP error handling.
- Persists generated reports in `ai_incident_reports` and records `ai_report.generated` audit events.
- Accessible from the **Incidents & Response** tab (`Generate AI Report` / `Regenerate AI Report`).

### 4. Send Incident Report to Admin via Email (Resend API)
- **Send Report to Admin** button on the Incident Details panel (restricted to `analyst` and `admin` roles).
- Fetches the incident details, optional investigation summary, and latest saved AI investigation report directly from the backend and sends formatted HTML + plain-text emails (HTML-escaped, header-sanitized) through the **Resend API** (`POST https://api.resend.com/emails`).
- Admin recipient email is hardcoded in backend configuration (`ADMIN_REPORT_RECIPIENT_EMAIL` in `backend/app/core/config.py`) and is **never** exposed in API responses, audit events, or the frontend.
- Resend API credentials live in `.env` (`RESEND_API_KEY`, `RESEND_FROM_EMAIL`).
- Logs `report.emailed` audit events on success and isolates email failures so detection, investigation, and response workflows remain unaffected.
- Displays inline success/error feedback in the UI.

### 5. Chronicle Timeline & Source IP Geographic Mapping
- Multi-lane investigation timeline correlating **Security Events**, **Detections**, **Incident Updates**, and **Response Actions** with search, zoom controls, playhead scrubber, and event inspector.
- Source IP classification (`loopback`, `private`, `reserved`/RFC 5737, `public`, `invalid`) and SVG world-map view without fabricating coordinates when GeoIP data is unavailable.

### 6. Automated Response Playbooks (Simulation Only)
- Four predefined playbooks:
  - **SSH Brute-Force Response** (medium risk, approval required)
  - **Suspicious Login Response** (medium risk, approval required)
  - **Repeated Failed Authentication Response** (low risk, auto-approved)
  - **Potential Compromised Account Response** (high risk, approval required)
- Recommends playbooks based on incident detections, title, score, and severity; enforces two-person approval for gated playbooks and records `playbook.*` audit events.

### 7. Network Port Scanner (Nmap)
- Integrates the locally installed **Nmap** executable via `python-nmap` in an isolated backend service (`backend/app/services/network_scanner.py`).
- Dedicated SOC-style **Network Scanner** tab featuring:
  - Scan control console with target input, authorized target quick-pick chips, predefined scan profiles, and engine readiness indicator.
  - Live scan status bar with animated radar sweep progress, elapsed timer, and auto-polling while scans run.
  - Host summary KPI strip (hosts detected, open ports, filtered/closed counts, discovered services, duration).
  - Searchable, filterable port discovery table (`All` / `Open` / `Closed` / `Filtered`) with IP, port, protocol, service/version, and visual state badges (including `Key Service` markers on common admin/DB/file-sharing ports).
  - Expandable per-host breakdown cards and clickable scan history sidebar.
- Security safeguards:
  - Restricted strictly to localhost and explicitly allowlisted lab targets (`NMAP_ALLOWED_TARGETS`, default `127.0.0.1,localhost,::1`).
  - Predefined safe TCP connect profiles only (`quick`, `common_services`, `web_ports`, `db_ports`); arbitrary Nmap commands/arguments are rejected (`extra="forbid"`).
  - Rejects flag injection, shell metacharacters, CIDR sweeps, and public IPs.
  - Enforces timeouts via `--host-timeout` and `python-nmap`'s timeout parameter.
- Runs scans in background tasks, persists structured results in `network_scans` (portable SQLAlchemy types for PostgreSQL & SQLite), and records hash-chained audit events (`network_scan.started`, `network_scan.completed`, `network_scan.timeout`, `network_scan.failed`).

### 8. Security, RBAC & Audit Integrity
- Header-based operator authentication (`X-Operator-Key`) backed by SHA-256 hashed `OPERATOR_CREDENTIALS` (or demo personas when `DEMO_MODE=true`).
- Role-based access control across `analyst`, `approver`, and `admin`.
- SHA-256 hash-linked, sequence-numbered `audit_events` trail covering incidents, investigations, AI reports, email escalations, responses, playbooks, and network scans — with built-in chain verification and demo tamper-probe rollback.

---

## Requirements

- **OS:** Windows 11 (PowerShell) recommended (Linux/macOS also work manually)
- **Python:** 3.11+
- **Node.js:** 20+ and npm
- **Database:** PostgreSQL 15+ or SQLite (default in `.env.demo.example` for quick local dev/testing)
- **Nmap:** Installed locally and available on `PATH` (or at standard Windows paths / `NMAP_PATH`) for the Network Port Scanner

---

## Setup

1. **Configure environment variables:** Copy `.env.demo.example` to `.env` and fill in your values.
   ```powershell
   Copy-Item .env.demo.example .env
   ```
   Key variables:
   - `ENVIRONMENT=development`
   - `DEMO_MODE=true` (blocked automatically in `production`/`prod`)
   - `DATABASE_URL=sqlite:///./sentinelagent.db` (or `postgresql+psycopg://user:password@127.0.0.1:5432/sentinelagent`)
   - `OPERATOR_CREDENTIALS=[]` (JSON array of `{operator_id, role, name, key_sha256}` for non-demo keys)
   - `JWT_SECRET=<long-random-secret>`
   - `GROQ_API_KEY=<your-groq-key>` (primary AI report provider; optional model override `GROQ_MODEL`)
   - `GEMINI_API_KEY=<your-gemini-key>` (fallback AI report provider; optional model override `GEMINI_MODEL`)
   - `RESEND_API_KEY=<your-resend-key>` (required to send admin report emails)
   - `RESEND_FROM_EMAIL=SentinelAgent <onboarding@resend.dev>` (update if using a verified Resend domain)
   - `NMAP_PATH=` (optional explicit path to `nmap.exe`)
   - `NMAP_ALLOWED_TARGETS=127.0.0.1,localhost,::1` (comma-separated authorized lab allowlist)
   - `NMAP_SCAN_TIMEOUT_SECONDS=60`
   - `HINDSIGHT_ENABLED=false`

   > **Admin Email Recipient:** Set `ADMIN_REPORT_RECIPIENT_EMAIL` directly in `backend/app/core/config.py` (kept backend-only and never exposed to the frontend).

2. **Install backend dependencies:**
   ```powershell
   py -3.11 -m venv .venv
   .\.venv\Scripts\Activate.ps1
   pip install -r backend\requirements.txt
   ```
   *(Includes `python-nmap`, `httpx`, `fastapi`, `sqlalchemy`, `psycopg[binary]`, `alembic`, `pytest`, etc.)*

3. **Install frontend dependencies:**
   ```powershell
   cd frontend
   npm install
   cd ..
   ```

4. **Start all local processes:**
   ```powershell
   .\scripts\start_demo.ps1
   ```
   For a clean disposable demo database only:
   ```powershell
   .\scripts\start_demo.ps1 -Reset
   ```
   This applies Alembic migrations, optionally seeds demo data, and launches the worker, FastAPI API (`http://127.0.0.1:8000/docs`), and Vite frontend (`http://127.0.0.1:5173`).
   Tables added via SQLAlchemy (such as `network_scans` and `ai_incident_reports`) are also auto-created on API startup by `Base.metadata.create_all(bind=engine)`.

   **Demo personas** (when `DEMO_MODE=true`):
   - **Alice** — `analyst` (`op-analyst-01`)
   - **Bob** — `approver` (`op-approver-01`)
   - **Dave** — `approver` (`op-approver-02`)
   - **Charlie** — `admin` (`op-admin-01`)

---

## Frontend Tabs

1. **Live Monitor** — SSE telemetry stream, time-window stats, severity breakdown, live simulator toggle.
2. **Incidents & Response** — Detected incidents, investigations, AI report generation, **Send Report to Admin**, Markdown/CSV exports, similar incidents, two-person response workflow, and audit tamper probe.
3. **Timeline & Geo Map** — Chronicle multi-lane timeline and source IP geographic classification map.
4. **Response Playbooks** — Playbook catalog, incident-based recommendations, approval-gated execution, and history.
5. **Network Scanner** — Authorized Nmap scan console, live scan status bar, KPI summary cards, filterable port table, expandable host breakdown, and scan history.

---

## API Overview (`/api/v1`)

| Group | Method & Path | Role / Access | Description |
| --- | --- | --- | --- |
| **System & Auth** | `GET /health`, `GET /demo/config`, `GET /demo/personas` | Public (`personas` demo-gated) | Health check & demo setup |
| | `GET /auth/me`, `GET /readiness`, `GET /mitre/techniques` | Any authenticated operator | Identity, worker/MITRE readiness, MITRE catalogue |
| **Incidents & Reports** | `POST /demo/simulate-attack` | `analyst`, `admin` (demo-only) | Generate synthetic SSH telemetry & incident |
| | `GET /incidents`, `GET /metrics` | Any authenticated operator | List incidents & DB-backed SOC metrics |
| | `GET /investigations/by-incident/{id}` | Any authenticated operator | Fetch investigation |
| | `POST /investigations/{id}` | `analyst`, `admin` | Create local rule-based investigation |
| | `GET /incidents/{id}/similar` | Any authenticated operator | Local-history similar incidents |
| | `GET /incidents/{id}/report?format=json\|markdown\|csv` | Any authenticated operator | Export incident report |
| | `POST /incidents/{id}/report/email` | `analyst`, `admin` | Email saved incident + AI report to admin via Resend |
| | `GET /incidents/{id}/audit` | Any authenticated operator | Verify & inspect hash-chained audit trail |
| | `POST /demo/audit/tamper-attempt/{id}` | `approver`, `admin` (demo-only) | Rollback-safe audit tamper test |
| **Response Workflow** | `GET /incidents/{id}/response-actions` | Any authenticated operator | List proposals & simulated ledger entries |
| | `POST /response/{id}/proposals` | `analyst`, `admin` | Propose response action |
| | `POST /response/actions/{id}/approve` | `approver`, `admin` (two-person) | Approve another operator's proposal |
| | `POST /response/actions/{id}/execute` | `approver`, `admin` | Execute simulated blocklist action |
| | `POST /response/actions/{id}/verify`, `reconcile`, `replay` | `analyst`, `approver`, `admin` | Verify, reconcile, and replay simulated response |
| **Live Telemetry** | `POST /events/ingest` | `analyst`, `admin` | Ingest normalized event & run hybrid detection |
| | `GET /events`, `GET /events/stats` | Any authenticated operator | Query recent events & windowed statistics |
| | `GET /stream/events` | Valid operator key | SSE stream of live events & incidents |
| | `POST /demo/simulation/start`, `stop` | `analyst`, `admin` | Control background live event simulator |
| | `GET /demo/simulation/status` | Any authenticated operator | Check simulator status |
| **Timeline & AI** | `GET /incidents/{id}/timeline` | Any authenticated operator | Multi-lane timeline & classified geo IPs |
| | `GET /incidents/{id}/ai-report` | Any authenticated operator | Fetch latest saved AI incident report |
| | `POST /incidents/{id}/ai-report` | `analyst`, `admin` | Generate & save AI report (Groq → Gemini fallback) |
| **Playbooks** | `GET /playbooks`, `GET /playbooks/executions` | Any authenticated operator | List playbooks & execution history |
| | `GET /incidents/{id}/playbooks/recommended` | Any authenticated operator | Incident-matched playbook recommendations |
| | `POST /incidents/{id}/playbooks/{pb_id}/propose` | `analyst`, `admin` | Propose playbook execution |
| | `POST /playbooks/executions/{id}/approve`, `execute` | `approver`, `admin` | Approve & simulate playbook execution |
| **Network Scanner** | `GET /scanner/config` | Any authenticated operator | Nmap availability, version, profiles, allowlist |
| | `POST /scanner/scans` | `analyst`, `admin` | Start allowlisted Nmap scan (`202 Accepted`) |
| | `GET /scanner/scans`, `GET /scanner/scans/{id}` | Any authenticated operator | List scan history & inspect detailed results |
| | `GET /scanner/scans/{id}/audit` | Any authenticated operator | Hash-chained audit log for a scan |

---

## Testing & Verification

### Preflight & Smoke Test (while API is running)
```powershell
$env:PYTHONPATH='backend'
.\.venv\Scripts\python.exe scripts\preflight.py
.\.venv\Scripts\python.exe scripts\smoke_test.py
```

### Automated Tests
Backend:
```powershell
.\.venv\Scripts\python.exe -m pytest backend\tests\test_security.py backend\tests\test_email_report.py backend\tests\test_network_scanner.py -v
.\.venv\Scripts\python.exe -m compileall -q backend\app scripts
```
*(Note: `backend/tests/test_live_monitoring.py` uses legacy demo operator keys and may need updating if run directly.)*

Frontend:
```powershell
npm --prefix frontend run build
npm --prefix frontend test
```

---

## Project Layout

- `backend/app/api/` — FastAPI routers (`routes.py`, `live_routes.py`, `geo_timeline_routes.py`, `playbook_routes.py`, `scanner_routes.py`)
- `backend/app/core/` — Configuration, database engine/session, and authentication/RBAC
- `backend/app/models/` — SQLAlchemy ORM entities (`Incident`, `Investigation`, `ResponseAction`, `AuditEvent`, `SshEvent`, `SimulatedBlocklistEntry`, `NormalizedEvent`, `DetectionResult`, `AIIncidentReport`, `PlaybookExecution`, `NetworkScan`)
- `backend/app/services/` — Business logic (`audit.py`, `detection.py`, `simulator.py`, `stream.py`, `ai_report.py`, `email_report.py`, `playbook_engine.py`, `network_scanner.py`)
- `backend/app/data/` — Curated local MITRE ATT&CK catalogue JSON
- `backend/alembic/` — Database migration history
- `backend/tests/` — Automated pytest test suite
- `frontend/src/` — React/TypeScript dashboard (`App.tsx`, `LiveMonitor.tsx`, `IncidentTimeline.tsx`, `GeoMap.tsx`, `PlaybooksPanel.tsx`, `NetworkScanner.tsx`, `metrics.ts`, `style.css`)
- `scripts/` — Windows demo launcher, reset, preflight, event simulator, and smoke test
- `docs/` — Demonstration runbook

---

## Safety & Important Limitations

- **Simulation-only responses:** Response execution, blocklist entries, attack replay, and playbooks do **not** modify external firewalls, endpoints, or accounts.
- **Controlled Nmap scanning:** Scanning is restricted to localhost and explicitly authorized lab targets in `NMAP_ALLOWED_TARGETS`. Do not configure public or unauthorized targets.
- **Secrets management:** Never commit `.env` or hardcode API keys in source control. Move any default credentials out of `backend/app/core/config.py` into `.env` before sharing or deploying, and rotate exposed keys.
- **Audit immutability:** Hash chaining detects tampering; production deployments additionally require least-privilege DB roles and external log anchoring.
- **GeoIP & MITRE scope:** Source IP geo mapping does not include a bundled GeoIP database, and the MITRE JSON file is a curated local subset rather than a live-synced catalogue.
- **Scope:** SentinelAgent is an academic/demo SOC platform, not a hardened production appliance.
