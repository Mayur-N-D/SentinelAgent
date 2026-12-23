# SentinelAgent demonstration runbook

## Before the demonstration

1. Start PostgreSQL and confirm `.env` points to a disposable local demo database.
2. Confirm `DEMO_MODE=true` and `ENVIRONMENT=development`; never use the reset option against a valuable database.
3. Start the worker, API and frontend with `scripts/start_demo.ps1` (or `scripts/start_demo.ps1 -Reset` for a fresh demo database).
4. Run `python scripts/preflight.py`. Required checks are database connectivity, Alembic migration, demo mode, seeded incidents, fresh worker heartbeat and local MITRE reference catalogue. Gemini is optional.
5. Open `http://127.0.0.1:5173` and sign in as Alice (analyst). The header should show system readiness.

## Five-minute walkthrough

- **0:00–0:40 — Overview:** Explain the SOC dashboard, database-backed metrics and the analyst/approver role separation.
- **0:40–1:20 — Detection:** Click **Run demo detection**. Explain that the app creates synthetic SSH events using RFC 5737 documentation IPs; this is not a live attack feed.
- **1:20–2:00 — Investigation:** Open the new incident. Show local evidence, the curated MITRE ATT&CK technique references and similar historical incidents. Explain that optional Gemini/Hindsight services are not required for this local fallback.
- **2:00–2:45 — Proposal:** Create a response proposal as Alice. Explain the risk and rationale fields and that the system does not connect to or change a remote endpoint.
- **2:45–3:25 — Two-person control:** Switch to Bob (approver) and approve Alice's proposal. Explain that self-approval is rejected.
- **3:25–4:10 — Safe response:** Simulate the approved action, inspect the simulated blocklist ledger and SHA-256 payload digest, then verify and replay the scenario. Clarify that replay is a modelled result, not network enforcement.
- **4:10–5:00 — Evidence:** Show audit-chain verification, try the demo transaction-rollback tamper probe, and export the incident report as Markdown or CSV. Finish with severity/status trends and response metrics.

## Automated smoke test

With the API running, execute:

```powershell
$env:PYTHONPATH='backend'
python scripts\smoke_test.py
```

It exercises the full demo workflow using the built-in demo personas. It creates one additional synthetic incident and response action.

## Recovery guide

- **API does not start:** Check the API terminal, `.env`, `DATABASE_URL`, PostgreSQL service and port 8000. Run `python -m alembic -c backend/alembic.ini upgrade head` from the repository root with `PYTHONPATH=backend`.
- **UI does not open:** Confirm Node.js is installed, run `npm install` inside `frontend`, then `npm run dev`. Check port 5173.
- **Readiness warns about worker:** Confirm the worker PowerShell window is running and `runtime/worker_heartbeat.json` is updating. Restart the worker using `python -m app.worker` with `PYTHONPATH=backend`.
- **No incidents appear:** Use the seeded demo records or sign in as Alice and run the synthetic detection button.
- **Demo personas are missing:** Confirm `DEMO_MODE=true`, restart the API, and check `/api/v1/demo/config`.
- **Migration fails:** Back up the demo database before making schema changes; inspect the Alembic error and current revision. Do not delete tables in a database containing real data.
- **Optional AI service unavailable:** Continue with local evidence analysis. The demo must not imply that Gemini or Hindsight is active unless separately configured and integrated.

## Q&A

**Is this a real attack?** No. The demo generates synthetic SSH telemetry and uses documentation-only IP addresses.

**Does the response block a real host?** No. Approval and execution are workflow simulations. No remote endpoint, firewall, account or production system is modified.

**Why require two people?** The analyst who proposes an action cannot approve the same action. This demonstrates separation of duties.

**Is the audit log impossible to alter?** No. Hash chaining detects changes to the recorded sequence. The demo tamper probe rolls back its test transaction. Production immutability also requires restrictive database privileges and external anchoring.

**Is AI always enabled?** No. Gemini is optional; local rule/evidence analysis is the documented fallback. The curated MITRE file is a small demo reference, not a live synchronized ATT&CK feed.

## Pre-demo checklist

- [ ] PostgreSQL is running and `.env` points to the disposable demo database.
- [ ] `DEMO_MODE=true`; environment is not production.
- [ ] Alembic migration is at head.
- [ ] Worker heartbeat is fresh; preflight passes.
- [ ] Frontend and API are reachable.
- [ ] Alice and Bob demo personas are available.
- [ ] Synthetic-only and simulation-only limitations are clearly stated.
- [ ] Markdown/CSV report export and audit verification are ready to show.
