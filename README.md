# CyberGuard AI

CyberGuard AI is a defensive security-operations capstone project. It combines
a Next.js SOC dashboard, FastAPI backend, PostgreSQL incident store, and a
Random Forest model trained on UNSW-NB15 network-flow data.

> CyberGuard AI records detections and gives recommendations for a human
> analyst. It does not block IP addresses, alter systems, scan hosts, or make
> infrastructure changes.

## Final-project capabilities

- JWT sign-in with **Admin** and **Analyst** roles
- Auditable incident creation and lifecycle updates
- Rate-limited API, upload size/row validation, and environment-only secrets
- Random Forest single-flow and CSV detection APIs
- CSV analysis history and authenticated incident CSV exports
- Dashboard auto-refreshing every 10 seconds, filters, date range, severity
  chart, live event activity, and incident response screens
- Safe replay of static UNSW-NB15 rows into a protected real-time event API
- Defensive Suricata EVE JSON and Zeek JSON normalization endpoints
- Dockerfiles, full Docker Compose stack, API readiness health checks, and
  GitHub Actions lint/build/smoke-test workflow
- Free-tier deployment templates for **Render** (API), **Neon** (PostgreSQL),
  and **Netlify** (frontend)

## Architecture

```text
Browser → Next.js dashboard → FastAPI API → PostgreSQL
                                  │
                         Random Forest model
                                  │
                  Suricata / Zeek / CSV / safe replay events
```

## Run locally with Docker

1. Copy the safe template and replace all placeholder secrets:

   ```powershell
   Copy-Item .env.example .env
   ```

2. Start all services:

   ```powershell
   docker compose up --build
   ```

3. Open:

   - Dashboard: `http://localhost:3000`
   - API docs: `http://localhost:8000/docs`
   - Readiness probe: `http://localhost:8000/health/ready`

Sign in at `/login` with the bootstrap credentials configured in `.env`.

## Local development without Docker

Frontend:

```powershell
npm install
npm run dev
```

Backend (from the repository root):

```powershell
python -m venv backend\.venv
backend\.venv\Scripts\Activate.ps1
pip install -r backend\requirements.txt
Set-Location backend
uvicorn app.main:app --reload --port 8000
```

## Safe traffic replay demonstration

With the backend running and `INGEST_API_KEY` from `.env` available:

```powershell
python ml\replay_traffic.py --ingest-key YOUR_INGEST_API_KEY --rows 25 --interval 0.5
```

The script sends only existing CSV rows to the local API. It does not generate,
capture, probe, or send traffic to any third-party system.

## Deployment

Follow [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) for the free-tier Render,
Neon, and Netlify setup. Do not commit `.env`, raw datasets, tokens, passwords,
or `INGEST_API_KEY` values.

## Verification

```powershell
npm run lint
npm run build
```

For API tests, activate/recreate the backend Python 3.12 virtual environment,
then run:

```powershell
$env:PYTHONPATH = "backend"
pytest backend/tests -q
```
