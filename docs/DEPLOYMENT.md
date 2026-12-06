# Free-tier deployment guide

CyberGuard AI is designed to deploy as three separate services:

```text
Netlify Next.js dashboard → Render FastAPI API → Neon PostgreSQL
```

This keeps the frontend, API, and persistent database separate. Do not use a
free Render PostgreSQL instance for final data: free Render PostgreSQL expires
after its trial period. A Neon free PostgreSQL database is the persistent
free-tier option used by this project.

## 1. Before deploying

1. Commit the selected model artifact once:

   ```powershell
   git add -f ml/models/random_forest_pipeline.joblib
   git add .
   git commit -m "Prepare CyberGuard AI for deployment"
   git push origin main
   ```

2. Confirm raw `data/raw/*.csv`, `.env`, and `backend/.venv` are not staged.
3. Generate two long secrets locally. Do not commit or share either value:

   ```powershell
   python -c "import secrets; print(secrets.token_urlsafe(48))"
   python -c "import secrets; print(secrets.token_urlsafe(48))"
   ```

## 2. Create a Neon PostgreSQL database

1. Create a free project at Neon and copy its pooled or direct PostgreSQL
   connection string.
2. Keep the `sslmode=require` portion of the connection string.
3. The backend accepts both `postgresql://...` and SQLAlchemy
   `postgresql+psycopg://...` URLs.

## 3. Deploy the API to Render

1. Create **New → Blueprint** in Render and select this GitHub repository.
   Render reads `render.yaml` and builds `backend/Dockerfile` from the project
   root.
2. Select the free web-service plan.
3. Set these environment variables in Render:

   | Variable | Value |
   | --- | --- |
   | `DATABASE_URL` | Neon connection string |
   | `CORS_ORIGINS` | Netlify site URL, e.g. `https://cyberguard-ai.netlify.app` |
   | `BOOTSTRAP_ADMIN_PASSWORD` | a unique strong password |
   | `JWT_SECRET` | first generated secret (Render can generate it automatically) |
   | `INGEST_API_KEY` | second generated secret (Render can generate it automatically) |

4. Deploy. The health check at `/health/ready` must return `200`.
5. Visit `https://YOUR-RENDER-SERVICE.onrender.com/docs` and test `/health`.

`INGEST_API_KEY` is for a trusted local replay collector or log shipper only;
never place it in the browser, GitHub, Netlify variables, screenshots, or a
report.

## 4. Deploy the dashboard to Netlify

1. Choose **Add new site → Import an existing project** and connect GitHub.
2. Use the repository root as the base directory. Netlify uses `netlify.toml`.
3. Add one Netlify environment variable before the first production build:

   ```text
   NEXT_PUBLIC_API_URL=https://YOUR-RENDER-SERVICE.onrender.com
   ```

   This is a public URL, not a secret. Because it is compiled into the Next.js
   browser bundle, redeploy after changing it.
4. Deploy and update Render's `CORS_ORIGINS` with the exact Netlify URL.
5. Sign in at `/login` using `admin` and the `BOOTSTRAP_ADMIN_PASSWORD` chosen
   for Render. Change the bootstrap account strategy before any public demo.

## 5. Local full-stack Docker verification

```powershell
Copy-Item .env.example .env
# Edit .env and replace the example passwords/secrets.
docker compose up --build
```

Open `http://localhost:3000`, API docs at `http://localhost:8000/docs`, and
the readiness probe at `http://localhost:8000/health/ready`.

## 6. Free-tier limitations and monitoring

- A free Render web service spins down after inactivity, so the first request
  after idle time can be slow.
- Free tiers have usage/storage limits. Review provider dashboards before a
  final demonstration.
- The backend writes JSON request logs to Render logs and stores API actions in
  the `audit_logs` table. `/health`, `/health/database`, and `/health/ready`
  support deployment monitoring.
- GitHub Actions runs linting, a production frontend build, and backend smoke
  tests on every push and pull request. Render and Netlify then deploy from the
  connected `main` branch.
