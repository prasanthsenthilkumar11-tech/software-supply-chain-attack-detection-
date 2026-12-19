# Cloud Deployment Guide (Render & Railway)

This project is pre-configured for one-click/Git-based cloud deployment on **Render** and **Railway** using Gunicorn and `wsgi.py`.

---

## Included Deployment Files
- `wsgi.py` — Production WSGI entrypoint (`app = create_app()`).
- `Procfile` — Standard start command for Render/Railway/Heroku-compatible hosts.
- `render.yaml` — Render Blueprint configuration (auto-configures build, start, `/health`, Python 3.12.8, and `FLASK_SECRET_KEY`).
- `railway.json` — Railway Nixpacks build & deploy configuration with `/health` health check.
- `runtime.txt` — Pins `python-3.12.8` so `scikit-learn`, `shap`, `numpy`, and `pandas` install from prebuilt Linux wheels cleanly.
- `.gitignore` — Excludes `venv/`, `.flask_secret`, `security_scans.db`, `uploads/`, `reports/`, `quarantine/`, and cached model files before pushing to GitHub.
- `.env.example` — Reference list of supported environment variables.

---

## Step 1: Push Project to GitHub
Run these commands inside `C:\Users\prasanth\.gemini\antigravity\scratch\software_supply_chain_detection`:

```powershell
git init
git add .
git commit -m "Prepare Software Supply Chain Attack Detection System for cloud deployment"
git branch -M main
git remote add origin https://github.com/<YOUR_USERNAME>/<YOUR_REPO_NAME>.git
git push -u origin main
```

---

## Step 2A: Deploy on Render (Recommended Free Tier)
1. Sign in at [https://render.com](https://render.com) with your GitHub account.
2. Click **New +** -> **Blueprint** (or **Web Service**).
3. Connect your `<YOUR_REPO_NAME>` GitHub repository.
   - If using **Blueprint**, Render automatically detects `render.yaml` and sets everything up.
   - If using **Web Service** manually, use:
     - **Runtime:** Python 3
     - **Build Command:** `pip install --upgrade pip && pip install -r requirements.txt`
     - **Start Command:** `gunicorn wsgi:app --bind 0.0.0.0:$PORT --workers 1 --threads 4 --timeout 120`
     - **Health Check Path:** `/health`
     - **Environment Variables:**
       - `PYTHON_VERSION` = `3.12.8`
       - `FLASK_DEBUG` = `0`
       - `FLASK_SECRET_KEY` = *(click Generate)*
4. Click **Deploy Web Service**. Once live, Render gives you a public HTTPS URL (`https://<your-app>.onrender.com`).

> **Important — SQLite Persistence on Render:**
> On Render's **Free** plan, the container filesystem is ephemeral—when the service sleeps (after 15 minutes of inactivity) or redeploys, Render resets local files including `security_scans.db`, which clears registered accounts and scan history.
> To keep SQLite accounts and scan history permanently across restarts and redeploys:
> 1. Upgrade the Render service instance from **Free** to **Starter** (or higher).
> 2. Open **Disks -> Add Disk**: set **Name** = `sqlite-data`, **Mount Path** = `/var/data`, **Size** = `1 GB`.
> 3. Add Environment Variable `DATA_DIR=/var/data` (or rely on automatic `/var/data` detection) and `FLASK_SECRET_KEY` (static random secret).
> 4. Verify `/health` returns `"persistent_storage": true`.

---

## Step 2B: Deploy on Railway
1. Sign in at [https://railway.app](https://railway.app) with your GitHub account.
2. Click **New Project** -> **Deploy from GitHub repo** and choose `<YOUR_REPO_NAME>`.
3. Railway automatically reads `railway.json` and `Procfile`.
4. Open the service **Variables** tab and set:
   - `FLASK_DEBUG` = `0`
   - `FLASK_SECRET_KEY` = *(any random 64-character hex string)*
5. *(Optional for persistence)* Attach a **Railway Volume** mounted at `/var/data` and set `DATA_DIR=/var/data`.
6. Open **Settings -> Networking -> Generate Domain** to get your public HTTPS URL.

---

## Step 3: Post-Deployment Verification Checklist
1. Visit `https://<your-deployed-url>/health` — should return `{"status": "ok"}`.
2. Visit `https://<your-deployed-url>/` — redirects to `/login`.
3. Register a new account, sign in, and upload `samples/sample_risky_requirements.txt`.
4. Confirm scan with **live online checks enabled** — OSV.dev CVEs, PyPI latest versions, AI Threat Predictions, SHAP XAI explanations, Attack Chain Graph, Trust Scores, and Incident Response all run in real time.
