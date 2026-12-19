# Sentinel Mail

**AI-Powered Email Threat Detection & Forensic Intelligence Platform**

Sentinel Mail protects both everyday users and cyber investigators against Business Email Compromise (BEC), Hinglish/regional scams, QR-code UPI traps, and spoofed emails — combining deterministic protocol & network forensics with structured AI reasoning in an obsidian glassmorphism workspace.

> **Legal & Ethical Notice:** Sentinel Mail prepares tamper-evident forensic PDF reports for human review. **It NEVER automatically reports incidents to police/law enforcement, NEVER auto-sends external takedown emails, and NEVER executes attachments or scripts.**

---

## Tech Stack

- **Backend:** Python 3.12, FastAPI, Uvicorn, SQLite (WAL mode), `google-genai`, `dnspython`, `python-whois`, `opencv-python-headless`, `reportlab`, `cryptography` (Fernet)
- **Frontend:** React 19, Vite 6, Tailwind CSS v4, Leaflet (OpenStreetMap), Lucide React

---

## Core Architecture & Features

### Input Modes (Sharing One Forensic Engine)
- **Door A — Quick Scan (Email / `.eml`):** Zero-login, privacy-first inspection for single `.eml` uploads or raw email paste. Duplicate `.eml` uploads are SHA-256 deduplicated and refreshed in place rather than creating redundant cases.
- **Door B — Continue Live Inbox:** Jump directly into an already-connected 24/7 IMAP inbox.
- **Door C — Connect New Inbox:** Connect Gmail, Yahoo, Zoho, or custom IMAP over SSL (port `993`) using a Fernet-encrypted App Password and `BODY.PEEK[]` (never alters unread state).

### Dual Views: Simple View & Pro View
- **Simple View (Everyday Users):**
  - Clear safety verdict & Fraud Risk Score (`0–100`), plain-English explanation, and actionable next steps.
  - **Safe Read-Only Preview:** Locked email snapshot with scripts/images blocked, non-clickable defanged links (`hxxp://` / `hxxps://`), Show more/less expansion, regional plain-English meaning note, and global PII masking support.
- **Pro View (Cyber Investigators):**
  - **Origin & Relay Route Map:** Dark Leaflet OpenStreetMap visualization plotting Origin (red), Middle Relays (amber), and Recipient Endpoint (blue) with copyable IPs, coordinates, and **Anonymization & Relay Audit** (live VPN/Proxy & Cloud/VPS flags, Tor Project bulk exit list, Spamhaus XBL DNSBL, and passive Open Relay status).
  - **Protocol, WHOIS & Time-Zone Forensics:**
    - **Header & Routing Trust:** Parses only the topmost `Authentication-Results` header to prevent forged lower-header injection; inspects `SPF`, `DKIM` (`d=` / `s=`), `DMARC` (`p=`), `Return-Path`, `Message-ID` format validation, `Reply-To` mismatch, chronological `Received` hop timestamps, and Time-Zone Lie Detection.
    - **Domain & Hosting Clues:** Live RDAP (`rdap.org`) with `python-whois` fallback for domain age, registrar, and abuse contact, plus live `dnspython` lookups for `MX`, `A`, `NS`, `SPF (TXT)`, `DMARC (_dmarc TXT)`, Reverse DNS (`PTR`), and hosting provider inference.
  - **Interactive Email X-Ray:** Highlights psychological manipulation & English/Hindi/Hinglish/Gujarati scam phrases with hover explanations and detected-language metadata.
  - **QR Code Trap Scanner & Link Unwrapper:** Decodes `upi://pay` and phishing URLs inside attachments/inline images using OpenCV, safely unwraps redirect hops (with SSRF protection), and supports `urlscan.io` Safe Webpage Preview with a full-screen lightbox modal & screenshot download.
  - **Campaign Relationship Graph:** Interactive graph clustering related cases by shared IOCs (IP, Reply-To, URL domain, sender domain, display alias) with merged edges, floating `Shared IOCs` hover tooltips, `Threats Only` / `All Cases` toggle, and synced campaign grouping.
  - **Chain-of-Custody & Forensic PDF:** Toggleable regex PII masking (phones, Aadhaar, PAN, cards, OTPs, personal emails), configurable retention (`7` / `30` / `90` days), SHA-256 evidence seal, and downloadable A4 ReportLab PDF reports.

---

## Repository Structure

```text
sentinel-mail/
├── .gitignore
├── render.yaml                  # Render backend deployment blueprint
├── README.md
├── sample_emails/               # Built-in .eml test samples (safe notice, Hinglish BEC, QR phishing)
├── backend/
│   ├── .python-version          # 3.12
│   ├── .env.example
│   ├── requirements.txt
│   ├── main.py                  # FastAPI app, routes, /health
│   ├── config.py                # Environment settings & defaults
│   ├── database.py              # SQLite schema (WAL), CRUD, graph & campaign queries
│   ├── security.py              # Fernet encryption, SHA-256 custody seal, PII masking, SSRF guard
│   ├── imap_watcher.py          # Background IMAP SSL watcher
│   ├── analyzer/                # Parser, headers, origin/RDAP/DNS, payload/QR, AI engine, scoring, campaign
│   └── reports/                 # ReportLab PDF generator
└── frontend/
    ├── .env.example
    ├── vercel.json              # Vercel SPA routing config
    ├── package.json
    └── src/                     # React components (SimpleView, ProView, OriginMap, CampaignGraph, etc.)
```

---

## Run Locally

**Prerequisites:** Python **3.12** and **Node.js** (v18+).

### 1. Configure Environment Variables (Optional Keys)
Sentinel Mail works out of the box in **Local Heuristic Mode** with zero API keys. Adding optional keys unlocks deeper checks:
- `GEMINI_API_KEY` (from [aistudio.google.com](https://aistudio.google.com)) — Deep AI scam & Hinglish/regional analysis (falls back automatically to Local Heuristic Mode on errors/timeouts).
- `URLSCAN_API_KEY` — Live isolated webpage screenshots via `urlscan.io`.
- `VIRUSTOTAL_API_KEY` & `ABUSEIPDB_API_KEY` — Additional URL/IP threat reputation lookups.

Copy `backend/.env.example` to `backend/.env` and `frontend/.env.example` to `frontend/.env`, then fill in any optional keys you want to use.

### 2. Start Backend & Frontend (Windows PowerShell)
**Terminal 1 — Backend (`http://localhost:8000`):**
```powershell
cd sentinel-mail\backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
copy .env.example .env
uvicorn main:app --reload --port 8000
```

**Terminal 2 — Frontend (`http://localhost:5173`):**
```powershell
cd sentinel-mail\frontend
npm install
copy .env.example .env
npm run dev
```
Open **http://localhost:5173** in your browser.

### Mac / Linux Commands
```bash
# Terminal 1 (Backend)
cd sentinel-mail/backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
uvicorn main:app --reload --port 8000

# Terminal 2 (Frontend)
cd sentinel-mail/frontend
npm install
cp .env.example .env
npm run dev
```

---

## Deploy Online (Render Backend + Vercel Frontend)

Because Sentinel Mail uses a persistent FastAPI server, SQLite database, and background IMAP watcher, deploy the **backend on Render** (or Railway/VPS) and the **frontend on Vercel**:

### 1. Deploy Backend on Render
1. Push your repository to GitHub.
2. In Render, click **New + -> Blueprint** (uses `render.yaml`) or create a **Web Service**:
   - **Root Directory:** `backend`
   - **Build Command:** `pip install -r requirements.txt`
   - **Start Command:** `uvicorn main:app --host 0.0.0.0 --port $PORT`
   - **Health Check Path:** `/health`
3. Add Environment Variables in Render:
   - `ENCRYPTION_KEY` (a persistent Fernet key), `ALLOWED_ORIGINS` (set to your Vercel URL, e.g. `https://your-app.vercel.app`), and optional `GEMINI_API_KEY`, `URLSCAN_API_KEY`, `VIRUSTOTAL_API_KEY`, `ABUSEIPDB_API_KEY`.

### 2. Deploy Frontend on Vercel
1. Import the GitHub repo in Vercel with **Root Directory** set to `frontend`.
2. Add Environment Variable:
   - `VITE_API_URL` = your Render backend URL (e.g. `https://sentinel-mail-api.onrender.com`).
3. Deploy — `frontend/vercel.json` handles SPA rewrites automatically and updates on every push to `main`.

> **Free-Tier Notes:** Render's free tier spins down after ~15 minutes of inactivity (first request can take ~30–60s) and uses ephemeral storage that resets `sentinel_mail.db` on redeploys/restarts.

---

## Push Safely to GitHub

Before running `git add` / `git commit`, verify that sensitive/local files are ignored:
1. Run `git status` and confirm **`backend/.env`**, **`frontend/.env`**, **`.local_key`**, **`*.db`**, **`venv/`**, **`.venv/`**, and **`node_modules/`** do not appear.
2. Confirm only `.env.example` templates are tracked.
