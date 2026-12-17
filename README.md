# Sentinel Mail

**AI-Powered Email Threat Detection & Forensic Intelligence Platform**

Sentinel Mail protects both everyday users and cyber investigators against Business Email Compromise (BEC), Hinglish/regional scams, QR-code UPI traps, and spoofed emails — combining deterministic protocol forensics with structured AI reasoning in an obsidian glassmorphism workspace.

> **Legal & Ethical Notice:** Sentinel Mail prepares tamper-evident forensic PDF reports for human review. **It NEVER automatically reports incidents to police/law enforcement, NEVER auto-sends external takedown emails, and NEVER executes attachments or scripts.**

---

## Core Architecture & 13 Standout Features

### Two Front Doors, One Forensic Engine
- **Door A — Quick `.eml` Scan / Raw Paste:** Zero-login, privacy-first inspection for occasional users.
- **Door B — Continue Live Inbox:** Jump directly into an already-connected 24/7 IMAP inbox.
- **Door C — Connect New Inbox:** Connect Gmail, Yahoo, Zoho, or custom IMAP over SSL (port 993) using an encrypted 16-digit App Password and `BODY.PEEK[]` (never alters unread email state).

### 7 Core Capabilities + 6 Extra Features
1. **RFC 5322 Safe Ingestion:** Parses headers, HTML/plain bodies, URLs, and attachments (25 MB limit, zero payload execution).
2. **Scam & Lookalike Detection:** Catches urgency, BEC invoice fraud, homoglyphs (`acrne-corp.xyz` vs `acme-corp.com`), risky TLDs, and shortened links. Outputs exact 5-class verdicts (`Legitimate`, `Suspicious`, `Impersonated`, `Phishing`, `Fraud-related`).
3. **Header & Protocol Forensics:** Inspects `SPF`, `DKIM`, `DMARC`, `Reply-To` / `Return-Path` mismatches, `Message-ID` mismatches, display-name spoofing, and `Received` hops.
4. **Origin Traceability & World Map:** Finds the earliest public originating IP, maps relay hops on a dark Leaflet map, flags VPN/Cloud VPS hosts, and checks DNS/MX & WHOIS domain age/registrar.
5. **Identity Correlation & Attribution Confidence:** Computes Attribution Confidence (0–100%), categorizes 4 attack source types (`Hacked/Compromised Account`, `Fake/Spoofed Website`, `Hidden/Anonymized Server`, `Direct Attacker`), and clusters linked cases into Campaigns.
6. **Alerts, Simple/Pro Views & Forensic PDF:** Instant risk banner, plain-English **Simple View**, 3-column **Pro View**, Case Management, Threat Intelligence, and ReportLab A4 PDF export.
7. **Privacy, Retention & Chain-of-Custody:** Toggleable regex PII masking (phones, Aadhaar, PAN, cards, OTPs, personal emails), configurable auto-delete retention (`7` / `30` / `90` days), audit logs, and SHA-256 evidence seals.
8. **Regional & Hinglish Scam Catcher:** Detects English, Hindi, Hinglish, and Gujarati/Gujlish scam pressure phrases.
9. **One-Click Takedown Draft:** Pre-fills an editable abuse notice + `mailto:` link (human sends manually).
10. **Time-Zone Lie Detector:** Flags UTC offset mismatches between email `Date` headers and claimed location/IP context as an Amber clue.
11. **Interactive Email X-Ray:** Safe React-node highlighting of manipulation phrases with hover/click explanations.
12. **QR Code Trap Scanner:** Uses `opencv-python-headless` to decode `upi://pay` and URL traps inside attached/inline images.
13. **SSRF-Safe Link Unwrapper & `urlscan.io` Preview:** Unwraps redirects safely while blocking localhost/private networks, plus on-demand remote webpage screenshots.

---

## Run Locally

**Prerequisites:** Python **3.12** and **Node.js** (v18+ / v20+ / v24).

### 1. Get a Free Gemini API Key (Optional — Works in Local Heuristic Mode Without It)
1. Visit [aistudio.google.com](https://aistudio.google.com) and sign in.
2. Click **Create API Key** and copy it.
3. Open `sentinel-mail/backend/.env` (or copy `backend/.env.example` to `backend/.env`) and paste your key on line 1:
   ```env
   GEMINI_API_KEY=your_api_key_here
   ```

### 2. Start Backend & Frontend (Windows PowerShell)
**Terminal 1 — Backend (http://localhost:8000):**
```powershell
cd sentinel-mail\backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
copy .env.example .env
uvicorn main:app --reload --port 8000
```

**Terminal 2 — Frontend (http://localhost:5173):**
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

## Push Safely to GitHub

Before running `git add` / `git commit`, verify that sensitive files are ignored:
1. Run `git status` and confirm **`backend/.env`**, **`frontend/.env`**, **`.local_key`**, **`*.db`**, **`venv/`**, and **`node_modules/`** do NOT appear in untracked files.
2. Confirm only `.env.example` templates are tracked.

---

## Deploy Online (Render Backend + Vercel Frontend)

### 1. Deploy Backend on Render (Free Web Service)
1. Push your repository to GitHub.
2. In Render, click **New + -> Blueprint** (uses `render.yaml`) or create a **Web Service**:
   - **Root Directory:** `backend`
   - **Build Command:** `pip install -r requirements.txt`
   - **Start Command:** `uvicorn main:app --host 0.0.0.0 --port $PORT`
   - **Health Check Path:** `/health`
3. Add Environment Variables in Render:
   - `GEMINI_API_KEY`, `ENCRYPTION_KEY` (generate a Fernet key), `ALLOWED_ORIGINS` (set to your Vercel URL, e.g. `https://sentinel-mail.vercel.app`), and optional `VIRUSTOTAL_API_KEY`, `URLSCAN_API_KEY`, `ABUSEIPDB_API_KEY`.

### 2. Deploy Frontend on Vercel
1. Import the GitHub repo in Vercel with **Root Directory** set to `frontend`.
2. Add Environment Variable:
   - `VITE_API_URL` = your Render backend URL (e.g. `https://sentinel-mail-api.onrender.com`).
3. Deploy — `frontend/vercel.json` handles SPA rewrites automatically.

### Honest Free-Tier Notes
- **Render Cold Start:** Render's free tier spins down after ~15 minutes of inactivity; the first request can take ~30–60 seconds (Sentinel Mail automatically shows a calm wake-up banner).
- **Ephemeral Storage:** Render free tier resets local SQLite (`sentinel_mail.db`) on redeploys/restarts. Keep a local laptop copy ready for live judging demos!
