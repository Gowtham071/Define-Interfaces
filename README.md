# 🛡️ KavachLens — AI-Powered Phishing, Scam & Fake Internship Detector

Built for **BUILDFEST 2026 – National Student Hackathon** (Domain: Cybersecurity & AI).

## Overview
**KavachLens** is a real-time cybersecurity web application that detects phishing URLs, fake job/internship offers, and WhatsApp/Telegram financial scams. It combines WHOIS domain metadata checks with Google Gemini threat analysis to output an explainable **0–100 Risk Score**, specific red flags, and actionable next steps alongside India's **1930** National Cyber Crime Helpline guidance.

## Project Structure
```text
KavachLens/
├── backend/
│   ├── main.py              # FastAPI server & endpoints
│   ├── analyzer.py          # WHOIS URL check + Gemini AI threat analysis
│   ├── requirements.txt     # Python dependencies
│   └── .env.example         # Environment variable template
├── frontend/
│   ├── index.html           # Cybersecurity dashboard UI
│   ├── style.css            # Dark-mode styling
│   └── app.js               # API integration & demo sample loader
├── .gitignore
└── README.md
```

## Quick Setup
### 1. Backend
```bash
cd backend
pip install -r requirements.txt
cp .env.example .env
# Add your Gemini API key inside .env
uvicorn main:app --reload
```

### 2. Frontend
Open `frontend/index.html` in a browser (or serve via Live Server / GitHub Pages). Update `API_URL` in `frontend/app.js` after deploying the backend to Render.
