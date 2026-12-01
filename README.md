<div align="center">

# DigitalKawach

**AI scam detection for SMS, calls, links and email, built for Indian users**

<p><img<img src="docs/demo.gif" alt="DigitalKawach website: awareness hub and the Check Before You Trust tool" width="880"></p>

[![Website](https://img.shields.io/badge/Website-digitalkawach.com-2563eb?style=for-the-badge)](https://digitalkawach.com)
[![Python](https://img.shields.io/badge/Python-3.11-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![Flask](https://img.shields.io/badge/Flask-3.0-000000?style=for-the-badge&logo=flask&logoColor=white)](https://flask.palletsprojects.com/)
[![Groq](https://img.shields.io/badge/LLM-Groq%20LLaMA-f55036?style=for-the-badge)](https://groq.com/)
[![VirusTotal](https://img.shields.io/badge/VirusTotal-API-394EFF?style=for-the-badge&logo=virustotal&logoColor=white)](https://www.virustotal.com/)

</div>

## About

Fake KYC messages, OTP requests, "your account is blocked" calls and look-alike bank links are the most common scams in India. DigitalKawach checks a message, link, phone number or email and tells the user, in plain language, whether it looks safe and why.

This repository is the **backend API**. The [website](https://digitalkawach.com) and the Android app (APK on the website) send their checks to it.

## Features

- **Message check:** classifies an SMS or WhatsApp text as safe, suspicious or dangerous, with the reason
- **Link check:** URL reputation through VirusTotal, plus look-alike domain and short-link rules
- **Phone and call check:** flags suspicious numbers, including incoming calls in real time
- **Email scan:** subject, body, sender, headers and attachments
- **File hash lookup:** SHA-256 hashes checked on VirusTotal
- **Gmail integration:** OAuth with a read-only scope, to scan recent emails
- **Works without an AI key:** if the LLM is unavailable, a built-in rule engine still answers

## How it works

```mermaid
flowchart LR
    A[App / website] -->|JSON request| B[Flask API]
    B --> C{Groq key<br>available?}
    C -- yes --> D[LLM analysis<br>LLaMA on Groq]
    C -- no --> E[Rule engine<br>KYC, OTP, lottery,<br>short links, look-alike domains]
    B --> F[VirusTotal<br>URLs and file hashes]
    D --> G[Verdict + risk + reason]
    E --> G
    F --> G
    G -->|JSON response| A
```

Example request and the real response from the rule engine (no API keys set):

```bash
curl -X POST http://127.0.0.1:5000/classify-text \
  -H "Content-Type: application/json" \
  -d '{"text": "Dear customer your SBI account will be blocked today. Update KYC now: http://bit.ly/sbi-kyc and share OTP"}'
```

```json
{
  "ai_powered": false,
  "reason": "Scam indicators found: otp, blocked, suspicious URL. This message is likely fraudulent!",
  "risk": "dangerous"
}
```

## API endpoints

| Method | Endpoint | Body | Purpose |
| --- | --- | --- | --- |
| GET | `/` | | Service status and endpoint list |
| GET | `/ping` | | Keep-alive check |
| POST | `/classify-text` | `{ "text": "..." }` | Analyse an SMS or message |
| POST | `/scan-url` | `{ "url": "..." }` | Check a link |
| POST | `/check-phone` | `{ "phone": "..." }` | Check a phone number |
| POST | `/check-call` | `{ "phone": "...", "type": "incoming" }` | Check a call in real time |
| POST | `/scan-email` | `{ "subject", "body", "sender", "headers", "attachments" }` | Scan an email |
| POST | `/scan-attachment` | `{ "filename": "..." }` | Check an attachment by name and type |
| POST | `/scan-file-hash` | `{ "hash": "..." }` | Look up a SHA-256 file hash |
| POST | `/gmail/auth-url` | `{ "user_id": "..." }` | Start Gmail OAuth |
| POST | `/gmail/token-exchange` | | Exchange the OAuth code for tokens |
| POST | `/gmail/fetch-emails` | | Fetch and scan recent emails |
| POST | `/gmail/status` | | Check whether Gmail is connected |
| POST | `/gmail/disconnect` | | Remove the Gmail connection |

## Tech stack

| Layer | Tools |
| --- | --- |
| API | Python 3.11, Flask, Flask-CORS, Gunicorn |
| AI | Groq API (LLaMA), rule-based fallback |
| Threat data | VirusTotal API |
| Integrations | Gmail API (OAuth 2.0, read-only) |
| Hosting | Render (`render.yaml`) |

## Run locally

```bash
git clone https://github.com/Maffi-Devi/Digitalkawach.git
cd Digitalkawach
pip install -r requirements.txt
python main.py
```

The server starts on http://127.0.0.1:5000.

| Variable | Required | Purpose |
| --- | --- | --- |
| `GROQ_API_KEY` | Recommended | LLM analysis. Without it, only the rule engine is used. |
| `VIRUSTOTAL_API_KEY` | Optional | URL and file-hash reputation checks |
| `GMAIL_CLIENT_ID`, `GMAIL_CLIENT_SECRET` | Optional | Gmail scanning |
| `SESSION_SECRET` | Required in production | Flask session secret |

Deploy on [Render](https://render.com) with the included `render.yaml` (start command `gunicorn main:app`).

## Roadmap (v2, in progress)

- A labelled dataset of 2,000+ Hinglish scam and safe messages
- A trained classifier compared with the LLM on precision, recall and F1
- Model and demo on Hugging Face
- Code split into modules, with tests and CI

## Author

**Maffi Bhall**, AI Engineer · [Portfolio](https://maffi-devi.github.io/) · [LinkedIn](https://www.linkedin.com/in/bhallmaffi/) · [GitHub](https://github.com/Maffi-Devi)

Founder of [A&N Web Services](https://www.anwebservice.com)
