# DigitalKawach API

Backend API for [DigitalKawach](https://digitalkawach.com), an app that checks SMS, calls, links, phone numbers and email for signs of fraud and explains the risk in plain language.

The API is written in Python with Flask. Each request is analysed by an LLM (Groq), with a rule-based check as a fallback, and URLs and file hashes are checked against VirusTotal.

## Features

- SMS and message classification (scam, suspicious or safe) with reasons
- URL safety check with VirusTotal reputation data
- Phone number and incoming call checks
- Email scanning: subject, body, sender, headers and attachments
- Attachment and file-hash scanning (SHA-256, VirusTotal)
- Gmail integration with OAuth (read-only scope) to scan recent emails
- Works without an LLM key: requests fall back to the built-in rule engine

## How detection works

The API combines three checks:

- **LLM analysis.** The content is sent to a Groq-hosted LLaMA model, which returns a verdict, a risk score and an explanation.
- **Rule engine.** Keyword and pattern lists for common scams (KYC, OTP, lottery, shortened links, look-alike domains, risky attachment types). It is used when the LLM is unavailable.
- **Reputation check.** URLs and file hashes are looked up on VirusTotal.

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

Example:

```bash
curl -X POST http://127.0.0.1:5000/classify-text \
  -H "Content-Type: application/json" \
  -d '{"text": "Your account will be blocked today. Update KYC: http://bit.ly/xyz"}'
```

## Run locally

Requires Python 3.11.

```bash
pip install -r requirements.txt
python main.py
```

The server starts on http://127.0.0.1:5000.

## Environment variables

| Variable | Required | Purpose |
| --- | --- | --- |
| `GROQ_API_KEY` | Recommended | LLM analysis. Without it, only the rule engine is used. |
| `VIRUSTOTAL_API_KEY` | Optional | URL and file-hash reputation checks |
| `GMAIL_CLIENT_ID`, `GMAIL_CLIENT_SECRET` | Optional | Gmail scanning |
| `SESSION_SECRET` | Required in production | Flask session secret |

## Deployment

The repository includes `render.yaml` for deployment on [Render](https://render.com) with Gunicorn:

```bash
gunicorn main:app
```

## Tech stack

Python, Flask, Groq API (LLaMA), VirusTotal API, Gmail API, Gunicorn

## Author

[Maffi Bhall](https://maffi-devi.github.io/), founder of [A&N Web Services](https://www.anwebservice.com)
