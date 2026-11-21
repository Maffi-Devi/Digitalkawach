from flask import Flask, request, jsonify, redirect, session
from flask_cors import CORS
from groq import Groq
import os
import re
import requests
import hashlib
import secrets
import base64
import json
from datetime import datetime, timedelta
from urllib.parse import urlencode

app = Flask(__name__)
# Session secret must come from the environment. If it is missing, use a random
# one so sessions cannot be forged (users are simply logged out on restart).
app.secret_key = os.environ.get('SESSION_SECRET') or secrets.token_hex(32)
CORS(app)

VIRUSTOTAL_API_KEY = os.environ.get('VIRUSTOTAL_API_KEY')
GMAIL_CLIENT_ID = os.environ.get('GMAIL_CLIENT_ID')
GMAIL_CLIENT_SECRET = os.environ.get('GMAIL_CLIENT_SECRET', '')

# Store for user tokens (in production, use database)
user_gmail_tokens = {}

groq_client = None

def get_groq_client():
    global groq_client
    if groq_client is None:
        api_key = os.environ.get('GROQ_API_KEY')
        if api_key:
            try:
                groq_client = Groq(api_key=api_key)
            except Exception as e:
                print(f"Failed to initialize Groq client: {e}")
                return None
    return groq_client

SCAM_KEYWORDS = [
    'lottery', 'winner', 'prize', 'click here', 'urgent', 'act now',
    'free gift', 'congratulations', 'selected', 'claim', 'limited time',
    'verify account', 'suspended', 'password', 'otp', 'pin', 'cvv',
    'bank account', 'credit card', 'transfer money', 'kyc update',
    'aadhar', 'pan card', 'link expired', 'blocked', 'unblock',
    'cash prize', 'lucky draw', 'investment', 'double money', 'guaranteed returns',
    'work from home', 'earn money', 'loan approved', 'instant loan',
    'bitcoin', 'crypto', 'trading', 'forex'
]

WARNING_KEYWORDS = [
    'discount', 'offer', 'sale', 'deal', 'coupon', 'cashback',
    'subscribe', 'register', 'signup', 'download', 'install',
    'update', 'new version', 'app update', 'delivery', 'package'
]

SCAM_URL_PATTERNS = [
    r'bit\.ly', r'tinyurl', r'goo\.gl', r't\.co', r'ow\.ly',
    r'is\.gd', r'buff\.ly', r'adf\.ly', r'bc\.vc',
    r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}',
    r'\.tk$', r'\.ml$', r'\.ga$', r'\.cf$', r'\.gq$',
    r'login.*\.', r'secure.*\.', r'verify.*\.', r'update.*\.',
    r'bank.*\.(?!com)', r'account.*\.', r'password.*\.'
]

SCAM_PHONE_PREFIXES = ['140', '141', '142', '143', '144', '145', '146', '147', '148', '149']

EMAIL_PHISHING_KEYWORDS = [
    'verify your account', 'suspended', 'unusual activity', 'confirm identity',
    'urgent action required', 'your account will be', 'click immediately',
    'password expired', 'security alert', 'unauthorized access', 'verify now',
    'update payment', 'billing information', 'invoice attached', 'payment failed',
    'tax refund', 'lottery winner', 'inheritance', 'million dollars', 'nigerian prince',
    'wire transfer', 'western union', 'cryptocurrency', 'bitcoin investment'
]

SUSPICIOUS_ATTACHMENT_TYPES = [
    '.exe', '.bat', '.cmd', '.scr', '.pif', '.com', '.vbs', '.js', '.jar',
    '.apk', '.msi', '.dll', '.ps1', '.hta', '.wsf', '.lnk'
]

RISKY_ATTACHMENT_TYPES = [
    '.zip', '.rar', '.7z', '.tar', '.gz', '.iso', '.doc', '.docm', '.xlsm', '.pptm'
]


def scan_file_virustotal(file_hash):
    """Scan file hash with VirusTotal API"""
    if not VIRUSTOTAL_API_KEY:
        return None
    
    try:
        url = f"https://www.virustotal.com/api/v3/files/{file_hash}"
        headers = {"x-apikey": VIRUSTOTAL_API_KEY}
        response = requests.get(url, headers=headers, timeout=10)
        
        if response.status_code == 200:
            data = response.json()
            stats = data.get('data', {}).get('attributes', {}).get('last_analysis_stats', {})
            malicious = stats.get('malicious', 0)
            suspicious = stats.get('suspicious', 0)
            
            if malicious > 5:
                return {"risk": "dangerous", "malicious_count": malicious, "reason": f"{malicious} security vendors flagged this file as malware!"}
            elif malicious > 0 or suspicious > 3:
                return {"risk": "warning", "malicious_count": malicious, "reason": f"File shows suspicious behavior. {malicious} vendors flagged it."}
            else:
                return {"risk": "safe", "malicious_count": 0, "reason": "File passed VirusTotal scan."}
        elif response.status_code == 404:
            return {"risk": "unknown", "reason": "File not found in VirusTotal database. Be cautious with unknown files."}
        else:
            return None
    except Exception as e:
        print(f"VirusTotal API error: {e}")
        return None


def scan_url_virustotal(url_to_scan):
    """Scan URL with VirusTotal API"""
    if not VIRUSTOTAL_API_KEY:
        return None
    
    try:
        url_id = base64.urlsafe_b64encode(url_to_scan.encode()).decode().strip("=")
        api_url = f"https://www.virustotal.com/api/v3/urls/{url_id}"
        headers = {"x-apikey": VIRUSTOTAL_API_KEY}
        response = requests.get(api_url, headers=headers, timeout=10)
        
        if response.status_code == 200:
            data = response.json()
            stats = data.get('data', {}).get('attributes', {}).get('last_analysis_stats', {})
            malicious = stats.get('malicious', 0)
            suspicious = stats.get('suspicious', 0)
            
            if malicious > 3:
                return {"risk": "dangerous", "malicious_count": malicious, "reason": f"URL flagged by {malicious} security vendors!"}
            elif malicious > 0 or suspicious > 2:
                return {"risk": "warning", "malicious_count": malicious, "reason": f"URL shows suspicious indicators."}
            else:
                return {"risk": "safe", "malicious_count": 0, "reason": "URL passed security scan."}
        else:
            return None
    except Exception as e:
        print(f"VirusTotal URL scan error: {e}")
        return None


def analyze_email_headers(headers):
    """Analyze email headers for spoofing indicators"""
    score = 0
    reasons = []
    
    if headers:
        from_header = headers.get('from', '').lower()
        reply_to = headers.get('reply_to', '').lower()
        return_path = headers.get('return_path', '').lower()
        
        if reply_to and from_header and reply_to != from_header:
            if not any(domain in reply_to for domain in ['google.com', 'microsoft.com', 'apple.com']):
                score += 25
                reasons.append("Reply-To address mismatch detected")
        
        if return_path and from_header and return_path not in from_header:
            score += 15
            reasons.append("Return-Path mismatch")
        
        spf = headers.get('spf', '').lower()
        dkim = headers.get('dkim', '').lower()
        dmarc = headers.get('dmarc', '').lower()
        
        if 'fail' in spf:
            score += 30
            reasons.append("SPF validation failed")
        if 'fail' in dkim:
            score += 30
            reasons.append("DKIM validation failed")
        if 'fail' in dmarc:
            score += 25
            reasons.append("DMARC validation failed")
    
    return {"score": score, "reasons": reasons}


def analyze_email_content(content, subject=""):
    """Analyze email content for phishing patterns"""
    score = 0
    reasons = []
    
    full_text = (subject + " " + content).lower()
    
    for keyword in EMAIL_PHISHING_KEYWORDS:
        if keyword in full_text:
            score += 15
            reasons.append(f"Phishing keyword: '{keyword}'")
            if len(reasons) >= 5:
                break
    
    urgency_patterns = [
        r'act now', r'immediately', r'urgent', r'within \d+ hours?',
        r'expire[sd]?', r'last chance', r'final notice', r'deadline'
    ]
    for pattern in urgency_patterns:
        if re.search(pattern, full_text):
            score += 10
            reasons.append("Urgency tactics detected")
            break
    
    url_pattern = r'https?://[^\s<>"{}|\\^`\[\]]+'
    urls = re.findall(url_pattern, content)
    
    for url in urls:
        url_lower = url.lower()
        for pattern in SCAM_URL_PATTERNS:
            if re.search(pattern, url_lower):
                score += 20
                reasons.append(f"Suspicious URL pattern detected")
                break
    
    credential_patterns = [
        r'password', r'login', r'credential', r'ssn', r'social security',
        r'credit card', r'bank account', r'routing number', r'cvv'
    ]
    for pattern in credential_patterns:
        if re.search(pattern, full_text):
            score += 20
            reasons.append("Requests sensitive information")
            break
    
    return {"score": min(score, 100), "reasons": reasons[:5], "urls_found": urls}


def analyze_attachment(filename, file_hash=None, file_size=None):
    """Analyze attachment for threats"""
    score = 0
    reasons = []
    
    filename_lower = filename.lower()
    ext = os.path.splitext(filename_lower)[1]
    
    if ext in SUSPICIOUS_ATTACHMENT_TYPES:
        score += 50
        reasons.append(f"Dangerous file type: {ext}")
    elif ext in RISKY_ATTACHMENT_TYPES:
        score += 25
        reasons.append(f"Risky file type: {ext}")
    
    if '..' in filename or filename.count('.') > 2:
        score += 30
        reasons.append("Double extension detected (possible disguise)")
    
    vt_result = None
    if file_hash and VIRUSTOTAL_API_KEY:
        vt_result = scan_file_virustotal(file_hash)
        if vt_result:
            if vt_result['risk'] == 'dangerous':
                score += 50
                reasons.append(vt_result['reason'])
            elif vt_result['risk'] == 'warning':
                score += 25
                reasons.append(vt_result['reason'])
    
    if score >= 60:
        risk = "dangerous"
    elif score >= 30:
        risk = "warning"
    else:
        risk = "safe"
    
    return {
        "filename": filename,
        "risk": risk,
        "score": min(score, 100),
        "reasons": reasons,
        "virustotal": vt_result
    }


def analyze_with_groq(prompt_type, content):
    """Use Groq AI for intelligent analysis"""
    client = get_groq_client()
    if not client:
        return None
    
    try:
        if prompt_type == "sms":
            system_prompt = """You are a fraud detection expert for Indian users. Analyze the SMS message and determine if it's a scam, suspicious, or safe.

Consider these fraud patterns:
- Fake bank/KYC/Aadhar/PAN update requests
- Lottery/prize winning scams
- Job/loan offer scams
- OTP/password phishing attempts
- Suspicious shortened URLs
- Urgency tactics to create panic

Respond in this exact JSON format only:
{
    "risk": "dangerous" or "warning" or "safe",
    "reason": "Brief explanation in simple English that a common person can understand",
    "details": "What the user should do next"
}"""
            user_prompt = f"Analyze this SMS message:\n\n{content}"
            
        elif prompt_type == "phone":
            system_prompt = """You are a phone number fraud detection expert for India. Analyze the phone number and determine its risk level.

Consider:
- Telemarketing prefixes (140-149)
- International numbers
- Virtual/VoIP numbers
- Known scam number patterns
- Number length validity

Respond in this exact JSON format only:
{
    "risk": "dangerous" or "warning" or "safe",
    "reason": "Brief explanation in simple English",
    "details": "What precautions the user should take"
}"""
            user_prompt = f"Analyze this phone number: {content}"
            
        elif prompt_type == "url":
            system_prompt = """You are a URL/link security expert. Analyze the URL and determine if it's safe to visit.

Consider:
- Shortened URLs hiding real destination
- Phishing domain patterns
- Typosquatting of famous brands
- IP address based URLs
- Suspicious subdomains
- Free domain extensions (.tk, .ml, etc.)

Respond in this exact JSON format only:
{
    "risk": "dangerous" or "warning" or "safe",
    "reason": "Brief explanation in simple English",
    "details": "Security advice for the user"
}"""
            user_prompt = f"Analyze this URL: {content}"
            
        elif prompt_type == "email":
            system_prompt = """You are an email security expert. Analyze the email for phishing, fraud, and scam indicators.

Consider these patterns:
- Phishing attempts (fake login, account verification)
- Business Email Compromise (CEO fraud, invoice scams)
- Nigerian prince / lottery scams
- Urgency and fear tactics
- Suspicious sender addresses
- Requests for sensitive information
- Malicious links or attachments

Respond in this exact JSON format only:
{
    "risk": "dangerous" or "warning" or "safe",
    "reason": "Brief explanation in simple English",
    "details": "What the user should do"
}"""
            user_prompt = f"Analyze this email:\n\n{content}"
        else:
            return None

        response = client.chat.completions.create(
            model="llama-3.1-8b-instant",
            messages=[
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt}
            ],
            temperature=0.3,
            max_tokens=500
        )
        
        result_text = response.choices[0].message.content.strip()
        
        import json
        if result_text.startswith("```json"):
            result_text = result_text[7:]
        if result_text.startswith("```"):
            result_text = result_text[3:]
        if result_text.endswith("```"):
            result_text = result_text[:-3]
        result_text = result_text.strip()
        
        result = json.loads(result_text)
        return {
            "risk": result.get("risk", "unknown"),
            "reason": result.get("reason", "Analysis complete"),
            "details": result.get("details", ""),
            "ai_powered": True
        }
        
    except Exception as e:
        print(f"Groq API error: {e}")
        return None


def analyze_text_basic(text):
    """Fallback basic keyword analysis"""
    text_lower = text.lower()
    
    scam_found = []
    warning_found = []
    
    for keyword in SCAM_KEYWORDS:
        if keyword in text_lower:
            scam_found.append(keyword)
    
    for keyword in WARNING_KEYWORDS:
        if keyword in text_lower:
            warning_found.append(keyword)
    
    url_pattern = r'https?://[^\s]+'
    urls = re.findall(url_pattern, text_lower)
    
    for url in urls:
        for pattern in SCAM_URL_PATTERNS:
            if re.search(pattern, url):
                scam_found.append(f"suspicious URL")
                break
    
    if len(scam_found) >= 2:
        return {
            "risk": "dangerous",
            "reason": f"Scam indicators found: {', '.join(scam_found[:3])}. This message is likely fraudulent!",
            "ai_powered": False
        }
    elif len(scam_found) == 1:
        return {
            "risk": "warning",
            "reason": f"Suspicious content detected: {scam_found[0]}. Be cautious!",
            "ai_powered": False
        }
    elif len(warning_found) >= 2:
        return {
            "risk": "warning",
            "reason": f"Promotional message detected. Verify before responding.",
            "ai_powered": False
        }
    else:
        return {
            "risk": "safe",
            "reason": "No suspicious content found. Appears to be safe.",
            "ai_powered": False
        }


def analyze_url_basic(url):
    """Fallback basic URL analysis"""
    url_lower = url.lower()
    
    scam_indicators = []
    
    for pattern in SCAM_URL_PATTERNS:
        if re.search(pattern, url_lower):
            scam_indicators.append("suspicious pattern")
    
    suspicious_words = ['login', 'secure', 'verify', 'bank', 'account', 'password', 'update', 'confirm']
    for word in suspicious_words:
        if word in url_lower and not any(legit in url_lower for legit in ['google.com', 'facebook.com', 'amazon.com', 'microsoft.com']):
            scam_indicators.append(f"suspicious word: {word}")
    
    if re.search(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', url_lower):
        scam_indicators.append("IP address URL")
    
    if url_lower.count('.') > 4:
        scam_indicators.append("too many subdomains")
    
    if len(scam_indicators) >= 2:
        return {
            "risk": "dangerous",
            "reason": "This link may be dangerous. Do not click!",
            "ai_powered": False
        }
    elif len(scam_indicators) == 1:
        return {
            "risk": "warning",
            "reason": "This link has suspicious elements. Be careful.",
            "ai_powered": False
        }
    else:
        return {
            "risk": "safe",
            "reason": "Link appears safe. Still, only click links from verified sources.",
            "ai_powered": False
        }


def analyze_phone_basic(phone):
    """Fallback basic phone analysis"""
    phone_clean = re.sub(r'[^\d]', '', phone)
    
    for prefix in SCAM_PHONE_PREFIXES:
        if phone_clean.startswith(prefix):
            return {
                "risk": "dangerous",
                "reason": f"This is a telemarketing/spam number (prefix {prefix}). Do not answer!",
                "ai_powered": False
            }
    
    if phone_clean.startswith('00') or (len(phone_clean) > 10 and not phone_clean.startswith('91')):
        return {
            "risk": "warning",
            "reason": "This is an international number. Verify the caller's identity.",
            "ai_powered": False
        }
    
    if len(phone_clean) < 10:
        return {
            "risk": "warning",
            "reason": "The phone number length is unusual.",
            "ai_powered": False
        }
    
    return {
        "risk": "safe",
        "reason": "Number appears normal. Still, be cautious of unknown callers.",
        "ai_powered": False
    }


@app.route('/')
def home():
    try:
        groq_status = "connected" if get_groq_client() else "not configured"
    except Exception:
        groq_status = "error"
    vt_status = "configured" if VIRUSTOTAL_API_KEY else "not configured"
    return jsonify({
        "status": "running",
        "app": "DigitalKawach Backend API",
        "version": "3.0.0",
        "groq_ai": groq_status,
        "virustotal": vt_status,
        "endpoints": [
            "POST /classify-text - Analyze SMS text with AI",
            "POST /scan-url - Check URL safety with AI",
            "POST /check-phone - Verify phone number with AI",
            "POST /check-call - Real-time call fraud detection",
            "POST /scan-email - Comprehensive email scanning",
            "POST /scan-attachment - Scan individual attachment",
            "POST /scan-file-hash - Scan file by SHA256 hash (VirusTotal)",
            "GET /ping - Keep-alive endpoint"
        ]
    })


@app.route('/ping')
def ping():
    """Keep-alive endpoint for Cloudflare Workers cron job"""
    return "ok"


@app.route('/classify-text', methods=['POST'])
def classify_text():
    try:
        data = request.get_json()
        if not data or 'text' not in data:
            return jsonify({"error": "Missing 'text' field"}), 400
        
        text = data['text']
        
        ai_result = analyze_with_groq("sms", text)
        if ai_result:
            return jsonify(ai_result)
        
        result = analyze_text_basic(text)
        return jsonify(result)
    
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route('/scan-url', methods=['POST'])
def scan_url():
    try:
        data = request.get_json()
        if not data or 'url' not in data:
            return jsonify({"error": "Missing 'url' field"}), 400
        
        url = data['url']
        
        ai_result = analyze_with_groq("url", url)
        if ai_result:
            return jsonify(ai_result)
        
        result = analyze_url_basic(url)
        return jsonify(result)
    
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route('/check-phone', methods=['POST'])
def check_phone():
    try:
        data = request.get_json()
        if not data or 'phone' not in data:
            return jsonify({"error": "Missing 'phone' field"}), 400
        
        phone = data['phone']
        
        ai_result = analyze_with_groq("phone", phone)
        if ai_result:
            return jsonify(ai_result)
        
        result = analyze_phone_basic(phone)
        return jsonify(result)
    
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route('/check-call', methods=['POST'])
def check_call():
    """Real-time call fraud detection endpoint"""
    try:
        data = request.get_json()
        if not data or 'phone' not in data:
            return jsonify({"error": "Missing 'phone' field"}), 400
        
        phone = data['phone']
        call_type = data.get('type', 'incoming')
        
        ai_result = analyze_with_groq("phone", phone)
        if ai_result:
            ai_result['call_type'] = call_type
            return jsonify(ai_result)
        
        result = analyze_phone_basic(phone)
        result['call_type'] = call_type
        return jsonify(result)
    
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route('/scan-email', methods=['POST'])
def scan_email():
    """Comprehensive email scanning endpoint"""
    try:
        data = request.get_json()
        if not data:
            return jsonify({"error": "No data provided"}), 400
        
        subject = data.get('subject', '')
        body = data.get('body', '')
        sender = data.get('sender', '')
        headers = data.get('headers', {})
        attachments = data.get('attachments', [])
        
        if not body and not subject:
            return jsonify({"error": "Email content (subject or body) required"}), 400
        
        total_score = 0
        all_reasons = []
        
        header_result = analyze_email_headers(headers)
        total_score += header_result['score']
        all_reasons.extend(header_result['reasons'])
        
        content_result = analyze_email_content(body, subject)
        total_score += content_result['score']
        all_reasons.extend(content_result['reasons'])
        
        attachment_results = []
        for att in attachments:
            att_result = analyze_attachment(
                att.get('filename', ''),
                att.get('hash', None),
                att.get('size', None)
            )
            attachment_results.append(att_result)
            if att_result['risk'] == 'dangerous':
                total_score += 40
                all_reasons.append(f"Dangerous attachment: {att.get('filename', 'unknown')}")
            elif att_result['risk'] == 'warning':
                total_score += 20
                all_reasons.append(f"Suspicious attachment: {att.get('filename', 'unknown')}")
        
        ai_result = None
        if body:
            ai_result = analyze_with_groq("email", f"Subject: {subject}\n\nBody: {body[:1000]}")
        
        total_score = min(total_score, 100)
        
        if total_score >= 60:
            risk = "dangerous"
            category = "PHISHING/SCAM DETECTED"
        elif total_score >= 30:
            risk = "warning"
            category = "SUSPICIOUS EMAIL"
        else:
            risk = "safe"
            category = "SAFE EMAIL"
        
        return jsonify({
            "risk": risk,
            "score": total_score,
            "category": category,
            "reasons": all_reasons[:5],
            "urls_found": content_result.get('urls_found', []),
            "attachments": attachment_results,
            "sender": sender,
            "subject": subject,
            "ai_analysis": ai_result,
            "ai_powered": ai_result is not None
        })
    
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route('/scan-attachment', methods=['POST'])
def scan_attachment():
    """Scan individual attachment"""
    try:
        data = request.get_json()
        if not data or 'filename' not in data:
            return jsonify({"error": "Missing 'filename' field"}), 400
        
        result = analyze_attachment(
            data.get('filename'),
            data.get('hash', None),
            data.get('size', None)
        )
        
        return jsonify(result)
    
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route('/scan-file-hash', methods=['POST'])
def scan_file_hash():
    """Scan file by SHA256 hash using VirusTotal"""
    try:
        data = request.get_json()
        if not data or 'hash' not in data:
            return jsonify({"error": "Missing 'hash' field"}), 400
        
        file_hash = data['hash']
        filename = data.get('filename', 'unknown')
        
        vt_result = scan_file_virustotal(file_hash)
        
        if vt_result:
            return jsonify({
                "filename": filename,
                "hash": file_hash,
                "risk": vt_result['risk'],
                "reason": vt_result['reason'],
                "malicious_count": vt_result.get('malicious_count', 0),
                "scanned": True
            })
        else:
            ext = os.path.splitext(filename.lower())[1]
            if ext in SUSPICIOUS_ATTACHMENT_TYPES:
                risk = "warning"
                reason = f"Could not scan with VirusTotal, but file type ({ext}) is potentially dangerous"
            else:
                risk = "unknown"
                reason = "Could not scan file. VirusTotal API unavailable or file not in database."
            
            return jsonify({
                "filename": filename,
                "hash": file_hash,
                "risk": risk,
                "reason": reason,
                "scanned": False
            })
    
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# Gmail OAuth Endpoints
GMAIL_SCOPES = ['https://www.googleapis.com/auth/gmail.readonly']
GMAIL_AUTH_URL = 'https://accounts.google.com/o/oauth2/v2/auth'
GMAIL_TOKEN_URL = 'https://oauth2.googleapis.com/token'

@app.route('/gmail/auth-url', methods=['POST'])
def get_gmail_auth_url():
    """Generate Gmail OAuth URL for mobile app with PKCE support"""
    try:
        data = request.get_json() or {}
        user_id = data.get('user_id', 'default')
        redirect_uri = data.get('redirect_uri', 'com.digitalkawach:/oauth2callback')
        code_challenge = data.get('code_challenge')
        
        if not GMAIL_CLIENT_ID:
            return jsonify({"error": "Gmail Client ID not configured"}), 500
        
        params = {
            'client_id': GMAIL_CLIENT_ID,
            'redirect_uri': redirect_uri,
            'response_type': 'code',
            'scope': ' '.join(GMAIL_SCOPES),
            'access_type': 'offline',
            'prompt': 'consent',
            'state': user_id
        }
        
        if code_challenge:
            params['code_challenge'] = code_challenge
            params['code_challenge_method'] = 'S256'
        
        auth_url = f"{GMAIL_AUTH_URL}?{urlencode(params)}"
        return jsonify({"auth_url": auth_url, "user_id": user_id})
    
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route('/gmail/callback')
def gmail_callback():
    """Handle Gmail OAuth callback"""
    try:
        code = request.args.get('code')
        state = request.args.get('state', 'default')
        error = request.args.get('error')
        
        if error:
            return f"<html><body><h2>Authentication Failed</h2><p>{error}</p><script>window.close();</script></body></html>"
        
        if not code:
            return "<html><body><h2>No authorization code received</h2></body></html>", 400
        
        # Exchange code for tokens
        redirect_uri = request.url_root.rstrip('/') + '/gmail/callback'
        token_data = {
            'client_id': GMAIL_CLIENT_ID,
            'client_secret': GMAIL_CLIENT_SECRET,
            'code': code,
            'grant_type': 'authorization_code',
            'redirect_uri': redirect_uri
        }
        
        response = requests.post(GMAIL_TOKEN_URL, data=token_data)
        
        if response.status_code == 200:
            tokens = response.json()
            user_gmail_tokens[state] = {
                'access_token': tokens.get('access_token'),
                'refresh_token': tokens.get('refresh_token'),
                'expires_at': datetime.now() + timedelta(seconds=tokens.get('expires_in', 3600))
            }
            
            return f"""
            <html>
            <head><title>DigitalKawach - Gmail Connected</title></head>
            <body style="font-family: Arial; text-align: center; padding: 50px; background: #1a1a2e; color: white;">
                <h1 style="color: #4CAF50;">Gmail Connected Successfully!</h1>
                <p>Your Gmail account is now linked to DigitalKawach.</p>
                <p>Auto-scan feature is now active.</p>
                <p style="color: #888; margin-top: 30px;">You can close this window and return to the app.</p>
                <script>
                    if (window.opener) {{
                        window.opener.postMessage({{status: 'success', user_id: '{state}'}}, '*');
                    }}
                    setTimeout(function() {{ window.close(); }}, 3000);
                </script>
            </body>
            </html>
            """
        else:
            return f"<html><body><h2>Token exchange failed</h2><p>{response.text}</p></body></html>", 400
    
    except Exception as e:
        return f"<html><body><h2>Error: {str(e)}</h2></body></html>", 500


@app.route('/gmail/token-exchange', methods=['POST'])
def gmail_token_exchange():
    """Exchange auth code for tokens using PKCE (for mobile apps - no client secret needed)"""
    try:
        data = request.get_json()
        if not data or 'code' not in data:
            return jsonify({"error": "Missing 'code' field"}), 400
        
        code = data['code']
        user_id = data.get('user_id', 'default')
        code_verifier = data.get('code_verifier')
        redirect_uri = data.get('redirect_uri', 'com.digitalkawach:/oauth2callback')
        
        token_data = {
            'client_id': GMAIL_CLIENT_ID,
            'code': code,
            'grant_type': 'authorization_code',
            'redirect_uri': redirect_uri
        }
        
        if code_verifier:
            token_data['code_verifier'] = code_verifier
        elif GMAIL_CLIENT_SECRET:
            token_data['client_secret'] = GMAIL_CLIENT_SECRET
        
        response = requests.post(GMAIL_TOKEN_URL, data=token_data)
        
        if response.status_code == 200:
            tokens = response.json()
            user_gmail_tokens[user_id] = {
                'access_token': tokens.get('access_token'),
                'refresh_token': tokens.get('refresh_token'),
                'expires_at': datetime.now() + timedelta(seconds=tokens.get('expires_in', 3600))
            }
            
            return jsonify({
                "success": True,
                "user_id": user_id,
                "message": "Gmail account connected successfully"
            })
        else:
            return jsonify({"error": "Token exchange failed", "details": response.text}), 400
    
    except Exception as e:
        return jsonify({"error": str(e)}), 500


def get_valid_token(user_id):
    """Get valid access token, refresh if expired"""
    if user_id not in user_gmail_tokens:
        return None
    
    token_info = user_gmail_tokens[user_id]
    
    if datetime.now() >= token_info['expires_at']:
        # Refresh token
        refresh_token = token_info.get('refresh_token')
        if not refresh_token:
            return None
        
        token_data = {
            'client_id': GMAIL_CLIENT_ID,
            'client_secret': GMAIL_CLIENT_SECRET,
            'refresh_token': refresh_token,
            'grant_type': 'refresh_token'
        }
        
        response = requests.post(GMAIL_TOKEN_URL, data=token_data)
        if response.status_code == 200:
            tokens = response.json()
            token_info['access_token'] = tokens.get('access_token')
            token_info['expires_at'] = datetime.now() + timedelta(seconds=tokens.get('expires_in', 3600))
        else:
            return None
    
    return token_info['access_token']


@app.route('/gmail/fetch-emails', methods=['POST'])
def fetch_gmail_emails():
    """Fetch and scan recent emails from Gmail"""
    try:
        data = request.get_json() or {}
        user_id = data.get('user_id', 'default')
        max_results = data.get('max_results', 10)
        
        access_token = get_valid_token(user_id)
        if not access_token:
            return jsonify({"error": "Gmail not connected", "needs_auth": True}), 401
        
        headers = {'Authorization': f'Bearer {access_token}'}
        
        # Get message list
        list_url = f"https://gmail.googleapis.com/gmail/v1/users/me/messages?maxResults={max_results}"
        list_response = requests.get(list_url, headers=headers)
        
        if list_response.status_code != 200:
            return jsonify({"error": "Failed to fetch emails", "needs_auth": True}), 401
        
        messages = list_response.json().get('messages', [])
        scanned_emails = []
        
        for msg in messages[:max_results]:
            msg_id = msg['id']
            msg_url = f"https://gmail.googleapis.com/gmail/v1/users/me/messages/{msg_id}?format=full"
            msg_response = requests.get(msg_url, headers=headers)
            
            if msg_response.status_code != 200:
                continue
            
            email_data = msg_response.json()
            
            # Extract headers
            headers_list = email_data.get('payload', {}).get('headers', [])
            subject = next((h['value'] for h in headers_list if h['name'].lower() == 'subject'), '')
            sender = next((h['value'] for h in headers_list if h['name'].lower() == 'from'), '')
            date = next((h['value'] for h in headers_list if h['name'].lower() == 'date'), '')
            
            # Extract body
            body = ''
            payload = email_data.get('payload', {})
            
            if 'body' in payload and payload['body'].get('data'):
                body = base64.urlsafe_b64decode(payload['body']['data']).decode('utf-8', errors='ignore')
            elif 'parts' in payload:
                for part in payload['parts']:
                    if part.get('mimeType') == 'text/plain' and part.get('body', {}).get('data'):
                        body = base64.urlsafe_b64decode(part['body']['data']).decode('utf-8', errors='ignore')
                        break
            
            # Get attachments info
            attachments = []
            if 'parts' in payload:
                for part in payload['parts']:
                    if part.get('filename'):
                        attachments.append({
                            'filename': part['filename'],
                            'size': part.get('body', {}).get('size', 0),
                            'mimeType': part.get('mimeType', '')
                        })
            
            # Analyze email
            total_score = 0
            all_reasons = []
            
            content_result = analyze_email_content(body, subject)
            total_score += content_result['score']
            all_reasons.extend(content_result['reasons'])
            
            # Check attachments
            for att in attachments:
                att_result = analyze_attachment(att['filename'])
                if att_result['risk'] == 'dangerous':
                    total_score += 40
                    all_reasons.append(f"Dangerous attachment: {att['filename']}")
                elif att_result['risk'] == 'warning':
                    total_score += 20
                    all_reasons.append(f"Suspicious attachment: {att['filename']}")
            
            total_score = min(total_score, 100)
            
            if total_score >= 60:
                risk = "dangerous"
            elif total_score >= 30:
                risk = "warning"
            else:
                risk = "safe"
            
            scanned_emails.append({
                "id": msg_id,
                "subject": subject,
                "sender": sender,
                "date": date,
                "snippet": email_data.get('snippet', ''),
                "risk": risk,
                "score": total_score,
                "reasons": all_reasons[:3],
                "has_attachments": len(attachments) > 0,
                "attachments": attachments,
                "source": "gmail_auto"
            })
        
        return jsonify({
            "success": True,
            "emails": scanned_emails,
            "total": len(scanned_emails)
        })
    
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route('/gmail/status', methods=['POST'])
def gmail_status():
    """Check if Gmail is connected for user"""
    try:
        data = request.get_json() or {}
        user_id = data.get('user_id', 'default')
        
        access_token = get_valid_token(user_id)
        
        if access_token:
            # Verify token works
            headers = {'Authorization': f'Bearer {access_token}'}
            profile_url = "https://gmail.googleapis.com/gmail/v1/users/me/profile"
            response = requests.get(profile_url, headers=headers)
            
            if response.status_code == 200:
                profile = response.json()
                return jsonify({
                    "connected": True,
                    "email": profile.get('emailAddress', ''),
                    "messages_total": profile.get('messagesTotal', 0)
                })
        
        return jsonify({"connected": False})
    
    except Exception as e:
        return jsonify({"error": str(e), "connected": False}), 500


@app.route('/gmail/disconnect', methods=['POST'])
def gmail_disconnect():
    """Disconnect Gmail account"""
    try:
        data = request.get_json() or {}
        user_id = data.get('user_id', 'default')
        
        if user_id in user_gmail_tokens:
            del user_gmail_tokens[user_id]
        
        return jsonify({"success": True, "message": "Gmail disconnected"})
    
    except Exception as e:
        return jsonify({"error": str(e)}), 500


if __name__ == '__main__':
    port = int(os.environ.get('PORT', 5000))
    app.run(host='0.0.0.0', port=port, debug=False)
