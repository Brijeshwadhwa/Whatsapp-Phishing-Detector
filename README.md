# 🛡️ WhatsApp Phishing Detector

A free, AI-powered tool that helps everyday WhatsApp users detect phishing scams — fake bank alerts, prize fraud, OTP theft, and suspicious links.

**No coding required to use it.** Paste a message in the web app, or connect it to WhatsApp via Twilio.

---

## Features

| Feature | Description |
|---------|-------------|
| **AI detection** | Zero-shot NLP via `facebook/bart-large-mnli` (Hugging Face) |
| **Rule-based fallback** | Works even when AI/API is unavailable |
| **URL analysis** | Flags known phishing & URL-shortener domains |
| **Urgency detection** | Catches pressure tactics ("act now", "24 hours", "suspended") |
| **Forward patterns** | Detects viral chain-message scams |
| **Score system** | 0–10 risk score → SAFE / SUSPICIOUS / PHISHING |
| **Web UI** | Mobile-friendly Streamlit app (copy-paste) |
| **WhatsApp bot** | Reply on WhatsApp via Twilio webhook |
| **Caching** | Avoids re-analysing identical messages |

---

## Quick Start (5 minutes)

### Step 1 – Install Python

Download Python 3.10+ from [python.org](https://www.python.org/downloads/).  
During install, check **"Add Python to PATH"**.

### Step 2 – Install dependencies

Open a terminal in this folder and run:

```bash
pip install -r requirements.txt
```

> **First run note:** The AI model (~1.6 GB) downloads automatically on first analysis.  
> Alternatively, set a free Hugging Face token (see `.env.example`) to use cloud inference instead.

### Step 3 – Launch the web app

```bash
streamlit run app.py
```

Open the URL shown (usually `http://localhost:8501`) on your phone or computer, paste a WhatsApp message, and click **Analyse Message**.

---

## Project Structure

```
Whatsapp Phishing Detector/
├── phishing_detector.py   # Core detection engine
├── app.py                 # Streamlit web UI
├── whatsapp_bot.py        # Flask + Twilio WhatsApp bot
├── test_messages.txt      # Sample phishing/safe/edge-case messages
├── requirements.txt       # Python dependencies
├── .env.example           # Environment variable template
├── Dockerfile             # Optional Docker deployment
└── README.md              # This file
```

---

## How Detection Works

The engine combines five layers. Each layer adds to a **0–10 risk score**:

```
Message text
    │
    ├─► AI zero-shot classification (up to 3 pts)
    │     Labels: phishing scam, prize scam, OTP fraud, bank alert…
    │
    ├─► Regex pattern matching (up to 4 pts)
    │     Fake bank alerts, KBC scams, OTP requests…
    │
    ├─► URL reputation check (up to 3 pts)
    │     bit.ly, known phishing domains, IP URLs…
    │
    ├─► Urgency keyword scan (up to 2 pts)
    │     "immediately", "suspended", "24 hours"…
    │
    └─► Forwarded-message patterns (up to 1.5 pts)
          "Forwarded many times", chain letters…

Score → Verdict:
  0–3.9  = ✅ SAFE
  4–6.9  = ⚠️ SUSPICIOUS
  7–10   = 🚨 PHISHING
```

If the Hugging Face API or local model fails, the system automatically falls back to rule-based detection only.

---

## Configuration (Optional)

Copy the example env file:

```bash
# Windows
copy .env.example .env

# Mac / Linux
cp .env.example .env
```

| Variable | Purpose |
|----------|---------|
| `HF_API_TOKEN` | Free Hugging Face token for cloud AI (optional) |
| `HF_MODEL` | Model name (default: `facebook/bart-large-mnli`) |
| `TWILIO_ACCOUNT_SID` | Twilio account SID (for WhatsApp bot) |
| `TWILIO_AUTH_TOKEN` | Twilio auth token |
| `TWILIO_WHATSAPP_FROM` | Your Twilio WhatsApp sandbox number |
| `USER_RATE_LIMIT` | Max messages per user per hour (default: 10) |

Get a **free** Hugging Face token: [huggingface.co/settings/tokens](https://huggingface.co/settings/tokens)

---

## WhatsApp Bot Setup (Twilio)

### 1. Create a free Twilio account

Sign up at [twilio.com/try-twilio](https://www.twilio.com/try-twilio).

### 2. Enable WhatsApp Sandbox

1. Go to **Console → Messaging → Try it out → Send a WhatsApp message**
2. Send the join code from your phone to the sandbox number
3. Note your sandbox number (e.g. `whatsapp:+14155238886`)

### 3. Configure `.env`

```env
TWILIO_ACCOUNT_SID=ACxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx
TWILIO_AUTH_TOKEN=your_auth_token
TWILIO_WHATSAPP_FROM=whatsapp:+14155238886
```

### 4. Start the bot server

```bash
python whatsapp_bot.py
```

### 5. Expose to the internet (for Twilio webhooks)

Twilio needs a public HTTPS URL. Options:

- **[ngrok](https://ngrok.com/)** (easiest for testing):
  ```bash
  ngrok http 5000
  ```
  Copy the HTTPS URL (e.g. `https://abc123.ngrok.io`)

- **Deploy to Railway / Render / Fly.io** (free tiers available)

### 6. Set Twilio webhook

In Twilio Console → WhatsApp Sandbox Settings → **When a message comes in**:

```
https://YOUR-PUBLIC-URL/webhook
```

Method: **POST**

### 7. Test it

Send any suspicious message to the Twilio sandbox number on WhatsApp. The bot replies with a verdict within seconds.

---

## REST API

The bot also exposes a JSON API (no Twilio needed):

```bash
curl -X POST http://localhost:5000/analyze \
  -H "Content-Type: application/json" \
  -d "{\"message\": \"URGENT! Your bank account is suspended. Click http://bit.ly/fake\"}"
```

Response:

```json
{
  "score": 8.5,
  "verdict": "PHISHING",
  "confidence": 92.0,
  "triggered_patterns": ["Fake bank alert", "Urgency language: URGENT", "..."],
  "urls_found": ["http://bit.ly/fake"],
  "suspicious_urls": ["http://bit.ly/fake"]
}
```

---

## Testing with Sample Messages

Run the detector from the command line:

```bash
python phishing_detector.py "Congratulations! You won Rs. 25 lakhs in KBC!"
```

Or open `test_messages.txt` for 13 curated examples (5 phishing, 5 safe, 3 edge cases) and paste them into the web UI.

---

## Docker (Optional)

```bash
# Build
docker build -t whatsapp-phishing-detector .

# Run web UI
docker run -p 8501:8501 whatsapp-phishing-detector

# Run WhatsApp bot
docker run -p 5000:5000 -e APP_MODE=bot whatsapp-phishing-detector
```

---

## Troubleshooting

| Problem | Solution |
|---------|----------|
| `ModuleNotFoundError` | Run `pip install -r requirements.txt` |
| Slow first analysis | Normal — AI model downloads on first run (~1.6 GB) |
| AI not working | Set `HF_API_TOKEN` in `.env`, or rely on rule-based fallback |
| Twilio webhook 403 | Set `VALIDATE_TWILIO_SIGNATURE=false` for local testing |
| Bot not replying | Check ngrok is running and webhook URL is correct in Twilio |
| Rate limit message | Wait 1 hour or increase `USER_RATE_LIMIT` in `.env` |

---

## Security Notes

- **Never share OTPs, PINs, or passwords** with anyone — including this bot.
- This tool is an **educational aid**, not a guarantee. Always verify through official bank/app channels.
- Do not commit your `.env` file (it contains API secrets).
- Rate limiting is enabled by default to prevent abuse.

---

## License

MIT — free for personal and educational use.

---

## Contributing

To add new phishing domains, edit `PHISHING_DOMAINS` in `phishing_detector.py`.  
To add new scam patterns, edit `PHISHING_PATTERNS` in the same file.
