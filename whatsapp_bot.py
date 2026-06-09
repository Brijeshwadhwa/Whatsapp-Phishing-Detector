"""
WhatsApp Phishing Detector - Twilio WhatsApp Bot
Flask webhook that receives WhatsApp messages and replies with phishing analysis.
"""

import logging
import os
import re
from functools import wraps

from dotenv import load_dotenv
from flask import Flask, request
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from twilio.rest import Client
from twilio.twiml.messaging_response import MessagingResponse

from phishing_detector import analyze_message, format_result_for_whatsapp

load_dotenv()

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Flask app + rate limiting
# ---------------------------------------------------------------------------

app = Flask(__name__)
app.config["SECRET_KEY"] = os.getenv("FLASK_SECRET_KEY", "change-me-in-production")

# Rate limit: 20 requests per minute per IP (prevents abuse)
limiter = Limiter(
    app=app,
    key_func=get_remote_address,
    default_limits=["200 per day"],
    storage_uri="memory://",
)

# Twilio credentials
TWILIO_ACCOUNT_SID = os.getenv("TWILIO_ACCOUNT_SID", "")
TWILIO_AUTH_TOKEN = os.getenv("TWILIO_AUTH_TOKEN", "")
TWILIO_WHATSAPP_FROM = os.getenv("TWILIO_WHATSAPP_FROM", "whatsapp:+14155238886")

# Optional: validate incoming requests come from Twilio
VALIDATE_TWILIO_SIGNATURE = os.getenv("VALIDATE_TWILIO_SIGNATURE", "false").lower() == "true"

# Per-user rate limit tracking (phone number -> request count in window)
_user_request_counts: dict[str, list[float]] = {}
USER_RATE_LIMIT = int(os.getenv("USER_RATE_LIMIT", "10"))  # msgs per hour per user
USER_RATE_WINDOW = 3600  # seconds


def _init_twilio_client() -> Client | None:
    if TWILIO_ACCOUNT_SID and TWILIO_AUTH_TOKEN:
        return Client(TWILIO_ACCOUNT_SID, TWILIO_AUTH_TOKEN)
    logger.warning("Twilio credentials not set – outbound messages will be disabled.")
    return None


twilio_client = _init_twilio_client()


# ---------------------------------------------------------------------------
# Rate limiting helpers
# ---------------------------------------------------------------------------

def _check_user_rate_limit(user_id: str) -> bool:
    """Return True if user is within rate limit, False if exceeded."""
    import time

    now = time.time()
    timestamps = _user_request_counts.get(user_id, [])
    # Keep only requests within the window
    timestamps = [t for t in timestamps if now - t < USER_RATE_WINDOW]

    if len(timestamps) >= USER_RATE_LIMIT:
        _user_request_counts[user_id] = timestamps
        return False

    timestamps.append(now)
    _user_request_counts[user_id] = timestamps
    return True


def require_twilio_signature(f):
    """Optional decorator to validate Twilio request signatures."""
    @wraps(f)
    def decorated(*args, **kwargs):
        if not VALIDATE_TWILIO_SIGNATURE:
            return f(*args, **kwargs)

        from twilio.request_validator import RequestValidator

        validator = RequestValidator(TWILIO_AUTH_TOKEN)
        signature = request.headers.get("X-Twilio-Signature", "")
        url = request.url
        params = request.form.to_dict()

        if not validator.validate(url, params, signature):
            logger.warning("Invalid Twilio signature from %s", request.remote_addr)
            return "Forbidden", 403

        return f(*args, **kwargs)
    return decorated


# ---------------------------------------------------------------------------
# Message handlers
# ---------------------------------------------------------------------------

HELP_TEXT = (
    "🛡️ *WhatsApp Phishing Detector*\n\n"
    "Send me any suspicious WhatsApp message and I'll analyse it for:\n"
    "• Fake bank alerts\n"
    "• Prize/lottery scams\n"
    "• OTP theft attempts\n"
    "• Suspicious links\n\n"
    "Just paste the message text – no commands needed!\n\n"
    "Commands:\n"
    "  *help* – Show this message\n"
    "  *ping* – Check if bot is online"
)

PING_TEXT = "✅ Bot is online and ready to analyse messages!"


def _is_command(body: str) -> str | None:
    """Return command name if message is a bot command."""
    body = body.strip().lower()
    if body in ("help", "/help", "start", "/start", "hi", "hello"):
        return "help"
    if body in ("ping", "/ping", "status"):
        return "ping"
    return None


def _clean_message(body: str) -> str:
    """Strip common WhatsApp formatting artifacts."""
    # Remove leading/trailing whitespace and normalise line breaks
    text = body.strip()
    # Remove zero-width characters sometimes copied from WhatsApp
    text = re.sub(r"[\u200b\u200c\u200d\ufeff]", "", text)
    return text


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

@app.route("/", methods=["GET"])
def index():
    return (
        "<h1>🛡️ WhatsApp Phishing Detector Bot</h1>"
        "<p>Webhook endpoint: <code>POST /webhook</code></p>"
        "<p>Status: <strong style='color:green'>Online</strong></p>"
    ), 200


@app.route("/health", methods=["GET"])
def health():
    return {"status": "ok", "service": "whatsapp-phishing-detector"}, 200


@app.route("/webhook", methods=["POST"])
@limiter.limit("30 per minute")
@require_twilio_signature
def webhook():
    """
    Twilio WhatsApp webhook handler.
    Receives incoming messages, runs phishing detection, replies via TwiML.
    """
    incoming_body = request.values.get("Body", "").strip()
    sender = request.values.get("From", "unknown")
    num_media = int(request.values.get("NumMedia", 0))

    logger.info("Message from %s: %s…", sender, incoming_body[:80])

    resp = MessagingResponse()

    # Per-user rate limit
    if not _check_user_rate_limit(sender):
        resp.message(
            "⏳ You've sent too many messages. Please wait an hour and try again."
        )
        return str(resp), 200, {"Content-Type": "application/xml"}

    # Handle commands
    command = _is_command(incoming_body)
    if command == "help":
        resp.message(HELP_TEXT)
        return str(resp), 200, {"Content-Type": "application/xml"}
    if command == "ping":
        resp.message(PING_TEXT)
        return str(resp), 200, {"Content-Type": "application/xml"}

    # Reject media-only messages
    if not incoming_body and num_media > 0:
        resp.message(
            "📎 I can only analyse *text* messages. "
            "Please copy and paste the suspicious text here."
        )
        return str(resp), 200, {"Content-Type": "application/xml"}

    if not incoming_body:
        resp.message(
            "Please paste a suspicious WhatsApp message for me to analyse.\n"
            "Send *help* for instructions."
        )
        return str(resp), 200, {"Content-Type": "application/xml"}

    # Analyse the message
    cleaned = _clean_message(incoming_body)

    try:
        result = analyze_message(cleaned)
        reply = format_result_for_whatsapp(result)
    except Exception as exc:
        logger.exception("Analysis failed for message from %s", sender)
        reply = (
            "❌ Sorry, analysis failed due to a temporary error. "
            "Please try again in a moment.\n\n"
            f"Error: {type(exc).__name__}"
        )

    resp.message(reply)
    return str(resp), 200, {"Content-Type": "application/xml"}


@app.route("/analyze", methods=["POST"])
@limiter.limit("60 per minute")
def analyze_api():
    """
    REST API endpoint for programmatic analysis (alternative to WhatsApp bot).
    POST JSON: {"message": "text to analyse"}
    """
    data = request.get_json(silent=True) or {}
    message = data.get("message", "").strip()

    if not message:
        return {"error": "Missing 'message' field"}, 400

    try:
        result = analyze_message(message)
        return result.to_dict(), 200
    except Exception as exc:
        logger.exception("API analysis failed")
        return {"error": str(exc)}, 500


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    port = int(os.getenv("PORT", "5000"))
    debug = os.getenv("FLASK_DEBUG", "false").lower() == "true"
    logger.info("Starting WhatsApp bot on port %d", port)
    app.run(host="0.0.0.0", port=port, debug=debug)
