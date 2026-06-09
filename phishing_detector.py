"""
WhatsApp Phishing Detector - Core Detection Engine
Multi-layered analysis: AI (zero-shot NLP) + regex patterns + URL reputation + urgency/forward heuristics.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse

import requests

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

# Hugging Face Inference API (optional – set HF_API_TOKEN in .env for cloud inference)
HF_API_TOKEN = os.getenv("HF_API_TOKEN", "")
HF_MODEL = os.getenv("HF_MODEL", "facebook/bart-large-mnli")
HF_API_URL = f"https://api-inference.huggingface.co/models/{HF_MODEL}"

# Phishing-related labels for zero-shot classification
PHISHING_LABELS = [
    "phishing scam",
    "legitimate message",
    "urgent financial alert",
    "prize or lottery scam",
    "OTP or verification fraud",
]

# Known suspicious / shortener domains (expandable blocklist)
PHISHING_DOMAINS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "rb.gy", "cutt.ly", "shorturl.at", "v.gd", "clck.ru",
    "whatsapp-verify.com", "wa-login.net", "secure-wa.com", "wa-update.com",
    "bank-alert.net", "account-verify.org", "otp-secure.com", "prize-claim.net",
    "free-gift.win", "lottery-winner.biz", "suspended-account.com",
}

# Urgency / pressure keywords common in WhatsApp scams
URGENCY_KEYWORDS = [
    r"\bimmediately\b", r"\burgent(?:ly)?\b", r"\bwithin\s+24\s+hours?\b", r"\bin\s+24\s+hours?\b",
    r"\bact\s+now\b", r"\blimited\s+time\b", r"\bexpires?\s+(?:today|soon|now)\b",
    r"\bsuspended\b", r"\bblocked\b", r"\blocked\b", r"\bdeactivated\b",
    r"\bverify\s+(?:now|immediately|urgently)\b", r"\bconfirm\s+(?:now|immediately)\b",
    r"\blast\s+(?:chance|warning|notice)\b", r"\bfinal\s+(?:notice|warning|reminder)\b",
    r"\baccount\s+(?:will\s+be|has\s+been)\s+(?:closed|suspended|blocked)\b",
    r"\bclick\s+(?:here|below|now)\b", r"\bdo\s+not\s+ignore\b",
    r"\bshare\s+(?:this\s+)?with\s+(?:\d+|ten|5|five)\b",
    r"\bforward\s+(?:to|this)\b",
]

# Regex patterns for classic WhatsApp phishing templates
PHISHING_PATTERNS = [
    (r"(?i)congratulations!?\s+you\s+(?:have\s+)?won", "Prize/lottery scam language"),
    (r"(?i)(?:your\s+)?(?:bank|account|card)\s+(?:has\s+been|is)\s+(?:suspended|blocked|compromised)", "Fake bank alert"),
    (r"(?i)(?:share|send)\s+(?:this\s+)?(?:otp|pin|password|code)", "Credential harvesting"),
    (r"(?i)(?:verify|confirm)\s+your\s+(?:whatsapp|account|identity|number)", "Fake verification request"),
    (r"(?i)(?:whatsapp|wa)\s+(?:support|team|security)\s+(?:will|has)", "Impersonating WhatsApp support"),
    (r"(?i)(?:kbc|lottery|lucky\s+draw|free\s+(?:iphone|gift|money))", "Prize scam keywords"),
    (r"(?i)(?:pay\s+(?:a\s+)?(?:small\s+)?(?:processing\s+)?fee|processing\s+fee)", "Advance-fee scam"),
    (r"(?i)(?:government|income\s+tax|aadhaar|pan)\s+(?:refund|update|link)", "Government impersonation"),
    (r"(?i)(?:dear\s+customer|valued\s+customer)", "Generic mass-scam greeting"),
    (r"(?i)(?:click\s+(?:the\s+)?link|visit\s+(?:the\s+)?link)\s+(?:below|here|now)", "Suspicious link prompt"),
    (r"(?i)(?:do\s+not\s+(?:tell|share|inform)\s+(?:anyone|anybody))", "Secrecy pressure tactic"),
    (r"(?i)(?:your\s+(?:number|phone)\s+(?:will\s+be|is)\s+(?:banned|blocked))", "Fake account ban threat"),
    (r"(?i)(?:forward\s+(?:to|this)\s+(?:\d+|ten|five)\s+(?:friends|people|groups))", "Viral forward request"),
    (r"(?i)(?:send\s+(?:this\s+)?(?:message|msg)\s+to\s+\d+)", "Chain message / viral scam"),
    (r"(?i)(?:good\s+news\s+(?:in|within)\s+\d+\s+hours?)", "Chain scam reward promise"),
]

# Forwarded-message indicators (common in viral WhatsApp scams)
FORWARD_PATTERNS = [
    (r"(?i)^[\s\-]*forwarded[\s\-]*$", "Standalone 'Forwarded' header"),
    (r"(?i)forwarded\s+(?:many\s+times|from\s+)", "Forwarded many times"),
    (r"(?i)(?:\d+\s+times?\s+forwarded|forwarded\s+\d+\s+times?)", "Forward count indicator"),
    (r"(?i)(?:share\s+(?:this\s+)?with\s+\d+\s+groups?)", "Viral share-to-groups scam"),
    (r"(?i)(?:receive\s+good\s+news\s+in\s+\d+\s+hours?)", "Chain message time promise"),
]

# In-memory result cache (message hash -> result dict)
_result_cache: dict[str, tuple[float, dict[str, Any]]] = {}
CACHE_TTL_SECONDS = int(os.getenv("CACHE_TTL_SECONDS", "3600"))
CACHE_MAX_SIZE = 500

# Lazy-loaded local transformers pipeline (used when HF API unavailable)
_local_pipeline = None


# ---------------------------------------------------------------------------
# Data structures
# ---------------------------------------------------------------------------

@dataclass
class DetectionResult:
    """Structured output from the phishing detector."""

    score: float  # 0–10
    verdict: str  # SAFE | SUSPICIOUS | PHISHING
    confidence: float  # 0–100 %
    triggered_patterns: list[str] = field(default_factory=list)
    urls_found: list[str] = field(default_factory=list)
    suspicious_urls: list[str] = field(default_factory=list)
    urgency_hits: list[str] = field(default_factory=list)
    ai_label: str = ""
    ai_score: float = 0.0
    analysis_method: str = "rules"  # "ai" | "rules" | "hybrid"
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "score": round(self.score, 1),
            "verdict": self.verdict,
            "confidence": round(self.confidence, 1),
            "triggered_patterns": self.triggered_patterns,
            "urls_found": self.urls_found,
            "suspicious_urls": self.suspicious_urls,
            "urgency_hits": self.urgency_hits,
            "ai_label": self.ai_label,
            "ai_score": round(self.ai_score, 3),
            "analysis_method": self.analysis_method,
            "details": self.details,
        }


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _cache_key(message: str) -> str:
    """SHA-256 hash of normalized message for cache lookup."""
    normalized = message.strip().lower()
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


def _get_from_cache(message: str) -> dict[str, Any] | None:
    key = _cache_key(message)
    if key in _result_cache:
        ts, result = _result_cache[key]
        if time.time() - ts < CACHE_TTL_SECONDS:
            logger.debug("Cache hit for message hash %s…", key[:8])
            return result
        del _result_cache[key]
    return None


def _save_to_cache(message: str, result: dict[str, Any]) -> None:
    if len(_result_cache) >= CACHE_MAX_SIZE:
        # Evict oldest entry
        oldest = min(_result_cache, key=lambda k: _result_cache[k][0])
        del _result_cache[oldest]
    _result_cache[_cache_key(message)] = (time.time(), result)


def extract_urls(text: str) -> list[str]:
    """Extract HTTP/HTTPS and bare www. URLs from message text."""
    url_pattern = re.compile(
        r"(?:https?://[^\s<>\"']+|www\.[^\s<>\"']+)",
        re.IGNORECASE,
    )
    urls = url_pattern.findall(text)
    # Normalise bare www. links
    return [u if u.startswith("http") else f"http://{u}" for u in urls]


def _domain_from_url(url: str) -> str:
    try:
        parsed = urlparse(url)
        host = parsed.netloc or parsed.path.split("/")[0]
        return host.lower().removeprefix("www.")
    except Exception:
        return ""


def check_url_reputation(urls: list[str]) -> tuple[list[str], float]:
    """
    Score URLs against known phishing/shortener domains.
    Returns (list of suspicious URLs, score contribution 0–3).
    """
    suspicious: list[str] = []
    score = 0.0

    for url in urls:
        domain = _domain_from_url(url)
        if not domain:
            continue

        # Exact or subdomain match against blocklist
        is_bad = any(
            domain == bad or domain.endswith("." + bad)
            for bad in PHISHING_DOMAINS
        )

        # Heuristic: IP address in URL (often used in phishing)
        if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", domain):
            is_bad = True

        # Heuristic: excessive hyphens in domain (e.g. secure-bank-login-verify.com)
        if domain.count("-") >= 3:
            is_bad = True

        if is_bad:
            suspicious.append(url)
            score += 1.5

    return suspicious, min(score, 3.0)


def detect_urgency(text: str) -> tuple[list[str], float]:
    """Find urgency/pressure keywords; returns (matched phrases, score 0–2)."""
    hits: list[str] = []
    for pattern in URGENCY_KEYWORDS:
        match = re.search(pattern, text, re.IGNORECASE)
        if match:
            hits.append(match.group(0))

    # Deduplicate while preserving order
    seen: set[str] = set()
    unique_hits = []
    for h in hits:
        key = h.lower()
        if key not in seen:
            seen.add(key)
            unique_hits.append(h)

    score = min(len(unique_hits) * 0.4, 2.0)
    return unique_hits, score


def detect_regex_patterns(text: str) -> tuple[list[str], float]:
    """Match known phishing regex templates; returns (descriptions, score 0–4)."""
    triggered: list[str] = []
    for pattern, description in PHISHING_PATTERNS:
        if re.search(pattern, text):
            triggered.append(description)

    score = min(len(triggered) * 0.8, 4.0)
    return triggered, score


def detect_forward_patterns(text: str) -> tuple[list[str], float]:
    """Detect forwarded-message indicators common in viral scams."""
    triggered: list[str] = []
    for pattern, description in FORWARD_PATTERNS:
        if re.search(pattern, text, re.IGNORECASE | re.MULTILINE):
            triggered.append(description)

    score = min(len(triggered) * 0.5, 1.5)
    return triggered, score


def _get_local_pipeline():
    """Lazy-load local transformers zero-shot pipeline (downloads model on first run)."""
    global _local_pipeline
    if _local_pipeline is None:
        try:
            from transformers import pipeline

            logger.info("Loading local model '%s' (first run may download ~1.6 GB)…", HF_MODEL)
            _local_pipeline = pipeline(
                "zero-shot-classification",
                model=HF_MODEL,
                device=-1,  # CPU
            )
        except Exception as exc:
            logger.warning("Could not load local transformers pipeline: %s", exc)
            _local_pipeline = False  # sentinel: tried and failed
    return _local_pipeline if _local_pipeline is not False else None


def _classify_via_hf_api(text: str) -> dict[str, Any] | None:
    """Call Hugging Face Inference API for zero-shot classification."""
    if not HF_API_TOKEN:
        return None

    headers = {"Authorization": f"Bearer {HF_API_TOKEN}"}
    payload = {
        "inputs": text[:512],  # truncate for API limits
        "parameters": {"candidate_labels": PHISHING_LABELS, "multi_label": True},
    }

    try:
        resp = requests.post(HF_API_URL, headers=headers, json=payload, timeout=15)
        if resp.status_code == 200:
            return resp.json()
        logger.warning("HF API returned %s: %s", resp.status_code, resp.text[:200])
    except requests.RequestException as exc:
        logger.warning("HF API request failed: %s", exc)
    return None


def _classify_via_local_model(text: str) -> dict[str, Any] | None:
    """Run zero-shot classification using locally cached transformers model."""
    pipe = _get_local_pipeline()
    if pipe is None:
        return None

    try:
        result = pipe(text[:512], PHISHING_LABELS, multi_label=True)
        return {
            "labels": result["labels"],
            "scores": result["scores"],
        }
    except Exception as exc:
        logger.warning("Local model inference failed: %s", exc)
        return None


def run_ai_classification(text: str) -> tuple[str, float, str]:
    """
    Attempt AI classification (HF API → local model → skip).
    Returns (best_label, phishing_probability 0–1, method_used).
    """
    raw = _classify_via_hf_api(text)
    method = "ai_api"

    if raw is None:
        raw = _classify_via_local_model(text)
        method = "ai_local"

    if raw is None:
        return "", 0.0, "rules"

    labels = raw.get("labels", [])
    scores = raw.get("scores", [])
    if not labels or not scores:
        return "", 0.0, "rules"

    # Aggregate phishing-related label scores
    phishing_labels = {
        "phishing scam", "urgent financial alert",
        "prize or lottery scam", "OTP or verification fraud",
    }
    phishing_score = sum(
        s for lbl, s in zip(labels, scores) if lbl in phishing_labels
    )
    legit_score = next(
        (s for lbl, s in zip(labels, scores) if lbl == "legitimate message"), 0.0
    )

    best_label = labels[0]
    net_phishing = max(0.0, phishing_score - legit_score * 0.5)
    return best_label, min(net_phishing, 1.0), method


def score_to_verdict(score: float) -> str:
    """Map numeric score to human-readable verdict."""
    if score >= 7.0:
        return "PHISHING"
    if score >= 4.0:
        return "SUSPICIOUS"
    return "SAFE"


def compute_confidence(score: float, num_signals: int) -> float:
    """Derive confidence percentage from score and number of triggered signals."""
    base = min(score / 10.0 * 100, 95.0)
    signal_boost = min(num_signals * 3, 15)
    return min(base + signal_boost, 99.0) if score >= 4 else max(100 - score * 8, 60.0)


# ---------------------------------------------------------------------------
# Main entry point
# ---------------------------------------------------------------------------

def analyze_message(message: str, use_cache: bool = True) -> DetectionResult:
    """
    Analyse a WhatsApp message and return a DetectionResult.

    Layers (additive scoring, capped at 10):
      1. AI zero-shot classification  → up to 3 pts
      2. Regex phishing patterns      → up to 4 pts
      3. URL reputation               → up to 3 pts
      4. Urgency keywords             → up to 2 pts
      5. Forwarded-message patterns   → up to 1.5 pts
    """
    if not message or not message.strip():
        return DetectionResult(
            score=0.0,
            verdict="SAFE",
            confidence=100.0,
            details={"error": "Empty message"},
        )

    # Check cache
    if use_cache:
        cached = _get_from_cache(message)
        if cached:
            return DetectionResult(**{k: cached[k] for k in DetectionResult.__dataclass_fields__ if k in cached})

    text = message.strip()
    all_triggered: list[str] = []
    total_score = 0.0

    # --- Layer 1: AI classification ---
    ai_label, ai_prob, ai_method = run_ai_classification(text)
    ai_score_contrib = ai_prob * 3.0
    total_score += ai_score_contrib

    # --- Layer 2: Regex patterns ---
    pattern_hits, pattern_score = detect_regex_patterns(text)
    all_triggered.extend(pattern_hits)
    total_score += pattern_score

    # --- Layer 3: URL analysis ---
    urls = extract_urls(text)
    suspicious_urls, url_score = check_url_reputation(urls)
    if suspicious_urls:
        all_triggered.append(f"Suspicious URL(s): {', '.join(suspicious_urls[:3])}")
    total_score += url_score

    # --- Layer 4: Urgency ---
    urgency_hits, urgency_score = detect_urgency(text)
    if urgency_hits:
        all_triggered.append(f"Urgency language: {', '.join(urgency_hits[:5])}")
    total_score += urgency_score

    # --- Layer 5: Forwarded patterns ---
    forward_hits, forward_score = detect_forward_patterns(text)
    all_triggered.extend(forward_hits)
    total_score += forward_score

    # Multi-signal synergy bonus: scams typically trigger several independent layers
    signal_layers = sum([
        1 if ai_score_contrib > 0.5 else 0,
        1 if pattern_score > 0 else 0,
        1 if url_score > 0 else 0,
        1 if urgency_score > 0 else 0,
        1 if forward_score > 0 else 0,
    ])
    synergy = 0.0
    if signal_layers >= 3:
        synergy = 1.5
        all_triggered.append("Multiple independent risk signals detected")
    elif signal_layers >= 2:
        synergy = 0.75
    # Many distinct indicators strongly suggest a crafted scam template
    if len(all_triggered) >= 4:
        synergy = max(synergy, 1.0)
    total_score += synergy

    # Cap score at 10
    total_score = min(total_score, 10.0)

    verdict = score_to_verdict(total_score)
    confidence = compute_confidence(total_score, len(all_triggered))

    analysis_method = ai_method if ai_method != "rules" else "rules"
    if ai_method != "rules" and all_triggered:
        analysis_method = "hybrid"

    result = DetectionResult(
        score=total_score,
        verdict=verdict,
        confidence=confidence,
        triggered_patterns=all_triggered,
        urls_found=urls,
        suspicious_urls=suspicious_urls,
        urgency_hits=urgency_hits,
        ai_label=ai_label,
        ai_score=ai_prob,
        analysis_method=analysis_method,
        details={
            "score_breakdown": {
                "ai": round(ai_score_contrib, 2),
                "patterns": round(pattern_score, 2),
                "urls": round(url_score, 2),
                "urgency": round(urgency_score, 2),
                "forward": round(forward_score, 2),
                "synergy": round(synergy, 2),
            }
        },
    )

    if use_cache:
        _save_to_cache(message, result.to_dict())

    return result


def format_result_for_whatsapp(result: DetectionResult) -> str:
    """Format detection result as a WhatsApp-friendly text reply."""
    emoji_map = {"SAFE": "✅", "SUSPICIOUS": "⚠️", "PHISHING": "🚨"}
    emoji = emoji_map.get(result.verdict, "❓")

    lines = [
        f"{emoji} *Verdict: {result.verdict}*",
        f"📊 Risk Score: {result.score:.1f}/10",
        f"🎯 Confidence: {result.confidence:.0f}%",
        "",
    ]

    if result.triggered_patterns:
        lines.append("*⚡ Signals detected:*")
        for p in result.triggered_patterns[:8]:
            lines.append(f"  • {p}")
        if len(result.triggered_patterns) > 8:
            lines.append(f"  … and {len(result.triggered_patterns) - 8} more")
        lines.append("")

    if result.suspicious_urls:
        lines.append("*🔗 Suspicious links:*")
        for u in result.suspicious_urls[:3]:
            lines.append(f"  • {u}")
        lines.append("")

    if result.verdict == "SAFE":
        lines.append("_This message looks safe, but always verify with official sources._")
    elif result.verdict == "SUSPICIOUS":
        lines.append("_Be cautious. Do NOT click links or share personal info._")
    else:
        lines.append("_⚠️ DO NOT click links, share OTPs, or reply with personal details!_")

    lines.append("\n_Powered by WhatsApp Phishing Detector_")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# CLI quick-test
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    import sys

    sample = sys.argv[1] if len(sys.argv) > 1 else (
        "URGENT! Your bank account has been suspended. "
        "Verify immediately: http://bit.ly/fake-bank-login"
    )
    r = analyze_message(sample, use_cache=False)
    print(json.dumps(r.to_dict(), indent=2))
    print("\n--- WhatsApp format ---")
    print(format_result_for_whatsapp(r))
