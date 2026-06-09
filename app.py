"""
WhatsApp Phishing Detector - Streamlit Web Interface
Mobile-friendly UI for non-technical users to paste and analyse messages.
"""

import json
import urllib.parse

import streamlit as st

from phishing_detector import analyze_message, format_result_for_whatsapp

# ---------------------------------------------------------------------------
# Page config – optimised for mobile (WhatsApp users on phones)
# ---------------------------------------------------------------------------

st.set_page_config(
    page_title="WhatsApp Phishing Detector",
    page_icon="🛡️",
    layout="centered",
    initial_sidebar_state="collapsed",
)

# Custom CSS for colour-coded verdicts and mobile-friendly sizing
st.markdown(
    """
    <style>
        /* Larger touch targets and readable text on mobile */
        .stTextArea textarea {
            font-size: 16px !important;
            min-height: 180px !important;
        }
        .stButton > button {
            width: 100%;
            font-size: 18px;
            padding: 0.75rem 1rem;
            border-radius: 12px;
        }
        .verdict-safe {
            background: linear-gradient(135deg, #d4edda, #c3e6cb);
            border-left: 6px solid #28a745;
            padding: 1.2rem;
            border-radius: 10px;
            margin: 1rem 0;
        }
        .verdict-suspicious {
            background: linear-gradient(135deg, #fff3cd, #ffeeba);
            border-left: 6px solid #ffc107;
            padding: 1.2rem;
            border-radius: 10px;
            margin: 1rem 0;
        }
        .verdict-phishing {
            background: linear-gradient(135deg, #f8d7da, #f5c6cb);
            border-left: 6px solid #dc3545;
            padding: 1.2rem;
            border-radius: 10px;
            margin: 1rem 0;
        }
        .score-badge {
            font-size: 2.5rem;
            font-weight: bold;
            text-align: center;
        }
        .header-icon { font-size: 2rem; }
    </style>
    """,
    unsafe_allow_html=True,
)

# ---------------------------------------------------------------------------
# Session state
# ---------------------------------------------------------------------------

if "last_result" not in st.session_state:
    st.session_state.last_result = None
if "last_message" not in st.session_state:
    st.session_state.last_message = ""


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

VERDICT_CSS = {
    "SAFE": "verdict-safe",
    "SUSPICIOUS": "verdict-suspicious",
    "PHISHING": "verdict-phishing",
}

VERDICT_EMOJI = {
    "SAFE": "✅",
    "SUSPICIOUS": "⚠️",
    "PHISHING": "🚨",
}

VERDICT_COLOR = {
    "SAFE": "#28a745",
    "SUSPICIOUS": "#ffc107",
    "PHISHING": "#dc3545",
}


def render_verdict_card(result_dict: dict) -> None:
    """Render colour-coded result card."""
    verdict = result_dict["verdict"]
    css_class = VERDICT_CSS.get(verdict, "verdict-safe")
    emoji = VERDICT_EMOJI.get(verdict, "❓")
    color = VERDICT_COLOR.get(verdict, "#333")

    st.markdown(
        f"""
        <div class="{css_class}">
            <div class="score-badge" style="color:{color}">
                {emoji} {verdict}
            </div>
            <p style="text-align:center;font-size:1.1rem;margin:0.5rem 0">
                Risk Score: <strong>{result_dict['score']}/10</strong>
                &nbsp;|&nbsp;
                Confidence: <strong>{result_dict['confidence']:.0f}%</strong>
            </p>
            <p style="text-align:center;color:#666;font-size:0.9rem">
                Analysis method: {result_dict.get('analysis_method', 'rules').upper()}
            </p>
        </div>
        """,
        unsafe_allow_html=True,
    )


def build_share_text(result_dict: dict, original_message: str) -> str:
    """Build a shareable summary users can forward to friends on WhatsApp."""
    emoji = VERDICT_EMOJI.get(result_dict["verdict"], "❓")
    lines = [
        f"{emoji} WhatsApp Phishing Check Result",
        f"Verdict: {result_dict['verdict']}",
        f"Risk Score: {result_dict['score']}/10",
        f"Confidence: {result_dict['confidence']:.0f}%",
    ]
    if result_dict.get("triggered_patterns"):
        lines.append("Warnings:")
        for p in result_dict["triggered_patterns"][:5]:
            lines.append(f"  • {p}")
    lines.append("")
    lines.append("Checked with WhatsApp Phishing Detector 🛡️")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# UI
# ---------------------------------------------------------------------------

st.title("🛡️ WhatsApp Phishing Detector")
st.markdown(
    "Paste any WhatsApp message below to check if it's a **phishing scam**, "
    "fake bank alert, OTP theft attempt, or prize fraud."
)

# Example messages in expander
with st.expander("📋 Try an example message"):
    examples = {
        "Fake bank alert": (
            "URGENT! Your SBI account has been suspended due to suspicious activity. "
            "Verify immediately within 24 hours: http://bit.ly/sbi-verify-now "
            "Do not ignore this message."
        ),
        "Prize scam": (
            "Congratulations! You have won Rs. 25,00,000 in KBC Lucky Draw! "
            "Contact Mr. Sharma on WhatsApp and pay Rs. 5000 processing fee to claim. "
            "Forward this to 10 friends."
        ),
        "Safe message": (
            "Hey! Are we still meeting at the cafe tomorrow at 3pm? "
            "Let me know if the time works for you. Thanks!"
        ),
    }
    choice = st.selectbox("Load example:", list(examples.keys()))
    if st.button("Load example into text area"):
        st.session_state.example_text = examples[choice]

# Main input
default_text = st.session_state.pop("example_text", "")
message = st.text_area(
    "Paste WhatsApp message here:",
    value=default_text,
    placeholder="Copy the suspicious message from WhatsApp and paste it here…",
    height=200,
    key="message_input",
)

col1, col2 = st.columns(2)

with col1:
    analyse_btn = st.button("🔍 Analyse Message", type="primary", use_container_width=True)

with col2:
    clear_btn = st.button("🗑️ Clear", use_container_width=True)

if clear_btn:
    st.session_state.last_result = None
    st.session_state.last_message = ""
    st.rerun()

# Run analysis
if analyse_btn:
    if not message.strip():
        st.warning("Please paste a message to analyse.")
    else:
        with st.spinner("Analysing message… (AI model may take a few seconds on first run)"):
            result = analyze_message(message)
            st.session_state.last_result = result.to_dict()
            st.session_state.last_message = message

# Display results
if st.session_state.last_result:
    result_dict = st.session_state.last_result
    st.divider()
    render_verdict_card(result_dict)

    # Score breakdown
    breakdown = result_dict.get("details", {}).get("score_breakdown", {})
    if breakdown:
        st.subheader("📊 Score Breakdown")
        cols = st.columns(6)
        labels = [("AI", "ai"), ("Patterns", "patterns"), ("URLs", "urls"),
                  ("Urgency", "urgency"), ("Forward", "forward"), ("Synergy", "synergy")]
        for col, (label, key) in zip(cols, labels):
            col.metric(label, f"{breakdown.get(key, 0):.1f}")

    # Triggered patterns
    if result_dict.get("triggered_patterns"):
        st.subheader("⚡ Detected Signals")
        for pattern in result_dict["triggered_patterns"]:
            st.markdown(f"- {pattern}")

    # URLs
    if result_dict.get("urls_found"):
        st.subheader("🔗 URLs Found")
        for url in result_dict["urls_found"]:
            icon = "🔴" if url in result_dict.get("suspicious_urls", []) else "🟢"
            st.markdown(f"{icon} `{url}`")

    # AI details
    if result_dict.get("ai_label"):
        st.subheader("🤖 AI Analysis")
        st.markdown(
            f"Top label: **{result_dict['ai_label']}** "
            f"(phishing probability: {result_dict.get('ai_score', 0):.0%})"
        )

    # Safety advice
    st.subheader("💡 What to do")
    advice = {
        "SAFE": "This message appears safe, but always verify unexpected requests through official channels.",
        "SUSPICIOUS": "Be cautious. Do NOT click any links or share OTPs, PINs, or passwords.",
        "PHISHING": "This is likely a scam! Do NOT respond, click links, or share any personal information. Block and report the sender.",
    }
    st.info(advice.get(result_dict["verdict"], ""))

    # Share button
    st.divider()
    st.subheader("📤 Share Result")
    share_text = build_share_text(result_dict, st.session_state.last_message)
    wa_url = "https://wa.me/?text=" + urllib.parse.quote(share_text)
    st.markdown(f"[📲 Share on WhatsApp]({wa_url})")

    with st.expander("View raw JSON"):
        st.code(json.dumps(result_dict, indent=2), language="json")

# Footer
st.divider()
st.caption(
    "Free & open-source · Uses AI + rule-based detection · "
    "Always verify with official sources · Not a substitute for professional security advice."
)
