"""Scam Shield - paste a message, email, link or screenshot and find out if it's a scam."""

import html

import streamlit as st

from analyzer import ai_scan, groq_scan, offline_verdict, quick_scan

st.set_page_config(page_title="Scam Shield", page_icon="🛡️", layout="centered")

CSS = """
<link href="https://fonts.googleapis.com/css2?family=Orbitron:wght@700;900&family=Inter:wght@400;500;600&family=JetBrains+Mono:wght@400;500&display=swap" rel="stylesheet">
<style>
html, body, [class*="css"], .stMarkdown, p, li, label, textarea, input { font-family: 'Inter', sans-serif; }
.stApp { background: #05080a; color: #cfe9d8; }
h1, h2, h3 { font-family: 'Orbitron', sans-serif !important; text-transform: uppercase; letter-spacing: .04em; color: #39ff88 !important; }
.ss-title { line-height:1.1; font-family: 'Orbitron', sans-serif; font-weight: 900; font-size: 42px; letter-spacing: .05em; color: #39ff88; margin: 0; }
.ss-sub { color: #7fa892; margin: 4px 0 18px; }
textarea, input { font-family: 'JetBrains Mono', monospace !important; background: #0b1410 !important; color: #a8d5b8 !important; border: 1px solid #1d3b2a !important; }
.stButton > button { font-family: 'Orbitron', sans-serif; letter-spacing: .08em; background: #39ff88; color: #04140a; border: 0; font-weight: 700; width: 100%; padding: .7rem; }
.stButton > button:hover { background: #2be077; color: #04140a; }
.card { border: 1px solid var(--c); border-radius: 10px; padding: 18px 20px; margin-top: 18px; background: #070d0a; }
.verdict { font-family: 'Orbitron', sans-serif; font-weight: 900; font-size: 30px; letter-spacing: .06em; color: var(--c); }
.meta { font-family: 'JetBrains Mono', monospace; color: #7fa892; font-size: 13px; margin-top: 2px; }
.bar { height: 8px; background: #12241a; border-radius: 4px; margin: 12px 0 4px; overflow: hidden; }
.bar > div { height: 100%; background: var(--c); }
.sec { font-family: 'Orbitron', sans-serif; font-size: 13px; letter-spacing: .1em; color: #7fa892; margin: 16px 0 6px; }
.card ul { margin: 0; padding-left: 20px; }
.card li { margin: 4px 0; }
.foot { color: #4d6b5a; font-size: 12px; margin-top: 28px; text-align: center; }
.stTabs [data-baseweb="tab"] { font-family: 'Orbitron', sans-serif; letter-spacing: .05em; color: #7fa892; }
header[data-testid="stHeader"] { background: transparent !important; }
a[href*="github.com"], [data-testid="stToolbarActionButton"]:has(a[href*="github.com"]), [data-testid="stAppDeployButton"], [data-testid="stDecoration"], footer { display: none !important; }
/* keep the dark look even if the menu's theme is switched to Light */
.stApp, [data-testid="stSidebar"], [data-testid="stSidebarContent"] { background: #05080a !important; color: #cfe9d8 !important; }
[data-testid="stSidebar"] { background: #0a120e !important; }
label, .stMarkdown, .stMarkdown p, [data-testid="stWidgetLabel"] p, [data-testid="stCaptionContainer"], .stTabs [data-baseweb="tab"] p { color: #cfe9d8 !important; }
[data-baseweb="select"] > div, [data-baseweb="input"], [data-baseweb="textarea"] { background: #0b1410 !important; border-color: #1d3b2a !important; color: #a8d5b8 !important; }
[data-baseweb="select"] span, [data-baseweb="select"] div { color: #a8d5b8 !important; }
[data-testid="stFileUploaderDropzone"] { background: #0b1410 !important; color: #a8d5b8 !important; border: 1px dashed #1d3b2a !important; }
[data-testid="manage-app-button"], [class*="viewerBadge"], [class*="profileContainer"], [class*="_container_gzau3"], a[href*="streamlit.io/cloud"], div[class*="viewerBadge_container"] { display: none !important; }
.stTabs [aria-selected="true"] { color: #39ff88 !important; }
</style>
"""
st.markdown(CSS, unsafe_allow_html=True)

COLORS = {"SCAM": "#ff4d5e", "SUSPICIOUS": "#ffb020", "SAFE": "#39ff88"}
LABELS = {"SCAM": "⚠ SCAM", "SUSPICIOUS": "? SUSPICIOUS", "SAFE": "✓ LOOKS SAFE"}

EXAMPLES = {
    "Fake KYC (SMS)": "Dear SBI Customer, your account will be blocked today due to pending KYC. Update immediately: http://sbi-kyc-update.xyz/login Share OTP to verify.",
    "Electricity cut": "Dear consumer, your electricity power will be disconnected tonight at 9:30 PM because your last month bill was not updated. Please immediately contact our officer 98XXXXXX21.",
    "Task job (WhatsApp)": "Hi! We are hiring for part-time work from home. Just like YouTube videos and earn Rs 3000 daily. Registration fee only 499. WhatsApp me now!",
    "Normal message": "Hey, are we still meeting at 6 for the project discussion? I'll bring the laptop.",
}


def fill_example() -> None:
    """Put the chosen example in the message box (a keyed widget ignores a changed `value`)."""
    st.session_state["msg"] = EXAMPLES.get(st.session_state["example"], "")


def get_secret(name: str) -> str:
    try:
        return st.secrets.get(name, "") or ""
    except Exception:
        return ""


def esc(s: str) -> str:
    return html.escape(str(s))


def render(r: dict, ai_used: bool) -> None:
    v = r["verdict"] if r["verdict"] in COLORS else "SUSPICIOUS"
    c = COLORS[v]
    stype = str(r.get("scam_type", "") or "").strip()
    if stype.lower() in ("", "none", "unknown", "n/a", "na", "-", "detected by red-flag rules", "not a scam", "safe"):
        stype = "—"
    items = lambda xs: "".join(f"<li>{esc(x)}</li>" for x in xs)
    body = f"""
<div class="card" style="--c:{c}">
  <div class="verdict">{LABELS[v]}</div>
  <div class="meta">RISK {r['risk']}% · TYPE: {esc(stype)} · {'AI + rules' if ai_used else 'rules only'}</div>
  <div class="bar"><div style="width:{r['risk']}%"></div></div>
  <p style="margin:10px 0 0">{esc(r.get('summary', ''))}</p>
"""
    if r.get("red_flags"):
        body += f'<div class="sec">WHY</div><ul>{items(r["red_flags"])}</ul>'
    if r.get("safe_signs"):
        body += f'<div class="sec">GOOD SIGNS</div><ul>{items(r["safe_signs"])}</ul>'
    if r.get("what_to_do"):
        body += f'<div class="sec">WHAT TO DO NOW</div><ul>{items(r["what_to_do"])}</ul>'
    body += "</div>"
    st.markdown(body, unsafe_allow_html=True)


st.markdown('<div class="ss-title">SCAM SHIELD</div>', unsafe_allow_html=True)
st.markdown('<div class="ss-sub">Paste a message, email, link or screenshot. Find out if it\'s a scam, why, and what to do.</div>', unsafe_allow_html=True)

with st.sidebar:
    st.markdown("### Settings")
    language = st.selectbox("Explain in", ["English", "Hindi", "Kannada", "Tamil", "Telugu", "Marathi", "Bengali"])
    st.caption("Report cyber fraud in India: call **1930** or visit **cybercrime.gov.in**")

tab_text, tab_link, tab_shot = st.tabs(["Message / Email", "Link", "Screenshot"])

with tab_text:
    st.selectbox("Try an example", ["—"] + list(EXAMPLES), key="example", on_change=fill_example)
    msg = st.text_area("Paste the SMS, WhatsApp message or email", height=170, key="msg")
    go_text = st.button("SCAN MESSAGE", key="b1")

with tab_link:
    link = st.text_input("Paste the link (don't open it!)", placeholder="e.g. http://sbi-kyc-update.xyz/login")
    go_link = st.button("SCAN LINK", key="b2")

with tab_shot:
    shot = st.file_uploader("Upload a screenshot of the message", type=["png", "jpg", "jpeg", "webp"])
    if shot:
        st.image(shot, width=280)
    go_shot = st.button("SCAN SCREENSHOT", key="b3")

content, image, mime = "", None, "image/png"
if go_text:
    content = msg
elif go_link:
    content = f"Link: {link}"
elif go_shot and shot:
    image, mime = shot.getvalue(), shot.type or "image/png"

if (go_text or go_link) and not content.strip().replace("Link:", "").strip():
    st.warning("Paste something to scan first.")
elif go_shot and not shot:
    st.warning("Upload a screenshot first.")
elif content or image:
    q = quick_scan(content)
    groq_key, gemini_key = get_secret("GROQ_API_KEY"), get_secret("GEMINI_API_KEY")
    result, ai_used = None, False
    if groq_key or gemini_key:
        with st.spinner("Scanning with AI..."):
            try:
                if groq_key:
                    result = groq_scan(groq_key, text=content, image_bytes=image, image_mime=mime,
                                       quick=q, language=language)
                else:
                    result = ai_scan(gemini_key, text=content, image_bytes=image, image_mime=mime,
                                     quick=q, language=language)
                ai_used = True
            except Exception as e:  # network, quota or parsing issue
                why = "AI quota used up" if "429" in str(e) or "RESOURCE_EXHAUSTED" in str(e) else type(e).__name__
                st.info(f"AI check unavailable right now ({why}). Showing rule-based result.")
    if result is None:
        if image is not None:
            st.error("Screenshot scanning needs the AI key. Paste the text instead, or add an AI key.")
            st.stop()
        result = offline_verdict(q)
    render(result, ai_used)

st.markdown('<div class="foot">Scam Shield gives guidance, not a guarantee. When in doubt, don\'t click, don\'t pay, don\'t share OTP.</div>', unsafe_allow_html=True)
