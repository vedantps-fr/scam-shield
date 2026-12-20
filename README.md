# 🛡️ Scam Shield

**Paste a message, email, link or screenshot. Find out if it's a scam, why, and what to do.**

Built for **ForgeHacks December 2026**, track **AI + Cybersecurity**.

▶️ **Demo video:** https://youtu.be/5dbA3_F1WFg · 🌐 **Live app:** https://scam-shield-vedant.streamlit.app

## The problem
Indians lose crores every year to SMS, WhatsApp and email scams: fake KYC blocks, "electricity will be cut tonight",
parcel/customs fees, part-time "like videos" jobs, fake police "digital arrest" calls and look-alike bank links.
Most victims aren't careless. They just can't tell a fake message from a real one in the moment.

## What it does
- **4 inputs:** SMS/WhatsApp text, emails, links, and **screenshots** (AI reads the image).
- **Clear verdict:** SCAM / SUSPICIOUS / SAFE with a risk score.
- **Why, in simple words:** the exact red flags it spotted.
- **What to do now:** don't click, don't pay, don't share OTP, and report at **cybercrime.gov.in** or call **1930**.
- **Explains in 7 Indian languages:** English, Hindi, Kannada, Tamil, Telugu, Marathi, Bengali.

## How the AI works
1. **Rule engine (offline, instant):** 15+ Indian scam patterns and link checks (shorteners, cheap domains,
   raw IPs, look-alike brand domains, punycode, no HTTPS). Works even with no internet AI.
2. **AI (Llama and Qwen on Groq, Gemini backup):** reads the text or screenshot, gets the rule hits as extra evidence,
   and returns a structured JSON verdict (risk, scam type, red flags, safe signs, actions).
3. If the AI is down or out of quota, the app falls back to the rule engine, so it never breaks.

## Tech (AI: Groq Llama 3.3 + Qwen 3.8 vision, or Google Gemini)
Python · Streamlit · Groq (Llama 3.3 + Qwen 3.8 vision) · Google Gemini backup · custom dark UI (Orbitron, Inter, JetBrains Mono)

## Run it yourself
```bash
pip install -r requirements.txt
mkdir -p .streamlit && echo 'GROQ_API_KEY = "your-key-here"' > .streamlit/secrets.toml
streamlit run app.py
```
Get a free Gemini key at https://aistudio.google.com/apikey. The key stays in `secrets.toml`, which is git-ignored.

## Built during ForgeHacks
All code was written during the event (Dec 20–27, 2026), with help from AI coding tools as the rules allow.

## Disclaimer
Scam Shield gives guidance, not a guarantee. When in doubt: don't click, don't pay, don't share OTP.
