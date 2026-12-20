# Scam Shield: Devpost submission (copy-paste)

## Project name
Scam Shield

## Tagline (short)
Paste any message, email, link or screenshot and instantly know if it's a scam, why, and what to do.

## Track
AI + Cybersecurity

## Inspiration
In India, almost everyone has received an SMS saying "your SBI account will be blocked, update KYC now" or "your electricity will be cut tonight." These scams work because they create panic, and most people can't tell a fake message from a real one in the moment. Our own families get these messages every week. We wanted a tool simple enough for anyone (a student, a parent, a grandparent) to check a message in seconds before they click, pay or share an OTP.

## What it does
- Checks 4 kinds of input: SMS/WhatsApp text, emails, links and screenshots.
- Gives a clear verdict: SCAM, SUSPICIOUS or LOOKS SAFE, with a risk score and the scam type.
- Explains why in plain words, listing the exact red flags it found.
- Tells you what to do next: don't click, don't pay, don't share OTP, and report at cybercrime.gov.in or call 1930.
- Explains in 7 Indian languages: English, Hindi, Kannada, Tamil, Telugu, Marathi and Bengali.

## How we built it
- Python + Streamlit for the web app, deployed free on Streamlit Community Cloud.
- A rule engine covering 15+ Indian scam patterns (fake KYC, electricity cut-off, parcel/customs, "digital arrest", task jobs, lottery, gift cards, screen-sharing apps), plus link checks for shorteners, cheap domains, raw IPs, look-alike brand domains, punycode and missing HTTPS.
- AI analysis with Llama models on Groq (text, plus Llama 4 vision for screenshots). The AI receives the rule-engine hits as extra evidence and returns a structured JSON verdict. Google Gemini is supported as a backup.
- A safe fallback: if the AI is down or out of quota, the app still answers using the rule engine, so it never breaks.
- A custom dark "hacker" UI using Orbitron, Inter and JetBrains Mono.

## Challenges we ran into
- AI model names and free quotas changed while we built. Our first AI provider's key had no free quota, so we added automatic model fallback and a second provider (Groq).
- Avoiding false alarms: official sites like onlinesbi.sbi were flagged at first, so we added an allow-list of official brand domains.
- Making answers simple enough for non-technical users while still being accurate.

## Accomplishments we're proud of
- A working, public app that anyone can use today, for free.
- It reads screenshots, so users don't need to copy text.
- It never just says "scam": it explains why and gives clear next steps, including India's official 1930 helpline.

## What we learned
- How to combine fast rule-based checks with an AI model so each covers the other's weak spots.
- How to deploy an AI app and keep API keys safe using secrets.
- How real Indian scams are structured: urgency, fear, fake authority and requests for OTPs or fees.

## What's next for Scam Shield
- A WhatsApp/Telegram bot: forward a message and get the verdict back.
- An Android share-to-check button.
- A live scam-pattern feed using public cybercrime reports.
- Voice output for people who can't read easily.

## Built with
python, streamlit, groq, llama, gemini, regex

## Links
- Live app: https://scam-shield-vedant.streamlit.app
- Code: https://github.com/vedantps-fr/scam-shield
- Demo video: (paste your YouTube unlisted link here)

## Note for judges
All code was written during ForgeHacks (Dec 20–27, 2026). AI coding tools were used to help build it, as the rules allow.
