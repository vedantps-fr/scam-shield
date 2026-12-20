"""Scam Shield analysis engine.

Two layers:
1. `quick_scan` - fast, offline red-flag rules (works with no API key).
2. `ai_scan`    - Google Gemini reads the text/screenshot and returns a
   structured verdict. The rule hits are passed in as extra evidence.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from urllib.parse import urlparse

# ---------------------------------------------------------------- rules ---

URL_RE = re.compile(r"(https?://[^\s<>\"']+|www\.[^\s<>\"']+|\b[a-z0-9-]+\.(?:ly|gl|co|in|com|net|org|xyz|top|click|link|info|site|online|live|app)/[^\s]*)", re.I)

SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "cutt.ly", "is.gd", "rb.gy", "shorturl.at", "tiny.cc", "rebrand.ly", "ow.ly", "s.id"}
RISKY_TLDS = {".xyz", ".top", ".click", ".link", ".info", ".site", ".online", ".live", ".buzz", ".rest", ".icu", ".cfd"}
OFFICIAL = ("onlinesbi.sbi", "sbi.co.in", "hdfcbank.com", "icicibank.com", "axisbank.com", "paytm.com", "phonepe.com",
            "amazon.in", "amazon.com", "flipkart.com", "airtel.in", "jio.com", "irctc.co.in", "uidai.gov.in",
            "incometax.gov.in", "epfindia.gov.in", "netflix.com", "whatsapp.com", "indiapost.gov.in", "fedex.com", "dhl.com", "bluedart.com")
BRANDS = ["sbi", "hdfc", "icici", "axis", "paytm", "phonepe", "gpay", "amazon", "flipkart", "airtel", "jio", "irctc", "uidai", "aadhaar", "incometax", "epfo", "netflix", "whatsapp", "india post", "indiapost", "fedex", "dhl", "bluedart"]

PATTERNS: list[tuple[str, str, int]] = [
    # (regex, plain-English reason, weight)
    (r"\b(otp|one[- ]time password|pin|cvv|upi pin|password)\b", "Asks for an OTP, PIN, CVV or password. Real banks and companies never ask for these.", 30),
    (r"\b(won|winner|lottery|lucky draw|prize|congratulations|selected for a reward|cashback of)\b", "Promises a prize, lottery or reward you never entered for.", 20),
    (r"\b(urgent|immediately|within 24 hours|today only|last chance|act now|expire[sd]?|suspend(ed)?|block(ed)?|deactivat)", "Creates panic or a deadline so you act without thinking.", 15),
    (r"\b(kyc|pan card|aadhaar|account (will be )?(blocked|suspended|closed)|update your details)\b", "Threatens your bank/KYC/Aadhaar account to scare you.", 18),
    (r"\b(electricity|power|bijli)\b.{0,80}\b(disconnect|cut off|cut)", "Fake 'electricity will be cut tonight' threat.", 30),
    (r"\b(part[- ]?time job|work from home|earn (rs\.?|₹|inr)?\s?\d|daily (income|earning)|like (youtube )?videos|rate (hotels|products))", "Too-good-to-be-true job or task offer (a common task scam).", 22),
    (r"\b(invest(ment)?|trading|crypto|double your money|guaranteed returns?|\d+% (daily|weekly|monthly) (profit|return))", "Promises easy or guaranteed investment profits.", 20),
    (r"\b(customs|parcel|courier|fedex|dhl).{0,60}(held|seized|pay|fee|drugs|illegal)", "Fake parcel/customs problem asking for money.", 22),
    (r"\b(digital arrest|cbi|police|cyber cell|narcotics|money laundering|arrest warrant)\b", "Pretends to be police/CBI. Real police never 'arrest' you on a call or ask for money.", 30),
    (r"\b(gift card|google play card|amazon pay card|recharge (code|card))\b", "Asks to pay with gift cards. A classic scam payment method.", 25),
    (r"\b(refund|processing fee|registration fee|security deposit|pay (a )?small (fee|amount))", "Asks you to pay a small fee to receive money or a job.", 20),
    (r"\b(anydesk|teamviewer|quicksupport|rustdesk|screen ?share)\b", "Asks you to install a screen-sharing app. Scammers use these to empty bank accounts.", 30),
    (r"\b(click (on )?(the |this )?link|tap (the |this )?link|click here|verify now|login here)\b", "Pushes you to click a link.", 10),
    (r"\b(dear (customer|user|sir|madam)|valued customer)\b", "Generic greeting instead of your real name.", 5),
    (r"\b(whatsapp|telegram) (me|us|on)\b", "Moves the conversation to WhatsApp/Telegram.", 8),
]


@dataclass
class Flag:
    reason: str
    weight: int
    evidence: str = ""


@dataclass
class QuickResult:
    score: int
    flags: list[Flag] = field(default_factory=list)
    urls: list[str] = field(default_factory=list)


def _host(url: str) -> str:
    if not url.lower().startswith(("http://", "https://")):
        url = "http://" + url
    try:
        return (urlparse(url).hostname or "").lower()
    except ValueError:
        return ""


def check_url(url: str) -> list[Flag]:
    flags: list[Flag] = []
    host = _host(url)
    if not host:
        return flags
    if host in SHORTENERS:
        flags.append(Flag("Uses a link shortener that hides the real website.", 15, host))
    if any(host.endswith(t) for t in RISKY_TLDS):
        flags.append(Flag("Website ends in a cheap domain often used by scammers.", 15, host))
    if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host):
        flags.append(Flag("Link is a raw IP address instead of a real website name.", 20, host))
    if host.startswith("xn--") or ".xn--" in host:
        flags.append(Flag("Website name uses look-alike characters (punycode).", 20, host))
    if host.count("-") >= 2 or host.count(".") >= 4:
        flags.append(Flag("Website name is long and messy, a sign of a fake page.", 10, host))
    if any(host == d or host.endswith("." + d) for d in OFFICIAL):
        return flags
    for b in BRANDS:
        key = b.replace(" ", "")
        if key in host.replace("-", "") and not re.search(rf"(^|\.){re.escape(key)}\.(com|co\.in|in|gov\.in|net)$", host):
            flags.append(Flag(f"Pretends to be '{b.upper()}' but it is not their official website.", 25, host))
            break
    if url.lower().startswith("http://"):
        flags.append(Flag("Link is not secure (http, not https).", 5, host))
    return flags


def quick_scan(text: str) -> QuickResult:
    text = text or ""
    low = text.lower()
    flags: list[Flag] = []
    for pattern, reason, weight in PATTERNS:
        m = re.search(pattern, low, re.I)
        if m:
            flags.append(Flag(reason, weight, m.group(0)))
    urls = list(dict.fromkeys(URL_RE.findall(text)))[:10]
    seen: set[str] = set()
    for u in urls:
        for f in check_url(u):
            if f.reason not in seen:
                flags.append(f)
                seen.add(f.reason)
    score = min(100, sum(f.weight for f in flags))
    return QuickResult(score=score, flags=flags, urls=urls)


# ------------------------------------------------------------------- AI ---

PROMPT = """You are Scam Shield, a fraud analyst protecting ordinary people in India.
Decide if the message, email, link or screenshot below is a SCAM, SUSPICIOUS or SAFE.
Think about Indian scam patterns: fake KYC/bank blocks, electricity disconnection, parcel/customs,
"digital arrest" by fake police/CBI, part-time task jobs, lottery/prize, UPI collect requests,
fake refunds, investment/crypto doubling, OTP/PIN theft, screen-sharing apps, look-alike links.
A message is SAFE only if it is ordinary and asks for nothing risky.

Rule-based red flags already found (may be empty, may be wrong): {flags}

Reply with ONLY a JSON object, no markdown:
{{
  "verdict": "SCAM" | "SUSPICIOUS" | "SAFE",
  "risk": <integer 0-100>,
  "scam_type": "<short name, e.g. 'Fake KYC / bank block'; use 'Unknown' if it is not a known scam type>",
  "summary": "<one plain sentence a 12-year-old understands>",
  "red_flags": ["<short reason>", "..."],
  "safe_signs": ["<short reason>", "..."],
  "what_to_do": ["<short action>", "..."]
}}
safe_signs must only list things that genuinely make the message MORE trustworthy (leave it empty for scams). Keep every list item under 18 words. If it is a scam, what_to_do must include not clicking/paying/sharing OTP,
and reporting at cybercrime.gov.in or calling 1930.
Write summary, red_flags, safe_signs and what_to_do in {language}, even if the message is in another language or is SAFE.
Keep verdict and scam_type in English.

Content to check:
\"\"\"{content}\"\"\"
"""


def ai_scan(api_key: str, text: str = "", image_bytes: bytes | None = None,
            image_mime: str = "image/png", quick: QuickResult | None = None,
            language: str = "English", model: str | None = None) -> dict:
    from google import genai
    from google.genai import types

    client = genai.Client(
        api_key=api_key,
        http_options=types.HttpOptions(timeout=25_000, retry_options=types.HttpRetryOptions(attempts=1)),
    )
    flag_text = "; ".join(f.reason for f in (quick.flags if quick else [])) or "none"
    prompt = PROMPT.format(flags=flag_text, language=language,
                           content=text.strip() or "(see the attached screenshot)")
    parts: list = [prompt]
    if image_bytes:
        parts.append(types.Part.from_bytes(data=image_bytes, mime_type=image_mime))
    cfg = types.GenerateContentConfig(temperature=0.2, response_mime_type="application/json")
    last_err: Exception | None = None
    resp = None
    for m in (([model] if model else []) + pick_models(client))[:4]:
        try:
            resp = client.models.generate_content(model=m, contents=parts, config=cfg)
            break
        except Exception as e:  # model retired / not available: try the next one
            last_err = e
            msg = str(e)
            if not any(c in msg for c in ("404", "NOT_FOUND", "429", "RESOURCE_EXHAUSTED")):
                raise
    if resp is None:
        raise last_err or RuntimeError("No Gemini model available")
    raw = (resp.text or "").strip()
    raw = re.sub(r"^```(?:json)?|```$", "", raw).strip()
    data = json.loads(raw)
    data["verdict"] = str(data.get("verdict", "SUSPICIOUS")).upper()
    data["risk"] = max(0, min(100, int(data.get("risk", 50))))
    for k in ("red_flags", "safe_signs", "what_to_do"):
        data[k] = [str(x) for x in data.get(k, []) if str(x).strip()]
    return data


_MODELS: list[str] = []


def pick_models(client) -> list[str]:
    """Newest available Gemini 'flash' models first, so retired names never break the app."""
    global _MODELS
    if _MODELS:
        return _MODELS
    preferred = ["gemini-flash-lite-latest", "gemini-flash-latest"]
    found: list[str] = []
    try:
        for m in client.models.list():
            name = (m.name or "").replace("models/", "")
            actions = getattr(m, "supported_actions", None) or []
            if "flash" in name and "generateContent" in actions and not any(x in name for x in ("tts", "image", "live", "audio", "embedding")):
                found.append(name)
    except Exception:
        pass
    found.sort(reverse=True)
    _MODELS = list(dict.fromkeys(preferred + found))
    return _MODELS


def offline_verdict(q: QuickResult) -> dict:
    """Verdict from rules only, used when no AI key is set or the AI fails."""
    if q.score >= 45:
        verdict = "SCAM"
    elif q.score >= 15:
        verdict = "SUSPICIOUS"
    else:
        verdict = "SAFE"
    todo = (["Do not click any link or call any number in it.",
             "Never share OTP, PIN, CVV or passwords.",
             "Report it at cybercrime.gov.in or call 1930.",
             "Block and delete the sender."]
            if verdict != "SAFE" else
            ["No common scam signs found, but stay careful.",
             "If money or OTP is ever asked, stop and verify on the official app."])
    return {
        "verdict": verdict,
        "risk": q.score,
        "scam_type": "Unknown",
        "summary": ("This message shows several classic scam warning signs." if verdict == "SCAM"
                    else "Some warning signs found. Be careful." if verdict == "SUSPICIOUS"
                    else "No common scam warning signs were found."),
        "red_flags": [f.reason for f in q.flags],
        "safe_signs": [],
        "what_to_do": todo,
    }


# ----------------------------------------------------------------- Groq ---

GROQ_URL = "https://api.groq.com/openai/v1"
GROQ_TEXT = ["llama-3.3-70b-versatile", "openai/gpt-oss-120b", "llama-3.1-8b-instant"]
GROQ_VISION = ["qwen/qwen3.8-27b"]  # the Llama 4 vision models were shut down in 2026


def _groq_models(api_key: str) -> set[str]:
    import requests
    try:
        r = requests.get(f"{GROQ_URL}/models", headers={"Authorization": f"Bearer {api_key}"}, timeout=10)
        return {m["id"] for m in r.json().get("data", []) if m.get("active", True)}
    except Exception:
        return set()


def groq_scan(api_key: str, text: str = "", image_bytes: bytes | None = None,
              image_mime: str = "image/png", quick: QuickResult | None = None,
              language: str = "English") -> dict:
    import base64
    import requests

    flag_text = "; ".join(f.reason for f in (quick.flags if quick else [])) or "none"
    prompt = PROMPT.format(flags=flag_text, language=language,
                           content=text.strip() or "(see the attached screenshot)")
    content: list | str = prompt
    if image_bytes:
        b64 = base64.b64encode(image_bytes).decode()
        content = [{"type": "text", "text": prompt},
                   {"type": "image_url", "image_url": {"url": f"data:{image_mime};base64,{b64}"}}]
    available = _groq_models(api_key)
    wanted = GROQ_VISION if image_bytes else GROQ_TEXT
    models = [m for m in wanted if not available or m in available]
    if not models and available and image_bytes:
        models = [m for m in available if "llama-4" in m or "vision" in m]
    if not models:
        raise RuntimeError("No suitable Groq model available")
    last = None
    for m in models[:3]:
        r = requests.post(f"{GROQ_URL}/chat/completions", timeout=40,
                          headers={"Authorization": f"Bearer {api_key}"},
                          json={"model": m, "temperature": 0.2,
                                "response_format": {"type": "json_object"},
                                "messages": [{"role": "user", "content": content}]})
        if r.status_code == 200:
            raw = r.json()["choices"][0]["message"]["content"]
            raw = re.sub(r"^```(?:json)?|```$", "", raw.strip()).strip()
            data = json.loads(raw)
            data["verdict"] = str(data.get("verdict", "SUSPICIOUS")).upper()
            data["risk"] = max(0, min(100, int(data.get("risk", 50))))
            for k in ("red_flags", "safe_signs", "what_to_do"):
                data[k] = [str(x) for x in data.get(k, []) if str(x).strip()]
            return data
        last = f"{r.status_code} {r.text[:120]}"
    raise RuntimeError(f"Groq error {last}")
