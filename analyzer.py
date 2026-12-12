import os
import json
import whois
from datetime import datetime
from urllib.parse import urlparse
from google import genai
from dotenv import load_dotenv

load_dotenv()

client = genai.Client(api_key=os.getenv("GEMINI_API_KEY"))

def check_url_metadata(url: str) -> dict:
    """Checks domain age and basic URL red flags using WHOIS."""
    if not url.startswith(("http://", "https://")):
        url = "http://" + url

    parsed = urlparse(url)
    domain = parsed.netloc
    flags = []
    domain_age_days = None

    if url.startswith("http://"):
        flags.append("Uses insecure HTTP instead of HTTPS")

    try:
        w = whois.whois(domain)
        creation_date = w.creation_date
        if isinstance(creation_date, list):
            creation_date = creation_date[0]
        if creation_date:
            domain_age_days = (datetime.now() - creation_date).days
            if domain_age_days < 30:
                flags.append(f"Very new domain (created {domain_age_days} days ago) — high phishing risk")
    except Exception:
        flags.append("Could not verify domain registration (WHOIS hidden or invalid domain)")

    return {
        "domain": domain,
        "domain_age_days": domain_age_days,
        "technical_flags": flags
    }

def analyze_scam(content: str, input_type: str = "text") -> dict:
    """Analyzes URL or text/email/offer letter using Gemini AI."""
    url_info = check_url_metadata(content) if input_type == "url" else {}

    prompt = f"""
    You are a cybersecurity threat analyst. Analyze the following {input_type} for phishing, fake job/internship offers, financial scams, or social engineering.

    Input Content: "{content}"
    Technical Metadata (if URL): {json.dumps(url_info)}

    Respond ONLY in valid JSON with this exact structure:
    {{
      "risk_score": <integer 0 to 100>,
      "verdict": "<Safe | Suspicious | High Risk Scam>",
      "scam_category": "<e.g., Fake Internship, Phishing Link, UPI/Payment Fraud, Safe Content>",
      "red_flags": ["<specific reason 1>", "<specific reason 2>"],
      "recommended_action": "<clear 1-sentence advice for the user>"
    }}
    """

    response = client.models.generate_content(
        model="gemini-2.5-flash",
        contents=prompt,
    )

    raw_text = response.text.strip().removeprefix("```json").removesuffix("```").strip()
    result = json.loads(raw_text)

    if url_info:
        result["technical_metadata"] = url_info

    return result
