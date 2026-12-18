import json
import socket
import ssl
from datetime import datetime
from urllib.parse import urlparse

import joblib
import pandas as pd
import whois

from src.feature_extractor import extract_features
from src.threat_intel import run_threat_intel

MODEL_PATH = "models/phishing_classifier.joblib"
FEATURES_PATH = "models/feature_columns.json"

MODEL = joblib.load(MODEL_PATH)
with open(FEATURES_PATH, "r") as f:
    FEATURE_COLS = json.load(f)


def get_domain_age_days(hostname: str):
    try:
        w = whois.whois(hostname)
        creation = w.creation_date
        if isinstance(creation, list):
            creation = creation[0]
        if creation:
            now = datetime.now(creation.tzinfo) if creation.tzinfo else datetime.now()
            return (now - creation).days
    except Exception:
        return None
    return None


def get_ssl_info(hostname: str) -> dict:
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((hostname, 443), timeout=3) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                not_after = datetime.strptime(
                    cert["notAfter"], "%b %d %H:%M:%S %Y %Z"
                )
                return {
                    "ssl_valid": 1,
                    "ssl_days_left": (not_after - datetime.now()).days,
                }
    except Exception:
        return {"ssl_valid": 0, "ssl_days_left": -1}


def analyze_url(url: str) -> dict:
    features = extract_features(url)

    # Keep exact column order used during training
    row = {col: features.get(col, 0) for col in FEATURE_COLS}
    X = pd.DataFrame([row], columns=FEATURE_COLS)

    classes = list(MODEL.classes_)
    phish_index = classes.index(1) if 1 in classes else -1
    ml_proba = float(MODEL.predict_proba(X)[0][phish_index]) if phish_index >= 0 else 0.0

    parsed = urlparse(url)
    hostname = (parsed.hostname or "").lower()

    age_days = get_domain_age_days(hostname) if hostname else None
    ssl_info = get_ssl_info(hostname) if hostname else {"ssl_valid": 0, "ssl_days_left": -1}
    intel = run_threat_intel(url)

    # Base score from ML probability (0–100)
    score = ml_proba * 100.0
    reasons = []

    if ml_proba >= 0.70:
        reasons.append(f"ML model predicts phishing with {ml_proba:.0%} confidence")
    elif ml_proba >= 0.40:
        reasons.append(f"ML model is uncertain ({ml_proba:.0%} phishing probability)")

    # Heuristic boosts
    if age_days is not None:
        if age_days < 30:
            score += 20
            reasons.append(f"Domain is newly registered ({age_days} days old)")
    else:
        reasons.append("WHOIS domain age unavailable")

    if features["has_shortener"]:
        score += 15
        reasons.append("URL uses a known URL shortener")

    if features["has_ip_address"]:
        score += 20
        reasons.append("URL uses a raw IP address instead of a domain")

    if features["suspicious_keyword"]:
        score += 10
        reasons.append("URL contains phishing-associated keywords")

    if features["at_symbol"]:
        score += 10
        reasons.append("URL contains an '@' symbol (possible obfuscation)")

    if features["https_flag"] == 0:
        score += 10
        reasons.append("URL does not use HTTPS")

    # Threat intelligence boosts
    if intel.get("gsb_match"):
        score += 40
        reasons.append(f"Google Safe Browsing flagged: {intel.get('gsb_threat_types')}")

    if intel.get("vt_malicious", 0) > 0:
        score += 30
        reasons.append(f"VirusTotal reports {intel['vt_malicious']} malicious engines")

    score = round(min(max(score, 0.0), 100.0), 1)

    if score >= 70:
        verdict = "Malicious"
    elif score >= 40:
        verdict = "Suspicious"
    else:
        verdict = "Safe"

    if not reasons:
        reasons.append("No strong phishing indicators detected")

    return {
        "url": url,
        "payload_type": "URL",
        "verdict": verdict,
        "risk_score": score,
        "ml_probability": round(ml_proba, 4),
        "features": features,
        "domain_age_days": age_days,
        "ssl": ssl_info,
        "threat_intel": intel,
        "reasons": reasons,
    }
