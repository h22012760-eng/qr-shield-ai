import os
import base64
import requests

GSB_API_KEY = os.getenv("GSB_API_KEY", "").strip()
VT_API_KEY = os.getenv("VT_API_KEY", "").strip()

HEADERS = {"User-Agent": "QR-Shield-AI-Research/1.0"}


def check_google_safe_browsing(url: str) -> dict:
    if not GSB_API_KEY:
        return {
            "gsb_status": "not_configured",
            "gsb_match": False,
            "gsb_threat_types": [],
        }

    endpoint = (
        "https://safebrowsing.googleapis.com/v4/threatMatches:find"
        f"?key={GSB_API_KEY}"
    )
    payload = {
        "client": {"clientId": "qr-shield-ai", "clientVersion": "1.0"},
        "threatInfo": {
            "threatTypes": [
                "MALWARE",
                "SOCIAL_ENGINEERING",
                "UNWANTED_SOFTWARE",
            ],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}],
        },
    }

    try:
        r = requests.post(endpoint, json=payload, headers=HEADERS, timeout=10)
        r.raise_for_status()
        matches = r.json().get("matches", [])
        return {
            "gsb_status": "match" if matches else "no_match",
            "gsb_match": bool(matches),
            "gsb_threat_types": [m.get("threatType") for m in matches],
        }
    except Exception as e:
        return {
            "gsb_status": f"error: {e}",
            "gsb_match": False,
            "gsb_threat_types": [],
        }


def check_virustotal(url: str) -> dict:
    if not VT_API_KEY:
        return {
            "vt_status": "not_configured",
            "vt_malicious": 0,
            "vt_suspicious": 0,
            "vt_harmless": 0,
        }

    try:
        url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
        headers = {"x-apikey": VT_API_KEY, **HEADERS}
        r = requests.get(
            f"https://www.virustotal.com/api/v3/urls/{url_id}",
            headers=headers,
            timeout=10,
        )

        if r.status_code == 404:
            return {
                "vt_status": "not_found",
                "vt_malicious": 0,
                "vt_suspicious": 0,
                "vt_harmless": 0,
            }

        r.raise_for_status()
        stats = (
            r.json()
            .get("data", {})
            .get("attributes", {})
            .get("last_analysis_stats", {})
        )
        return {
            "vt_status": "ok",
            "vt_malicious": int(stats.get("malicious", 0)),
            "vt_suspicious": int(stats.get("suspicious", 0)),
            "vt_harmless": int(stats.get("harmless", 0)),
        }
    except Exception as e:
        return {
            "vt_status": f"error: {e}",
            "vt_malicious": 0,
            "vt_suspicious": 0,
            "vt_harmless": 0,
        }


def run_threat_intel(url: str) -> dict:
    gsb = check_google_safe_browsing(url)
    vt = check_virustotal(url)
    return {**gsb, **vt}
