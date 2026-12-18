import ipaddress
import re
from urllib.parse import urlparse
import pandas as pd

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly",
    "is.gd", "buff.ly", "rebrand.ly", "cutt.ly", "shorturl.at",
}

PHISH_KEYWORDS = [
    "login", "signin", "verify", "account", "bank", "wallet",
    "password", "secure", "update", "gift", "bonus", "free",
    "confirm", "recover", "unlock", "payment",
]

def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False

def is_shortener(host: str) -> bool:
    return host.lower() in SHORTENERS

def has_phish_keyword(text: str) -> bool:
    return any(k in text for k in PHISH_KEYWORDS)

def extract_features(url: str) -> dict:
    parsed = urlparse(url)
    hostname = (parsed.hostname or "").lower()
    path = parsed.path or ""

    return {
        "url_length": len(url),
        "hostname_length": len(hostname),
        "path_length": len(path),
        "subdomain_count": max(hostname.count(".") - 1, 0),
        "https_flag": 1 if parsed.scheme == "https" else 0,
        "digit_count": sum(c.isdigit() for c in url),
        "special_char_count": sum(c in "-_@?%&=+$#!*~" for c in url),
        "has_ip_address": 1 if is_ip(hostname) else 0,
        "has_shortener": 1 if is_shortener(hostname) else 0,
        "suspicious_keyword": 1 if has_phish_keyword(url.lower()) else 0,
        "tld_length": len(hostname.split(".")[-1]) if "." in hostname else 0,
        "query_length": len(parsed.query),
        "fragment_present": 1 if parsed.fragment else 0,
        "double_slash_in_path": 1 if "//" in path else 0,
        "at_symbol": 1 if "@" in url else 0,
        "hyphen_count": hostname.count("-"),
    }

def build_dataset(input_csv="data/urls_dataset.csv",
                  output_csv="data/features_dataset.csv"):
    df = pd.read_csv(input_csv)
    feature_rows = [extract_features(u) for u in df["url"]]
    feat_df = pd.DataFrame(feature_rows)
    feat_df["label"] = df["label"].values
    feat_df.to_csv(output_csv, index=False)
    print(f"Saved {output_csv}")
    print("Shape:", feat_df.shape)
    print("Columns:", feat_df.columns.tolist())
    print(feat_df.head(5).to_string())

if __name__ == "__main__":
    build_dataset()
