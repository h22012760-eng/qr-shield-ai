import io
import csv
import random
import zipfile
import requests
import pandas as pd

random.seed(42)

OPENPHISH_URL = "https://openphish.com/feed.txt"
TRANCO_ZIP_URL = "https://tranco-list.eu/top-1m.csv.zip"

HEADERS = {"User-Agent": "Mozilla/5.0 (QR-Shield-AI-Research)"}

# Fallback legitimate domains in case Tranco download fails
FALLBACK_LEGIT = [
    "google.com", "youtube.com", "facebook.com", "wikipedia.org",
    "amazon.com", "github.com", "microsoft.com", "apple.com",
    "linkedin.com", "instagram.com", "cloudflare.com", "mozilla.org",
    "kali.org", "python.org", "stackoverflow.com", "reddit.com",
    "netflix.com", "paypal.com", "dropbox.com", "zoom.us"
]

# Fallback phishing-style URLs if OpenPhish feed fails
FALLBACK_PHISH = [
    "http://paypal-login-verify.xyz/account/confirm",
    "http://secure-bank-update.top/signin",
    "http://192.168.10.5/login.php",
    "https://bit.ly/fake-wallet-unlock",
    "http://apple-id-support.online/verify",
    "http://amazon-gift-bonus.club/claim",
    "http://microsoft-account-recover.info/login",
    "http://netflix-payment-update.site/billing",
    "http://google-security-alert.xyz/password",
    "http://dropbox-confirm-login.top/verify"
]

def fetch_openphish():
    try:
        r = requests.get(OPENPHISH_URL, headers=HEADERS, timeout=20)
        r.raise_for_status()
        urls = [line.strip() for line in r.text.splitlines() if line.strip().startswith("http")]
        return urls
    except Exception as e:
        print("OpenPhish fetch failed:", e)
        return []

def fetch_tranco(limit=300):
    try:
        r = requests.get(TRANCO_ZIP_URL, headers=HEADERS, timeout=30)
        r.raise_for_status()
        with zipfile.ZipFile(io.BytesIO(r.content)) as z:
            csv_name = z.namelist()[0]
            with z.open(csv_name) as f:
                domains = []
                for line in f.read().decode("utf-8", errors="ignore").splitlines()[1:]:
                    parts = line.split(",")
                    if len(parts) == 2:
                        domains.append("https://" + parts[1].strip())
                    if len(domains) >= limit:
                        break
        return domains
    except Exception as e:
        print("Tranco fetch failed:", e)
        return []

def main():
    phish = fetch_openphish()
    legit = fetch_tranco(limit=500)

    if len(phish) < 50:
        print("Using fallback phishing samples to supplement...")
        phish.extend(FALLBACK_PHISH)

    if len(legit) < 50:
        print("Using fallback legitimate samples to supplement...")
        legit.extend("https://" + d for d in FALLBACK_LEGIT)

    # Balance the classes
    n = min(len(phish), len(legit), 500)
    random.shuffle(phish)
    random.shuffle(legit)

    phish = phish[:n]
    legit = legit[:n]

    rows = [{"url": u, "label": 1} for u in phish]
    rows += [{"url": u, "label": 0} for u in legit]
    random.shuffle(rows)

    df = pd.DataFrame(rows)
    df.to_csv("data/urls_dataset.csv", index=False)
    print(f"Saved data/urls_dataset.csv with {len(df)} rows")
    print(df["label"].value_counts().to_string())

if __name__ == "__main__":
    main()
