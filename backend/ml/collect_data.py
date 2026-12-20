import csv
import io
import random
import zipfile
from pathlib import Path
import requests

OPENPHISH_URL = "https://openphish.com/feed.txt"
TRANCO_ZIP_URL = "https://tranco-list.eu/top-1m.csv.zip"
HEADERS = {"User-Agent": "PhishShield-Research/0.1"}

REALISTIC_SAFE_SUBDOMAINS = [
    "",
    "",
    "",
    "www.",
    "www.",
    "docs.",
    "accounts.",
    "support.",
    "blog.",
    "mail.",
]

REALISTIC_SAFE_PATHS = [
    "",
    "/login",
    "/signin",
    "/account/settings",
    "/docs/getting-started",
    "/support/contact",
    "/pricing",
    "/search?q=help",
    "/search?q=python+tutorial&sourceid=chrome&ie=UTF-8&gs_lcrp=EgZjaHJvbWU",
    "/watch?v=dQw4w9WgXcQ&feature=youtu.be&t=42",
    "/products/wireless-mouse?utm_source=google&utm_medium=cpc&ref=nav",
]


def fetch_phishing_urls(limit: int = 500) -> list[str]:
    print("Downloading live phishing URLs from OpenPhish...")
    resp = requests.get(OPENPHISH_URL, headers=HEADERS, timeout=20)
    resp.raise_for_status()
    urls = [line.strip() for line in resp.text.splitlines() if line.strip()]
    unique_urls = list(dict.fromkeys(urls))
    return unique_urls[:limit]


def fetch_benign_urls(limit: int = 1000) -> list[str]:
    print("Downloading top legitimate domains from Tranco...")
    resp = requests.get(TRANCO_ZIP_URL, headers=HEADERS, timeout=30)
    resp.raise_for_status()

    rng = random.Random(42)
    top_domains: list[str] = []

    with zipfile.ZipFile(io.BytesIO(resp.content)) as zf:
        csv_name = zf.namelist()[0]
        with zf.open(csv_name) as f:
            reader = csv.reader(io.TextIOWrapper(f, encoding="utf-8"))
            for i, row in enumerate(reader):
                if i >= 10000:
                    break
                top_domains.append(row[1].strip())

    sampled = rng.sample(top_domains, k=min(limit, len(top_domains)))
    benign_urls: list[str] = []
    for domain in sampled:
        sub = rng.choice(REALISTIC_SAFE_SUBDOMAINS)
        path = rng.choice(REALISTIC_SAFE_PATHS)
        benign_urls.append(f"https://{sub}{domain}{path}")

    return benign_urls


def main() -> None:
    data_dir = Path("data")
    data_dir.mkdir(exist_ok=True)
    out_file = data_dir / "urls.csv"

    phishing = fetch_phishing_urls(limit=500)
    benign = fetch_benign_urls(limit=len(phishing) * 2)

    rows = [(url, 1) for url in phishing] + [(url, 0) for url in benign]
    random.Random(42).shuffle(rows)

    with out_file.open("w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["url", "label"])
        writer.writerows(rows)

    print(f"Saved {len(phishing)} phishing + {len(benign)} benign URLs to {out_file}")


if __name__ == "__main__":
    main()
