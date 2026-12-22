import html
import json
import os
import re
import urllib.request
import xml.etree.ElementTree as ET

FEEDS = [
    ("The Hacker News", "https://feeds.feedburner.com/TheHackersNews"),
    ("BleepingComputer", "https://www.bleepingcomputer.com/feed/"),
    ("CISA", "https://www.cisa.gov/cybersecurity-advisories/all.xml"),
    ("Microsoft Security", "https://www.microsoft.com/en-us/security/blog/feed/"),
    ("Google Security", "https://blog.google/security/rss/"),
]

SEEN_FILE = "seen.json"
TOKEN = os.environ["TG_BOT_TOKEN"]
CHAT_ID = os.environ["TG_CHAT_ID"]

NOISE_EXCLUDE_RE = re.compile(
    r"\b(digest|roundup|recap|weekly\s+summary|what\s+we\s+read|podcast|webinar)\b",
    re.IGNORECASE,
)

RANSOMWARE_RE = re.compile(
    r"\b(ransomware|encryptor|extortion\s+group|lockbit|blackcat|alphv|play\s+ransomware)\b",
    re.IGNORECASE,
)

RANSOMWARE_ACTION_RE = re.compile(
    r"\b(attack|hit|breach|campaign|extortion|active|new|deployed|ransomware)\b",
    re.IGNORECASE,
)

DEFAULT_CVE_RE = re.compile(
    r"(?is)"
    r"(?!.*\b(low\s+severity|moderate\s+severity|informational)\b)"
    r"\b(critical\s+cve-\d{4}-\d+|cve-\d{4}-\d+.*critical|critical\s+vulnerability|actively\s+exploited|zero-day|0-day|rce|remote\s+code\s+execution)\b"
)

MS_STRICT_CVE_RE = re.compile(
    r"(?is)"
    r"(?!.*\b(year\s+in\s+review|retrospective|monthly\s+recap|low\s+severity|moderate\s+severity|informational)\b)"
    r"(?:"
    r"\b(zero-day|0-day|actively\s+exploited|exploited\s+in\s+the\s+wild|out-of-band|emergency\s+patch)\b"
    r"|\bcritical\b.{0,100}\b(vulnerabilit(?:y|ies)|rce|remote\s+code\s+execution|authentication\s+bypass|privilege\s+escalation|cve-\d{4}-\d+)\b"
    r"|\bcvss\s*(?:9\.\d|10\.0)\b"
    r"|\bcve-\d{4}-\d+\b"
    r")"
)

GOOGLE_STRICT_CVE_RE = re.compile(
    r"(?is)"
    r"(?!.*\b(recap|roundup|survey|report\s+20\d\d|low\s+severity)\b)"
    r"(?:"
    r"\b(zero-day|0-day|exploited\s+in\s+the\s+wild|actively\s+exploited)\b"
    r"|\b(critical\s+(?:security\s+)?(?:update|bulletin|vulnerability)|cvss\s*(?:9\.\d|10\.0))\b.{0,80}\b(cve-\d{4}-\d+|rce|remote\s+code\s+execution)\b"
    r")"
)

SOURCE_RULES = {
    "Microsoft Security": {
        "cve": MS_STRICT_CVE_RE,
        "ransomware": RANSOMWARE_RE,
    },
    "Google Security": {
        "cve": GOOGLE_STRICT_CVE_RE,
        "ransomware": RANSOMWARE_RE,
    },
}

def load_seen():
    if not os.path.exists(SEEN_FILE):
        return set()
    with open(SEEN_FILE, "r", encoding="utf-8") as f:
        return set(json.load(f))

def save_seen(seen):
    with open(SEEN_FILE, "w", encoding="utf-8") as f:
        json.dump(sorted(list(seen))[-500:], f, indent=2)

def send_tg(text):
    url = f"https://api.telegram.org/bot{TOKEN}/sendMessage"
    payload = json.dumps({
        "chat_id": CHAT_ID,
        "text": text,
        "disable_web_page_preview": False,
    }).encode("utf-8")
    req = urllib.request.Request(url, data=payload, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=20) as resp:
        resp.read()

def strip_html(text):
    clean = re.sub(r"<[^>]+>", " ", text or "")
    return re.sub(r"\s+", " ", html.unescape(clean)).strip()

def fetch_items(url):
    headers = {
        "User-Agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) "
            "Chrome/131.0.0.0 Safari/537.36"
        ),
        "Accept": "application/rss+xml, application/xml, text/xml, */*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
        "Connection": "keep-alive",
    }
    if "bleepingcomputer.com" in url:
        headers["Referer"] = "https://www.bleepingcomputer.com/"

    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=25) as resp:
        xml_data = resp.read()

    root = ET.fromstring(xml_data)
    items = []

    for item in root.findall(".//item"):
        title = strip_html(item.findtext("title"))
        link = (item.findtext("link") or "").strip()
        desc = strip_html(item.findtext("description"))
        if title and link:
            items.append((title, link, desc))

    if not items:
        ns = {"atom": "http://www.w3.org/2005/Atom"}
        for entry in root.findall(".//atom:entry", ns) or root.findall(
            ".//{http://www.w3.org/2005/Atom}entry"
        ):
            title_el = entry.find("{http://www.w3.org/2005/Atom}title")
            summary_el = entry.find("{http://www.w3.org/2005/Atom}summary") or entry.find(
                "{http://www.w3.org/2005/Atom}content"
            )
            link_el = entry.find("{http://www.w3.org/2005/Atom}link")
            title = strip_html(title_el.text if title_el is not None else "")
            desc = strip_html(summary_el.text if summary_el is not None else "")
            link = (link_el.attrib.get("href", "") if link_el is not None else "").strip()
            if title and link:
                items.append((title, link, desc))

    return items

def classify_alert(source_name, title, desc):
    if NOISE_EXCLUDE_RE.search(title):
        return []

    haystack = f"{title} — {desc[:300]}"
    rule = SOURCE_RULES.get(source_name, {})
    cve_re = rule.get("cve", DEFAULT_CVE_RE)
    ransom_re = rule.get("ransomware", RANSOMWARE_RE)

    tags = []
    if cve_re.search(haystack):
        tags.append("CRITICAL CVE")
    if ransom_re.search(haystack) and RANSOMWARE_ACTION_RE.search(title):
        tags.append("RANSOMWARE")
    return tags

def main():
    seen = load_seen()
    changed = False
    summary = []

    for source_name, feed_url in FEEDS:
        checked = 0
        skipped = 0
        sent = 0
        try:
            for title, link, desc in fetch_items(feed_url)[:15]:
                if link in seen:
                    continue

                seen.add(link)
                changed = True
                checked += 1

                tags = classify_alert(source_name, title, desc)
                if not tags:
                    skipped += 1
                    print(f"[SKIPPED] ({source_name}) {title}")
                    continue

                tag_str = " | ".join(tags)
                msg = f"🚨 [{source_name}] [{tag_str}]\n\n{title}\n{link}"
                send_tg(msg[:4000])
                sent += 1
                print(f"[SENT] ({source_name}) [{tag_str}] {title}")
        except Exception as e:
            print(f"Feed error ({source_name}) {feed_url}: {e}")
        summary.append(f"{source_name}: checked={checked}, sent={sent}, skipped={skipped}")

    if changed:
        save_seen(seen)

    print("=== SUMMARY ===")
    for line in summary:
        print(line)

if __name__ == "__main__":
    main()
