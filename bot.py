import json
import os
import re
import urllib.request
import xml.etree.ElementTree as ET

FEEDS = [
    ("The Hacker News", "https://feeds.feedburner.com/TheHackersNews"),
    ("BleepingComputer", "https://www.bleepingcomputer.com/feed/"),
    ("CISA", "https://www.cisa.gov/cybersecurity-advisories/all.xml"),
]

SEEN_FILE = "seen.json"
TOKEN = os.environ["TG_BOT_TOKEN"]
CHAT_ID = os.environ["TG_CHAT_ID"]

# Critical CVE বা Ransomware ধরার প্যাটার্ন
CRITICAL_CVE_RE = re.compile(
    r"\b(critical\s+cve-\d{4}-\d+|cve-\d{4}-\d+.*critical|critical\s+vulnerability|actively\s+exploited|zero-day|0-day)\b",
    re.IGNORECASE,
)
RANSOMWARE_RE = re.compile(
    r"\b(ransomware|encryptor|extortion\s+group|lockbit|blackcat|alphv|play\s+ransomware)\b",
    re.IGNORECASE,
)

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

def fetch_items(url):
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(req, timeout=20) as resp:
        xml_data = resp.read()
    root = ET.fromstring(xml_data)
    items = []
    for item in root.findall(".//item"):
        title = (item.findtext("title") or "").strip()
        link = (item.findtext("link") or "").strip()
        desc = (item.findtext("description") or "").strip()
        if title and link:
            items.append((title, link, desc))
    return items

def classify_alert(title, desc):
    haystack = f"{title} {desc}"
    tags = []
    if CRITICAL_CVE_RE.search(haystack):
        tags.append("CRITICAL CVE")
    if RANSOMWARE_RE.search(haystack):
        tags.append("RANSOMWARE")
    return tags

def main():
    seen = load_seen()
    changed = False

    for source_name, feed_url in FEEDS:
        try:
            for title, link, desc in fetch_items(feed_url)[:15]:
                if link in seen:
                    continue

                # এই লিংকটা চেক করা হয়ে গেছে হিসেবে মার্ক করি, যাতে পরের রানে অপ্রয়োজনীয় আইটেম বারবার স্ক্যান না হয়
                seen.add(link)
                changed = True

                tags = classify_alert(title, desc)
                if not tags:
                    continue

                tag_str = " | ".join(tags)
                msg = f"🚨 [{source_name}] [{tag_str}]\n\n{title}\n{link}"
                send_tg(msg[:4000])
        except Exception as e:
            print(f"Feed error ({source_name}) {feed_url}: {e}")

    if changed:
        save_seen(seen)

if __name__ == "__main__":
    main()
