import json
import os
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
        if title and link:
            items.append((title, link))
    return items

def main():
    seen = load_seen()
    new_count = 0

    for source_name, feed_url in FEEDS:
        try:
            for title, link in fetch_items(feed_url)[:5]:
                if link not in seen:
                    msg = f"🚨 [{source_name}] Cyber Alert\n\n{title}\n{link}"
                    send_tg(msg[:4000])
                    seen.add(link)
                    new_count += 1
        except Exception as e:
            print(f"Feed error ({source_name}) {feed_url}: {e}")

    if new_count > 0:
        save_seen(seen)

if __name__ == "__main__":
    main()
