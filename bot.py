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
                if tags:
                    tag_str = " | ".join(tags)
                    prefix = "🚨"
                else:
                    tag_str = "NEWS"
                    prefix = "📰"

                msg = f"{prefix} [{source_name}] [{tag_str}]\n\n{title}\n{link}"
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
