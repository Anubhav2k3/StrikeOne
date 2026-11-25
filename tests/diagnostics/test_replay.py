import json
import sys

from curl_cffi import requests as cr

meta = json.load(open(r"C:\Users\Anubhav Pandey\Desktop\bypass-agent\flaresolverr_out.html.meta.json", encoding="utf-8"))
cookies = {c["name"]: c["value"] for c in meta["cookies"]}
ua = meta["userAgent"]
url = "https://biztransights.net/wp-login.php?redirect_to=https%3A%2F%2Fbiztransights.net%2Fwp-admin%2F&reauth=1"

headers = {
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
    "Accept-Encoding": "gzip, deflate, br, zstd",
    "Cache-Control": "max-age=0",
    "Connection": "keep-alive",
    "DNT": "1",
    "Sec-Fetch-Dest": "document",
    "Sec-Fetch-Mode": "navigate",
    "Sec-Fetch-Site": "none",
    "Sec-Fetch-User": "?1",
    "Upgrade-Insecure-Requests": "1",
    "User-Agent": ua,
}

for imp in ("chrome131", "chrome146"):
    try:
        s = cr.Session(impersonate=imp, timeout=30, allow_redirects=True)
        r = s.get(url, headers=headers, cookies=cookies)
        challenged = any(m in r.text.lower() for m in ("cf-browser-verification", "__cf_chl", "just a moment", "challenge-form", "cf-turnstile"))
        print(f"impersonate={imp}: status={r.status_code} challenged={challenged} len={len(r.text)} final={r.url}")
    except Exception as e:
        print(f"impersonate={imp}: ERROR {e}")

print("cookies cf_clearance len:", len(cookies.get("cf_clearance", "")))
print("replay UA:", ua)