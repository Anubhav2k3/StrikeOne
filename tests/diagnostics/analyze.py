import json
import re
import sys

path = sys.argv[1] if len(sys.argv) > 1 else r"C:\Users\Anubhav Pandey\Documents\Default Project\target_page.html"
h = open(path, encoding="utf-8", errors="replace").read()

print("len:", len(h))
print("title:", (re.search(r"<title>(.*?)</title>", h).group(1) if re.search(r"<title>(.*?)</title>", h) else None))

for m in set(re.findall(r"cf_chl_opt\s*=\s*([^;]+);", h)):
    print("cf_chl_opt:", m[:800])

for m in set(re.findall(r"data-action=[\"']([^\"']+)[\"']", h)):
    print("data-action:", m)

for m in set(re.findall(r"data-sitekey=[\"']([^\"']+)[\"']", h)):
    print("data-sitekey:", m)

for m in set(re.findall(r"sitekey[\"']?\s*[:=]\s*[\"']([^\"']+)[\"']", h)):
    print("sitekey json:", m)

for m in set(re.findall(r"https?://[^\"'\s]+\.js[^\"'\s]*", h)):
    print("script:", m[:200])

for m in set(re.findall(r"challenge-platform[^\"'\s]*", h)):
    print("platform:", m[:120])

turnstile_in_html = "turnstile" in h.lower()
print("mentions turnstile:", turnstile_in_html)
print("mentions cf_c_fingerprint:", "cf_c_fingerprint" in h)
print("mentions webvisor:", "webvisor" in h.lower())
