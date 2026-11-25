import asyncio
import json

from bypass import ActualCloudflareBypass, FlareSolverrClient, _netloc

URL = "https://biztransights.net/wp-login.php?redirect_to=https%3A%2F%2Fbiztransights.net%2Fwp-admin%2F&reauth=1"


async def main():
    fs = FlareSolverrClient("http://127.0.0.1:8191")
    w = ActualCloudflareBypass(flaresolverr=fs)

    print("--- fetch_curl before solve ---")
    pre = await w.fetch_curl(URL)
    print("status:", pre.status, "| method:", pre.method, "| len:", len(pre.content or ""))
    print("markers:", [m for m in ()]) if False else None
    low = (pre.content or "").lower()
    print("contains 'just a moment':", "just a moment" in low)

    print("--- solving via FS ---")
    sol = await asyncio.to_thread(fs.get, URL, 60000)
    cookies = {c["name"]: c["value"] for c in sol["solution"].get("cookies", [])}
    ua = sol["solution"].get("userAgent")
    print("cf_clearance len:", len(cookies.get("cf_clearance", "")), "| ua:", ua)

    w.ua = ua
    w._ua_by_netloc[_netloc(URL)] = ua
    w.cf_clearance[_netloc(URL)] = cookies.get("cf_clearance")
    w.session.cookies.update(cookies)

    print("--- fetch_curl after caching ---")
    post = await w.fetch_curl(URL)
    print("status:", post.status, "| method:", post.method, "| len:", len(post.content or ""))
    low = (post.content or "").lower()
    print("contains 'just a moment':", "just a moment" in low)
    print("snippet:", (post.content or "")[:160].replace("\n", " "))


if __name__ == "__main__":
    asyncio.run(main())