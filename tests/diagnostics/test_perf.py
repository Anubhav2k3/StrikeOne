import asyncio
import time

from bypass import DistributedScraper

URL = "https://biztransights.net/wp-login.php?redirect_to=https%3A%2F%2Fbiztransights.net%2Fwp-admin%2F&reauth=1"


async def main():
    scraper = DistributedScraper(flaresolverr_base="http://127.0.0.1:8191", fs_max_timeout=60000)
    r1 = await scraper.batch([URL], concurrency=1, max_retries=0)
    res = r1[URL]
    print("1st: status=%s method=%s %.2fs challenged=%s" % (res.status, res.method, res.duration, res.challenged))
    cookie = next((c for c in (res.cookies or {}).items()), None)
    print("    cookies retained:", cookie[0] if cookie else None)

    t0 = time.perf_counter()
    r2 = await scraper.batch([URL, URL], concurrency=2, max_retries=0)
    dt = time.perf_counter() - t0
    for u, res in r2.items():
        print("2nd: status=%s method=%s %.2fs challenged=%s" % (res.status, res.method, res.duration, res.challenged))
    print("batch(2 urls) wall time: %.3fs" % dt)
    await scraper.close()


if __name__ == "__main__":
    asyncio.run(main())