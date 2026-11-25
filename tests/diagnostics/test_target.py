import asyncio
import argparse
import json
import logging
import time

from bypass import DistributedScraper, BrowserPool, BypassResult

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")


def result_to_dict(r: BypassResult) -> dict:
    return {
        "url": r.url,
        "status": r.status,
        "method": r.method,
        "duration_s": round(r.duration, 3),
        "challenged": r.challenged,
        "challenge_type": r.challenge_type,
        "final_url": r.final_url,
        "error": r.error,
        "content_bytes": len(r.content) if r.content else 0,
        "content_preview": (r.content[:500] if r.content else ""),
        "signals": r.signals,
    }


async def main() -> None:
    parser = argparse.ArgumentParser(description="bypass-agent test runner")
    parser.add_argument("--url", default="https://biztransights.net/wp-login.php?redirect_to=https%3A%2F%2Fbiztransights.net%2Fwp-admin%2F&reauth=1")
    parser.add_argument("--key", default=None, help="2captcha solving api key")
    parser.add_argument("--proxy", default=None, action="append", help="proxy to rotate over (repeatable)")
    parser.add_argument("--concurrency", type=int, default=1)
    parser.add_argument("--retries", type=int, default=1)
    parser.add_argument("--headless", action="store_true", help="force headless (default: headed)")
    parser.add_argument("--save", default="target_page.html", help="save final page content here")
    parser.add_argument("--screenshot", default=None, help="save a screenshot png here")
    parser.add_argument("--no-fs", action="store_true", help="disable FlareSolverr")
    parser.add_argument("--fs-base", default="http://127.0.0.1:8191", help="FlareSolverr base url")
    parser.add_argument("--fs-max-timeout", type=int, default=60000, help="FlareSolverr max solve timeout (ms)")
    parser.add_argument("--out", default="test_report.json", help="json report path")
    args = parser.parse_args()

    proxies = args.proxy or None
    pool = BrowserPool(headless=args.headless)
    scraper = DistributedScraper(
        solving_api_key=args.key,
        proxy_list=proxies,
        browser_pool=pool,
        flaresolverr_base=None if args.no_fs else args.fs_base,
        fs_max_timeout=args.fs_max_timeout,
    )
    scraper.debug_screenshot = args.screenshot
    urls = [u.strip() for u in args.url.split(",") if u.strip()]

    t0 = time.perf_counter()
    results = await scraper.batch(urls, concurrency=args.concurrency, max_retries=args.retries)
    elapsed = time.perf_counter() - t0

    report = {
        "target": urls,
        "solving_key_configured": bool(args.key),
        "proxies": proxies,
        "flaresolverr": None if args.no_fs else args.fs_base,
        "elapsed_s": round(elapsed, 3),
        "results": [result_to_dict(r) for r in results.values()],
    }
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2)

    for r in results.values():
        if r.content and len(urls) == 1:
            with open(args.save, "w", encoding="utf-8") as fh:
                fh.write(r.content)

    for r in results.values():
        print("=" * 70)
        print("URL      : %s" % r.url)
        print("Status   : %s  method=%s  challenged=%s  %.2fs" % (r.status.upper(), r.method, r.challenged, r.duration))
        print("Final URL: %s" % r.final_url)
        if r.error:
            print("Error    : %s" % r.error)
        if r.content:
            print("Bytes    : %d" % len(r.content))
            print("Snippet  : %s" % r.content[:300].replace("\n", " "))
    print("=" * 70)
    print("Elapsed  : %.2fs  ->  %s" % (elapsed, args.out))
    await scraper.close()


if __name__ == "__main__":
    asyncio.run(main())