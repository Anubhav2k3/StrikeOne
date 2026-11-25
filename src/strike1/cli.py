"""
strike1.cli
~~~~~~~~~~~
Rich interactive CLI interface for Strike1.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import sys
import time
from typing import Optional

from strike1 import __version__
from strike1.cache import ClearanceCache
from strike1.core import BrowserPool, DistributedScraper
from strike1.evasion import (
    ARMORED_STEALTH_JS,
    DEFAULT_UA,
    _looks_challenged,
    _netloc,
)

logger = logging.getLogger("strike1.cli")

BANNER = r"""
   _____ __       _ __        ___
  / ___// /______(_) /_____  <  /
  \__ \/ __/ ___/ / //_/ _ \ / / 
 ___/ / /_/ /  / / ,< /  __// /  
/____/\__/_/  /_/_/|_|\___//_/   
  >> Anti-Bot WAF Evasion & Reconnaissance Gateway v{version}
"""

FS_HINT = (
    "\n[!] FlareSolverr service is offline. To start it, run:\n"
    "    docker run -d --name flaresolverr --restart unless-stopped -p 8191:8191 "
    "-e LOG_LEVEL=info flaresolverr/flaresolverr:latest\n"
)


async def display_interactive_browser(
    browser_pool: BrowserPool,
    url: str,
    ua: str,
    cf_token: Optional[str] = None,
    screenshot_path: Optional[str] = None,
    dump_html_path: Optional[str] = None,
    max_seconds: int = 0,
) -> int:
    """Launch clean, desktop-sized browser window loaded with solved session."""
    host = _netloc(url)
    browser = await browser_pool.get_browser()
    context_kwargs = {
        "viewport": {"width": 1440, "height": 900},
        "locale": "en-US",
        "timezone_id": "America/New_York",
        "color_scheme": "light",
        "user_agent": ua,
        "ignore_https_errors": browser_pool.ignore_https_errors,
    }

    context = await browser.new_context(**context_kwargs)
    try:
        if cf_token:
            try:
                await context.add_cookies([{"name": "cf_clearance", "value": cf_token, "url": url}])
            except Exception:
                await context.add_cookies([{"name": "cf_clearance", "value": cf_token, "domain": host, "path": "/"}])

        page = await context.new_page()
        await page.add_init_script(ARMORED_STEALTH_JS)

        t0 = time.perf_counter()
        await page.goto(url, wait_until="domcontentloaded", timeout=60000)
        try:
            await page.wait_for_load_state("networkidle", timeout=15000)
        except Exception:
            pass
        render_time = time.perf_counter() - t0

        content = await page.content()
        challenged = _looks_challenged(content)

        if screenshot_path:
            try:
                await page.screenshot(path=screenshot_path, full_page=True)
                print(f"[+] Screenshot captured: {screenshot_path}")
            except Exception as e:
                logger.warning("Screenshot capture failed: %s", e)

        if dump_html_path:
            try:
                with open(dump_html_path, "w", encoding="utf-8") as f:
                    f.write(content)
                print(f"[+] Page DOM dumped: {dump_html_path} ({len(content)} bytes)")
            except Exception as e:
                logger.warning("HTML dump failed: %s", e)

        print("\n" + "=" * 76)
        print("  SESSION HANDOFF COMPLETE")
        print("=" * 76)
        print(f"  Target URL          : {page.url}")
        print(f"  Render Duration     : {render_time:.2f}s")
        print(f"  Page Render Clean   : {not challenged}")
        if cf_token:
            print(f"  cf_clearance Token  : {cf_token[:28]}... ({len(cf_token)} chars)")
        if browser_pool.proxy:
            print(f"  Upstream Proxy      : {browser_pool.proxy}")
        if challenged:
            print("  [!] WARNING: Target re-challenged or restricted session in display window.")
        else:
            print("  [✓] SUCCESS: WAF/Turnstile successfully bypassed.")
        print("-" * 76)
        if max_seconds > 0:
            print(f"  Auto-closing in {max_seconds} seconds...")
        else:
            print("  Interactive session active. Close the browser window or press Ctrl+C.")
        print("=" * 76 + "\n")

        start_wait = time.time()
        while browser.is_connected():
            pages = context.pages
            if not any(p for p in pages if not p.is_closed()):
                break
            if max_seconds > 0 and (time.time() - start_wait) >= max_seconds:
                break
            await asyncio.sleep(1)

        return 0 if not challenged else 2
    finally:
        try:
            await context.close()
        except Exception:
            pass


async def run_cli() -> int:
    parser = argparse.ArgumentParser(
        prog="strike1",
        description="Strike1: Automated Anti-Bot & Cloudflare WAF Evasion Gateway",
    )
    parser.add_argument("-t", "--target", required=True, help="Target URL to assess and bypass")
    parser.add_argument("-b", "--burp", action="store_true", help="Route display browser through local Burp Suite (http://127.0.0.1:8080)")
    parser.add_argument("-p", "--proxy", default=None, help="Upstream proxy URL (http://user:pass@host:port)")
    parser.add_argument("-k", "--key", default=None, help="2captcha API key for solving fallback (optional)")
    parser.add_argument("--fs-base", default="http://127.0.0.1:8191", help="FlareSolverr service base URL")
    parser.add_argument("--no-fs", action="store_true", help="Skip FlareSolverr tier")
    parser.add_argument("--fs-max-timeout", type=int, default=60000, help="FlareSolverr max timeout (ms)")
    parser.add_argument("--headless", action="store_true", help="Run display browser in headless mode (no GUI)")
    parser.add_argument("--verify-only", action="store_true", help="Perform bypass check and exit without launching browser")
    parser.add_argument("--keep-open", type=int, default=0, help="Auto-close display browser after N seconds (0 = wait for user)")
    parser.add_argument("--screenshot", default=None, help="Save screenshot to specified PNG path")
    parser.add_argument("--dump-html", default=None, help="Save cleared HTML response to file")
    parser.add_argument("--export-curl", action="store_true", help="Generate ready-to-run cURL command with bypass tokens")
    parser.add_argument("--export-cookies", default=None, help="Export cookies in Netscape format (for Nuclei/sqlmap/ffuf)")
    parser.add_argument("--export-json", default=None, help="Export session metadata to JSON file")
    parser.add_argument("-v", "--version", action="version", version=f"Strike1 v{__version__}")
    args = parser.parse_args()

    print(BANNER.format(version=__version__))

    url = args.target.strip()
    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    proxy = "http://127.0.0.1:8080" if args.burp else args.proxy

    cache = ClearanceCache()
    pool = BrowserPool(
        headless=args.headless or args.verify_only,
        proxy=proxy,
        ignore_https_errors=True if args.burp else False,
    )

    scraper = DistributedScraper(
        solving_api_key=args.key,
        proxy_list=[proxy] if proxy else None,
        browser_pool=pool,
        flaresolverr_base=None if args.no_fs else args.fs_base,
        fs_max_timeout=args.fs_max_timeout,
        cache=cache,
    )

    print("=" * 76)
    print(f"  Target         : {url}")
    print(f"  Execution Mode : {'VERIFY-ONLY' if args.verify_only else ('HEADLESS' if args.headless else 'INTERACTIVE-DISPLAY')}")
    if proxy:
        print(f"  Upstream Proxy : {proxy} {'[BURP SUITE]' if args.burp else ''}")
    print("  Resolution Tier: 1. TLS Impersonation (curl_cffi) -> 2. FlareSolverr -> 3. Playwright Stealth")
    print("-" * 76)

    t0 = time.perf_counter()
    results = await scraper.batch([url], concurrency=1, max_retries=1)
    res = results[url]
    elapsed = time.perf_counter() - t0

    if res.status != "success":
        print(f"\n[-] BYPASS FAILED: {res.error or res.status}")
        print(f"    Challenge Type: {res.challenge_type or 'unspecified'}")
        if not args.no_fs and scraper.fs and not scraper.fs.check():
            print(FS_HINT)
        await scraper.close()
        return 1

    host = _netloc(url)
    ua = cache.get_ua(host)
    cf_token = cache.get_token(host)

    print(f"[+] WALL CLEARED in {elapsed:.2f}s via {res.method.upper()}")
    if cf_token:
        print(f"[+] Active cf_clearance: {cf_token[:32]}... ({len(cf_token)} chars)")

    # Exporters
    if args.export_curl:
        print("\n" + "=" * 76)
        print("  REPRODUCIBLE CURL COMMAND (Copy & Run):")
        print("=" * 76)
        print(cache.export_curl_command(url))
        print("=" * 76)

    if args.export_cookies:
        cache.export_netscape_cookies(args.export_cookies)
        print(f"[+] Netscape cookies exported: {args.export_cookies} (Ready for Nuclei/sqlmap/ffuf)")

    if args.export_json:
        report_data = {
            "target": url,
            "status": res.status,
            "method": res.method,
            "duration": round(res.duration, 3),
            "cookies": cache.get_cookies(host),
            "user_agent": ua,
            "final_url": res.final_url,
        }
        with open(args.export_json, "w", encoding="utf-8") as f:
            json.dump(report_data, f, indent=2)
        print(f"[+] JSON report exported: {args.export_json}")

    if args.verify_only:
        if args.dump_html and res.content:
            with open(args.dump_html, "w", encoding="utf-8") as f:
                f.write(res.content)
            print(f"[+] HTML dumped: {args.dump_html} ({len(res.content)} bytes)")
        print("\n[✓] Verification complete: TARGET BYPASSED SUCCESSFULLY")
        await scraper.close()
        return 0

    print("[*] Launching display browser with stealth profile and session cookies...")
    rc = await display_interactive_browser(
        browser_pool=pool,
        url=url,
        ua=ua,
        cf_token=cf_token,
        screenshot_path=args.screenshot,
        dump_html_path=args.dump_html,
        max_seconds=args.keep_open,
    )
    await scraper.close()
    return rc


def cli_entrypoint() -> None:
    """Synchronous entry point for console_scripts."""
    try:
        sys.exit(asyncio.run(run_cli()))
    except KeyboardInterrupt:
        print("\n[!] Execution terminated by user.")
        sys.exit(130)


if __name__ == "__main__":
    cli_entrypoint()

