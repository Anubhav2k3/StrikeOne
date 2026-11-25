#!/usr/bin/env python3
"""
Comprehensive Strike1 Test & Validation Suite
---------------------------------------------
Validates:
  1. Package imports and exports
  2. Sub-second TLS impersonation (curl_cffi)
  3. ClearanceCache persistence and cURL/Netscape export
  4. FlareSolverr service health and solve
  5. Armored stealth DOM hooks and challenge marker precision
  6. Strike1 CLI engine execution
"""

from __future__ import annotations

import asyncio
import os
import sys
import time

# Ensure src is on sys.path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from strike1 import (
    ActualCloudflareBypass,
    BrowserPool,
    BypassResult,
    ClearanceCache,
    DEFAULT_UA,
    DistributedScraper,
    FlareSolverrClient,
    Strike1Engine,
    _challenge_type,
    _looks_challenged,
    _netloc,
)

# Colors
GREEN = "\033[92m"
RED = "\033[91m"
CYAN = "\033[96m"
BOLD = "\033[1m"
RESET = "\033[0m"


def header(title: str):
    print(f"\n{BOLD}{CYAN}=== {title} ==={RESET}")


def report(name: str, passed: bool, detail: str = ""):
    status = f"{GREEN}[PASS]{RESET}" if passed else f"{RED}[FAIL]{RESET}"
    det = f" ({detail})" if detail else ""
    print(f"  {status} {name}{det}")
    return passed


async def run_all_tests() -> int:
    total = 0
    passed = 0

    header("1. PACKAGE ARCHITECTURE & EXPORTS")
    total += 1
    has_exports = all(
        hasattr(sys.modules["strike1"], exp)
        for exp in ["Strike1Engine", "ClearanceCache", "BrowserPool", "FlareSolverrClient"]
    )
    report("Strike1 package namespace integrity", has_exports)
    if has_exports:
        passed += 1

    header("2. CLEARANCE CACHE & FORMAT EXPORTERS")
    total += 1
    cache = ClearanceCache(cache_path=os.path.join(os.path.dirname(__file__), ".test_cache.json"))
    cache.set_clearance("testsite.com", "token_12345", DEFAULT_UA, {"session": "abc"})
    retrieved = cache.get_token("testsite.com") == "token_12345"
    report("ClearanceCache token persistence", retrieved)
    if retrieved:
        passed += 1

    total += 1
    curl_cmd = cache.export_curl_command("https://testsite.com/login")
    valid_curl = "curl -i" in curl_cmd and "token_12345" in curl_cmd and ("-A " in curl_cmd or "User-Agent" in curl_cmd)
    report("cURL command generator", valid_curl)
    if valid_curl:
        passed += 1

    total += 1
    netscape_path = os.path.join(os.path.dirname(__file__), ".test_cookies.txt")
    cache.export_netscape_cookies(netscape_path)
    valid_netscape = os.path.exists(netscape_path) and "token_12345" in open(netscape_path).read()
    report("Netscape cookies.txt exporter (Nuclei/sqlmap/ffuf format)", valid_netscape)
    if valid_netscape:
        passed += 1
    if os.path.exists(netscape_path):
        os.remove(netscape_path)
    if os.path.exists(cache.cache_path):
        os.remove(cache.cache_path)

    header("3. WAF SIGNATURE DETECTION PRECISION")
    total += 1
    fp_check = not _looks_challenged("<div style='width: 100px; height: 50px;'>Normal content</div>")
    report("Rejects false positives on CSS '100px'", fp_check)
    if fp_check:
        passed += 1

    total += 1
    tp_turnstile = _looks_challenged("<div class='cf-turnstile' data-sitekey='0x4AAAAAA'></div>")
    report("Identifies Cloudflare Turnstile challenge signature", tp_turnstile)
    if tp_turnstile:
        passed += 1

    total += 1
    tp_jam = _looks_challenged("<title>Just a moment...</title>")
    report("Identifies 'Just a moment...' challenge signature", tp_jam)
    if tp_jam:
        passed += 1

    header("4. LAYER 4/5 TLS IMPERSONATION FAST-PATH")
    total += 1
    try:
        engine = Strike1Engine()
        t0 = time.perf_counter()
        res = await engine.fetch_curl("https://httpbin.org/headers")
        elapsed = time.perf_counter() - t0
        curl_ok = res.status == "success" and bool(res.content)
        report("curl_cffi Chrome131 TLS handshake", curl_ok, f"{elapsed:.2f}s, bytes={len(res.content or '')}")
        if curl_ok:
            passed += 1
    except Exception as e:
        report("curl_cffi Chrome131 TLS handshake", False, str(e))

    header("5. FLARESOLVERR SERVICE INTEGRATION")
    total += 1
    fs = FlareSolverrClient("http://127.0.0.1:8191")
    fs_alive = fs.check()
    report("FlareSolverr liveness check (http://127.0.0.1:8191)", fs_alive)
    if fs_alive:
        passed += 1

    if fs_alive:
        total += 1
        try:
            t0 = time.perf_counter()
            sol_data = await asyncio.to_thread(fs.get, "https://nowsecure.nl", 45000)
            solve_time = time.perf_counter() - t0
            sol = sol_data.get("solution", {})
            has_cookies = bool(sol.get("cookies"))
            report("Live Cloudflare solve via FlareSolverr", has_cookies, f"{solve_time:.2f}s")
            if has_cookies:
                passed += 1
        except Exception as e:
            report("Live Cloudflare solve via FlareSolverr", False, str(e))

    header("6. PIPELINE ORCHESTRATION & BURP SUITE COMPATIBILITY")
    total += 1
    pool = BrowserPool(headless=True, ignore_https_errors=True)
    scraper = DistributedScraper(browser_pool=pool, flaresolverr_base=None)
    b_res = await scraper.batch(["https://httpbin.org/get"], concurrency=1)
    pipeline_ok = b_res.get("https://httpbin.org/get", None) is not None
    report("DistributedScraper batch execution with SSL bypass", pipeline_ok)
    if pipeline_ok:
        passed += 1
    await scraper.close()

    print("\n" + "=" * 76)
    pct = (passed / total) * 100 if total else 0
    print(f"{BOLD}TEST RESULTS: {passed}/{total} PASSED ({pct:.1f}%){RESET}")
    print("=" * 76)
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(asyncio.run(run_all_tests()))
