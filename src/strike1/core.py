"""
strike1.core
~~~~~~~~~~~~
Core bypass cascade engine, browser pooling, and distributed worker management.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import random
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from curl_cffi import requests as curl_req
from playwright.async_api import Browser, Page, async_playwright

try:
    from playwright_stealth import Stealth

    async def _stealth_apply(page: Page) -> None:
        await Stealth().apply_stealth_async(page)
except ImportError:
    try:
        from playwright_stealth import stealth_async as _apply

        async def _stealth_apply(page: Page) -> None:
            await _apply(page)
    except ImportError:
        async def _stealth_apply(page: Page) -> None:
            pass

from strike1.cache import ClearanceCache
from strike1.evasion import (
    ARMORED_STEALTH_JS,
    DEFAULT_UA,
    PROBE_JS,
    _challenge_type,
    _looks_challenged,
    _netloc,
    request_headers,
)
from strike1.solvers.flaresolverr import FlareSolverrClient
from strike1.solvers.turnstile import TurnstileSolver

logger = logging.getLogger("strike1.core")


@dataclass
class BypassResult:
    """Represents the outcome of a bypass attempt."""
    url: str
    status: str  # success | challenged | blocked | error
    content: Optional[str] = None
    method: str = "curl"  # curl | flaresolverr | browser
    duration: float = 0.0
    challenged: bool = False
    final_url: Optional[str] = None
    error: Optional[str] = None
    cookies: Dict[str, str] = field(default_factory=dict)
    signals: Optional[Dict[str, Any]] = None
    challenge_type: Optional[str] = None


class BrowserPool:
    """Reusable shared Chrome/Chromium pool with hardware acceleration and proxy support."""

    def __init__(
        self,
        headless: bool = True,
        executable_path: Optional[str] = None,
        use_channel: bool = True,
        proxy: Optional[str] = None,
        ignore_https_errors: bool = True,
    ):
        self.headless = headless
        self.executable_path = executable_path
        self.use_channel = use_channel
        self.proxy = proxy
        self.ignore_https_errors = ignore_https_errors
        self._pw = None
        self._browser: Optional[Browser] = None
        self._lock = asyncio.Lock()

    async def get_browser(self) -> Browser:
        """Launch or return existing connected browser instance."""
        async with self._lock:
            if self._browser and self._browser.is_connected():
                return self._browser

            self._pw = await async_playwright().start()
            args = [
                "--disable-blink-features=AutomationControlled",
                "--no-first-run",
                "--no-default-browser-check",
                "--disable-infobars",
                "--disable-sync",
                "--window-size=1920,1080",
            ]

            launch_kwargs: Dict[str, Any] = {
                "headless": self.headless,
                "executable_path": self.executable_path,
                "args": args,
            }
            if self.proxy:
                launch_kwargs["proxy"] = {"server": self.proxy}

            if self.use_channel:
                try:
                    self._browser = await self._pw.chromium.launch(channel="chrome", **launch_kwargs)
                    logger.info("Launched system Google Chrome channel")
                    return self._browser
                except Exception as exc:
                    logger.debug("System Chrome channel unavailable (%s), falling back to bundled chromium", exc)

            self._browser = await self._pw.chromium.launch(**launch_kwargs)
            return self._browser

    async def close(self) -> None:
        """Terminate active browser and Playwright runtime."""
        async with self._lock:
            if self._browser:
                try:
                    await self._browser.close()
                except Exception:
                    pass
                self._browser = None
            if self._pw:
                try:
                    await self._pw.stop()
                except Exception:
                    pass
                self._pw = None


class Strike1Engine:
    """Multi-tiered WAF & Cloudflare bypass engine."""

    def __init__(
        self,
        solving_api_key: Optional[str] = None,
        proxy: Optional[str] = None,
        impersonate: str = "chrome131",
        timeout: int = 30,
        debug_screenshot: Optional[str] = None,
        flaresolverr: Optional[FlareSolverrClient] = None,
        cache: Optional[ClearanceCache] = None,
    ):
        self.solving_api_key = solving_api_key
        self.proxy = proxy
        self.impersonate = impersonate
        self.timeout = timeout
        self.debug_screenshot = debug_screenshot
        self.fs = flaresolverr
        self.cache = cache or ClearanceCache()
        self.turnstile_solver = TurnstileSolver(solving_api_key=solving_api_key)

        self.ua: str = DEFAULT_UA
        self._ua_by_netloc: Dict[str, str] = {}
        self.cf_clearance: Dict[str, str] = {}
        self._load_cached_state()

        self.session = curl_req.Session(
            impersonate=self.impersonate,
            proxies={"http": proxy, "https": proxy} if proxy else None,
            timeout=timeout,
            allow_redirects=True,
            retry=1,
        )

    def _load_cached_state(self) -> None:
        """Pre-populate memory state from persistent cache."""
        for host, entry in self.cache.sessions.items():
            if entry.get("cf_clearance"):
                self.cf_clearance[host] = entry["cf_clearance"]
            if entry.get("ua"):
                self._ua_by_netloc[host] = entry["ua"]

    def _reset_session(self, cookies: Optional[Dict[str, str]] = None) -> None:
        """Refresh curl_cffi session with updated cookies."""
        self.session = curl_req.Session(
            impersonate=self.impersonate,
            proxies={"http": self.proxy, "https": self.proxy} if self.proxy else None,
            timeout=self.timeout,
            allow_redirects=True,
            retry=1,
        )
        if cookies:
            self.session.cookies.update(cookies)

    # ---------------------------------------------------------------- Tier 1: Fast Path
    async def fetch_curl(self, url: str) -> BypassResult:
        """Attempt immediate fast-path HTTP fetch using TLS impersonation and cached cookies."""
        host = _netloc(url)
        ua = self._ua_by_netloc.get(host, self.ua)
        headers = request_headers(url, ua)
        cookies = {"cf_clearance": self.cf_clearance[host]} if host in self.cf_clearance else {}

        try:
            resp = await asyncio.to_thread(
                self.session.get, url, headers=headers, cookies=cookies, timeout=self.timeout
            )
        except Exception as exc:
            return BypassResult(
                url=url, status="error", method="curl", error=f"{type(exc).__name__}: {exc}"
            )

        self._absorb_curl_cookies(resp, host)
        text = resp.text or ""
        final_url = str(resp.url) if resp.url else url
        has_marker = _looks_challenged(text)
        status = resp.status_code
        ctype = _challenge_type(text) if has_marker else None

        if status == 200 and not has_marker:
            return BypassResult(
                url=url, content=text, status="success", method="curl", challenged=False,
                final_url=final_url, cookies=dict(self.cf_clearance),
            )
        if has_marker or status == 403:
            return BypassResult(
                url=url, content=text, status="challenged", method="curl", challenged=True,
                final_url=final_url, cookies=dict(self.cf_clearance), challenge_type=ctype,
            )
        if 400 <= status < 500:
            return BypassResult(
                url=url, content=text, status="blocked", method="curl", challenged=False,
                final_url=final_url, error=f"HTTP {status}",
            )
        if status >= 500:
            return BypassResult(
                url=url, content=text, status="error", method="curl", challenged=False,
                final_url=final_url, error=f"HTTP {status}",
            )
        return BypassResult(url=url, content=text, status="success", method="curl", challenged=False, final_url=final_url)

    def _absorb_curl_cookies(self, resp: Any, host: str) -> None:
        """Extract and persist cookies returned by curl_cffi."""
        try:
            jar = {name: value for name, value in resp.cookies.items()}
        except Exception:
            jar = {}

        if jar:
            try:
                self.session.cookies.update(jar)
            except Exception:
                pass

        if jar.get("cf_clearance"):
            self.cf_clearance[host] = jar["cf_clearance"]
            self.cache.set_clearance(host, jar["cf_clearance"], self._ua_by_netloc.get(host, self.ua), jar)

    # ---------------------------------------------------------------- Tier 2: Solver
    async def _fetch_flaresolverr(self, res: BypassResult, url: str, max_timeout: int) -> BypassResult:
        """Route request through FlareSolverr service."""
        if not self.fs:
            return res

        try:
            fs_res = await asyncio.to_thread(self.fs.get, url, max_timeout)
        except Exception as exc:
            logger.warning("FlareSolverr dispatch failed: %s", exc)
            return res

        if fs_res.get("status") != "ok":
            logger.warning("FlareSolverr returned error: %s", fs_res.get("message"))
            return res

        sol = fs_res.get("solution", {})
        ua = sol.get("userAgent")
        cookies = {c["name"]: c["value"] for c in sol.get("cookies", [])}
        host = _netloc(url)

        if ua:
            self.ua = ua
            self._ua_by_netloc[host] = ua
        if cookies:
            self.session.cookies.update(cookies)
        if cookies.get("cf_clearance"):
            self.cf_clearance[host] = cookies["cf_clearance"]
            self.cache.set_clearance(host, cookies["cf_clearance"], ua or self.ua, cookies)

        # Immediate replay verification via TLS impersonation
        try:
            clean = curl_req.Session(
                impersonate=self.impersonate,
                proxies={"http": self.proxy, "https": self.proxy} if self.proxy else None,
                timeout=self.timeout,
                allow_redirects=True,
            )
            r = clean.get(url, headers=request_headers(url, self.ua), cookies=cookies, timeout=self.timeout)
            if r.status_code == 200 and not _looks_challenged(r.text):
                self._reset_session(cookies)
                return BypassResult(
                    url=url, content=r.text, status="success", method="curl",
                    challenged=False, final_url=str(r.url) or url, cookies=dict(self.cf_clearance),
                )
        except Exception as exc:
            logger.debug("Post-solve replay verification failed: %s", exc)

        return BypassResult(
            url=url, content=sol.get("response", "") or "", status="success", method="flaresolverr",
            challenged=False, final_url=sol.get("url") or url, cookies=dict(self.cf_clearance),
        )

    # ---------------------------------------------------------------- Tier 3: Browser
    async def fetch_browser(self, url: str, pool: BrowserPool) -> BypassResult:
        """Solve challenge in armored Playwright browser with DOM event emulation."""
        host = _netloc(url)
        browser = await pool.get_browser()
        kw: Dict[str, Any] = {
            "viewport": {"width": 1920, "height": 1080},
            "locale": "en-US",
            "timezone_id": "America/New_York",
            "color_scheme": "light",
            "ignore_https_errors": pool.ignore_https_errors,
        }
        if self.proxy:
            kw["proxy"] = {"server": self.proxy}

        context = await browser.new_context(**kw)
        try:
            if host in self.cf_clearance:
                try:
                    await context.add_cookies([
                        {"name": "cf_clearance", "value": self.cf_clearance[host], "url": url}
                    ])
                except Exception:
                    await context.add_cookies([
                        {"name": "cf_clearance", "value": self.cf_clearance[host], "domain": host, "path": "/"}
                    ])

            page = await context.new_page()
            await _stealth_apply(page)
            await page.add_init_script(ARMORED_STEALTH_JS)

            state = {"sitekey": None, "challenge": False}

            async def route_handler(route):
                req = route.request
                if "turnstile" in req.url:
                    state["challenge"] = True
                post_data = req.post_data
                if post_data:
                    try:
                        d = json.loads(post_data)
                        if d.get("sitekey"):
                            state["sitekey"] = d["sitekey"]
                    except Exception:
                        pass
                await route.continue_()

            for pattern in ("**/*turnstile*", "**/*challenges.cloudflare*", "**/*cf-chl*"):
                await page.route(pattern, route_handler)

            try:
                await page.goto(url, wait_until="domcontentloaded", timeout=self.timeout * 1000)
            except Exception as exc:
                logger.debug("Page goto DOMContentLoaded timed out or threw: %s", exc)

            try:
                await page.wait_for_load_state("networkidle", timeout=15000)
            except Exception:
                pass

            content = await page.content()
            final_url = page.url
            try:
                self.ua = await page.evaluate("() => navigator.userAgent") or DEFAULT_UA
                self._ua_by_netloc[host] = self.ua
            except Exception:
                pass

            signals = None
            try:
                signals = await page.evaluate(PROBE_JS)
            except Exception:
                pass

            ctype = _challenge_type(content)
            cookies = await context.cookies()
            jar = {c["name"]: c["value"] for c in cookies}
            if jar.get("cf_clearance"):
                self.cf_clearance[host] = jar["cf_clearance"]
                self.cache.set_clearance(host, jar["cf_clearance"], self.ua, jar)
                self.session.cookies.update(jar)

            challenged = state["challenge"] or _looks_challenged(content)
            if not challenged:
                return BypassResult(
                    url=url, content=content, status="success", method="browser",
                    challenged=False, final_url=final_url, cookies=dict(self.cf_clearance),
                    signals=signals, challenge_type=ctype,
                )

            # Attempt interactive click
            await self.turnstile_solver.try_interactive_click(page)

            # Solve via token injection if sitekey is present
            if state["sitekey"] and self.solving_api_key:
                token = await self.turnstile_solver.solve_via_2captcha(state["sitekey"], page.url or url)
                if token:
                    await self.turnstile_solver.inject_token_and_submit(page, token)

            # Poll for challenge clearance
            deadline = time.time() + 35
            while time.time() < deadline:
                try:
                    c_list = await context.cookies()
                    c_jar = {c["name"]: c["value"] for c in c_list}
                    if c_jar.get("cf_clearance"):
                        self.cf_clearance[host] = c_jar["cf_clearance"]
                        self.cache.set_clearance(host, c_jar["cf_clearance"], self.ua, c_jar)
                        await page.wait_for_timeout(1500)
                        curr_content = await page.content()
                        if not _looks_challenged(curr_content):
                            return BypassResult(
                                url=url, content=curr_content, status="success", method="browser",
                                challenged=False, final_url=page.url, cookies=dict(self.cf_clearance),
                                signals=signals, challenge_type=ctype,
                            )
                except Exception:
                    break
                await asyncio.sleep(1)

            final_content = await page.content()
            cleared = not _looks_challenged(final_content)
            return BypassResult(
                url=url, content=final_content, status="success" if cleared else "challenged",
                method="browser", challenged=not cleared, final_url=page.url,
                cookies=dict(self.cf_clearance), signals=signals, challenge_type=ctype,
            )
        except Exception as exc:
            return BypassResult(
                url=url, status="error", method="browser", error=f"{type(exc).__name__}: {exc}"
            )
        finally:
            try:
                await context.close()
            except Exception:
                pass

    # ---------------------------------------------------------------- Primary Entry
    async def fetch(
        self,
        url: str,
        pool: Optional[BrowserPool] = None,
        fs_max_timeout: int = 60000,
    ) -> BypassResult:
        """Execute tiered bypass cascade (curl -> FlareSolverr -> Playwright)."""
        start = time.perf_counter()
        if not url.startswith(("http://", "https://")):
            url = "https://" + url

        # Tier 1
        res = await self.fetch_curl(url)

        # Tier 2
        if res.status == "challenged" and self.fs and self.fs.check():
            res = await self._fetch_flaresolverr(res, url, fs_max_timeout)

        # Tier 3
        if res.status == "challenged":
            active_pool = pool or BrowserPool()
            res = await self.fetch_browser(url, active_pool)

        res.duration = time.perf_counter() - start
        return res


# Backwards compatibility alias
ActualCloudflareBypass = Strike1Engine


class DistributedScraper:
    """Manages concurrent scraping batches across pooled engines and proxy rotations."""

    def __init__(
        self,
        solving_api_key: Optional[str] = None,
        proxy_list: Optional[List[str]] = None,
        browser_pool: Optional[BrowserPool] = None,
        flaresolverr_base: Optional[str] = "http://127.0.0.1:8191",
        fs_max_timeout: int = 60000,
        cache: Optional[ClearanceCache] = None,
    ):
        self.solving_api_key = solving_api_key
        self.proxies = list(proxy_list) if proxy_list else []
        self.pool = browser_pool or BrowserPool()
        self.fs = FlareSolverrClient(flaresolverr_base) if flaresolverr_base else None
        self.fs_max_timeout = fs_max_timeout
        self.cache = cache or ClearanceCache()
        self.debug_screenshot: Optional[str] = None
        self._workers: List[Strike1Engine] = []
        self._rr = 0

    def _build_workers(self, count: int) -> List[Strike1Engine]:
        proxies = self.proxies or [None]
        while len(self._workers) < count:
            proxy = proxies[len(self._workers) % len(proxies)]
            self._workers.append(
                Strike1Engine(
                    solving_api_key=self.solving_api_key,
                    proxy=proxy,
                    debug_screenshot=self.debug_screenshot,
                    flaresolverr=self.fs,
                    cache=self.cache,
                )
            )
        return self._workers

    async def batch(
        self,
        urls: List[str],
        concurrency: int = 5,
        max_retries: int = 2,
        min_delay: float = 0.0,
    ) -> Dict[str, BypassResult]:
        """Scrape a batch of URLs concurrently with jitter and retry policy."""
        workers = self._build_workers(min(concurrency, len(urls) or 1))
        sem = asyncio.Semaphore(concurrency)
        results: Dict[str, BypassResult] = {}

        async def worker_task(target_url: str):
            last: Optional[BypassResult] = None
            for attempt in range(max_retries + 1):
                worker = workers[self._rr % len(workers)]
                self._rr += 1
                if min_delay:
                    await asyncio.sleep(random.uniform(min_delay * 0.5, min_delay * 1.5))
                try:
                    async with sem:
                        last = await worker.fetch(target_url, pool=self.pool, fs_max_timeout=self.fs_max_timeout)
                    if last.status == "success":
                        break
                except Exception as exc:
                    last = BypassResult(url=target_url, status="error", error=f"{type(exc).__name__}: {exc}")
                if attempt < max_retries:
                    await asyncio.sleep(2 ** attempt)

            if last is None:
                last = BypassResult(url=target_url, status="error", error="no attempt executed")
            results[target_url] = last
            return last

        await asyncio.gather(*(worker_task(u) for u in urls))
        return results

    async def close(self) -> None:
        """Release underlying browser resources."""
        await self.pool.close()

