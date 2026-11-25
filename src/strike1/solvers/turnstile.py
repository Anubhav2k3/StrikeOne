"""
strike1.solvers.turnstile
~~~~~~~~~~~~~~~~~~~~~~~~~
DOM-level Turnstile interaction, bounding box mouse simulation,
and optional 2captcha API token injection.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
import time
from typing import Optional

import requests
from playwright.async_api import Page

from strike1.evasion import DEFAULT_UA

logger = logging.getLogger("strike1.turnstile")


class TurnstileSolver:
    """Handles automated DOM interactions for Cloudflare Turnstile challenges."""

    def __init__(self, solving_api_key: Optional[str] = None):
        self.solving_api_key = solving_api_key

    async def try_interactive_click(self, page: Page) -> bool:
        """Attempt to detect and click Cloudflare Turnstile challenge checkboxes."""
        try:
            await page.wait_for_timeout(1000)

            # 1. Inspect child frames (Turnstile sandbox architecture)
            for frame in page.frames:
                frame_url = (frame.url or "").lower()
                if "challenges.cloudflare.com" in frame_url or "turnstile" in frame_url or "cf-chl" in frame_url:
                    selectors = [
                        "input[type='checkbox']",
                        "#challenge-stage input",
                        "span.mark",
                        "div.cb-i",
                        "label.ctp-checkbox-label",
                        "#cf-stage",
                        "[role='checkbox']",
                    ]
                    for sel in selectors:
                        try:
                            elem = await frame.wait_for_selector(sel, timeout=2000, state="visible")
                            if elem:
                                logger.info("Found interactive Turnstile checkbox in frame: %s", sel)
                                box = await elem.bounding_box()
                                if box:
                                    # Human-like center offset click
                                    await page.mouse.click(box["x"] + box["width"] / 2, box["y"] + box["height"] / 2)
                                else:
                                    await elem.click()
                                await page.wait_for_timeout(2000)
                                return True
                        except Exception:
                            continue

            # 2. Inspect root DOM containers
            for sel in [
                "#turnstile-wrapper",
                ".cf-turnstile",
                "[data-sitekey]",
                "#challenge-form",
                "#cf-chl-widget-container",
            ]:
                try:
                    locator = page.locator(sel).first
                    if await locator.is_visible(timeout=800):
                        box = await locator.bounding_box()
                        if box and box["width"] > 0 and box["height"] > 0:
                            logger.info("Found Turnstile container on main page: %s", sel)
                            await page.mouse.click(
                                box["x"] + min(30, box["width"] / 2),
                                box["y"] + min(30, box["height"] / 2),
                            )
                            await page.wait_for_timeout(1500)
                            return True
                except Exception:
                    continue

        except Exception as exc:
            logger.debug("Turnstile interactive click attempt failed: %s", exc)
        return False

    async def find_sitekey(self, page: Page) -> Optional[str]:
        """Locate Turnstile public sitekey in DOM or page source."""
        try:
            sitekey = await page.eval_on_selector(
                "[data-sitekey]", "el => el.getAttribute('data-sitekey')", timeout=3000
            )
            if sitekey:
                return sitekey
        except Exception:
            pass

        try:
            html = await page.content()
            m = re.search(r"data-sitekey\s*=\s*[\"']([A-Za-z0-9_-]+)[\"']", html)
            if m:
                return m.group(1)
        except Exception:
            pass
        return None

    async def inject_token_and_submit(self, page: Page, token: str) -> None:
        """Inject solved Turnstile response token into hidden inputs and dispatch events."""
        try:
            await page.evaluate(
                """(t) => {
                    document.querySelectorAll('input[name="cf-turnstile-response"]').forEach((el) => {
                        el.value = t;
                        el.dispatchEvent(new Event('input', { bubbles: true }));
                        el.dispatchEvent(new Event('change', { bubbles: true }));
                    });
                    const widget = document.querySelector('[data-sitekey][data-callback]');
                    if (widget) {
                        const cb = widget.getAttribute('data-callback');
                        if (cb && typeof window[cb] === 'function') {
                            try { window[cb](t); } catch (e) {}
                        }
                    }
                }""",
                token,
            )
            await page.evaluate(
                """() => {
                    const form = document.querySelector('form');
                    if (!form) return false;
                    const btn = form.querySelector('button[type=submit], button, input[type=submit]');
                    if (btn) { btn.click(); return true; }
                    if (form.requestSubmit) { try { form.requestSubmit(); return true; } catch (e) {} }
                    return false;
                }"""
            )
        except Exception as exc:
            logger.debug("Token injection or form submit error: %s", exc)

    async def solve_via_2captcha(self, sitekey: str, page_url: str) -> Optional[str]:
        """Submit Turnstile challenge to 2captcha API and poll for solution."""
        if not self.solving_api_key:
            return None

        try:
            resp = await asyncio.to_thread(
                requests.post,
                "http://2captcha.com/in.php",
                data={
                    "key": self.solving_api_key,
                    "method": "turnstile",
                    "sitekey": sitekey,
                    "pageurl": page_url,
                    "json": 1,
                    "userAgent": DEFAULT_UA,
                },
                timeout=30,
            )
            data = resp.json()
        except Exception as exc:
            logger.error("2captcha submission network error: %s", exc)
            return None

        if data.get("status") != 1:
            logger.error("2captcha submission error: %s", data.get("request"))
            return None

        task_id = data.get("request")
        start = time.time()
        while time.time() - start < 120:
            try:
                r = await asyncio.to_thread(
                    requests.get,
                    "http://2captcha.com/res.php",
                    params={"key": self.solving_api_key, "action": "get", "id": task_id, "json": 1},
                    timeout=30,
                )
                out = r.json()
            except Exception as exc:
                logger.debug("2captcha polling network error: %s", exc)
                await asyncio.sleep(5)
                continue

            if out.get("status") == 1:
                return out.get("request")
            if out.get("request") == "CAPCHA_NOT_READY":
                await asyncio.sleep(5)
                continue
            logger.error("2captcha poll error response: %s", out)
            return None

        return None

