"""
linkedin_osint_server.py
-------------------------
Local HTTP bridge between osint_search.html and the FlareSolverr / bypass pipeline.

Run:
    python linkedin_osint_server.py

The server listens on http://127.0.0.1:5050 and exposes:
    GET  /            serves osint_search.html (avoids file:// CORS blocks)
    GET  /api/status  health check (checks FlareSolverr liveness)
    POST /api/search  { "first": "...", "last": "...", "keywords": ["...", ...] }

LinkedIn uses its own auth-wall, NOT Cloudflare.
Strategy (legal OSINT, public data only):
  1. Google X-ray via FlareSolverr → scrape indexed profile snippets
  2. Bing X-ray via FlareSolverr   → scrape additional snippets
  3. LinkedIn public /in/ page via FlareSolverr (unauthenticated, public view)
  4. Parse + merge all data into a structured profile
"""

from __future__ import annotations

import asyncio
import html as html_lib
import json
import logging
import os
import re
import time
import urllib.parse
import webbrowser
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any, Dict, List, Optional, Tuple

import requests as _requests

# ──────────────────────────────────────────────────────────────────────────────
# Config
# ──────────────────────────────────────────────────────────────────────────────
FS_BASE = "http://127.0.0.1:8191"
FS_TIMEOUT_MS = 90000          # ms – FlareSolverr per-request timeout
SERVER_HOST = "127.0.0.1"
SERVER_PORT = 5050
LOG_LEVEL = logging.INFO

logging.basicConfig(
    level=LOG_LEVEL,
    format="%(asctime)s  %(levelname)-8s  %(message)s",
)
log = logging.getLogger("li-osint")


# ──────────────────────────────────────────────────────────────────────────────
# FlareSolverr thin client (sync)
# ──────────────────────────────────────────────────────────────────────────────
class FS:
    def __init__(self):
        self.base = FS_BASE.rstrip("/")

    def alive(self) -> bool:
        try:
            r = _requests.get(self.base + "/", timeout=4)
            return r.status_code == 200 and "ready" in r.text.lower()
        except Exception:
            return False

    def get(self, url: str, timeout_ms: int = FS_TIMEOUT_MS) -> dict:
        payload = {"cmd": "request.get", "url": url, "maxTimeout": timeout_ms}
        r = _requests.post(self.base + "/v1", json=payload, timeout=timeout_ms / 1000 + 30)
        r.raise_for_status()
        return r.json()

    def fetch_html(self, url: str) -> Optional[str]:
        """Return raw HTML string or None on failure."""
        try:
            log.info("FS → %s", url[:120])
            t0 = time.time()
            data = self.get(url)
            elapsed = time.time() - t0
            if data.get("status") != "ok":
                log.warning("FS non-ok: %s", data.get("message", "?"))
                return None
            html = data.get("solution", {}).get("response", "")
            log.info("FS ← %.1fs  %d chars", elapsed, len(html))
            return html
        except Exception as exc:
            log.error("FS fetch_html error: %s", exc)
            return None


CAPTCHA_MARKERS = (
    "recaptcha",
    "g-recaptcha",
    "captcha-form",
    "unusual traffic",
    "solve the captcha",
    "i'm not a robot",
    "verify you are human",
    "access denied",
    "enable javascript",
)


fs = FS()


# ──────────────────────────────────────────────────────────────────────────────
# HTML helpers
# ──────────────────────────────────────────────────────────────────────────────
def _strip_tags(text: str) -> str:
    return re.sub(r"<[^>]+>", " ", text)


def _clean(text: str) -> str:
    t = html_lib.unescape(_strip_tags(text))
    t = re.sub(r"\s+", " ", t).strip()
    return t


def _between(html: str, start: str, end: str) -> Optional[str]:
    i = html.find(start)
    if i == -1:
        return None
    i += len(start)
    j = html.find(end, i)
    return html[i:j].strip() if j != -1 else html[i:i + 800].strip()


def _meta(html: str, prop: str) -> Optional[str]:
    """Extract <meta property="..." content="..."> or <meta name="..." content="...">"""
    for attr in ('property', 'name'):
        m = re.search(
            r'<meta\s[^>]*' + attr + r'\s*=\s*["\']' + re.escape(prop) + r'["\'][^>]*content\s*=\s*["\']([^"\']+)["\']',
            html, re.IGNORECASE
        )
        if m:
            return _clean(m.group(1))
        # content before attr
        m = re.search(
            r'<meta\s[^>]*content\s*=\s*["\']([^"\']+)["\'][^>]*' + attr + r'\s*=\s*["\']' + re.escape(prop) + r'["\']',
            html, re.IGNORECASE
        )
        if m:
            return _clean(m.group(1))
    return None


# ──────────────────────────────────────────────────────────────────────────────
# Google / Bing X-ray search result parser
# ──────────────────────────────────────────────────────────────────────────────
def _parse_search_results(html: str, engine: str) -> list[dict]:
    """
    Extract (title, url, snippet) from DuckDuckGo HTML / Bing result pages.
    Uses multiple regex strategies with fallback to bare href scan.
    """
    results = []
    li_pattern = re.compile(
        r'https?://(?:www\.)?linkedin\.com/in/[A-Za-z0-9_%-]+(?:/[^"&\s<>]*)?',
        re.IGNORECASE
    )

    if engine == "ddg":
        # DDG HTML: results inside <div class="result"> or <div class="results_links">
        blocks = re.findall(
            r'<div[^>]*class="[^"]*result(?:__body)?[^"]*"[^>]*>(.*?)</div>\s*</div>',
            html, re.DOTALL | re.IGNORECASE
        )
        for block in blocks:
            url_m = re.search(
                r'<a[^>]*class="[^"]*result__url[^"]*"[^>]*>\s*(.*?)\s*</a>',
                block, re.DOTALL | re.IGNORECASE
            )
            title_m = re.search(
                r'<a[^>]*class="[^"]*result__a[^"]*"[^>]*>(.*?)</a>',
                block, re.DOTALL | re.IGNORECASE
            )
            snip_m = re.search(
                r'<a[^>]*class="[^"]*result__snippet[^"]*"[^>]*>(.*?)</a>',
                block, re.DOTALL | re.IGNORECASE
            )
            raw_url = _clean(url_m.group(1)) if url_m else ""
            if not raw_url.startswith("http"):
                raw_url = "https://" + raw_url
            title   = _clean(title_m.group(1))  if title_m  else ""
            snippet = _clean(snip_m.group(1))   if snip_m   else ""
            if "linkedin.com/in/" in raw_url and title:
                results.append({"url": raw_url.split("?")[0], "title": title, "snippet": snippet, "source": "ddg"})

        # Fallback: scan all hrefs for LI /in/ URLs
        if not results:
            for m in re.finditer(r'<a[^>]+href="([^"]+)"[^>]*>([^<]{3,80})</a>', html, re.IGNORECASE):
                href, text = m.group(1), _clean(m.group(2))
                if "linkedin.com/in/" in href:
                    url = href.split("?")[0]
                    if not url.startswith("http"):
                        url = "https://" + url
                    results.append({"url": url, "title": text, "snippet": "", "source": "ddg"})

    elif engine == "bing":
        # Bing result blocks: <li class="b_algo">
        blocks = re.findall(
            r'<li[^>]*class="[^"]*b_algo[^"]*"[^>]*>(.*?)</li>',
            html, re.DOTALL | re.IGNORECASE
        )
        for block in blocks:
            href_m  = re.search(r'<a[^>]+href="(https?://[^"]+)"[^>]*>(.*?)</a>', block, re.DOTALL | re.IGNORECASE)
            snip_m  = re.search(r'<p[^>]*>(.*?)</p>', block, re.DOTALL | re.IGNORECASE)
            if href_m:
                url     = href_m.group(1).split("?")[0]
                title   = _clean(href_m.group(2))
                snippet = _clean(snip_m.group(1)) if snip_m else ""
                if "linkedin.com/in/" in url and title:
                    results.append({"url": url, "title": title, "snippet": snippet, "source": "bing"})

        # Fallback for Bing
        if not results:
            for m in li_pattern.finditer(html):
                url = m.group(0).split("?")[0]
                results.append({"url": url, "title": "", "snippet": "", "source": "bing"})

    # Deduplicate by URL
    seen, deduped = set(), []
    for r in results:
        if r["url"] not in seen:
            seen.add(r["url"])
            deduped.append(r)
    return deduped


# ──────────────────────────────────────────────────────────────────────────────
# LinkedIn public profile parser
# ──────────────────────────────────────────────────────────────────────────────
def _parse_linkedin_profile(html: str, profile_url: str) -> dict:
    """
    Parse a raw LinkedIn /in/ page HTML (unauthenticated view).
    Extracts whatever is publicly visible: name, headline, location,
    about, experience, education, skills, and raw JSON-LD if present.
    """
    profile: dict = {"profile_url": profile_url}

    # ── JSON-LD structured data (richest source) ──
    jsonld_blocks = re.findall(
        r'<script[^>]*type=["\']application/ld\+json["\'][^>]*>(.*?)</script>',
        html, re.DOTALL | re.IGNORECASE
    )
    for block in jsonld_blocks:
        try:
            obj = json.loads(block.strip())
            types = obj.get("@type", "")
            if isinstance(types, str):
                types = [types]
            if "Person" in types or "ProfilePage" in types:
                profile.setdefault("name", obj.get("name"))
                profile.setdefault("headline", obj.get("jobTitle") or obj.get("description"))
                profile.setdefault("location", obj.get("address", {}).get("addressLocality") if isinstance(obj.get("address"), dict) else None)
                profile.setdefault("about", obj.get("description"))
                profile.setdefault("image_url", obj.get("image"))
                alumni = obj.get("alumniOf")
                if alumni:
                    edus = []
                    for edu in (alumni if isinstance(alumni, list) else [alumni]):
                        if isinstance(edu, dict):
                            edus.append(edu.get("name", ""))
                        elif isinstance(edu, str):
                            edus.append(edu)
                    profile.setdefault("education", edus)
                works = obj.get("worksFor")
                if works:
                    orgs = []
                    for org in (works if isinstance(works, list) else [works]):
                        if isinstance(org, dict):
                            orgs.append(org.get("name", ""))
                        elif isinstance(org, str):
                            orgs.append(org)
                    profile.setdefault("current_company", orgs)
                profile.setdefault("skills", obj.get("knowsAbout"))
        except Exception:
            pass

    # ── Open Graph / Twitter card meta tags ──
    profile.setdefault("name", _meta(html, "og:title") or _meta(html, "profile:full_name"))
    profile.setdefault("headline", _meta(html, "og:description") or _meta(html, "description"))
    profile.setdefault("image_url", _meta(html, "og:image"))

    # ── <title> tag ──
    title_m = re.search(r"<title[^>]*>(.*?)</title>", html, re.IGNORECASE | re.DOTALL)
    if title_m:
        raw_title = _clean(title_m.group(1))
        # "First Last - Headline | LinkedIn"
        parts = [p.strip() for p in raw_title.split(" - ")]
        if parts:
            profile.setdefault("name", parts[0].replace(" | LinkedIn", "").strip())
        if len(parts) > 1:
            profile.setdefault("headline", parts[1].replace(" | LinkedIn", "").strip())

    # ── Top-card section (public profile renders this in HTML) ──
    # Name
    for pattern in [
        r'<h1[^>]*class="[^"]*top-card-layout__title[^"]*"[^>]*>(.*?)</h1>',
        r'<h1[^>]*>(.*?)</h1>',
    ]:
        m = re.search(pattern, html, re.DOTALL | re.IGNORECASE)
        if m:
            candidate = _clean(m.group(1))
            if candidate and len(candidate) < 80:
                profile.setdefault("name", candidate)
                break

    # Headline
    for pattern in [
        r'<h2[^>]*class="[^"]*top-card-layout__headline[^"]*"[^>]*>(.*?)</h2>',
        r'<div[^>]*class="[^"]*top-card__subline-text[^"]*"[^>]*>(.*?)</div>',
    ]:
        m = re.search(pattern, html, re.DOTALL | re.IGNORECASE)
        if m:
            profile.setdefault("headline", _clean(m.group(1)))
            break

    # Location
    for pattern in [
        r'<span[^>]*class="[^"]*top-card__subline-item[^"]*"[^>]*>(.*?)</span>',
        r'<span[^>]*class="[^"]*location[^"]*"[^>]*>(.*?)</span>',
    ]:
        m = re.search(pattern, html, re.DOTALL | re.IGNORECASE)
        if m:
            candidate = _clean(m.group(1))
            if candidate and "connection" not in candidate.lower():
                profile.setdefault("location", candidate)
                break

    # Follower / connection count
    m = re.search(r'([\d,]+)\s*(?:follower|connection)', html, re.IGNORECASE)
    if m:
        profile["connections"] = m.group(1)

    # ── About section ──
    for pattern in [
        r'<div[^>]*class="[^"]*summary[^"]*"[^>]*>(.*?)</div>',
        r'<section[^>]*class="[^"]*about[^"]*"[^>]*>.*?<div[^>]*>(.*?)</div>',
        r'<p[^>]*class="[^"]*summary[^"]*"[^>]*>(.*?)</p>',
    ]:
        m = re.search(pattern, html, re.DOTALL | re.IGNORECASE)
        if m:
            candidate = _clean(m.group(1))
            if len(candidate) > 30:
                profile.setdefault("about", candidate)
                break

    # ── Experience blocks ──
    exp_list = []
    exp_blocks = re.findall(
        r'<section[^>]*class="[^"]*experience[^"]*"[^>]*>(.*?)</section>',
        html, re.DOTALL | re.IGNORECASE
    )
    for block in exp_blocks:
        items = re.findall(
            r'<li[^>]*>(.*?)</li>', block, re.DOTALL | re.IGNORECASE
        )
        for item in items:
            title_m = re.search(r'<h3[^>]*>(.*?)</h3>', item, re.DOTALL | re.IGNORECASE)
            org_m = re.search(r'<h4[^>]*>(.*?)</h4>', item, re.DOTALL | re.IGNORECASE)
            date_m = re.search(r'<span[^>]*class="[^"]*date[^"]*"[^>]*>(.*?)</span>', item, re.DOTALL | re.IGNORECASE)
            desc_m = re.search(r'<p[^>]*>(.*?)</p>', item, re.DOTALL | re.IGNORECASE)
            entry = {}
            if title_m:
                entry["title"] = _clean(title_m.group(1))
            if org_m:
                entry["company"] = _clean(org_m.group(1))
            if date_m:
                entry["dates"] = _clean(date_m.group(1))
            if desc_m:
                entry["description"] = _clean(desc_m.group(1))[:300]
            if entry.get("title") or entry.get("company"):
                exp_list.append(entry)

    # Fallback: span-level extraction
    if not exp_list:
        raw_titles = re.findall(r'<span[^>]*class="[^"]*experience[^"]*title[^"]*"[^>]*>(.*?)</span>', html, re.DOTALL | re.IGNORECASE)
        raw_orgs = re.findall(r'<span[^>]*class="[^"]*experience[^"]*subtitle[^"]*"[^>]*>(.*?)</span>', html, re.DOTALL | re.IGNORECASE)
        for i, t in enumerate(raw_titles):
            exp_list.append({
                "title": _clean(t),
                "company": _clean(raw_orgs[i]) if i < len(raw_orgs) else ""
            })

    profile["experience"] = exp_list[:8]  # cap at 8

    # ── Education blocks ──
    edu_list = []
    edu_blocks = re.findall(
        r'<section[^>]*class="[^"]*education[^"]*"[^>]*>(.*?)</section>',
        html, re.DOTALL | re.IGNORECASE
    )
    for block in edu_blocks:
        items = re.findall(r'<li[^>]*>(.*?)</li>', block, re.DOTALL | re.IGNORECASE)
        for item in items:
            school_m = re.search(r'<h3[^>]*>(.*?)</h3>', item, re.DOTALL | re.IGNORECASE)
            degree_m = re.search(r'<h4[^>]*>(.*?)</h4>', item, re.DOTALL | re.IGNORECASE)
            date_m = re.search(r'<span[^>]*class="[^"]*date[^"]*"[^>]*>(.*?)</span>', item, re.DOTALL | re.IGNORECASE)
            entry = {}
            if school_m:
                entry["school"] = _clean(school_m.group(1))
            if degree_m:
                entry["degree"] = _clean(degree_m.group(1))
            if date_m:
                entry["dates"] = _clean(date_m.group(1))
            if entry.get("school"):
                edu_list.append(entry)

    if not edu_list and profile.get("education"):
        edu_list = [{"school": s} for s in profile["education"]]

    profile["education"] = edu_list[:5]

    # ── Skills ──
    skills = []
    skill_blocks = re.findall(
        r'<section[^>]*class="[^"]*skills[^"]*"[^>]*>(.*?)</section>',
        html, re.DOTALL | re.IGNORECASE
    )
    for block in skill_blocks:
        for m in re.finditer(r'<span[^>]*>(.*?)</span>', block, re.DOTALL | re.IGNORECASE):
            s = _clean(m.group(1))
            if s and len(s) < 60 and s not in skills:
                skills.append(s)

    # Fallback: keyword-tagged spans
    if not skills:
        for m in re.finditer(r'"skill"[^>]*>(.*?)</', html, re.DOTALL | re.IGNORECASE):
            s = _clean(m.group(1))
            if s and len(s) < 60:
                skills.append(s)

    profile["skills"] = list(dict.fromkeys(skills))[:20]  # deduplicated, max 20

    # ── Certifications ──
    certs = []
    cert_blocks = re.findall(
        r'<section[^>]*class="[^"]*certifications?[^"]*"[^>]*>(.*?)</section>',
        html, re.DOTALL | re.IGNORECASE
    )
    for block in cert_blocks:
        for m in re.finditer(r'<h3[^>]*>(.*?)</h3>', block, re.DOTALL | re.IGNORECASE):
            c = _clean(m.group(1))
            if c:
                certs.append(c)
    profile["certifications"] = certs[:8]

    # ── Profile picture ──
    img_m = re.search(
        r'<img[^>]*class="[^"]*profile-photo[^"]*"[^>]*src="([^"]+)"',
        html, re.IGNORECASE
    )
    if img_m:
        profile.setdefault("image_url", img_m.group(1))

    # Sanitize: remove None values, empty lists
    return {k: v for k, v in profile.items() if v not in (None, [], "", {})}


# ──────────────────────────────────────────────────────────────────────────────
# Core search orchestration
# ──────────────────────────────────────────────────────────────────────────────
def _is_blocked(html: str) -> bool:
    """Return True if the response is a captcha/block page, not real results."""
    if not html or len(html) < 1000:
        return True
    low = html.lower()
    return any(m in low for m in CAPTCHA_MARKERS)


def _build_search_urls(first: str, last: str, keywords: list[str]) -> dict:
    """Build multi-engine X-ray search URLs."""
    full_q = f'"{first} {last}"'
    kw_q   = " ".join(f'"{k}"' for k in keywords)
    base_q = f'{full_q} {kw_q}'.strip()

    li_q = f'site:linkedin.com/in/ {base_q}'

    return {
        # DuckDuckGo HTML endpoint — no bot-block, no JS required
        "ddg":  "https://html.duckduckgo.com/html/?q=" + urllib.parse.quote(li_q) + "&kl=us-en",
        # Bing — generally more permissive than Google for site: queries
        "bing": "https://www.bing.com/search?q=" + urllib.parse.quote(li_q) + "&count=10&setlang=en",
        # LinkedIn own people search (public, no login for snippets)
        "li":   "https://www.linkedin.com/search/results/people/?keywords=" + urllib.parse.quote(f'{first} {last} {" ".join(keywords)}'.strip()) + "&origin=GLOBAL_SEARCH_HEADER",
        # Human-readable links for UI
        "google_ui": "https://www.google.com/search?q=" + urllib.parse.quote(li_q),
        "bing_ui":   "https://www.bing.com/search?q=" + urllib.parse.quote(li_q),
        "ddg_ui":    "https://duckduckgo.com/?q=" + urllib.parse.quote(li_q),
    }


def _rank_profiles(candidates: list[dict], first: str, last: str, keywords: list[str]) -> list[dict]:
    """Score candidate profiles by relevance to name + keywords."""
    full_name_lc = f"{first} {last}".lower()
    kw_lc = [k.lower() for k in keywords]

    for c in candidates:
        score = 0
        haystack = " ".join([
            c.get("title", ""),
            c.get("snippet", ""),
            c.get("url", ""),
        ]).lower()

        if full_name_lc in haystack:
            score += 50
        elif first.lower() in haystack and last.lower() in haystack:
            score += 30

        for kw in kw_lc:
            if kw in haystack:
                score += 10

        c["_score"] = score

    return sorted(candidates, key=lambda x: x["_score"], reverse=True)


def run_search(first: str, last: str, keywords: list[str]) -> dict:
    """
    Main pipeline:
      1. DuckDuckGo HTML X-ray via FlareSolverr  (primary  — no captcha)
      2. Bing X-ray via FlareSolverr             (fallback — usually succeeds)
      3. Pick the top-ranked candidate
      4. Fetch the LinkedIn profile page via FlareSolverr
      5. Parse and return structured data
    """
    result = {
        "status": "error",
        "queries": {},
        "candidates": [],
        "profile": None,
        "raw_snippets": [],
        "message": "",
        "timing": {},
    }

    if not fs.alive():
        result["message"] = "FlareSolverr is not reachable at %s. Make sure the Docker container is running." % FS_BASE
        return result

    urls = _build_search_urls(first, last, keywords)
    result["queries"] = {
        "google": urls["google_ui"],
        "bing":   urls["bing_ui"],
        "ddg":    urls["ddg_ui"],
    }

    all_candidates = []
    t0 = time.time()

    # ── Step 1: DuckDuckGo HTML X-ray (primary) ──
    log.info("[1/3] DuckDuckGo X-ray...")
    ddg_html = fs.fetch_html(urls["ddg"])
    if ddg_html and not _is_blocked(ddg_html):
        ddg_results = _parse_search_results(ddg_html, "ddg")
        log.info("DDG returned %d LinkedIn candidates", len(ddg_results))
        all_candidates.extend(ddg_results)
        for r in ddg_results[:4]:
            result["raw_snippets"].append({
                "source": "duckduckgo",
                "title": r["title"],
                "url": r["url"],
                "snippet": r["snippet"],
            })
    else:
        log.warning("DDG returned blocked/empty response")

    # ── Step 2: Bing X-ray (fallback / supplement) ──
    log.info("[2/3] Bing X-ray...")
    b_html = fs.fetch_html(urls["bing"])
    if b_html and not _is_blocked(b_html):
        b_results = _parse_search_results(b_html, "bing")
        log.info("Bing returned %d LinkedIn candidates", len(b_results))
        for r in b_results:
            if not any(c["url"] == r["url"] for c in all_candidates):
                all_candidates.append(r)
        for r in b_results[:4]:
            result["raw_snippets"].append({
                "source": "bing",
                "title": r["title"],
                "url": r["url"],
                "snippet": r["snippet"],
            })
    else:
        log.warning("Bing returned blocked/empty response")

    result["timing"]["xray_seconds"] = round(time.time() - t0, 2)

    if not all_candidates:
        result["status"] = "no_candidates"
        result["message"] = (
            "No LinkedIn profile URLs were found. "
            "DuckDuckGo and Bing both returned no results — "
            "try the manual query links below in your browser."
        )
        return result

    # ── Step 3: Rank candidates ──
    ranked = _rank_profiles(all_candidates, first, last, keywords)
    result["candidates"] = [
        {"url": c["url"], "title": c["title"], "snippet": c["snippet"], "source": c["source"], "score": c.get("_score", 0)}
        for c in ranked[:5]
    ]

    # ── Step 4: Fetch top LinkedIn profile ──
    top = ranked[0]
    profile_url = top["url"]
    profile_url = re.sub(r"\?.*$", "", profile_url).rstrip("/")
    if not profile_url.startswith("http"):
        profile_url = "https://www.linkedin.com" + profile_url

    log.info("[3/3] Fetching profile: %s (score=%d)", profile_url, top.get("_score", 0))
    t1 = time.time()
    profile_html = fs.fetch_html(profile_url)
    result["timing"]["profile_fetch_seconds"] = round(time.time() - t1, 2)
    result["timing"]["total_seconds"] = round(time.time() - t0, 2)

    if not profile_html or _is_blocked(profile_html):
        result["status"] = "partial"
        result["profile"] = {
            "profile_url": profile_url,
            "name": _infer_name_from_snippet(top),
            "headline": _infer_headline_from_snippet(top),
            "about": top.get("snippet", ""),
        }
        result["message"] = (
            "LinkedIn returned a login wall for this profile — showing data from search snippets only. "
            "Click 'Open LinkedIn Profile' to view in browser."
        )
        return result

    # ── Step 5: Parse profile ──
    profile = _parse_linkedin_profile(profile_html, profile_url)

    # Fill gaps from search snippet
    if not profile.get("name"):
        profile["name"] = _infer_name_from_snippet(top)
    if not profile.get("headline") and top.get("title"):
        profile.setdefault("headline", _infer_headline_from_snippet(top))
    if not profile.get("about") and top.get("snippet"):
        profile["about"] = top["snippet"]

    result["status"] = "success"
    result["profile"] = profile
    result["message"] = "Profile data successfully retrieved."
    return result


def _infer_name_from_snippet(candidate: dict) -> str:
    title = candidate.get("title", "")
    parts = re.split(r" [-|–] ", title)
    name = parts[0].replace("| LinkedIn", "").strip()
    return name


def _infer_headline_from_snippet(candidate: dict) -> str:
    title = candidate.get("title", "")
    parts = re.split(r" [-|–] ", title)
    if len(parts) > 1:
        return parts[1].replace("| LinkedIn", "").strip()
    return candidate.get("snippet", "")[:150]


# ──────────────────────────────────────────────────────────────────────────────
# HTTP Server
# ──────────────────────────────────────────────────────────────────────────────
class Handler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        log.debug("HTTP %s", format % args)

    def _send_json(self, data: dict, code: int = 200):
        body = json.dumps(data, ensure_ascii=False, indent=2).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "POST, GET, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()

    def _send_html(self, path: str):
        try:
            with open(path, "rb") as f:
                body = f.read()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Access-Control-Allow-Origin", "*")
            self.end_headers()
            self.wfile.write(body)
        except FileNotFoundError:
            self._send_json({"error": "UI file not found"}, 404)

    def do_GET(self):
        if self.path in ("/", "/ui", "/index.html"):
            html_path = os.path.join(
                os.path.dirname(os.path.abspath(__file__)), "osint_search.html"
            )
            self._send_html(html_path)
        elif self.path == "/api/status":
            alive = fs.alive()
            self._send_json({
                "flaresolverr": alive,
                "flaresolverr_url": FS_BASE,
                "server": "linkedin-osint-bridge v1.0",
            })
        else:
            self._send_json({"error": "not found"}, 404)

    def do_POST(self):
        if self.path == "/api/search":
            length = int(self.headers.get("Content-Length", 0))
            body = self.rfile.read(length)
            try:
                payload = json.loads(body)
            except Exception:
                self._send_json({"error": "invalid JSON"}, 400)
                return

            first = (payload.get("first") or "").strip()
            last = (payload.get("last") or "").strip()
            keywords = [k.strip() for k in (payload.get("keywords") or []) if k.strip()]

            if not first or not last:
                self._send_json({"error": "first and last name are required"}, 400)
                return

            log.info("Search request: '%s %s' keywords=%s", first, last, keywords)
            try:
                result = run_search(first, last, keywords)
            except Exception as exc:
                log.exception("run_search crashed")
                result = {"status": "error", "message": str(exc)}

            self._send_json(result)
        else:
            self._send_json({"error": "not found"}, 404)


def main():
    server = HTTPServer((SERVER_HOST, SERVER_PORT), Handler)
    ui_url = f"http://{SERVER_HOST}:{SERVER_PORT}/"
    log.info("=" * 60)
    log.info("LinkedIn OSINT Bridge  →  %s", ui_url)
    log.info("FlareSolverr target   →  %s", FS_BASE)
    alive = fs.alive()
    if alive:
        log.info("FlareSolverr status   →  ✓ ONLINE")
    else:
        log.warning("FlareSolverr status   →  ✗ OFFLINE  (container not running?)")
    log.info("=" * 60)
    log.info("Opening browser at %s", ui_url)
    webbrowser.open(ui_url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        log.info("Shutting down.")


if __name__ == "__main__":
    main()
