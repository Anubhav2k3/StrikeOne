"""
strike1.solvers.flaresolverr
~~~~~~~~~~~~~~~~~~~~~~~~~~~~
Client interface for FlareSolverr Docker service.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, Optional

import requests

logger = logging.getLogger("strike1.flaresolverr")


class FlareSolverrClient:
    """Thin client for FlareSolverr container (defaults to http://127.0.0.1:8191)."""

    def __init__(self, base_url: str = "http://127.0.0.1:8191", timeout: int = 120):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self._ready: Optional[bool] = None

    def check(self) -> bool:
        """Check if FlareSolverr is reachable and ready."""
        try:
            r = requests.get(self.base_url + "/", timeout=3)
            self._ready = r.status_code == 200 and "ready" in r.text.lower()
        except Exception:
            self._ready = False

        if self._ready:
            logger.info("FlareSolverr active at %s", self.base_url)
        return self._ready

    def alive(self) -> bool:
        """Alias for check()."""
        return self.check()

    def get(self, url: str, max_timeout: int = 60000) -> Dict[str, Any]:
        """Send a GET request solve command to FlareSolverr."""
        payload = {"cmd": "request.get", "url": url, "maxTimeout": max_timeout}
        resp = requests.post(self.base_url + "/v1", json=payload, timeout=self.timeout)
        resp.raise_for_status()
        return resp.json()

    def post(self, url: str, post_data: str, max_timeout: int = 60000) -> Dict[str, Any]:
        """Send a POST request solve command to FlareSolverr."""
        payload = {"cmd": "request.post", "url": url, "postData": post_data, "maxTimeout": max_timeout}
        resp = requests.post(self.base_url + "/v1", json=payload, timeout=self.timeout)
        resp.raise_for_status()
        return resp.json()

