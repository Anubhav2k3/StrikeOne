"""Backwards-compatibility shim for legacy scripts importing bypass.py directly."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "src"))

from strike1.cache import ClearanceCache
from strike1.core import (
    ActualCloudflareBypass,
    BrowserPool,
    BypassResult,
    DistributedScraper,
    Strike1Engine,
)
from strike1.evasion import (
    ARMORED_STEALTH_JS,
    CHALLENGE_MARKERS,
    DEFAULT_UA,
    PROBE_JS,
    STEALTH_JS,
    _challenge_type,
    _looks_challenged,
    _netloc,
    request_headers,
)
from strike1.solvers.flaresolverr import FlareSolverrClient

__all__ = [
    "ActualCloudflareBypass",
    "Strike1Engine",
    "BrowserPool",
    "BypassResult",
    "DistributedScraper",
    "ClearanceCache",
    "FlareSolverrClient",
    "ARMORED_STEALTH_JS",
    "STEALTH_JS",
    "PROBE_JS",
    "CHALLENGE_MARKERS",
    "DEFAULT_UA",
    "_challenge_type",
    "_looks_challenged",
    "_netloc",
    "request_headers",
]
