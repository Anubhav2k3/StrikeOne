"""
Strike1: Enterprise-Grade Anti-Bot & Cloudflare WAF Evasion Framework
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
A multi-tiered offensive reconnaissance and session-handoff framework
pairing Layer 4/5 TLS fingerprint impersonation with Layer 7 DOM stealth.
"""

from __future__ import annotations

__version__ = "1.0.0"
__author__ = "Strike1 Team"
__license__ = "MIT"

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
    _challenge_type,
    _looks_challenged,
    _netloc,
)
from strike1.solvers.flaresolverr import FlareSolverrClient

__all__ = [
    "__version__",
    "Strike1Engine",
    "ActualCloudflareBypass",
    "DistributedScraper",
    "BrowserPool",
    "BypassResult",
    "ClearanceCache",
    "FlareSolverrClient",
    "ARMORED_STEALTH_JS",
    "CHALLENGE_MARKERS",
    "DEFAULT_UA",
    "_netloc",
    "_looks_challenged",
    "_challenge_type",
]

