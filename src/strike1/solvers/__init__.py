"""
strike1.solvers
~~~~~~~~~~~~~~~
External solver integrations and heuristic challenge bypassers.
"""

from __future__ import annotations

from strike1.solvers.flaresolverr import FlareSolverrClient
from strike1.solvers.turnstile import TurnstileSolver

__all__ = ["FlareSolverrClient", "TurnstileSolver"]

