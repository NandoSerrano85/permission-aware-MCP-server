"""The statistics behind every number the harness reports.

Copied from the eval-gate project, without Cohen's kappa, which this eval does not use.
Standard library only, so the gate has no numerical dependency.

References:
- Wilson score interval: Wilson (1927); recommended for small n by Brown, Cai and
  DasGupta (2001).
- Exact McNemar test for paired comparison: McNemar (1947); Dietterich (1998).
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from statistics import NormalDist


@dataclass(frozen=True, slots=True)
class Proportion:
    """A pass rate with its sample size and Wilson interval. Never report one without the other."""

    successes: int
    n: int
    low: float
    high: float

    @property
    def rate(self) -> float:
        """Point estimate; 0.0 for an empty sample."""
        return self.successes / self.n if self.n else 0.0


def wilson_interval(successes: int, n: int, confidence: float = 0.95) -> tuple[float, float]:
    """Wilson score interval for a binomial proportion.

    Preferred to the textbook (Wald) interval because Wald coverage is erratic at the
    sample sizes a hand-labeled golden set has, and Wald collapses to zero width at
    0% or 100%.

    Raises:
        ValueError: if ``n`` is negative, ``successes`` is outside ``[0, n]``, or
            ``confidence`` is outside ``(0, 1)``.
    """
    if n < 0 or not 0 <= successes <= max(n, 0):
        raise ValueError(f"need 0 <= successes <= n, got successes={successes}, n={n}")
    if not 0.0 < confidence < 1.0:
        raise ValueError(f"confidence must be in (0, 1), got {confidence}")
    if n == 0:
        return (0.0, 1.0)
    z = NormalDist().inv_cdf(0.5 + confidence / 2.0)
    p = successes / n
    denominator = 1.0 + z * z / n
    centre = (p + z * z / (2 * n)) / denominator
    margin = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denominator
    low = 0.0 if successes == 0 else max(0.0, centre - margin)
    high = 1.0 if successes == n else min(1.0, centre + margin)
    return (low, high)


def proportion(successes: int, n: int, confidence: float = 0.95) -> Proportion:
    """Bundle a count with its Wilson interval."""
    low, high = wilson_interval(successes, n, confidence)
    return Proportion(successes=successes, n=n, low=low, high=high)


def mcnemar_exact(b: int, c: int) -> float:
    """Two-sided exact McNemar p-value from the two discordant counts.

    ``b`` and ``c`` are the cases where exactly one of the two paired runs passed.
    Under the null hypothesis that both runs are equally good, each discordant case is
    a fair coin flip, so the statistic is Binomial(b + c, 0.5). The exact form is used
    because the chi-square approximation is unreliable when ``b + c`` is small, which
    is the normal situation for a golden set of tens of cases.

    Returns 1.0 when there are no discordant cases.

    Raises:
        ValueError: if either count is negative.
    """
    if b < 0 or c < 0:
        raise ValueError(f"discordant counts must be non-negative, got b={b}, c={c}")
    n = b + c
    if n == 0:
        return 1.0
    k = min(b, c)
    tail = sum(math.comb(n, i) for i in range(k + 1)) / (1 << n)
    return min(1.0, 2.0 * tail)
