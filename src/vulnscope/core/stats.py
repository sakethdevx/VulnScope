"""Small, dependency-free statistics shared by the corpus audit and the evaluation framework."""

from __future__ import annotations

from math import sqrt

#: z for a two-sided 95% interval.
Z_95 = 1.959963984540054


def wilson_interval(successes: int, total: int, z: float = Z_95) -> tuple[float, float]:
    """Wilson score interval for a proportion. ``(0.0, 1.0)`` when ``total`` is 0 (no information).

    Preferred over the normal approximation for small samples, which is what 50-100 cases are.
    """
    if total < 0 or not 0 <= successes <= total:
        raise ValueError("need 0 <= successes <= total")
    if total == 0:
        return (0.0, 1.0)
    p = successes / total
    denominator = 1 + z * z / total
    centre = (p + z * z / (2 * total)) / denominator
    margin = z * sqrt(p * (1 - p) / total + z * z / (4 * total * total)) / denominator
    return (max(0.0, centre - margin), min(1.0, centre + margin))
