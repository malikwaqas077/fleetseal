"""How long should a train's certificate last?

Too short, and a train that has been offline comes back locked out. Too long, and a stolen key stays useful where nobody can tell the
other equipment that it was cancelled. One rule sets a lifetime for each train from its own record of offline gaps.
"""

from __future__ import annotations

import random
from datetime import date, timedelta
from itertools import pairwise
from statistics import mean

PATTERNS = {
    "daily": "Back at a depot most nights",
    "regional": "Contact every few days",
    "long": "Long routes, about weekly contact",
    "stored": "Sometimes stored for weeks",
}
RENEW_AT = 1 / 3  # renew once a third of the life has gone, so at least two thirds is always left when a train leaves
MARGIN = 1.5
LIVES = (14, 21, 30, 45, 60, 90, 120, 180, 270, 365)
CHOICES = (14, 30, 60, 90, 180, 365)


def contacts(rng: random.Random, pattern: str, start: date, days: int) -> list[str]:
    """Made-up contact days for one train."""
    out, d = [], 0
    while d < days:
        if pattern == "daily":
            gap = 1 if rng.random() < 0.85 else rng.randint(2, 5)
        elif pattern == "regional":
            gap = max(1, round(rng.lognormvariate(1.2, 0.5)))
        elif pattern == "long":
            gap = max(2, round(rng.lognormvariate(1.95, 0.45)))
        else:
            gap = rng.randint(25, 80) if rng.random() < 0.035 else rng.randint(1, 4)
        d += gap
        if d < days:
            out.append((start + timedelta(days=d)).isoformat())
    return out


def longest_gap(days: list[date]) -> int:
    return max(((b - a).days for a, b in pairwise(days)), default=30)


def life_for(gap: int) -> int:
    """The shortest standard life that leaves one and a half times the longest gap when a train is due to renew."""
    need = gap * MARGIN / (1 - RENEW_AT)
    return next((x for x in LIVES if x >= need), LIVES[-1])


def replay(days: list[date], life: int, renew_at: float) -> tuple[int, int]:
    """Run one certificate rule over real contact days. Returns (times locked out, certificates issued)."""
    locked, issued, start = 0, 1, days[0]
    for d in days[1:]:
        age = (d - start).days
        if age >= life:
            locked += 1
        if age >= life * renew_at:
            issued, start = issued + 1, d
    return locked, issued


def compare(history: list[list[date]], future: list[list[date]]) -> list[dict]:
    """Choose lives from the first year and count lockouts in the second. Fixed lives are tried with the usual two-thirds rule and with early renewal."""
    def score(lives: list[int], renew_at: float) -> dict:
        r = [replay(f, x, renew_at) for f, x in zip(future, lives, strict=True) if len(f) > 1]
        return {"locked": sum(a for a, _ in r), "trains_locked": sum(a > 0 for a, _ in r), "issued": sum(b for _, b in r), "mean_life": round(mean(lives), 1)}

    n = len(future)
    out = [{"rule": "Each train's own life", "kind": "own", "life": None, **score([life_for(longest_gap(h)) for h in history], RENEW_AT)}]
    for x in CHOICES:
        out.append({"rule": f"{x} days for all, renew late", "kind": "late", "life": x, **score([x] * n, 2 / 3)})
        out.append({"rule": f"{x} days for all, renew early", "kind": "early", "life": x, **score([x] * n, RENEW_AT)})
    return out
