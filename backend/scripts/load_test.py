"""25 people use the app at once. uv run python scripts/load_test.py http://127.0.0.1:8516/fleetseal/api/ (needs a server without secure cookies)"""
import json
import statistics
import sys
import time
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor

import httpx

from fleetseal import seed
from fleetseal.config import settings

PEOPLE, ROUNDS = 25, 4
STEPS = [("Open the fleet", "GET", "fleet", None), ("Open vulnerabilities", "GET", "sbom/video", None), ("Open releases", "GET", "releases", None), ("Open certificates", "GET", "certificates", None),
         ("Run an attack", "POST", "attacks/one_key", {}), ("Run the fleet for a week", "POST", "fleet/run", {"days": 7})]
times, errors = defaultdict(list), []


def person(i: int) -> None:
    with httpx.Client(base_url=sys.argv[1], timeout=120) as c:
        r = c.post("login", json={"email": seed.USERS[i % 5][0], "password": seed.PASSWORD})
        csrf = r.json()["csrf"]
        for _ in range(ROUNDS):
            for name, method, path, body in STEPS:
                t = time.perf_counter()
                r = c.request(method, path, json=body, headers={"X-CSRF": csrf})
                times[name].append(time.perf_counter() - t)
                if r.status_code != 200:
                    errors.append((name, r.status_code, r.text[:200]))


start = time.perf_counter()
with ThreadPoolExecutor(PEOPLE) as pool:
    list(pool.map(person, range(PEOPLE)))
n = sum(map(len, times.values()))
out = {"people": PEOPLE, "requests": n, "errors": len(errors), "per_second": round(n / (time.perf_counter() - start), 1),
       "steps": [{"step": s[0], "typical_ms": round(statistics.median(times[s[0]]) * 1000), "slow_ms": round(statistics.quantiles(times[s[0]], n=20)[-1] * 1000)} for s in STEPS]}
(settings.results_dir / "load.json").write_text(json.dumps(out, indent=1))
print(out, errors[:3])
