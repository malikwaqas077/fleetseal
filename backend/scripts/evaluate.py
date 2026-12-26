"""Check the offline matching against outside references, and test the renewal rule. Writes results/*.json.

uv run python scripts/evaluate.py versions            compare version order with dpkg (needs dpkg)
uv run python scripts/evaluate.py matching <sbom>...  compare matches with the live OSV service (sends only public package names and versions)
uv run python scripts/evaluate.py renewal             lockouts on 400 made-up trains, second year
"""
import json
import random
import subprocess
import sys
import urllib.request
from datetime import date, timedelta
from pathlib import Path

from fleetseal import renewal, sbom, seed
from fleetseal.config import settings


def save(name: str, body: dict) -> None:
    (settings.results_dir / f"{name}.json").write_text(json.dumps(body, indent=1))
    print(name, json.dumps(body)[:900])


def versions(n: int = 4000) -> None:
    rng, pool, names = random.Random(1), {}, []
    for p, recs in sbom.snapshot()["packages"].items():
        pool[p] = sorted({r[2] for r in recs if r[2]})
    names = [p for p, v in pool.items() if len(v) > 1]
    pairs = [tuple(rng.sample(pool[rng.choice(names)], 2)) for _ in range(n)]
    pairs += [("1.0~rc1-1", "1.0-1"), ("1.0-1+deb12u1", "1.0-1"), ("1:0.9-1", "2.0-1"), ("1.0-1~deb12u1", "1.0-1"), ("1.0", "1.0-0"), ("1.02-1", "1.2-1"), ("1.0a-1", "1.0+-1")]
    wrong = []
    for a, b in pairs:
        r = {op: subprocess.run(["dpkg", "--compare-versions", a, op, b], check=False).returncode == 0 for op in ("lt", "eq")}
        if sbom.compare(a, b) != (-1 if r["lt"] else 0 if r["eq"] else 1):
            wrong.append((a, b))
    save("versions", {"pairs": len(pairs), "wrong": len(wrong), "examples": wrong[:5]})


def osv(packages: list[dict]) -> list[set[str]]:
    """Ask the public service, following its pages."""
    todo, found = [(i, None) for i in range(len(packages))], [set() for _ in packages]
    while todo:
        batch, todo = todo[:400], todo[400:]
        q = [{"package": {"ecosystem": "Debian:12", "name": packages[i]["name"]}, "version": packages[i]["version"]} | ({"page_token": t} if t else {}) for i, t in batch]
        req = urllib.request.Request("https://api.osv.dev/v1/querybatch", json.dumps({"queries": q}).encode(), {"Content-Type": "application/json"})
        for (i, _), r in zip(batch, json.load(urllib.request.urlopen(req, timeout=120))["results"], strict=True):
            found[i] |= {v["id"].removeprefix("DEBIAN-") for v in r.get("vulns", []) if v["id"].startswith("DEBIAN-CVE-")}
            if r.get("next_page_token"):
                todo.append((i, r["next_page_token"]))
    return found


def matching(files: list[str]) -> None:
    sources = {"Sample door computer": seed.packages("door"), "Sample video recorder": seed.packages("video")}
    sources |= {Path(f).stem.replace("_", ":", 1): sbom.read(Path(f).read_bytes())["packages"] for f in files}
    out = []
    for name, packages in sources.items():
        ours: dict[int, set[str]] = {i: {f["cve"] for f in sbom.match([p])} for i, p in enumerate(packages)}
        theirs = osv(packages)
        both = sum(len(ours[i] & theirs[i]) for i in ours)
        only_ours = [(packages[i]["name"], c) for i in ours for c in sorted(ours[i] - theirs[i])]
        only_theirs = [(packages[i]["name"], c) for i in ours for c in sorted(theirs[i] - ours[i])]
        out.append({"name": name, "packages": len(packages), "both": both, "only_ours": len(only_ours), "only_osv": len(only_theirs), "examples": {"ours": only_ours[:4], "osv": only_theirs[:4]}})
    save("matching", {"checked_on": date.today().isoformat(), "sources": sbom.snapshot()["sources"], "lists": out})


def renewal_rule(trains: int = 400) -> None:
    rng, start = random.Random(2027), date(2025, 1, 1)
    mix = [p for p in ("daily", "regional", "long", "stored") for _ in range(trains // 4)]
    split, history, future = start + timedelta(days=365), [], []
    for p in mix:
        days = [date.fromisoformat(d) for d in renewal.contacts(rng, p, start, 730)]
        history.append([d for d in days if d < split])
        future.append([d for d in days if d >= split])
    rows = renewal.compare(history, future)
    by = {p: renewal.compare([h for h, m in zip(history, mix, strict=True) if m == p], [f for f, m in zip(future, mix, strict=True) if m == p])[0] for p in dict.fromkeys(mix)}
    save("renewal", {"trains": len(mix), "rows": rows, "own_by_pattern": by})


if __name__ == "__main__":
    what, args = sys.argv[1], sys.argv[2:]
    {"versions": versions, "matching": lambda: matching(args), "renewal": renewal_rule}[what]()
