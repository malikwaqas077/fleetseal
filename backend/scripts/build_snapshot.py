"""Turn the public OSV, CISA KEV and EPSS downloads into the small offline snapshot the app uses.

uv run --with cvss python scripts/build_snapshot.py <osv Debian all.zip> <kev.json> <epss.csv.gz>
"""
import collections
import csv
import gzip
import json
import sys
import zipfile
from pathlib import Path

from cvss import CVSS3, CVSS4
from cvss.exceptions import CVSS3Error, CVSS4Error

OUT = Path(__file__).resolve().parents[1] / "fleetseal" / "data"
RELEASE = "Debian:12"


def score(entry: dict) -> float | None:
    for s in entry:
        try:
            if s["type"] == "CVSS_V3":
                return float(CVSS3(s["score"]).scores()[0])
            if s["type"] == "CVSS_V4":
                return float(CVSS4(s["score"]).base_score)
        except (CVSS3Error, CVSS4Error):  # a malformed vector only means "no score"
            continue
    return None


def main(osv: str, kev: str, epss: str) -> None:
    exploited = {v["cveID"]: v["dateAdded"] for v in json.loads(Path(kev).read_text())["vulnerabilities"]}
    with gzip.open(epss, "rt") as f:
        head = f.readline().strip("#\n")
        likely = {r["cve"]: round(float(r["epss"]), 4) for r in csv.DictReader(f)}
    packages: dict[str, list] = collections.defaultdict(list)
    names, latest = set(), ""
    with zipfile.ZipFile(osv) as z:
        for n in sorted(z.namelist()):
            d = json.loads(z.read(n))
            if d.get("withdrawn") or not d["id"].startswith("DEBIAN-CVE-"):
                continue
            cve, latest = d["id"].removeprefix("DEBIAN-"), max(latest, d["modified"])
            for a in d.get("affected", []):
                if a.get("package", {}).get("ecosystem") != RELEASE:
                    continue
                for r in a["ranges"]:
                    ev = {k: v for e in r["events"] for k, v in e.items()}
                    names.add(cve)
                    packages[a["package"]["name"]].append(
                        [cve, ev.get("introduced", "0"), ev.get("fixed"), (a.get("ecosystem_specific") or {}).get("urgency") or "",
                         score(d.get("severity") or a.get("severity") or [])])
    body = {
        "sources": {"osv": f"OSV.dev Debian records for {RELEASE}, newest change {latest[:10]}",
                    "kev": f"CISA Known Exploited Vulnerabilities, version {json.loads(Path(kev).read_text())['catalogVersion']}",
                    "epss": f"FIRST EPSS, {head}"},
        "kev": {c: d for c, d in exploited.items() if c in names},
        "epss": {c: likely[c] for c in sorted(names) if c in likely},
        "packages": dict(sorted(packages.items())),
    }
    raw = json.dumps(body, separators=(",", ":")).encode()
    (OUT / "vulnerabilities.json.gz").write_bytes(gzip.compress(raw, 9, mtime=0))
    print(len(packages), "packages,", sum(map(len, packages.values())), "records,", len(body["kev"]), "known exploited,", len(raw), "bytes raw")


if __name__ == "__main__":
    main(*sys.argv[1:])
