"""Read a CycloneDX parts list, match it to known vulnerabilities, and put the results in order. All of it works offline."""

from __future__ import annotations

import gzip
import json
import re
import sqlite3
import uuid
from functools import lru_cache
from urllib.parse import parse_qs, unquote

from fleetseal.config import settings
from fleetseal.db import NotFound, audit, row, rows, today

GROUPS = {
    "now": "Act now",
    "next": "Next release",
    "routine": "Routine release",
    "wait": "No fix yet",
    "low": "Low concern",
}
RULES = [
    ("now", "It is known to be used in attacks, or it has a 10% or higher chance of being used in the next 30 days and the package faces the network."),
    ("next", "The chance is 10% or higher, or the severity is 7.0 or higher and the package faces the network."),
    ("routine", "Any other vulnerability that Debian has fixed."),
    ("wait", "Debian 12 has no fix yet. Look at other protection."),
    ("low", "Debian marks it as unimportant, for example because the affected part is not built."),
]
# CycloneDX 1.6 names for "not affected" reasons.
JUSTIFICATIONS = {
    "code_not_present": "The affected code is not in our build",
    "code_not_reachable": "The affected code is never run",
    "requires_configuration": "It needs a setting that we do not use",
    "requires_environment": "It needs conditions that a train does not have",
    "protected_at_perimeter": "The gateway already blocks it",
}


@lru_cache(1)
def snapshot() -> dict:
    return json.loads(gzip.decompress((settings.data_dir / "vulnerabilities.json.gz").read_bytes()))


# --- Debian version order (deb-version(7)) ------------------------------------
def _weight(c: str) -> int:
    return -1 if c == "~" else ord(c) if c.isalpha() else ord(c) + 256


def _part(a: str, b: str) -> int:
    while a or b:
        x, y = re.match(r"\D*", a)[0], re.match(r"\D*", b)[0]
        a, b = a[len(x):], b[len(y):]
        for i in range(max(len(x), len(y))):
            p, q = _weight(x[i]) if i < len(x) else 0, _weight(y[i]) if i < len(y) else 0
            if p != q:
                return -1 if p < q else 1
        m, n = re.match(r"\d*", a)[0], re.match(r"\d*", b)[0]
        a, b = a[len(m):], b[len(n):]
        if int(m or 0) != int(n or 0):
            return -1 if int(m or 0) < int(n or 0) else 1
    return 0


def _split(v: str) -> tuple[int, str, str]:
    epoch, _, rest = v.partition(":") if ":" in v else ("0", "", v)
    upstream, _, revision = rest.rpartition("-") if "-" in rest else (rest, "", "")
    return int(epoch), upstream, revision


def compare(a: str, b: str) -> int:
    """-1, 0 or 1, in the order that Debian's own tools use."""
    (e1, u1, r1), (e2, u2, r2) = _split(a), _split(b)
    return (e1 > e2) - (e1 < e2) or _part(u1, u2) or _part(r1, r2)


# --- reading -------------------------------------------------------------------
class Unreadable(ValueError):
    pass


def read(raw: bytes) -> dict:
    """Pull Debian packages out of a CycloneDX file. Other parts are counted and reported, never dropped in silence."""
    try:
        d = json.loads(raw)
        if d.get("bomFormat") != "CycloneDX" or not isinstance(d.get("components"), list):
            raise Unreadable("This is not a CycloneDX JSON file.")
        found, other, unmarked = {}, 0, 0
        for c in d["components"]:
            m = re.fullmatch(r"pkg:deb/debian/([^@?#]+)@([^?#]+)(?:\?([^#]*))?.*", c.get("purl") or "")
            if not m:
                other += c.get("type") in (None, "library", "application", "framework")
                continue
            q = {k: v[0] for k, v in parse_qs(m[3] or "").items()}
            if (q.get("distro") or "debian-12").split(".")[0] not in ("debian-12", "bookworm"):
                raise Unreadable(f"Only Debian 12 packages can be checked. This file has {q['distro']}.")
            # Scanners list binary packages; `upstream` names the source package that vulnerability records use.
            name, _, version = q.get("upstream", unquote(m[1])).partition("@")
            version = version or unquote(m[2])
            if "epoch" in q and ":" not in version:
                version = f"{q['epoch']}:{version}"
            _split(version)
            mark = next((p.get("value") for p in c.get("properties") or [] if p.get("name") == "fleetseal:network-facing"), None)
            unmarked += mark is None
            # Scanners do not know what faces the network. Assume it does, so that risk is never understated.
            found[(name, version)] = found.get((name, version), False) or mark != "false"
    except Unreadable:
        raise
    except (ValueError, TypeError, AttributeError, KeyError) as e:
        raise Unreadable("This file cannot be read as a CycloneDX JSON parts list.") from e
    if not found:
        raise Unreadable("There are no Debian packages in this file.")
    return {"packages": [{"name": n, "version": v, "faces_network": f} for (n, v), f in sorted(found.items())], "other": other, "unmarked": unmarked}


def write(name: str, version: int, packages: list[dict]) -> dict:
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "serialNumber": f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, f'{name}/{version}')}",
            "metadata": {"component": {"type": "firmware", "name": name, "version": str(version)}},
            "components": [{"type": "library", "name": p["name"], "version": p["version"], "purl": f"pkg:deb/debian/{p['name']}@{p['version'].replace('+', '%2B')}?distro=debian-12",
                            "properties": [{"name": "fleetseal:network-facing", "value": str(p["faces_network"]).lower()}]} for p in packages]}


# --- matching ------------------------------------------------------------------
def match(packages: list[dict]) -> list[dict]:
    snap, out = snapshot(), []
    for p in packages:
        for cve, introduced, fixed, urgency, cvss in snap["packages"].get(p["name"], []):
            if (introduced == "0" or compare(p["version"], introduced) >= 0) and (fixed is None or compare(p["version"], fixed) < 0):
                f = {"cve": cve, "package": p["name"], "version": p["version"], "fixed": fixed, "cvss": cvss, "epss": snap["epss"].get(cve, 0.0),
                     "exploited": snap["kev"].get(cve), "faces_network": p["faces_network"], "urgency": urgency}
                out.append(f | {"group": group(f)})
    order = list(GROUPS)
    return sorted(out, key=lambda f: (order.index(f["group"]), not f["exploited"], -f["epss"], -(f["cvss"] or 0), f["cve"]))


def group(f: dict) -> str:
    if f["urgency"] == "unimportant" and not f["exploited"]:
        return "low"
    if f["fixed"] is None:
        return "wait"
    if f["exploited"] or (f["epss"] >= 0.1 and f["faces_network"]):
        return "now"
    if f["epss"] >= 0.1 or ((f["cvss"] or 0) >= 7 and f["faces_network"]):
        return "next"
    return "routine"


def packages_of(con: sqlite3.Connection, product: str, version: int | None = None) -> tuple[int, list[dict]]:
    """The parts list of a product's newest live image, or of one version."""
    r = row(con, "SELECT version, sbom FROM releases WHERE product = ? AND " + ("version = ?" if version else "status IN ('rollout','complete') AND ? IS NULL ORDER BY version DESC LIMIT 1"), product, version)
    if not r:
        raise NotFound
    return r["version"], read(json.dumps(r["sbom"]).encode())["packages"]


def findings(con: sqlite3.Connection, product: str) -> dict:
    """What is known about the newest image, with the team's own decisions applied."""
    version, packages = packages_of(con, product)
    decisions = {(d["cve"], d["package"]): d for d in rows(con, "SELECT * FROM decisions WHERE product = ?", product)}
    items = match(packages)
    for f in items:
        d = decisions.get((f["cve"], f["package"]))
        f["decision"] = {k: d[k] for k in ("id", "status", "justification", "detail", "proposed_by", "approved_by")} if d else None
    open_items = [f for f in items if not (f["decision"] and f["decision"]["status"] == "approved")]
    running = {r["version"]: r["n"] for r in rows(con, "SELECT r.version, count(*) AS n FROM reports r JOIN devices d ON d.id = r.device_id WHERE d.product = ? GROUP BY r.version", product)}
    return {"product": product, "version": version, "packages": len(packages), "items": items, "counts": {g: sum(f["group"] == g for f in open_items) for g in GROUPS}, "running": running}


def decide(con: sqlite3.Connection, product: str, cve: str, package: str, justification: str, text: str, who: str) -> None:
    if justification not in JUSTIFICATIONS:
        raise ValueError("Choose one of the listed reasons.")
    if not any(f["cve"] == cve and f["package"] == package for f in findings(con, product)["items"]):
        raise NotFound
    con.execute("INSERT INTO decisions(product, cve, package, justification, detail, proposed_by, at) VALUES (?,?,?,?,?,?,?) ON CONFLICT(product, cve, package) DO UPDATE SET "
                "justification=excluded.justification, detail=excluded.detail, proposed_by=excluded.proposed_by, approved_by=NULL, status='waiting', at=excluded.at",
                (product, cve, package, justification, json.dumps(text), who, today(con).isoformat()))
    audit(con, who, "Marked as not affected, waiting for approval", product=product, cve=cve, reason=justification)


def approve(con: sqlite3.Connection, decision: int, accept: bool, who: str) -> None:
    d = row(con, "SELECT * FROM decisions WHERE id = ? AND status = 'waiting'", decision)
    if not d:
        raise NotFound
    con.execute("UPDATE decisions SET status = ?, approved_by = ? WHERE id = ?", ("approved" if accept else "rejected", who, decision))
    audit(con, who, "Not affected: approved" if accept else "Not affected: rejected", product=d["product"], cve=d["cve"])


def vex(con: sqlite3.Connection, product: str) -> dict:
    """A CycloneDX VEX file: what we found, and what we decided about it, for customers and assessors."""
    f = findings(con, product)

    def analysis(x: dict) -> dict:
        d = x["decision"]
        if d and d["status"] == "approved":
            return {"state": "not_affected", "justification": d["justification"], "detail": d["detail"]}
        return {"state": "in_triage" if d else "exploitable", "response": ["update"] if x["fixed"] else ["can_not_fix"]}

    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "metadata": {"component": {"type": "firmware", "name": product, "version": str(f["version"]), "bom-ref": product}},
            "vulnerabilities": [{"id": x["cve"], "source": {"name": "OSV", "url": f"https://osv.dev/vulnerability/DEBIAN-{x['cve']}"},
                                 "ratings": [{"score": x["cvss"], "method": "CVSSv31"}] if x["cvss"] else [], "analysis": analysis(x), "affects": [{"ref": product}]} for x in f["items"]]}
