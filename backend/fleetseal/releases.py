"""From a list of fixes to a signed release on every train."""

from __future__ import annotations

import base64
import json
import sqlite3
from datetime import date

from tuf.api.exceptions import UnsignedMetadataError
from tuf.api.metadata import Metadata

from fleetseal import boundary, fleet, repo, sbom
from fleetseal.db import NotFound, audit, broken_link, get, row, rows, today
from fleetseal.fleet import PRODUCTS, NotAllowed

LIMITS = {"door": {"cpu_percent": 35, "memory_mb": 512}, "video": {"cpu_percent": 40, "memory_mb": 768}}
EXTRAS = {
    "none": "Security fixes only",
    "cpu": "Also uses more processor time, inside the reserved limit",
    "interface": "Also changes the messages from the safety software",
    "safety_file": "Also replaces a file in the safety software",
    "fault": "Has a hidden fault that stops it starting",
}


def make_image(product: str, version: int, packages: list[dict], extra: str = "none") -> tuple[bytes, dict]:
    """Build a small sample image. The parts list is real; the program files are placeholders."""
    m = {"product": product, "version": version, "interface": boundary.INTERFACE, "limits": dict(LIMITS[product])}
    files = {f"security/lib/{p['name']}.txt": f"{p['name']} {p['version']}\n".encode() for p in packages}
    if extra == "cpu":
        m["limits"]["cpu_percent"] += 8
    elif extra == "interface":
        m["interface"] += 1
    elif extra == "safety_file":
        files["safety/door_logic.bin"] = b"changed"
    elif extra == "fault":
        m["start_fault"] = True
    bom = sbom.write(product, version, packages)
    return boundary.build(m, bom, files), bom


def prepare(con: sqlite3.Connection, product: str, groups: list[str], extra: str, note: str, who: str) -> int:
    """Upgrade the packages behind the chosen findings, build the image and check it against the safety boundary."""
    if product not in PRODUCTS or extra not in EXTRAS or not set(groups) <= {"now", "next", "routine"}:
        raise ValueError("Choose a product and at least one group of fixes.")
    if row(con, "SELECT 1 AS x FROM releases WHERE product = ? AND status IN ('assessment','signing','rollout')", product):
        raise NotAllowed("Another release for this product is still in progress. Finish or stop it first.")
    base, packages = sbom.packages_of(con, product)
    before = sbom.match(packages)
    targets: dict[str, str] = {}
    for f in before:
        if f["group"] in groups and f["fixed"] and (f["package"] not in targets or sbom.compare(f["fixed"], targets[f["package"]]) > 0):
            targets[f["package"]] = f["fixed"]
    if not targets and extra == "none":
        raise NotAllowed("There is nothing to fix in these groups.")
    after = [p | {"version": targets.get(p["name"], p["version"])} for p in packages]
    left = {(f["cve"], f["package"]) for f in sbom.match(after)}
    closes = [{k: f[k] for k in ("cve", "package", "group")} for f in before if (f["cve"], f["package"]) not in left]
    version = row(con, "SELECT max(version) AS v FROM releases WHERE product = ?", product)["v"] + 1
    image, bom = make_image(product, version, after, extra)
    current = row(con, "SELECT image FROM releases WHERE product = ? AND version = ?", product, base)["image"]
    impact = boundary.assess(image, boundary.manifest_of(current))
    impact |= {"from": base, "upgrades": [{"package": k, "from": next(p["version"] for p in packages if p["name"] == k), "to": v} for k, v in sorted(targets.items())], "left": len(left)}
    status = {"blocked": "blocked", "assessment": "assessment", "security": "signing"}[impact["route"]]
    cur = con.execute("INSERT INTO releases(product, version, status, created, created_by, note, image, sha256, sbom, closes, impact) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                      (product, version, status, today(con).isoformat(), who, note, image, boundary.sha(image), json.dumps(bom), json.dumps(closes), json.dumps(impact)))
    audit(con, who, "Release prepared", release=f"{product} v{version}", route=impact["route"], closes=len(closes), sha256=boundary.sha(image))
    return cur.lastrowid


def _release(con: sqlite3.Connection, rid: int, status: str) -> dict:
    r = row(con, "SELECT * FROM releases WHERE id = ?", rid)
    if not r:
        raise NotFound
    if r["status"] != status:
        raise NotAllowed("This step is not open for this release.")
    return r


def assess(con: sqlite3.Connection, rid: int, accept: bool, text: str, who: str) -> None:
    r = _release(con, rid, "assessment")
    con.execute("UPDATE releases SET status = ?, assessed_by = ?, assessment = ? WHERE id = ?", ("signing" if accept else "blocked", who, text, rid))
    audit(con, who, "Safety assessment: accepted" if accept else "Safety assessment: not accepted", release=f"{r['product']} v{r['version']}", reason=text)


def sign(con: sqlite3.Connection, rid: int, role: str, who: str) -> bool:
    """Add one person's signature. The second one publishes the release and starts it on a single train."""
    r, day = _release(con, rid, "signing"), today(con)
    signatures, proposed = r["signatures"], r["proposed"]
    if proposed and proposed["signed"]["version"] != get(con, "versions")["targets"] + 1:
        signatures, proposed = {}, None  # something else was published since, so the document both people sign has changed
    if role in signatures:
        raise NotAllowed("You have already signed. The other key holder must sign too.")
    if boundary.sha(r["image"]) != r["sha256"]:
        raise NotAllowed("The stored image has changed since it was prepared.")
    path = f"{r['product']}/v{r['version']}.img"
    proposed = proposed or repo.propose(con, path, r["image"], {"product": r["product"], "version": r["version"]}, day)
    proposed = repo.sign_proposal(con, proposed, role)
    signatures[role] = who
    con.execute("UPDATE releases SET proposed = ?, signatures = ? WHERE id = ?", (json.dumps(proposed), json.dumps(signatures), rid))
    audit(con, who, "Release signed", release=f"{r['product']} v{r['version']}", sha256=r["sha256"])
    try:
        repo.publish(con, Metadata.from_dict(proposed), day)
    except UnsignedMetadataError:
        return False
    repo.store(con, path, r["image"])
    con.execute("UPDATE releases SET status = 'rollout', rollout = ? WHERE id = ?", (json.dumps({"ring": 0, "since": day.isoformat(), "log": [{"day": day.isoformat(), "text": "Published. One train goes first."}]}), rid))
    audit(con, who, "Release published", release=f"{r['product']} v{r['version']}")
    return True


def stop(con: sqlite3.Connection, rid: int, reason: str, who: str) -> None:
    r = row(con, "SELECT * FROM releases WHERE id = ?", rid)
    if not r:
        raise NotFound
    if r["status"] not in ("assessment", "signing", "rollout"):
        raise NotAllowed("This release is not in progress.")
    con.execute("UPDATE releases SET status = 'stopped', rollout = ? WHERE id = ?", (json.dumps(_log(r["rollout"], today(con), f"Stopped by {who}: {reason}")), rid))
    audit(con, who, "Release stopped", release=f"{r['product']} v{r['version']}", reason=reason)


def _log(rollout: dict | None, day: date, text: str) -> dict:
    rollout = rollout or {"ring": 0, "since": day.isoformat(), "log": []}
    return rollout | {"log": [*rollout["log"], {"day": day.isoformat(), "text": text}]}


def progress(con: sqlite3.Connection, r: dict) -> list[dict]:
    out = []
    for i in range(len(fleet.RINGS)):
        trains = fleet.ring_trains(con, i)
        marks = ",".join("?" * len(trains))
        got = row(con, f"SELECT count(*) AS n, coalesce(sum(p.version >= ?), 0) AS ok FROM reports p JOIN devices d ON d.id = p.device_id WHERE d.product = ? AND d.train_id IN ({marks})",
                  r["version"], r["product"], *trains)
        out.append({"trains": len(trains), "devices": got["n"], "done": got["ok"]})
    return out


def review_rollouts(con: sqlite3.Connection, day: date) -> None:
    """At the end of each day: stop on any failure, move on when the stage is healthy."""
    for r in rows(con, "SELECT id, product, version, rollout FROM releases WHERE status = 'rollout'"):
        label, state = f"{r['product']} v{r['version']}", r["rollout"]
        bad = rows(con, "SELECT d.id FROM reports p JOIN devices d ON d.id = p.device_id WHERE d.product = ? AND p.status = 'failed' AND p.day = ?", r["product"], day.isoformat())
        if bad:
            state = _log(state, day, f"Stopped automatically. {bad[0]['id']} could not start the new version and went back to the old one.")
            con.execute("UPDATE releases SET status = 'stopped', rollout = ? WHERE id = ?", (json.dumps(state), r["id"]))
            audit(con, "FleetSeal", "Rollout stopped automatically", release=label, device=bad[0]["id"])
            continue
        p = progress(con, r)[state["ring"]]
        waited = (day - date.fromisoformat(state["since"])).days
        if state["ring"] == len(fleet.RINGS) - 1:
            if p["done"] == p["devices"]:
                con.execute("UPDATE releases SET status = 'complete', rollout = ? WHERE id = ?", (json.dumps(_log(state, day, "Every train has it.")), r["id"]))
                audit(con, "FleetSeal", "Rollout complete", release=label)
        elif p["done"] >= fleet.RING_SHARE * p["devices"] and waited >= fleet.RING_DAYS:
            state = _log(state | {"ring": state["ring"] + 1, "since": day.isoformat()}, day, f"Stage {state['ring'] + 1} is healthy. Moving to {len(fleet.ring_trains(con, state['ring'] + 1))} trains.")
            con.execute("UPDATE releases SET rollout = ? WHERE id = ?", (json.dumps(state), r["id"]))
            audit(con, "FleetSeal", "Rollout moved on", release=label, stage=state["ring"] + 1)


def listing(con: sqlite3.Connection) -> list[dict]:
    out = []
    for r in rows(con, "SELECT id, product, version, status, created, created_by, note, sha256, closes, impact, assessed_by, assessment, signatures, rollout FROM releases ORDER BY id DESC"):
        out.append(r | {"progress": progress(con, r) if r["rollout"] else None})
    return out


def evidence(con: sqlite3.Connection, rid: int) -> dict:
    """Everything an assessor would ask for about one release, signed so that later edits can be detected."""
    r = next((x for x in listing(con) if x["id"] == rid), None)
    if not r:
        raise NotFound
    base = boundary.sha(get(con, "safety_image").encode())
    body = {
        "release": {k: r[k] for k in ("product", "version", "status", "created", "created_by", "note", "sha256")},
        "vulnerabilities_closed": r["closes"], "impact_check": r["impact"], "safety_assessment": {"by": r["assessed_by"], "text": r["assessment"]},
        "signed_by": r["signatures"], "rollout": r["rollout"], "progress": r["progress"],
        "safety_software": {"approved_sha256": base, "measured": rows(con, "SELECT device_id, day, safety_sha AS sha256 FROM reports WHERE safety_sha IS NOT NULL ORDER BY device_id")},
        "log": {"entries": row(con, "SELECT count(*) AS n FROM audit")["n"], "last_hash": con.execute("SELECT hash FROM audit ORDER BY id DESC LIMIT 1").fetchone()["hash"], "intact": broken_link(con) is None},
        "note": "Demo data. This file supports a safety and security assessment. It does not replace one.",
    }
    key = repo.signer(con, "evidence")
    raw = json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
    return {"body": body, "public_key": key.public_key.keyval["public"], "signature": base64.b64encode(bytes.fromhex(key.sign(raw).signature)).decode()}
