"""The back office side of a contact, and the day-by-day run of the sample fleet."""

from __future__ import annotations

import hashlib
import json
import random
import secrets
import sqlite3
from datetime import date, timedelta

from fleetseal import boundary, pki, renewal, repo
from fleetseal.db import NotFound, audit, get, put, row, rows, today
from fleetseal.device import Device, Refused

PRODUCTS = {"door": "Door computer", "video": "Video recorder"}
RINGS = (1, 6, None)  # trains in each stage; None means every train
RING_DAYS, RING_SHARE = 3, 0.8
IMAGE_MB = 240
LAST_DAY = 360


class NotAllowed(Exception):
    """The request is understood, but the rules say no."""


class OfficeLink:
    """What a train can fetch once it is connected."""

    def __init__(self, con: sqlite3.Connection):
        self.con, self.cache = con, {}

    def fetch(self, name: str) -> bytes | None:
        if name not in self.cache:
            self.cache[name] = repo.fetch(self.con, name)
        return self.cache[name]


def ca(con: sqlite3.Connection) -> tuple[str, str]:
    return get(con, "ca_issuer"), con.execute("SELECT pem FROM keys WHERE name = 'ca_issuer'").fetchone()["pem"]


def event(con: sqlite3.Connection, day: date, device: str, kind: str, text: str) -> None:
    con.execute("INSERT INTO events(day, device_id, kind, text) VALUES (?,?,?,?)", (day.isoformat(), device, kind, text))


def longest_silence(con: sqlite3.Connection, train: str, day: date) -> int:
    """In the year up to today. Contacts that have not happened yet are never used."""
    since, now = (day - timedelta(days=365)).isoformat(), day.isoformat()
    return renewal.longest_gap([date.fromisoformat(d) for d in row(con, "SELECT contacts FROM trains WHERE id = ?", train)["contacts"] if since <= d <= now])


def life_of(con: sqlite3.Connection, train: str, day: date) -> tuple[int, float]:
    p = get(con, "policy")
    if p["kind"] != "own":
        return p["life"], renewal.RENEW_AT if p["kind"] == "early" else 2 / 3
    return renewal.life_for(longest_silence(con, train, day)), renewal.RENEW_AT


def enrol(con: sqlite3.Connection, dev: Device, train: str, day: date) -> None:
    life, _ = life_of(con, train, day)
    key, csr = dev.new_request()
    issuer = ca(con)
    cert = pki.issue(csr, dev.state["name"], day, life, issuer)
    dev.accept_certificate(key, cert, issuer[0])
    con.execute("UPDATE certs SET status = 'replaced' WHERE device_id = ? AND status = 'current'", (dev.state["name"],))
    con.execute("INSERT INTO certs VALUES (?,?,?,?,?,'current',NULL,NULL)",
                (pki.serial(cert), dev.state["name"], cert, day.isoformat(), pki.expiry(cert).isoformat()))


def check_train(con: sqlite3.Connection, cert: str, nonce: bytes, signature: bytes, day: date) -> str:
    """The back office checks who is calling: chain, dates, possession of the key, then cancellations."""
    name = pki.verify(cert, ca(con)[0], get(con, "ca_root"), day)
    pki.check_signature(cert, nonce, signature)
    known = row(con, "SELECT status, device_id FROM certs WHERE serial = ?", pki.serial(cert))
    if not known or known["device_id"] != name:
        raise pki.Rejected("This certificate is not in our records.")
    if known["status"] == "revoked":
        raise pki.Rejected("This certificate has been cancelled.")
    return name


def server_identity(con: sqlite3.Connection, day: date) -> tuple[str, str]:
    """The server renews its own certificate before a third of its life is left."""
    s = row(con, "SELECT value FROM settings WHERE key = 'server'")
    if not s or (pki.expiry(s["value"]["cert"]) - day).days < 30:
        key = pki.new_key()
        put(con, "server", {"key": key, "cert": pki.issue(pki.request(key, pki.SERVER), pki.SERVER, day, 90, ca(con), server=True)})
        s = row(con, "SELECT value FROM settings WHERE key = 'server'")
    return s["value"]["cert"], s["value"]["key"]


def contact(con: sqlite3.Connection, link: OfficeLink, d: dict, day: date, rng: random.Random) -> None:
    """One device, one contact: prove identity both ways, renew, report, then look for an update."""
    name, dev = d["id"], Device(d["state"], day)
    try:
        cert, key = server_identity(con, day)
        nonce = secrets.token_bytes(32)
        dev.check_server(cert, ca(con)[0], nonce, pki.sign(key, nonce))
        if not _identify(con, dev, name, d["train_id"], day):
            return
        booted = dev.boot()
        if booted == "went back":
            event(con, day, name, "bad", f"The new version did not start properly. The device went back to version {dev.running()['version']} by itself.")
        elif booted == "updated":
            event(con, day, name, "good", f"Version {dev.running()['version']} started and is healthy.")
        note = _update(con, link, dev, day, rng)
        _report(con, name, day, dev, "failed" if booted == "went back" else "ok", note)
    except Refused as e:
        event(con, day, name, "bad", f"Refused by the train ({e.check}): {e}")
        _report(con, name, day, dev, "refused", str(e))
    finally:
        con.execute("UPDATE devices SET state = ? WHERE id = ?", (json.dumps(dev.state), name))


def _identify(con: sqlite3.Connection, dev: Device, name: str, train: str, day: date) -> bool:
    nonce = secrets.token_bytes(32)
    cert, signature = dev.prove(nonce)
    try:
        check_train(con, cert, nonce, signature, day)
    except pki.Rejected as e:
        if _recover(con, dev, name, train, day):
            return True
        _report(con, name, day, dev, "locked out", str(e))
        last = row(con, "SELECT kind FROM events WHERE device_id = ? ORDER BY id DESC LIMIT 1", name)
        if not last or last["kind"] != "locked":
            event(con, day, name, "locked", f"Locked out. {e}")
        return False
    life, renew_at = life_of(con, train, day)
    age, had = (day - pki.start(cert)).days, (pki.expiry(cert) - pki.start(cert)).days
    if age >= min(life, had) * renew_at:
        enrol(con, dev, train, day)
        event(con, day, name, "cert", f"Certificate renewed with a new key, for {life} days.")
    return True


def _recover(con: sqlite3.Connection, dev: Device, name: str, train: str, day: date) -> bool:
    """A locked-out device may come back once, with a code that a person approved and typed in on the train."""
    code = dev.state["recovery_code"]
    r = row(con, "SELECT * FROM recoveries WHERE device_id = ? AND used IS NULL", name)
    if not code or not r or r["expires"] < day.isoformat() or not secrets.compare_digest(r["code_hash"], hashlib.sha256(code.encode()).hexdigest()):
        return False
    con.execute("UPDATE recoveries SET used = ? WHERE device_id = ?", (day.isoformat(), name))
    enrol(con, dev, train, day)
    event(con, day, name, "cert", "Back in service with a one-time code and a new key.")
    return True


def _report(con: sqlite3.Connection, name: str, day: date, dev: Device, status: str, note: str) -> None:
    con.execute("INSERT INTO reports VALUES (?,?,?,?,?,?) ON CONFLICT(device_id) DO UPDATE SET day=excluded.day, version=excluded.version, safety_sha=excluded.safety_sha, status=excluded.status, note=excluded.note",
                (name, day.isoformat(), dev.running()["version"], dev.safety_sha(), status, note))


def offered(con: sqlite3.Connection, product: str, train: str) -> dict | None:
    """The newest release this train may have, given how far its rollout has got."""
    r = row(con, "SELECT id, version, status, rollout FROM releases WHERE product = ? AND status IN ('rollout','complete') ORDER BY version DESC LIMIT 1", product)
    if r and r["status"] == "rollout" and train not in ring_trains(con, r["rollout"]["ring"]):
        return None
    return r


def ring_trains(con: sqlite3.Connection, ring: int) -> list[str]:
    return get(con, "ring_order")[: RINGS[ring]]


def _update(con: sqlite3.Connection, link: OfficeLink, dev: Device, day: date, rng: random.Random) -> str:
    r = offered(con, dev.state["product"], dev.state["name"].rsplit("-", 1)[0])
    path = f"{dev.state['product']}/v{r['version']}.img" if r else None
    if not r or r["version"] <= dev.state["floor"] or r["version"] in dev.state["rejected"]:
        dev.check_repository(link)
        return ""
    info, _ = dev.check_repository(link, path)
    custom = dev.consider(info)
    if not dev.receive(info, custom["version"], rng.uniform(60, 400), IMAGE_MB):
        d = dev.state["download"]
        return f"Downloading version {custom['version']}: {d['have']:.0f} of {d['size']} MB"
    _, image = dev.check_repository(link, path, download=True)
    dev.install(image, info, custom["version"])
    event(con, day, dev.state["name"], "info", f"Version {custom['version']} checked and stored in the spare slot.")
    return f"Version {custom['version']} is ready and starts at the next restart"


def advance(con: sqlite3.Connection, days: int) -> dict:
    """Move the sample fleet forward. Everything is real except the passing of time and the trains' journeys."""
    from fleetseal import releases

    start = date.fromisoformat(get(con, "first_day"))
    n = 0
    for _ in range(days):
        day = today(con) + timedelta(days=1)
        if (day - start).days > LAST_DAY:
            raise NotAllowed("The sample year has ended. Reset the demo to start again.")
        put(con, "today", day.isoformat())
        repo.stamp(con, day)
        link, rng = OfficeLink(con), random.Random(day.toordinal())
        for t in rows(con, "SELECT id, contacts FROM trains ORDER BY id"):
            if day.isoformat() in t["contacts"]:
                for d in rows(con, "SELECT * FROM devices WHERE train_id = ? ORDER BY id", t["id"]):
                    contact(con, link, d, day, rng)
                    n += 1
        releases.review_rollouts(con, day)
    return {"today": today(con).isoformat(), "contacts": n}


def revoke(con: sqlite3.Connection, device: str, reason: str, who: str) -> None:
    if con.execute("UPDATE certs SET status = 'revoked', reason = ?, revoked_on = ? WHERE device_id = ? AND status = 'current'", (reason, today(con).isoformat(), device)).rowcount == 0:
        raise NotFound
    event(con, today(con), device, "bad", "Certificate cancelled. The back office will refuse this device.")
    audit(con, who, "Certificate cancelled", device=device, reason=reason)


def approve_recovery(con: sqlite3.Connection, device: str, who: str) -> str:
    d = row(con, "SELECT * FROM devices WHERE id = ?", device)
    r = row(con, "SELECT status FROM reports WHERE device_id = ?", device)
    if not d:
        raise NotFound
    if not r or r["status"] != "locked out":
        raise NotAllowed("This device is not locked out.")
    code = "-".join("".join(secrets.choice("ABCDEFGHJKMNPQRSTUVWXYZ23456789") for _ in range(4)) for _ in range(4))
    day = today(con)
    con.execute("INSERT INTO recoveries VALUES (?,?,?,?,?,NULL) ON CONFLICT(device_id) DO UPDATE SET code_hash=excluded.code_hash, created=excluded.created, expires=excluded.expires, approved_by=excluded.approved_by, used=NULL",
                (device, hashlib.sha256(code.encode()).hexdigest(), day.isoformat(), (day + timedelta(days=30)).isoformat(), who))
    # In the demo the code is typed in for you. In service a person on the train does it after checking the serial plate.
    d["state"]["recovery_code"] = code
    con.execute("UPDATE devices SET state = ? WHERE id = ?", (json.dumps(d["state"]), device))
    event(con, day, device, "info", "A one-time code was approved. It works once, within 30 days.")
    audit(con, who, "One-time code approved", device=device)
    return code


def overview(con: sqlite3.Connection) -> dict:
    day = today(con)
    base = boundary.sha(get(con, "safety_image").encode())
    newest = {p: max([r["version"] for r in rows(con, "SELECT version FROM releases WHERE product = ? AND status IN ('rollout','complete')", p)] or [1]) for p in PRODUCTS}
    devices = []
    for d in rows(con, """SELECT d.id, d.train_id, d.product, r.day AS last, r.version, r.safety_sha, r.status, r.note, c.issued, c.expires, c.status AS cert
                          FROM devices d JOIN reports r ON r.device_id = d.id LEFT JOIN certs c ON c.serial = (SELECT serial FROM certs WHERE device_id = d.id ORDER BY rowid DESC LIMIT 1) ORDER BY d.id"""):
        left = (date.fromisoformat(d["expires"]) - day).days
        d["days_left"], d["silent_days"] = left, (day - date.fromisoformat(d["last"])).days
        d["state"] = "cancelled" if d["cert"] == "revoked" else "locked" if d["status"] == "locked out" else "expired" if left <= 0 else "ok"
        d["safety_ok"] = d["safety_sha"] == base if d["safety_sha"] else None
        d["newest"] = d["version"] >= newest[d["product"]]
        devices.append(d)
    since = (day - timedelta(days=45)).isoformat()
    trains = [{"id": t["id"], "pattern": t["pattern"], "recent": [c for c in t["contacts"] if since <= c <= day.isoformat()], "devices": [d for d in devices if d["train_id"] == t["id"]]}
              for t in rows(con, "SELECT * FROM trains ORDER BY id")]
    return {"today": day.isoformat(), "trains": trains, "newest": newest, "patterns": renewal.PATTERNS, "policy": get(con, "policy"),
            "figures": {"devices": len(devices), "working": sum(d["state"] == "ok" for d in devices), "locked": sum(d["state"] in ("locked", "expired") for d in devices),
                        "newest": sum(d["newest"] for d in devices), "safety_same": sum(d["safety_ok"] is True for d in devices), "safety_total": sum(d["safety_ok"] is not None for d in devices),
                        "silent": sum(t["devices"][0]["silent_days"] > 7 for t in trains)}}


def detail(con: sqlite3.Connection, train: str) -> dict:
    o = next((t for t in overview(con)["trains"] if t["id"] == train), None)
    if not o:
        raise NotFound
    for d in o["devices"]:
        s = row(con, "SELECT state FROM devices WHERE id = ?", d["id"])["state"]
        d["slots"] = {k: {"version": v["version"], "sha": v["sha"], "active": k == s["active"]} if v else None for k, v in s["slots"].items()}
        d["certs"] = rows(con, "SELECT serial, issued, expires, status, reason FROM certs WHERE device_id = ? ORDER BY rowid DESC LIMIT 8", d["id"])
        d["pem"] = s["cert"]
        d["events"] = rows(con, "SELECT day, kind, text FROM events WHERE device_id = ? ORDER BY id DESC LIMIT 12", d["id"])
    o["longest_gap"] = longest_silence(con, train, today(con))
    o["own_life"] = renewal.life_for(o["longest_gap"])
    return o
