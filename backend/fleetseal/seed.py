"""The sample fleet. The trains, people and journeys are made up. The packages, versions and vulnerabilities are real."""

from __future__ import annotations

import json
import random
from datetime import timedelta
from pathlib import Path

from fleetseal import boundary, device, fleet, pki, renewal, repo
from fleetseal.config import settings
from fleetseal.db import audit, put, row, rows, session

PASSWORD = "fleet-demo-2027"
USERS = [
    ("ines@fleetseal.example", "Ines Moreau", "engineer"),
    ("ravi@fleetseal.example", "Ravi Anand", "security_lead"),
    ("kate@fleetseal.example", "Kate Osborne", "release_manager"),
    ("tom@fleetseal.example", "Tom Bielik", "safety"),
    ("dana@fleetseal.example", "Dana Whitfield", "operations"),
]
HISTORY_DAYS = 45  # days the fleet runs before the visitor arrives
PATTERN = ["daily"] * 9 + ["regional"] * 7 + ["long"] * 4 + ["stored"] * 4
# Source package versions from the first Debian 12 release (June 2023). True means it handles network traffic.
COMMON = [("openssl", "3.0.9-1", True), ("glibc", "2.36-9", False), ("systemd", "252.6-1", False), ("zlib", "1:1.2.13.dfsg-1", False), ("busybox", "1:1.35.0-4", False),
          ("openssh", "1:9.2p1-2", True), ("curl", "7.88.1-10", True), ("expat", "2.5.0-1", False), ("sqlite3", "3.40.1-2", False), ("mosquitto", "2.0.11-1.2", True),
          ("dbus", "1.14.6-1", False), ("util-linux", "2.38.1-5", False), ("krb5", "1.20.1-2", True), ("xz-utils", "5.4.1-0.2", False), ("pcre2", "10.42-1", False)]
EXTRA = {"door": [("canutils", "2020.11.0-1", False), ("jansson", "2.14-2", False)],
         "video": [("ffmpeg", "7:5.1.3-1", True), ("nginx", "1.22.1-9", True), ("libwebp", "1.2.4-0.2", True), ("libjpeg-turbo", "1:2.1.5-2", True), ("gst-plugins-good1.0", "1.22.0-5", True), ("tiff", "4.5.0-6", False)]}


def packages(product: str) -> list[dict]:
    return [{"name": n, "version": v, "faces_network": f} for n, v, f in sorted(COMMON + EXTRA[product])]


def build(path: Path) -> None:
    from fleetseal.releases import make_image
    from fleetseal.security import hash_password

    first = settings.as_of - timedelta(days=HISTORY_DAYS)
    rng = random.Random(89)
    with session(path) as con:
        con.executescript((settings.data_dir / "schema.sql").read_text())
        con.execute("BEGIN")  # creating the tables ended the first transaction
        password = hash_password(PASSWORD)
        con.executemany("INSERT INTO users(email, name, role, password) VALUES (?,?,?,?)", [(e, n, r, password) for e, n, r in USERS])
        put(con, "today", first.isoformat())
        put(con, "first_day", first.isoformat())
        put(con, "policy", {"kind": "late", "life": 60})
        safety = "Sample SIL 2 door software, build 4.2.0. " * 40
        put(con, "safety_image", safety)
        root = pki.authority("FleetSeal root", first, 20)
        issuer = pki.authority("FleetSeal issuing", first, 5, root)
        put(con, "ca_root", root[0])
        put(con, "ca_issuer", issuer[0])
        con.executemany("INSERT INTO keys VALUES (?,?,NULL)", [("ca_root", root[1]), ("ca_issuer", issuer[1])])
        repo.save_key(con, "evidence", repo.new_signer())
        repo.create(con, first)
        for h in repo.HOLDERS:  # copies for the attack lab only
            repo.save_key(con, f"stolen_{h}", repo.signer(con, f"release_{h}"))
        images = {}
        for product in fleet.PRODUCTS:
            image, bom = make_image(product, 1, packages(product))
            images[product] = image
            con.execute("INSERT INTO releases(product, version, status, created, created_by, note, image, sha256, sbom, closes, impact) VALUES (?,1,'complete',?,?,?,?,?,?,'[]',?)",
                        (product, first.isoformat(), "Factory", "First version, installed in the factory", image, boundary.sha(image), json.dumps(bom),
                         json.dumps({"route": "security", "reasons": ["Installed in the factory."], "from": 0, "upgrades": [], "left": 0})))
        tuf_root = repo.fetch(con, "1.root.json")
        for i, pattern in enumerate(PATTERN, 1):
            train = f"T{i:02d}"
            days = renewal.contacts(rng, pattern, first - timedelta(days=365), 365) + [first.isoformat()] + renewal.contacts(rng, pattern, first, fleet.LAST_DAY + 1)
            con.execute("INSERT INTO trains VALUES (?,?,?)", (train, pattern, json.dumps(days)))
            for product in fleet.PRODUCTS:
                name = f"{train}-{product}"
                state = device.blank(name, product, root[0], tuf_root, images[product], 1, safety.encode() if product == "door" else None)
                con.execute("INSERT INTO devices VALUES (?,?,?,?)", (name, train, product, json.dumps(state)))
                dev = fleet.Device(state, first)
                fleet.enrol(con, dev, train, first)
                con.execute("UPDATE devices SET state = ? WHERE id = ?", (json.dumps(dev.state), name))
                fleet._report(con, name, first, dev, "ok", "")
        put(con, "ring_order", [r["id"] for r in rows(con, "SELECT id FROM trains ORDER BY id")])
        audit(con, "FleetSeal", "Sample fleet created", trains=len(PATTERN))
        fleet.advance(con, HISTORY_DAYS)
        assert row(con, "SELECT count(*) AS n FROM reports")["n"] == 2 * len(PATTERN)

