"""The signed update repository, built with python-tuf, the reference implementation of The Update Framework.

Three offline root keys (any two can change the others), two release keys (both needed), and one online key that only says what is newest.
"""

from __future__ import annotations

import sqlite3
from datetime import date, timedelta

from securesystemslib.signer import CryptoSigner
from tuf.api.metadata import Metadata, MetaFile, Root, Snapshot, TargetFile, Targets, Timestamp

from fleetseal.db import NotFound, get
from fleetseal.pki import at

HOLDERS = ("security_lead", "release_manager")
FRESH_DAYS = 14  # how long a train may rely on one "this is the newest" statement


def new_signer() -> CryptoSigner:
    return CryptoSigner.generate_ed25519()


def save_key(con: sqlite3.Connection, name: str, signer: CryptoSigner, holder: str | None = None) -> None:
    con.execute("INSERT INTO keys VALUES (?,?,?) ON CONFLICT(name) DO UPDATE SET pem = excluded.pem", (name, signer.private_bytes.decode(), holder))


def signer(con: sqlite3.Connection, name: str) -> CryptoSigner:
    r = con.execute("SELECT pem FROM keys WHERE name = ?", (name,)).fetchone()
    if not r:
        raise NotFound
    return signer_from(r["pem"])


def signer_from(pem: str) -> CryptoSigner:
    from cryptography.hazmat.primitives.serialization import load_pem_private_key

    return CryptoSigner(load_pem_private_key(pem.encode(), None))


def store(con: sqlite3.Connection, name: str, body: bytes) -> None:
    con.execute("INSERT INTO repo VALUES (?,?) ON CONFLICT(name) DO UPDATE SET body = excluded.body", (name, body))


def fetch(con: sqlite3.Connection, name: str) -> bytes | None:
    r = con.execute("SELECT body FROM repo WHERE name = ?", (name,)).fetchone()
    return r["body"] if r else None


def _latest(con: sqlite3.Connection, role: str) -> Metadata:
    return Metadata.from_bytes(fetch(con, f"{get(con, 'versions')[role]}.{role}.json"))


def create(con: sqlite3.Connection, day: date) -> None:
    from fleetseal.db import put

    root = Root(version=1, expires=at(day + timedelta(days=5 * 365)))
    for name in ("root_a", "root_b", "root_c"):
        s = new_signer()
        save_key(con, name, s)
        root.add_key(s.public_key, "root")
    for holder in HOLDERS:
        s = new_signer()
        save_key(con, f"release_{holder}", s, holder)
        root.add_key(s.public_key, "targets")
    online = new_signer()
    save_key(con, "online", online)
    root.add_key(online.public_key, "snapshot")
    root.add_key(online.public_key, "timestamp")
    root.roles["root"].threshold = 2
    root.roles["targets"].threshold = 2
    put(con, "versions", {"root": 1, "targets": 0, "snapshot": 0, "timestamp": 0})
    _publish_root(con, root)
    targets = Metadata(Targets(version=1, expires=at(day + timedelta(days=730))))
    for holder in HOLDERS:
        targets.sign(signer(con, f"release_{holder}"), append=True)
    publish(con, targets, day)


def _publish_root(con: sqlite3.Connection, root: Root) -> None:
    md = Metadata(root)
    md.sign(signer(con, "root_a"))
    md.sign(signer(con, "root_b"), append=True)
    store(con, f"{root.version}.root.json", md.to_bytes())
    _set(con, "root", root.version)


def _set(con: sqlite3.Connection, role: str, version: int) -> None:
    from fleetseal.db import put

    put(con, "versions", get(con, "versions") | {role: version})


def publish(con: sqlite3.Connection, targets: Metadata, day: date) -> None:
    """Make signed targets the newest, then say so with a new snapshot and timestamp."""
    root = _latest(con, "root").signed
    root.verify_delegate("targets", targets.signed_bytes, targets.signatures)
    store(con, f"{targets.signed.version}.targets.json", targets.to_bytes())
    _set(con, "targets", targets.signed.version)
    n = get(con, "versions")["snapshot"] + 1
    snap = Metadata(Snapshot(version=n, expires=at(day + timedelta(days=730)), meta={"targets.json": MetaFile(targets.signed.version)}))
    snap.sign(signer(con, "online"))
    store(con, f"{n}.snapshot.json", snap.to_bytes())
    _set(con, "snapshot", n)
    stamp(con, day)


def stamp(con: sqlite3.Connection, day: date) -> None:
    """Sign today's short-lived statement of what is newest. `issued` gives trains a trustworthy lower limit for the date."""
    v = get(con, "versions")
    ts = Timestamp(version=v["timestamp"] + 1, expires=at(day + timedelta(days=FRESH_DAYS)), snapshot_meta=MetaFile(v["snapshot"]),
                   unrecognized_fields={"issued": day.isoformat()})
    md = Metadata(ts)
    md.sign(signer(con, "online"))
    store(con, "timestamp.json", md.to_bytes())
    _set(con, "timestamp", ts.version)


def propose(con: sqlite3.Connection, path: str, image: bytes, custom: dict, day: date) -> dict:
    """The exact document both key holders will sign to add one release."""
    targets = _latest(con, "targets").signed
    targets.version += 1
    targets.expires = at(day + timedelta(days=730))
    targets.targets[path] = TargetFile.from_data(path, image, ["sha256"])
    targets.targets[path].unrecognized_fields["custom"] = custom
    return Metadata(targets).to_dict()


def sign_proposal(con: sqlite3.Connection, proposed: dict, holder: str) -> dict:
    md = Metadata.from_dict(proposed)
    md.sign(signer(con, f"release_{holder}"), append=True)
    return md.to_dict()


def replace_release_key(con: sqlite3.Connection, holder: str, day: date) -> None:
    """Swap one person's release key. Two root keys sign the change; trains follow it at their next contact."""
    root = _latest(con, "root").signed
    old, new = signer(con, f"release_{holder}"), new_signer()
    root.version += 1
    root.revoke_key(old.public_key.keyid, "targets")
    root.add_key(new.public_key, "targets")
    save_key(con, f"release_{holder}", new)
    _publish_root(con, root)
    targets = Metadata(_latest(con, "targets").signed)
    targets.signed.version += 1
    for h in HOLDERS:
        targets.sign(signer(con, f"release_{h}"), append=True)
    publish(con, targets, day)
