"""Attacks on a copy of one sample device. Each one runs the real on-train checks, and the result is whatever they answer."""

from __future__ import annotations

import copy
import secrets
import sqlite3
from datetime import timedelta

from tuf.api.metadata import Metadata, MetaFile, Snapshot, Timestamp

from fleetseal import fleet, pki, repo
from fleetseal.db import NotFound, get, row, today
from fleetseal.device import Device, PowerCut, Refused
from fleetseal.releases import make_image
from fleetseal.sbom import packages_of

TARGET = "T01-video"


class Hostile:
    """A connection the attacker controls: their files first, then the genuine ones."""

    def __init__(self, con: sqlite3.Connection, files: dict[str, bytes] | None = None):
        self.real, self.files = fleet.OfficeLink(con), files or {}

    def fetch(self, name: str) -> bytes | None:
        return self.files.get(name) or self.real.fetch(name)


class Lab:
    def __init__(self, con: sqlite3.Connection, device: str = TARGET):
        d = row(con, "SELECT state, product FROM devices WHERE id = ?", device)
        if not d:
            raise NotFound
        self.con, self.day, self.product = con, today(con), d["product"]
        self.dev = Device(copy.deepcopy(d["state"]), self.day)
        self.dev.state |= {"trial": None, "download": None}
        self.dev.check_repository(fleet.OfficeLink(con))  # start up to date, so the attack is the only thing that differs
        _, self.packages = packages_of(con, self.product)

    def image(self, version: int = 99, extra: str = "none", product: str | None = None) -> bytes:
        return make_image(product or self.product, version, self.packages, extra)[0]

    def forge(self, image: bytes, signers: list, version: int = 99, product: str | None = None) -> tuple[str, dict[str, bytes]]:
        """A full set of update files that adds `image`. The attacker holds the online key and whichever release keys are passed in."""
        con, path = self.con, f"{self.product}/v{version}.img"
        targets = Metadata.from_dict(repo.propose(con, path, image, {"product": product or self.product, "version": version}, self.day))
        for s in signers:
            targets.sign(s, append=True)
        v, online = get(con, "versions"), repo.signer(con, "online")
        snap = Metadata(Snapshot(version=v["snapshot"] + 1, expires=pki.at(self.day + timedelta(days=700)), meta={"targets.json": MetaFile(targets.signed.version)}))
        snap.sign(online)
        ts = Metadata(Timestamp(version=v["timestamp"] + 1, expires=pki.at(self.day + timedelta(days=14)), snapshot_meta=MetaFile(snap.signed.version)))
        ts.sign(online)
        return path, {f"{targets.signed.version}.targets.json": targets.to_bytes(), f"{snap.signed.version}.snapshot.json": snap.to_bytes(), "timestamp.json": ts.to_bytes(), path: image}

    def deliver(self, path: str, files: dict[str, bytes]) -> str:
        link = Hostile(self.con, files)
        info, _ = self.dev.check_repository(link, path)
        custom = self.dev.consider(info)
        _, image = self.dev.check_repository(link, path, download=True)
        self.dev.install(image, info, custom["version"])
        self.dev.boot()
        return f"Version {self.dev.running()['version']} is now running on the train."

    def stolen(self, n: int) -> list:
        """The attacker's copy of the first release keys. Replacing a key on the Releases page makes the copy useless."""
        return [repo.signer(self.con, f"stolen_{h}") for h in repo.HOLDERS[:n]]


def altered(lab: Lab) -> str:
    image = lab.image()
    path, files = lab.forge(image, [repo.signer(lab.con, f"release_{h}") for h in repo.HOLDERS])
    files[path] = image[:-40] + bytes([image[-40] ^ 1]) + image[-39:]
    return lab.deliver(path, files)


def replay(lab: Lab) -> str:
    old = Metadata.from_bytes(repo.fetch(lab.con, "timestamp.json"))
    lab.dev.check_repository(Hostile(lab.con))
    old.signed.version -= 1
    old.sign(repo.signer(lab.con, "online"))
    lab.dev.check_repository(Hostile(lab.con, {"timestamp.json": old.to_bytes()}))
    return "The train accepted an old list."


def freeze(lab: Lab) -> str:
    old = repo.fetch(lab.con, "timestamp.json")
    lab.dev.day += timedelta(days=21)
    lab.dev.check_repository(Hostile(lab.con, {"timestamp.json": old}))
    return "The train still believes nothing new exists."


def short_freeze(lab: Lab) -> str:
    old = repo.fetch(lab.con, "timestamp.json")
    lab.dev.day += timedelta(days=7)
    lab.dev.check_repository(Hostile(lab.con, {"timestamp.json": old}))
    return "For up to 14 days, an attacker who controls the connection can hide a new update. The back office would see the train as silent."


def server_taken(lab: Lab) -> str:
    return lab.deliver(*lab.forge(lab.image(), [repo.new_signer(), repo.new_signer()]))


def one_key(lab: Lab) -> str:
    return lab.deliver(*lab.forge(lab.image(), lab.stolen(1)))


def two_keys_safety(lab: Lab) -> str:
    return lab.deliver(*lab.forge(lab.image(extra="safety_file"), lab.stolen(2)))


def two_keys(lab: Lab) -> str:
    return lab.deliver(*lab.forge(lab.image(), lab.stolen(2)))


def wrong_product(lab: Lab) -> str:
    return lab.deliver(*lab.forge(lab.image(product="door"), [repo.signer(lab.con, f"release_{h}") for h in repo.HOLDERS], product="door"))


def fake_train(lab: Lab) -> str:
    """Copy a genuine certificate, which is public, but answer with another key."""
    nonce = secrets.token_bytes(32)
    cert, _ = lab.dev.prove(nonce)
    return f"The back office accepted {fleet.check_train(lab.con, cert, nonce, pki.sign(pki.new_key(), nonce), lab.day)}."


def own_authority(lab: Lab) -> str:
    root = pki.authority("FleetSeal root", lab.day, 5)
    issuer = pki.authority("FleetSeal issuing", lab.day, 2, root)
    key, nonce = pki.new_key(), secrets.token_bytes(32)
    cert = pki.issue(pki.request(key, TARGET), TARGET, lab.day, 90, issuer)
    return f"The back office accepted {fleet.check_train(lab.con, cert, nonce, pki.sign(key, nonce), lab.day)}."


def old_server(lab: Lab) -> str:
    """An expired server certificate with its key, against a train whose clock was set back a year."""
    lab.dev.state["clock_offset"] = -365
    then, key, nonce = lab.day - timedelta(days=370), pki.new_key(), secrets.token_bytes(32)
    issuer = fleet.ca(lab.con)
    cert = pki.issue(pki.request(key, pki.SERVER), pki.SERVER, then, 90, issuer, server=True)
    lab.dev.check_server(cert, issuer[0], nonce, pki.sign(key, nonce))
    return "The train trusted an expired server."


def power_cuts(lab: Lab) -> str:
    """Lose power after every single step of an update, start again, and see what is running."""
    path, files = lab.forge(lab.image(), [repo.signer(lab.con, f"release_{h}") for h in repo.HOLDERS])
    info, _ = lab.dev.check_repository(Hostile(lab.con, files), path)
    before, cuts = lab.dev.running()["version"], 0
    while True:
        dev = Device(copy.deepcopy(lab.dev.state), lab.day, cut_after=cuts + 1)
        try:
            dev.install(files[path], info, 99)
            dev.boot()
            break
        except PowerCut:
            cuts += 1
            dev.boot()
            if not dev._intact(dev.state["active"]) or dev.running()["version"] not in (before, 99):
                return f"After cut {cuts} the device had no working version."
    raise Refused("Two slots", f"Power was cut at each of {cuts} steps. The device always started a complete, working version.")


ATTACKS = {
    "altered": ("Change one bit of a signed update", "The file is altered on its way to the train.", altered),
    "replay": ("Offer last week's update list again", "An old list hides newer fixes.", replay),
    "freeze": ("Keep repeating the same list for three weeks", "The attacker controls the connection and hides that a fix exists.", freeze),
    "server_taken": ("Take over the update server", "The attacker has the online key, but no release keys.", server_taken),
    "one_key": ("Steal one release key as well", "One of the two people who sign has lost their key.", one_key),
    "two_keys_safety": ("Steal both release keys and change the safety software", "Every signature is valid. Only the train's own boundary check is left.", two_keys_safety),
    "wrong_product": ("Send a door computer update to a video recorder", "A mix-up in the office, correctly signed.", wrong_product),
    "fake_train": ("Pretend to be a train with a copied certificate", "Certificates are public. The key is not.", fake_train),
    "own_authority": ("Make a certificate with the same names", "The attacker builds a look-alike certificate authority.", own_authority),
    "old_server": ("Set the train's clock back a year", "An expired server certificate would look valid again.", old_server),
    "power_cuts": ("Cut the power at every step of an update", "Not an attacker, just a train being switched off.", power_cuts),
    "short_freeze": ("Hide a new update for one week", "The same trick as before, but shorter.", short_freeze),
    "two_keys": ("Steal both release keys", "The attacker can sign anything that stays in the security area.", two_keys),
}


def run(con: sqlite3.Connection, name: str) -> dict:
    """The savepoint makes sure an attack can never leave a trace in the visitor's fleet."""
    if name not in ATTACKS:
        raise NotFound
    title, about, fn = ATTACKS[name]
    con.execute("SAVEPOINT lab")
    try:
        text, check = fn(Lab(con)), None
    except Refused as e:
        text, check = str(e), e.check
    except pki.Rejected as e:
        text, check = str(e), "Certificate check"
    finally:
        con.execute("ROLLBACK TO lab")
        con.execute("RELEASE lab")
    return {"id": name, "title": title, "about": about, "stopped": check is not None, "check": check, "text": text}
