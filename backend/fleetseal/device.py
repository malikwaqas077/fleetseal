"""The software on the train. It trusts only its own memory, the root certificate and the root of the update repository.

Nothing here reads the back office database. The back office is reached through a `Link`, which the attack lab replaces with a hostile one.
"""

from __future__ import annotations

import base64
import secrets
import tempfile
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path
from typing import Protocol

from tuf.api.exceptions import DownloadHTTPError, RepositoryError
from tuf.api.metadata import TargetFile
from tuf.ngclient import Updater, UpdaterConfig
from tuf.ngclient.fetcher import FetcherInterface

from fleetseal import boundary, pki


class Refused(Exception):
    """The train will not accept this. `check` names the rule that stopped it."""

    def __init__(self, check: str, text: str):
        super().__init__(text)
        self.check = check


class PowerCut(Exception):
    pass


class Link(Protocol):
    def fetch(self, name: str) -> bytes | None: ...


class _Fetcher(FetcherInterface):
    def __init__(self, link: Link):
        self.link = link

    def _fetch(self, url: str) -> Iterator[bytes]:
        body = self.link.fetch(url.split("://repo/", 1)[1])
        if body is None:
            raise DownloadHTTPError("not found", 404)
        yield body


def _pack(b: bytes) -> str:
    return base64.b64encode(b).decode()


def _unpack(t: str) -> bytes:
    return base64.b64decode(t)


def blank(name: str, product: str, ca_root: str, tuf_root: bytes, image: bytes, version: int, safety: bytes | None) -> dict:
    """What the factory writes to a new device."""
    slot = {"version": version, "sha": boundary.sha(image), "image": _pack(image)}
    return {"name": name, "product": product, "ca_root": ca_root, "tuf_root": tuf_root.decode(), "tuf": {}, "key": pki.new_key(), "cert": None, "issuer": None,
            "clock_offset": 0, "last_signed_day": None, "slots": {"A": slot, "B": None}, "active": "A", "trial": None, "floor": version,
            "download": None, "safety": _pack(safety) if safety else None, "recovery_code": None,
            "rejected": []}


@dataclass
class Device:
    state: dict
    day: date  # the real date; the device only sees it through clock()
    cut_after: int | None = None  # for the power-cut test: lose power after this many steps
    steps: int = field(default=0, init=False)

    # --- time -------------------------------------------------------------
    def clock(self) -> date:
        """Its own clock, but never earlier than the newest date it has seen under a valid signature."""
        own = date.fromordinal(self.day.toordinal() + self.state["clock_offset"])
        seen = self.state["last_signed_day"]
        return max(own, date.fromisoformat(seen)) if seen else own

    # --- identity ---------------------------------------------------------
    def check_server(self, cert: str, issuer: str, nonce: bytes, signature: bytes) -> None:
        try:
            pki.verify(cert, issuer, self.state["ca_root"], self.clock(), server=True)
            pki.check_signature(cert, nonce, signature)
        except pki.Rejected as e:
            raise Refused("Server certificate", str(e)) from e

    def prove(self, nonce: bytes) -> tuple[str, bytes]:
        return self.state["cert"], pki.sign(self.state["key"], nonce)

    def new_request(self) -> tuple[str, str]:
        """A fresh key for every certificate. The new key is only kept once its certificate arrives."""
        key = pki.new_key()
        return key, pki.request(key, self.state["name"])

    def accept_certificate(self, key: str, cert: str, issuer: str) -> None:
        nonce = secrets.token_bytes(16)
        try:
            pki.verify(cert, issuer, self.state["ca_root"], self.clock())
            pki.check_signature(cert, nonce, pki.sign(key, nonce))
        except pki.Rejected as e:
            raise Refused("New certificate", str(e)) from e
        self.state |= {"key": key, "cert": cert, "issuer": issuer, "recovery_code": None}

    # --- updates ----------------------------------------------------------
    def check_repository(self, link: Link, path: str | None = None, download: bool = False) -> tuple[TargetFile | None, bytes | None]:
        """Run the standard TUF client against the link, using this device's own memory and clock."""
        with tempfile.TemporaryDirectory(prefix="fleetseal-") as tmp:
            folder = Path(tmp)
            (folder / "root_history").mkdir()
            for name, text in self.state["tuf"].items():
                (folder / name).write_text(text)
            updater = Updater(tmp, "mem://repo/", tmp, "mem://repo/", _Fetcher(link), UpdaterConfig(prefix_targets_with_hash=False),
                              bootstrap=self.state["tuf_root"].encode())
            # The library checks expiry against the computer's clock. A train uses its own protected clock instead.
            updater._trusted_set.reference_time = pki.at(self.clock())
            try:
                updater.refresh()
                info = updater.get_targetinfo(path) if path else None
                body = Path(updater.download_target(info, str(folder / "image"))).read_bytes() if info and download else None
            except RepositoryError as e:
                raise Refused("Signed update list", explain(e)) from e
            except DownloadHTTPError as e:
                raise Refused("Signed update list", "A file that the signed list promises is missing.") from e
            self.state["tuf"] = {str(p.relative_to(folder)): p.read_text() for p in [*folder.glob("root_history/*.json"), *(folder / f"{r}.json" for r in ("timestamp", "snapshot", "targets"))]}
            issued = updater._trusted_set.timestamp.unrecognized_fields.get("issued")
            if issued and issued > (self.state["last_signed_day"] or ""):
                self.state["last_signed_day"] = issued
        return info, body

    def consider(self, info: TargetFile | None) -> dict:
        """Is this signed file meant for this device, and is it newer than anything it has run?"""
        if info is None:
            raise Refused("Signed update list", "The offered file is not in the signed list.")
        custom = info.unrecognized_fields.get("custom") or {}
        if custom.get("product") != self.state["product"]:
            raise Refused("Right device", f"This update is for the {custom.get('product')} product, not {self.state['product']}.")
        if not isinstance(custom.get("version"), int) or custom["version"] <= self.state["floor"]:
            raise Refused("No going back", f"Version {custom.get('version')} is not newer than version {self.state['floor']}, which has already run here.")
        if custom["version"] in self.state["rejected"]:
            raise Refused("No going back", f"Version {custom['version']} has already failed to start here.")
        return custom

    def receive(self, info: TargetFile, version: int, megabytes: float, size: float) -> bool:
        """Add this contact's share of the download. It continues where the last contact stopped."""
        sha = info.hashes["sha256"]
        d = self.state["download"]
        if not d or d["sha"] != sha:
            d = {"sha": sha, "version": version, "have": 0.0, "size": size}
        d["have"] = min(size, round(d["have"] + megabytes, 1))
        self.state["download"] = d
        return d["have"] >= size

    def install(self, image: bytes, info: TargetFile, version: int) -> None:
        """Write to the spare slot, read it back, then ask for a trial start. The running slot is never touched."""
        if boundary.sha(image) != info.hashes["sha256"]:
            raise Refused("Exact file", "The file does not match its signed fingerprint.")
        bad = boundary.problems(image)
        if bad:
            raise Refused("Safety boundary", bad[0])
        spare = "B" if self.state["active"] == "A" else "A"
        self.state["trial"] = None
        self._step()
        self.state["slots"][spare] = {"version": version, "sha": boundary.sha(image), "image": _pack(image[: len(image) // 2])}
        self._step()
        self.state["slots"][spare]["image"] = _pack(image)
        self._step()
        if not self._intact(spare):
            raise Refused("Read-back", "The stored copy does not match what was sent.")
        self._step()
        self.state["trial"] = {"slot": spare, "started": False}
        self._step()
        self.state["download"] = None

    def boot(self) -> str:
        """Start up. A trial version gets one chance: if it does not come up healthy, the previous version stays in charge."""
        t = self.state["trial"]
        if t and not t["started"] and self._intact(t["slot"]):
            t["started"] = True
            self._step()
            if self._healthy(t["slot"]):
                self.state["active"], self.state["trial"] = t["slot"], None
                self.state["floor"] = max(self.state["floor"], self.running()["version"])
                return "updated"
            self.state["rejected"].append(self.state["slots"][t["slot"]]["version"])
            self.state["trial"] = None
            return "went back"
        self.state["trial"] = None  # power was lost during a trial start, so stay on the version that works
        return "normal"

    def _step(self) -> None:
        self.steps += 1
        if self.cut_after is not None and self.steps >= self.cut_after:
            self.cut_after = None
            raise PowerCut

    def _intact(self, slot: str) -> bool:
        s = self.state["slots"][slot]
        return bool(s) and boundary.sha(_unpack(s["image"])) == s["sha"]

    def _healthy(self, slot: str) -> bool:
        return not boundary.manifest_of(_unpack(self.state["slots"][slot]["image"])).get("start_fault")

    def running(self) -> dict:
        return self.state["slots"][self.state["active"]]

    def safety_sha(self) -> str | None:
        """Measured from the stored bytes each time, never from a saved value."""
        return boundary.sha(_unpack(self.state["safety"])) if self.state["safety"] else None


def explain(e: RepositoryError) -> str:
    """The library's reasons, in plain words."""
    kind, text = type(e).__name__, str(e)
    if kind == "UnsignedMetadataError":
        return f"Not enough valid signatures. ({text})"
    if kind == "BadVersionNumberError":
        return f"This list is older than one the train has already seen. ({text})"
    if kind == "ExpiredMetadataError":
        return f"The statement of what is newest is out of date. ({text})"
    if kind == "LengthOrHashMismatchError":
        return f"The file does not match its signed fingerprint. ({text})"
    return f"{kind}: {text}"
