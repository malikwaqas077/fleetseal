"""The life of a release and of a certificate, across the sample fleet."""
import json
from datetime import timedelta

import pytest

from fleetseal import boundary, db, fleet, releases, repo, sbom, zones
from fleetseal.fleet import NotAllowed


def publish(con, product="video", groups=("now",), extra="none"):
    rid = releases.prepare(con, product, list(groups), extra, "test", "Ines")
    assert releases.sign(con, rid, "security_lead", "Ravi") is False
    assert releases.sign(con, rid, "release_manager", "Kate") is True
    return rid


def state(con, rid):
    return next(r for r in releases.listing(con) if r["id"] == rid)


def test_a_release_reaches_the_fleet_in_stages_and_leaves_safety_alone(con):
    base = boundary.sha(db.get(con, "safety_image").encode())
    rid = publish(con, "door")
    fleet.advance(con, 2)
    p = state(con, rid)["progress"]
    assert p[2]["done"] <= 1
    fleet.advance(con, 28)
    assert state(con, rid)["rollout"]["ring"] == 2
    fleet.advance(con, 30)
    fleet.advance(con, 30)
    r = state(con, rid)
    assert r["progress"][2]["done"] >= 22
    assert {x["safety_sha"] for x in db.rows(con, "SELECT safety_sha FROM reports WHERE safety_sha IS NOT NULL")} == {base}
    assert sbom.findings(con, "door")["counts"]["now"] == 0


def test_a_bad_release_stops_after_one_train(con):
    rid = publish(con, extra="fault")
    fleet.advance(con, 12)
    r = state(con, rid)
    assert r["status"] == "stopped" and "automatically" in r["rollout"]["log"][-1]["text"]
    assert {x["version"] for x in db.rows(con, "SELECT version FROM reports")} == {1}
    assert db.row(con, "SELECT count(DISTINCT device_id) AS n FROM events WHERE kind = 'bad'")["n"] == 1
    rid = publish(con)  # a corrected release gets through afterwards
    fleet.advance(con, 12)
    assert state(con, rid)["progress"][0]["done"] == 1


@pytest.mark.parametrize(("extra", "status"), [("none", "signing"), ("cpu", "assessment"), ("interface", "blocked"), ("safety_file", "blocked")])
def test_route(con, extra, status):
    rid = releases.prepare(con, "door", ["now"], extra, "test", "Ines")
    assert state(con, rid)["status"] == status
    if status != "signing":
        with pytest.raises(NotAllowed):
            releases.sign(con, rid, "security_lead", "Ravi")
    if status == "assessment":
        releases.assess(con, rid, True, "Timing checked", "Tom")
        assert releases.sign(con, rid, "security_lead", "Ravi") is False


def test_one_person_cannot_publish(con):
    rid = releases.prepare(con, "video", ["now"], "none", "test", "Ines")
    releases.sign(con, rid, "security_lead", "Ravi")
    with pytest.raises(NotAllowed, match="already signed"):
        releases.sign(con, rid, "security_lead", "Ravi")
    fleet.advance(con, 7)
    assert repo.fetch(con, "video/v2.img") is None


def test_signatures_start_again_if_another_release_was_published_first(con):
    a = releases.prepare(con, "video", ["now"], "none", "test", "Ines")
    releases.sign(con, a, "security_lead", "Ravi")
    publish(con, "door")
    assert releases.sign(con, a, "release_manager", "Kate") is False
    assert list(state(con, a)["signatures"]) == ["release_manager"]
    assert releases.sign(con, a, "security_lead", "Ravi") is True


def test_stopping_a_release_stops_new_installs(con):
    rid = publish(con)
    releases.stop(con, rid, "changed our minds", "Kate")
    fleet.advance(con, 10)
    assert {r["version"] for r in db.rows(con, "SELECT version FROM reports")} == {1}


def test_cancelled_then_recovered(con):
    fleet.revoke(con, "T01-door", "stolen", "Dana")
    fleet.advance(con, 7)
    r = db.row(con, "SELECT * FROM reports WHERE device_id = 'T01-door'")
    assert r["status"] == "locked out" and "cancelled" in r["note"]
    with pytest.raises(NotAllowed):
        fleet.approve_recovery(con, "T02-door", "Dana")
    code = fleet.approve_recovery(con, "T01-door", "Dana")
    assert code not in json.dumps(db.rows(con, "SELECT * FROM recoveries"))
    old = db.row(con, "SELECT state FROM devices WHERE id = 'T01-door'")["state"]["key"]
    fleet.advance(con, 7)
    assert db.row(con, "SELECT status FROM reports WHERE device_id = 'T01-door'")["status"] == "ok"
    new = db.row(con, "SELECT state FROM devices WHERE id = 'T01-door'")["state"]
    assert new["key"] != old and new["recovery_code"] is None


def test_own_lives_only_lock_out_trains_that_were_already_away(con):
    """A new rule cannot reach a train until its next contact. After that, nobody is locked out in this sample."""
    away = {t["id"] for t in fleet.overview(con)["trains"] if t["devices"][0]["silent_days"] > 7}
    db.put(con, "policy", {"kind": "own", "life": None})
    for _ in range(6):
        fleet.advance(con, 30)
    locked = {r["device_id"][:3] for r in db.rows(con, "SELECT device_id FROM events WHERE kind = 'locked'")}
    assert locked and locked <= away


def test_a_train_that_was_away_for_every_change_catches_up(con):
    """Two key changes and a release happen while a train is stored. It must still follow the chain of trust."""
    train = max(db.rows(con, "SELECT id, contacts FROM trains"), key=lambda t: sum(d > db.get(con, "today") for d in t["contacts"]) * -1)["id"]
    repo.replace_release_key(con, "security_lead", db.today(con))
    repo.replace_release_key(con, "release_manager", db.today(con))
    publish(con)
    fleet.advance(con, 30)
    assert db.row(con, "SELECT status FROM reports WHERE device_id = ?", f"{train}-video")["status"] in ("ok", "locked out")
    assert not db.rows(con, "SELECT * FROM reports WHERE status = 'refused'")


def test_the_log_shows_edits(con):
    fleet.revoke(con, "T01-door", "stolen", "Dana")
    assert db.broken_link(con) is None
    with pytest.raises(Exception, match="cannot be changed"):
        con.execute("UPDATE audit SET actor = 'Someone else' WHERE id = 1")
    con.execute("DROP TRIGGER audit_no_edit")
    con.execute("UPDATE audit SET actor = 'Someone else' WHERE id = 1")
    assert db.broken_link(con) == 1


def test_evidence_signature(con):
    import base64

    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    e = releases.evidence(con, publish(con))
    key, raw = Ed25519PublicKey.from_public_bytes(bytes.fromhex(e["public_key"])), lambda b: json.dumps(b, sort_keys=True, separators=(",", ":")).encode()
    key.verify(base64.b64decode(e["signature"]), raw(e["body"]))
    e["body"]["release"]["version"] = 9
    with pytest.raises(InvalidSignature):
        key.verify(base64.b64decode(e["signature"]), raw(e["body"]))


@pytest.mark.parametrize(("a", "b", "want"), [("1.0~rc1-1", "1.0-1", -1), ("1:0.9-1", "2.0-1", 1), ("1.0-1+deb12u1", "1.0-1", 1), ("1.0", "1.0-0", 0), ("1.02-1", "1.2-1", 0), ("9.2p1-2+deb12u10", "9.2p1-2+deb12u9", 1)])
def test_version_order(a, b, want):
    assert sbom.compare(a, b) == want and sbom.compare(b, a) == -want


def test_scanner_file_uses_source_packages():
    f = {"bomFormat": "CycloneDX", "components": [
        {"type": "library", "purl": "pkg:deb/debian/libssl3@3.0.9-1?arch=amd64&distro=debian-12.5&upstream=openssl"},
        {"type": "library", "purl": "pkg:deb/debian/bash@5.2.15-2%2Bb2?distro=debian-12.5&upstream=bash%405.2.15-2"},
        {"type": "library", "purl": "pkg:pypi/django@4.2"}]}
    r = sbom.read(json.dumps(f).encode())
    assert {(p["name"], p["version"]) for p in r["packages"]} == {("openssl", "3.0.9-1"), ("bash", "5.2.15-2")} and r["other"] == 1
    assert any(x["cve"] == "CVE-2023-5363" for x in sbom.match(r["packages"]))
    f["components"][0]["purl"] = "pkg:deb/debian/libssl3@3.0.9-1?distro=debian-11"
    with pytest.raises(sbom.Unreadable, match="Debian 12"):
        sbom.read(json.dumps(f).encode())


@pytest.mark.parametrize("raw", [b"", b"[]", b"{}", b"\xff\xfe", b'{"bomFormat":"CycloneDX","components":[1]}', b'{"bomFormat":"CycloneDX","components":[]}', b'{"bomFormat":"CycloneDX","components":[{"purl":"pkg:deb/debian/x@z:1"}]}'])
def test_unreadable_files(raw):
    with pytest.raises(ValueError):
        sbom.read(raw)


def test_not_affected_needs_two_people_and_appears_in_vex(con):
    f = sbom.findings(con, "video")["items"][0]
    sbom.decide(con, "video", f["cve"], f["package"], "code_not_reachable", "We never call this function.", "Ines")
    before = sbom.findings(con, "video")["counts"]["now"]
    with pytest.raises(Exception, match="CHECK"):
        sbom.approve(con, 1, True, "Ines")
    sbom.approve(con, 1, True, "Ravi")
    assert sbom.findings(con, "video")["counts"]["now"] == before - 1
    v = next(x for x in sbom.vex(con, "video")["vulnerabilities"] if x["id"] == f["cve"])
    assert v["analysis"]["state"] == "not_affected"


def test_zones():
    assert zones.view()["problems"] == []
    for idea, bad in (("laptop", True), ("speed", True), ("wifi", True), ("sensor", False)):
        assert bool(zones.view(idea)["problems"]) is bad, idea


def test_the_year_ends_politely(con):
    db.put(con, "today", (db.today(con) + timedelta(days=fleet.LAST_DAY)).isoformat())
    with pytest.raises(NotAllowed):
        fleet.advance(con, 1)
