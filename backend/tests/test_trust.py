"""Certificates, signed updates, the safety boundary and the attack lab."""
import copy
import http.client
import json
import socket
import ssl
import subprocess
import threading
import zipfile
from datetime import UTC, date, datetime, timedelta

import pytest

from fleetseal import attacks, boundary, db, device, fleet, pki, releases, renewal, repo


def ca_pair(day):
    root = pki.authority("root", day, 10)
    return root, pki.authority("issuing", day, 5, root)


def leaf(name, day, days, issuer, server=False):
    key = pki.new_key()
    return key, pki.issue(pki.request(key, name), name, day, days, issuer, server)


def test_openssl_agrees_with_our_checks(tmp_path):
    """An independent tool must accept and refuse the same certificates on the same days."""
    day = date(2027, 1, 4)
    root, issuer = ca_pair(day)
    _, cert = leaf("T01-door", day, 30, issuer)
    for n, t in (("root", root[0]), ("issuer", issuer[0]), ("cert", cert)):
        (tmp_path / n).write_text(t)
    for after, good in ((1, True), (29, True), (30, False), (-1, False)):
        when = pki.at(day + timedelta(days=after))
        r = subprocess.run(["openssl", "verify", "-attime", str(int(when.timestamp())), "-purpose", "sslclient", "-CAfile", tmp_path / "root", "-untrusted", tmp_path / "issuer", tmp_path / "cert"], capture_output=True, check=False)
        try:
            pki.verify(cert, issuer[0], root[0], day + timedelta(days=after))
            ours = True
        except pki.Rejected:
            ours = False
        assert (r.returncode == 0, ours) == (good, good), after
    (tmp_path / "crl").write_text(pki.crl([(pki.serial(cert), day)], day, issuer))
    r = subprocess.run(["openssl", "verify", "-attime", str(int(pki.at(day).timestamp())), "-crl_check", "-CRLfile", tmp_path / "crl", "-CAfile", tmp_path / "root", "-untrusted", tmp_path / "issuer", tmp_path / "cert"], capture_output=True, text=True, check=False)
    assert r.returncode != 0 and "revoked" in r.stdout + r.stderr


def test_certificates_work_in_a_real_mutual_tls_connection(tmp_path):
    today = datetime.now(UTC).date() - timedelta(days=1)
    root, issuer = ca_pair(today)
    _, other_issuer = ca_pair(today)
    sk, sc = leaf(pki.SERVER, today, 30, issuer, server=True)
    ck, cc = leaf("T01-door", today, 30, issuer)
    fk, fc = leaf("T01-door", today, 30, other_issuer)

    def write(n, *parts):
        (tmp_path / n).write_text("".join(parts))
        return tmp_path / n

    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.minimum_version = ssl.TLSVersion.TLSv1_3
    server.load_cert_chain(write("s", sc, issuer[0], sk))
    server.load_verify_locations(write("r", root[0]))
    server.verify_mode = ssl.CERT_REQUIRED
    listener = socket.create_server(("127.0.0.1", 0))
    names = []

    def serve():
        for _ in range(3):
            raw, _ = listener.accept()
            try:
                with server.wrap_socket(raw, server_side=True) as s:
                    names.append(dict(x[0] for x in s.getpeercert()["subject"])["commonName"])
                    s.recv(1000)
                    s.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            except ssl.SSLError:
                raw.close()

    threading.Thread(target=serve, daemon=True).start()

    def call(chain):
        c = ssl.create_default_context(cafile=str(tmp_path / "r"))
        if chain:
            c.load_cert_chain(chain)
        with socket.create_connection(listener.getsockname(), timeout=5) as raw, c.wrap_socket(raw, server_hostname=pki.SERVER) as s:
            s.sendall(b"GET / HTTP/1.1\r\n\r\n")
            r = http.client.HTTPResponse(s)
            r.begin()
            return r.read()

    assert call(write("c", cc, issuer[0], ck)) == b"ok" and names == ["T01-door"]
    for bad in (write("f", fc, other_issuer[0], fk), None):
        with pytest.raises((ssl.SSLError, ConnectionError, http.client.HTTPException)):
            call(bad)
    assert names == ["T01-door"]


def test_the_name_comes_from_our_records_and_weak_keys_are_refused():
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    day = date(2027, 1, 4)
    root, issuer = ca_pair(day)
    csr = pki.request(pki.new_key(), "T99-admin")
    assert pki.verify(pki.issue(csr, "T01-door", day, 30, issuer), issuer[0], root[0], day) == "T01-door"
    weak = x509.CertificateSigningRequestBuilder().subject_name(x509.Name([])).sign(rsa.generate_private_key(65537, 2048), hashes.SHA256())
    with pytest.raises(pki.Rejected, match="P-256"):
        pki.issue(weak.public_bytes(serialization.Encoding.PEM).decode(), "x", day, 30, issuer)
    _, server = leaf(pki.SERVER, day, 30, issuer, server=True)
    with pytest.raises(pki.Rejected):  # a server certificate cannot be used to act as a train
        pki.verify(server, issuer[0], root[0], day)


THROUGH = {"short_freeze", "two_keys"}


@pytest.mark.parametrize("name", attacks.ATTACKS)
def test_attack(con, name):
    before = [tuple(r) for t in ("devices", "repo", "settings") for r in con.execute(f"SELECT * FROM {t}")]
    assert attacks.run(con, name)["stopped"] is (name not in THROUGH)
    assert [tuple(r) for t in ("devices", "repo", "settings") for r in con.execute(f"SELECT * FROM {t}")] == before


def test_replacing_one_stolen_key_stops_the_two_key_attack(con):
    repo.replace_release_key(con, "security_lead", db.today(con))
    r = attacks.run(con, "two_keys")
    assert r["stopped"] and "1/2" in r["text"]
    fleet.advance(con, 7)  # genuine trains follow the change without trouble
    assert not db.rows(con, "SELECT * FROM reports WHERE status = 'refused'")


def test_power_cuts_on_the_door_computer_keep_the_safety_software(con):
    lab = attacks.Lab(con, "T02-door")
    safety = lab.dev.safety_sha()
    path, files = lab.forge(lab.image(), [repo.signer(con, f"release_{h}") for h in repo.HOLDERS])
    info, _ = lab.dev.check_repository(attacks.Hostile(con, files), path)
    for cut in range(1, 8):
        d = device.Device(copy.deepcopy(lab.dev.state), lab.day, cut_after=cut)
        try:
            d.install(files[path], info, 99)
            d.boot()
        except device.PowerCut:
            d.boot()
        assert d.running()["version"] in (1, 99) and d._intact(d.state["active"]) and d.safety_sha() == safety


GOOD = {"product": "door", "version": 2, "interface": boundary.INTERFACE, "limits": {"cpu_percent": 35, "memory_mb": 512}}


@pytest.mark.parametrize("name", ["safety/x", "../safety/x", "security/../safety/x", "/security/x", "security/", "security//x", "Security/x", "security\\..\\x", "boot.cfg", "security/./x"])
def test_boundary_refuses_paths(name):
    assert boundary.problems(boundary.build(GOOD, {}, {name: b"x"}))


@pytest.mark.parametrize("change", [{"interface": 4}, {"limits": {"cpu_percent": 51, "memory_mb": 512}}, {"limits": {"cpu_percent": 0, "memory_mb": 512}}, {"limits": {"cpu_percent": 35}}, {"limits": None}, {"interface": "3"}])
def test_boundary_refuses_manifests(change):
    assert boundary.problems(boundary.build(GOOD | change, {}, {"security/x": b"x"}))


def test_boundary_accepts_good_images_and_refuses_junk_and_bombs(tmp_path):
    assert boundary.problems(boundary.build(GOOD, {}, {"security/lib/x": b"x"})) == []
    assert boundary.problems(b"not a zip") == ["The image cannot be read."]
    assert boundary.problems(boundary.build(GOOD, {}, {"security/x": bytes(6_000_000)}))
    twice = tmp_path / "t.zip"
    with zipfile.ZipFile(twice, "w") as z:
        z.writestr("manifest.json", json.dumps(GOOD))
        with pytest.warns(UserWarning):
            z.writestr("manifest.json", json.dumps(GOOD))
    assert "The same file appears twice." in boundary.problems(twice.read_bytes())


def test_a_restarted_download_continues(con):
    lab = attacks.Lab(con)
    path, files = lab.forge(lab.image(), [repo.signer(con, f"release_{h}") for h in repo.HOLDERS])
    info, _ = lab.dev.check_repository(attacks.Hostile(con, files), path)
    assert not lab.dev.receive(info, 99, 100, 240) and not lab.dev.receive(info, 99, 100, 240)
    assert lab.dev.receive(info, 99, 100, 240)


def test_life_rule_leaves_the_promised_margin():
    for gap in range(1, 150):
        life = renewal.life_for(gap)
        assert life == 365 or life * (1 - renewal.RENEW_AT) >= gap * renewal.MARGIN


def test_image_builds_are_repeatable(con):
    packages = [{"name": "openssl", "version": "3.0.9-1", "faces_network": True}]
    assert releases.make_image("door", 2, packages) == releases.make_image("door", 2, packages)
