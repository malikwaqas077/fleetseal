import json

import pytest

from fleetseal import security, seed

ROLES = [u[2] for u in seed.USERS]


def routes(app):
    from fleetseal.api import api

    return [r for r in api.routes if hasattr(r, "dependant")]


def permission(r):
    return next((d.call.permission for d in r.dependant.dependencies if hasattr(d.call, "permission")), None)


def test_every_route_names_a_permission(app):
    from fleetseal.api import PUBLIC

    for r in routes(app):
        assert (permission(r) in security.PERMISSIONS) != (r.name in PUBLIC), r.name


def test_every_role_on_every_route(app, person):
    """Wrong roles get 403 and visitors get 401, whatever they send."""
    people = {role: person().sign_in(role) for role in ROLES}
    visitor, checked = person(), 0
    for r in routes(app):
        p = permission(r)
        if not p:
            continue
        path = r.path.removeprefix("/api/").replace("{product}", "door").replace("{rid}", "1").replace("{did}", "1").replace("{kid}", "1").replace("{train}", "T01").replace("{device}", "T01-door").replace("{name}", "replay")
        method = next(iter(r.methods))
        assert visitor.send(method, path, {}).status_code == 401, path
        for role, who in people.items():
            code = who.send(method, path, {}).status_code
            assert (code == 403) == (role not in security.PERMISSIONS[p]), (path, role, code)
            checked += 1
    assert checked >= 100


def test_changes_need_the_csrf_value(person):
    p = person().sign_in("operations")
    p.csrf = "wrong"
    assert p.post("fleet/run", {"days": 1}).status_code == 403


def test_visitors_have_private_copies(person):
    a, b = person().sign_in("operations"), person().sign_in("operations")
    a.post("fleet/run", {"days": 3})
    assert a.get("fleet").json()["today"] != b.get("fleet").json()["today"]


def test_repeated_wrong_passwords_are_slowed_down(person):
    p = person()
    codes = [p.post("login", {"email": seed.USERS[0][0], "password": "no"}).status_code for _ in range(7)]
    assert codes[:5] == [401] * 5 and codes[-1] == 429


def test_whole_path_from_finding_to_evidence(app, person):
    ines = person().sign_in("engineer")
    wid = ines.c.cookies["fs_workspace"]
    rid = ines.post("releases", {"product": "video", "groups": ["now"], "note": "Known attacks"}).json()["id"]
    assert ines.post(f"releases/{rid}/sign").status_code == 403
    ravi, kate = person(wid).sign_in("security_lead"), person(wid).sign_in("release_manager")
    assert ravi.post(f"releases/{rid}/sign").json() == {"published": False}
    assert kate.post(f"releases/{rid}/sign").json() == {"published": True}
    kate.post("fleet/run", {"days": 14})
    e = kate.get(f"releases/{rid}/evidence")
    assert "attachment" in e.headers["content-disposition"] and e.json()["body"]["log"]["intact"]
    assert kate.get("audit").json()["broken"] is None


def test_key_change_needs_two_people(person):
    ravi = person().sign_in("security_lead")
    kid = ravi.post("keys", {"holder": "security_lead", "reason": "Laptop stolen"}).json()["id"]
    assert ravi.post(f"keys/{kid}/confirm").status_code == 409
    kate = person(ravi.c.cookies["fs_workspace"]).sign_in("release_manager")
    assert kate.post(f"keys/{kid}/confirm").status_code == 200
    assert kate.post("attacks/two_keys").json()["stopped"] is True


def test_private_keys_never_leave_the_server(person):
    p = person().sign_in("security_lead")
    p.post("keys", {"holder": "security_lead", "reason": "Laptop stolen"})
    for path in ("fleet", "trains/T01", "certificates", "releases", "sbom/video", "sbom/video/vex", "audit", "evidence", "meta", "releases/1/evidence", "crl.pem"):
        r = p.get(path)
        assert r.status_code == 200 and "PRIVATE KEY" not in r.text, path


def test_upload(person):
    p = person().sign_in("engineer")

    def send(raw):
        return p.c.post("check-file", files={"file": ("a.json", raw)}, headers={"X-CSRF": p.csrf})

    good = {"bomFormat": "CycloneDX", "components": [{"type": "library", "purl": "pkg:deb/debian/curl@7.88.1-10?distro=debian-12"}]}
    assert send(json.dumps(good)).json()["counts"]["now"] >= 1
    assert send(b"hello").status_code == 422
    assert send(b" " * 6_000_001).status_code == 413


@pytest.mark.parametrize("path", ["../../etc/passwd", "..%2f..%2fpyproject.toml", "%2e%2e/%2e%2e/pyproject.toml"])
def test_static_files_stay_inside_their_folder(person, path):
    r = person().c.get(f"http://testserver/fleetseal/{path}")
    assert "root:" not in r.text and "[project]" not in r.text
