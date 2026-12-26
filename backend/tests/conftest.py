import shutil

import pytest
from fastapi.testclient import TestClient

from fleetseal import db, seed
from fleetseal.config import settings


@pytest.fixture(scope="session", autouse=True)
def folders(tmp_path_factory):
    settings.var_dir = tmp_path_factory.mktemp("var")


@pytest.fixture
def app():
    from fleetseal.api import app

    return app


class Person:
    """A browser: keeps cookies and sends the CSRF value after signing in."""

    def __init__(self, app, wid=None):
        self.c = TestClient(app, base_url="http://testserver/fleetseal/api/")
        if wid:
            self.c.cookies.set("fs_workspace", wid, domain="testserver.local", path="/fleetseal")
        self.csrf = ""

    def sign_in(self, role, n=0):
        email = [u[0] for u in seed.USERS if u[2] == role][n]
        r = self.c.post("login", json={"email": email, "password": seed.PASSWORD})
        assert r.status_code == 200, r.text
        self.csrf = r.json()["csrf"]
        return self

    def get(self, path, **k):
        return self.c.get(path, **k)

    def send(self, method, path, body=None, **k):
        return self.c.request(method, path, json=body, headers={"X-CSRF": self.csrf}, **k)

    def post(self, path, body=None):
        return self.send("POST", path, body or {})


@pytest.fixture
def person(app):
    return lambda wid=None: Person(app, wid)


@pytest.fixture
def con(tmp_path):
    """A private copy of the sample fleet."""
    path = tmp_path / "w.db"
    shutil.copyfile(db.template(), path)
    with db.session(path) as c:
        yield c
