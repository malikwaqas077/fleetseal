"""HTTP layer. Each route names the permission it needs with `need(...)` or is listed in PUBLIC."""

from __future__ import annotations

import json
import logging
import secrets
import sqlite3
from collections.abc import Iterator
from contextlib import asynccontextmanager
from datetime import date
from typing import Annotated, Literal

from fastapi import APIRouter, Cookie, Depends, FastAPI, File, Header, HTTPException, Request, Response, UploadFile
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field

from fleetseal import __version__, attacks, db, fleet, pki, releases, renewal, repo, sbom, security, seed, zones
from fleetseal.config import settings

logging.basicConfig(level=settings.log_level, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
api = APIRouter(prefix="/api")
WS_COOKIE, SESSION_COOKIE = "fs_workspace", "fs_session"
PUBLIC = {"health", "meta", "login", "logout", "me", "reset", "evidence"}
MAX_UPLOAD = 6_000_000


def workspace(response: Response, fs_workspace: Annotated[str | None, Cookie()] = None) -> str:
    try:
        db.workspace_path(fs_workspace or "")
        wid = fs_workspace
    except ValueError:
        wid = secrets.token_hex(16)
        _cookie(response, WS_COOKIE, wid, settings.workspace_hours * 3600)
    return wid


def _cookie(response: Response, name: str, value: str, age: int) -> None:
    response.set_cookie(name, value, max_age=age, path=settings.base_path, httponly=True, secure=settings.secure_cookies, samesite="lax")


def database(wid: Annotated[str, Depends(workspace)]) -> Iterator[sqlite3.Connection]:
    with db.session(db.ensure_workspace(wid)) as con:
        yield con


WS = Annotated[str, Depends(workspace)]
DB = Annotated[sqlite3.Connection, Depends(database, scope="function")]


def maybe_user(con: DB, fs_session: Annotated[str | None, Cookie()] = None) -> dict | None:
    return security.current(con, fs_session)


MaybeUser = Annotated[dict | None, Depends(maybe_user)]


def need(permission: str):
    allowed = security.PERMISSIONS[permission]

    def check(request: Request, user: MaybeUser, x_csrf: Annotated[str | None, Header()] = None) -> dict:
        if not user:
            raise HTTPException(401, "Please sign in.")
        if user["role"] not in allowed:
            raise HTTPException(403, "Your role cannot do this.")
        if request.method != "GET" and not secrets.compare_digest(x_csrf or "", user["csrf"]):
            raise HTTPException(403, "The page is out of date. Please reload it.")
        return user

    check.permission = permission
    return Depends(check)


class Body(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class Login(Body):
    email: str = Field(max_length=200)
    password: str = Field(max_length=200)


class Days(Body):
    days: int = Field(ge=1, le=30)


class Reason(Body):
    reason: str = Field(min_length=3, max_length=300)


class Policy(Body):
    kind: Literal["own", "late", "early"]
    life: Literal[14, 30, 60, 90, 180, 365] = 90


class Prepare(Body):
    product: Literal["door", "video"]
    groups: list[Literal["now", "next", "routine"]] = Field(max_length=3)
    extra: Literal["none", "cpu", "interface", "safety_file", "fault"] = "none"
    note: str = Field(min_length=3, max_length=300)


class Assessment(Body):
    accept: bool
    text: str = Field(min_length=3, max_length=1000)


class NotAffected(Body):
    product: Literal["door", "video"]
    cve: str = Field(max_length=30)
    package: str = Field(max_length=80)
    justification: str = Field(max_length=40)
    detail: str = Field(min_length=10, max_length=1000)


class Decision(Body):
    accept: bool


class KeyChange(Body):
    holder: Literal["security_lead", "release_manager"]
    reason: str = Field(min_length=3, max_length=300)


@api.get("/health")
def health() -> dict:
    return {"status": "ok", "version": __version__}


@api.get("/meta")
def meta(wid: WS) -> dict:
    return {"accounts": [{"email": e, "name": n, "role": r} for e, n, r in seed.USERS], "password": seed.PASSWORD, "products": fleet.PRODUCTS, "extras": releases.EXTRAS,
            "groups": sbom.GROUPS, "rules": sbom.RULES, "justifications": sbom.JUSTIFICATIONS, "sources": sbom.snapshot()["sources"]}


@api.post("/login")
def login(body: Login, wid: WS, con: DB, response: Response) -> dict:
    try:
        found = security.sign_in(con, wid, body.email, body.password)
    except security.TooManyAttempts as exc:
        raise HTTPException(429, "Too many attempts. Please wait five minutes.") from exc
    if not found:
        response.status_code = 401  # not raised, so the workspace cookie is still set and failures are counted together
        return {"detail": "The email or password is not right."}
    token, _ = found
    _cookie(response, SESSION_COOKIE, token, settings.session_hours * 3600)
    return _me(security.current(con, token))


@api.post("/logout")
def logout(con: DB, response: Response, fs_session: Annotated[str | None, Cookie()] = None) -> dict:
    if fs_session:
        security.sign_out(con, fs_session)
    response.delete_cookie(SESSION_COOKIE, path=settings.base_path)
    return {"ok": True}


def _me(u: dict | None) -> dict:
    return {"user": None} if not u else {"user": {"name": u["name"], "role": u["role"], "can": security.allowed(u["role"])}, "csrf": u["csrf"]}


@api.get("/me")
def me(user: MaybeUser) -> dict:
    return _me(user)


@api.post("/reset")
def reset(wid: WS, response: Response) -> dict:
    """Throw away this visitor's private copy and start again."""
    db.workspace_path(wid).unlink(missing_ok=True)
    response.delete_cookie(SESSION_COOKIE, path=settings.base_path)
    return {"ok": True}


# --- fleet
@api.get("/fleet")
def fleet_view(con: DB, user: Annotated[dict, need("fleet.read")]) -> dict:
    return fleet.overview(con)


@api.get("/trains/{train}")
def train_view(train: str, con: DB, user: Annotated[dict, need("fleet.read")]) -> dict:
    return fleet.detail(con, train)


@api.post("/fleet/run")
def fleet_run(body: Days, con: DB, user: Annotated[dict, need("fleet.run")]) -> dict:
    return fleet.advance(con, body.days)


# --- certificates
@api.post("/devices/{device}/revoke")
def revoke(device: str, body: Reason, con: DB, user: Annotated[dict, need("certificates.revoke")]) -> dict:
    fleet.revoke(con, device, body.reason, user["name"])
    return {"ok": True}


@api.post("/devices/{device}/recover")
def recover(device: str, con: DB, user: Annotated[dict, need("certificates.recover")]) -> dict:
    return {"code": fleet.approve_recovery(con, device, user["name"])}


@api.get("/certificates")
def certificates(con: DB, user: Annotated[dict, need("fleet.read")]) -> dict:
    day, out = db.today(con), []
    for t in fleet.overview(con)["trains"]:
        gap = fleet.longest_silence(con, t["id"], day)
        out.append({"id": t["id"], "pattern": t["pattern"], "longest_gap": gap, "own_life": renewal.life_for(gap), "life_now": fleet.life_of(con, t["id"], day)[0], "days_left": min(x["days_left"] for x in t["devices"])})
    return {"policy": db.get(con, "policy"), "trains": out, "test": _saved("renewal"), "patterns": renewal.PATTERNS, "margin": renewal.MARGIN,
            "revoked": db.rows(con, "SELECT serial, device_id, reason FROM certs WHERE status = 'revoked' ORDER BY rowid DESC")}


@api.post("/policy")
def policy(body: Policy, con: DB, user: Annotated[dict, need("policy.change")]) -> dict:
    db.put(con, "policy", {"kind": body.kind, "life": None if body.kind == "own" else body.life})
    db.audit(con, user["name"], "Certificate rule changed", **body.model_dump())
    return {"ok": True}


@api.get("/crl.pem")
def crl(con: DB, user: Annotated[dict, need("fleet.read")]) -> Response:
    day = db.today(con)
    gone = [(r["serial"], date.fromisoformat(r["revoked_on"])) for r in db.rows(con, "SELECT serial, revoked_on FROM certs WHERE status = 'revoked'")]
    return _file(pki.crl(gone, day, fleet.ca(con)), "revoked.crl.pem", "application/x-pem-file")


def _file(text: str, name: str, kind: str = "application/json") -> Response:
    return Response(text, media_type=kind, headers={"Content-Disposition": f'attachment; filename="{name}"'})


# --- vulnerabilities
@api.get("/sbom/{product}")
def sbom_view(product: Literal["door", "video"], con: DB, user: Annotated[dict, need("sbom.read")], group: Literal["now", "next", "routine", "wait", "low"] = "now") -> dict:
    f = sbom.findings(con, product)
    waiting = [x for x in f["items"] if x["decision"] and x["decision"]["status"] == "waiting"]
    shown = [x for x in f["items"] if x["group"] == group]
    return f | {"items": shown[:150], "shown_of": len(shown), "group": group, "waiting": waiting}


@api.get("/sbom/{product}/file")
def sbom_file(product: Literal["door", "video"], con: DB, user: Annotated[dict, need("sbom.read")]) -> Response:
    version, _ = sbom.packages_of(con, product)
    r = db.row(con, "SELECT sbom FROM releases WHERE product = ? AND version = ?", product, version)
    return _file(json.dumps(r["sbom"], indent=1), f"{product}-v{version}.cdx.json")


@api.get("/sbom/{product}/vex")
def vex_file(product: Literal["door", "video"], con: DB, user: Annotated[dict, need("sbom.read")]) -> Response:
    return _file(json.dumps(sbom.vex(con, product), indent=1), f"{product}.vex.cdx.json")


@api.post("/check-file")
async def check_file(user: Annotated[dict, need("sbom.read")], file: Annotated[UploadFile, File()]) -> dict:
    """Check any Debian 12 parts list. It is matched in memory on this server and is not stored or sent anywhere."""
    raw = await file.read(MAX_UPLOAD + 1)
    if len(raw) > MAX_UPLOAD:
        raise HTTPException(413, "The file is larger than 6 MB.")
    parts = sbom.read(raw)
    items = sbom.match(parts["packages"])
    return {"name": file.filename, "packages": len(parts["packages"]), "other": parts["other"], "unmarked": parts["unmarked"], "counts": {g: sum(f["group"] == g for f in items) for g in sbom.GROUPS}, "items": items[:100], "total": len(items)}


@api.post("/decisions")
def decide(body: NotAffected, con: DB, user: Annotated[dict, need("sbom.propose")]) -> dict:
    sbom.decide(con, body.product, body.cve, body.package, body.justification, body.detail, user["name"])
    return {"ok": True}


@api.post("/decisions/{did}")
def approve(did: int, body: Decision, con: DB, user: Annotated[dict, need("sbom.approve")]) -> dict:
    sbom.approve(con, did, body.accept, user["name"])
    return {"ok": True}


# --- releases
@api.get("/releases")
def release_list(con: DB, user: Annotated[dict, need("fleet.read")]) -> dict:
    names = {r: n for _, n, r in seed.USERS}
    return {"releases": releases.listing(con), "holders": {h: names[h] for h in repo.HOLDERS}, "list_versions": db.get(con, "versions"),
            "key_changes": db.rows(con, "SELECT * FROM key_changes ORDER BY id DESC")}


@api.post("/releases")
def release_prepare(body: Prepare, con: DB, user: Annotated[dict, need("release.prepare")]) -> dict:
    return {"id": releases.prepare(con, body.product, body.groups, body.extra, body.note, user["name"])}


@api.post("/releases/{rid}/assess")
def release_assess(rid: int, body: Assessment, con: DB, user: Annotated[dict, need("release.assess")]) -> dict:
    releases.assess(con, rid, body.accept, body.text, user["name"])
    return {"ok": True}


@api.post("/releases/{rid}/sign")
def release_sign(rid: int, con: DB, user: Annotated[dict, need("release.sign")]) -> dict:
    return {"published": releases.sign(con, rid, user["role"], user["name"])}


@api.post("/releases/{rid}/stop")
def release_stop(rid: int, body: Reason, con: DB, user: Annotated[dict, need("release.stop")]) -> dict:
    releases.stop(con, rid, body.reason, user["name"])
    return {"ok": True}


@api.get("/releases/{rid}/evidence")
def release_evidence(rid: int, con: DB, user: Annotated[dict, need("fleet.read")]) -> Response:
    return _file(json.dumps(releases.evidence(con, rid), indent=1), f"release-{rid}-evidence.json")


@api.post("/keys")
def key_change(body: KeyChange, con: DB, user: Annotated[dict, need("keys.replace")]) -> dict:
    if db.row(con, "SELECT 1 AS x FROM key_changes WHERE confirmed_by IS NULL"):
        raise fleet.NotAllowed("Another key change is waiting for the second person.")
    cur = con.execute("INSERT INTO key_changes(holder, reason, asked_by) VALUES (?,?,?)", (body.holder, body.reason, user["name"]))
    db.audit(con, user["name"], "Key change asked for", holder=body.holder, reason=body.reason)
    return {"id": cur.lastrowid}


@api.post("/keys/{kid}/confirm")
def key_confirm(kid: int, con: DB, user: Annotated[dict, need("keys.replace")]) -> dict:
    k = db.row(con, "SELECT * FROM key_changes WHERE id = ? AND confirmed_by IS NULL", kid)
    if not k:
        raise db.NotFound
    if k["asked_by"] == user["name"]:
        raise fleet.NotAllowed("A second person must confirm this.")
    con.execute("UPDATE key_changes SET confirmed_by = ? WHERE id = ?", (user["name"], kid))
    repo.replace_release_key(con, k["holder"], db.today(con))
    db.audit(con, user["name"], "Release key replaced", holder=k["holder"])
    return {"ok": True}


# --- attack lab, zones, log
@api.get("/attacks")
def attack_list(user: Annotated[dict, need("attacks.run")]) -> list[dict]:
    return [{"id": k, "title": t, "about": a} for k, (t, a, _) in attacks.ATTACKS.items()]


@api.post("/attacks/{name}")
def attack_run(name: str, con: DB, user: Annotated[dict, need("attacks.run")]) -> dict:
    return attacks.run(con, name)


@api.get("/zones")
def zone_view(user: Annotated[dict, need("zones.read")], idea: str | None = None) -> dict:
    return zones.view(idea)


@api.get("/audit")
def audit_view(con: DB, user: Annotated[dict, need("audit.read")]) -> dict:
    return {"broken": db.broken_link(con), "rows": db.rows(con, "SELECT * FROM audit ORDER BY id DESC LIMIT 200")}


def _saved(name: str) -> dict | None:
    f = settings.results_dir / f"{name}.json"
    return json.loads(f.read_text()) if f.exists() else None


@api.get("/evidence")
def evidence() -> dict:
    return {n: _saved(n) for n in ("versions", "matching", "renewal", "load")} | {"permissions": {k: sorted(v) for k, v in security.PERMISSIONS.items()}, "roles": [r for _, _, r in seed.USERS]}


@asynccontextmanager
async def ready(_: FastAPI):
    """Build the sample fleet before the first visitor arrives. It takes a few seconds."""
    db.template()
    yield


def create_app() -> FastAPI:
    base = settings.base_path
    app = FastAPI(title="FleetSeal", lifespan=ready, version=__version__, docs_url=f"{base}/api/docs", openapi_url=f"{base}/api/openapi.json")

    @app.middleware("http")
    async def headers(request: Request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "same-origin"
        response.headers["X-Frame-Options"] = "DENY"
        if not request.url.path.endswith("/api/docs"):
            response.headers["Content-Security-Policy"] = "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; frame-ancestors 'none'"
        if "/api/" in request.url.path:
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.exception_handler(fleet.NotAllowed)
    async def refused(_, exc):
        return JSONResponse({"detail": str(exc)}, 409)

    @app.exception_handler(db.NotFound)
    async def missing(_, exc):
        return JSONResponse({"detail": "Not found."}, 404)

    @app.exception_handler(ValueError)
    async def invalid(_, exc):
        return JSONResponse({"detail": str(exc)}, 422)

    app.include_router(api, prefix=base)

    @app.api_route(base + "/api/{path:path}", methods=["GET", "POST", "PATCH", "DELETE"], include_in_schema=False)
    def unknown(path: str) -> None:
        raise HTTPException(404, "Not found.")

    @app.get(base, include_in_schema=False)
    @app.get("/", include_in_schema=False)
    def home() -> RedirectResponse:
        return RedirectResponse(base + "/")

    dist = settings.frontend_dist
    if dist.exists():
        app.mount(base + "/assets", StaticFiles(directory=dist / "assets"), name="assets")

        @app.get(base + "/{path:path}", include_in_schema=False)
        def page(path: str) -> FileResponse:
            f = (dist / path).resolve()
            return FileResponse(f if path and f.is_file() and f.is_relative_to(dist.resolve()) else dist / "index.html")
    return app


app = create_app()
