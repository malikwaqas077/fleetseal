"""One SQLite file per demo workspace. Each is a private copy of the seeded template, so visitors never see each other's changes."""

from __future__ import annotations

import hashlib
import json
import re
import shutil
import sqlite3
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import date
from pathlib import Path

from fleetseal.config import settings

_lock = threading.Lock()


class NotFound(Exception):
    """The record does not exist, or the person asking is not allowed to know that it does."""


def connect(path: Path) -> sqlite3.Connection:
    con = sqlite3.connect(path, timeout=20, check_same_thread=False, isolation_level=None)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys = ON")
    return con


def template() -> Path:
    path = settings.var_dir / "template.db"
    with _lock:
        if not path.exists():
            from fleetseal.seed import build

            path.parent.mkdir(parents=True, exist_ok=True)
            tmp = path.with_suffix(".tmp")
            tmp.unlink(missing_ok=True)
            build(tmp)
            tmp.rename(path)
    return path


def workspace_path(wid: str) -> Path:
    if not re.fullmatch(r"[0-9a-f]{32}", wid):
        raise ValueError("bad workspace id")
    return settings.var_dir / "workspaces" / f"{wid}.db"


def ensure_workspace(wid: str) -> Path:
    path, source = workspace_path(wid), template()
    with _lock:
        if not path.exists():
            path.parent.mkdir(parents=True, exist_ok=True)
            _clean(path.parent)
            tmp = path.with_suffix(".tmp")
            shutil.copyfile(source, tmp)
            tmp.rename(path)
    return path


def _clean(folder: Path) -> None:
    """Remove workspaces that are too old, then the oldest ones if there are still too many."""
    files = sorted(folder.glob("*.db"), key=lambda p: p.stat().st_mtime)
    cutoff = time.time() - settings.workspace_hours * 3600
    extra = len(files) - settings.max_workspaces + 1
    for i, f in enumerate(files):
        if i < extra or f.stat().st_mtime < cutoff:
            f.unlink(missing_ok=True)


@contextmanager
def session(path: Path) -> Iterator[sqlite3.Connection]:
    """One transaction per request: everything is saved, or nothing is."""
    con = connect(path)
    try:
        con.execute("BEGIN IMMEDIATE")  # take the write lock first, so two requests cannot both act on the same old state
        yield con
        con.execute("COMMIT")
    except BaseException:
        if con.in_transaction:
            con.execute("ROLLBACK")
        raise
    finally:
        con.close()


def rows(con: sqlite3.Connection, sql: str, *args) -> list[dict]:
    return [_decode(dict(r)) for r in con.execute(sql, args)]


def row(con: sqlite3.Connection, sql: str, *args) -> dict | None:
    r = con.execute(sql, args).fetchone()
    return _decode(dict(r)) if r else None


JSON_COLUMNS = {"state", "contacts", "manifest", "impact", "signatures", "proposed", "detail", "value", "sbom", "closes", "rollout"}


def _decode(d: dict) -> dict:
    return {k: json.loads(v) if k in JSON_COLUMNS and isinstance(v, str) else v for k, v in d.items()}


def get(con: sqlite3.Connection, key: str):
    r = row(con, "SELECT value FROM settings WHERE key = ?", key)
    if r is None:
        raise NotFound
    return r["value"]


def put(con: sqlite3.Connection, key: str, value) -> None:
    con.execute("INSERT INTO settings VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value = excluded.value", (key, json.dumps(value)))


def today(con: sqlite3.Connection) -> date:
    return date.fromisoformat(get(con, "today"))


def _link(prev: str, at: str, actor: str, action: str, detail: str) -> str:
    return hashlib.sha256(json.dumps([prev, at, actor, action, detail]).encode()).hexdigest()


def audit(con: sqlite3.Connection, actor: str, action: str, **detail) -> None:
    """Append to the log. Each entry includes the hash of the one before, so a later edit breaks the chain."""
    last = con.execute("SELECT hash FROM audit ORDER BY id DESC LIMIT 1").fetchone()
    prev, at, text = last["hash"] if last else "", get(con, "today"), json.dumps(detail, sort_keys=True)
    con.execute("INSERT INTO audit(at, actor, action, detail, hash) VALUES (?,?,?,?,?)",
                (at, actor, action, text, _link(prev, at, actor, action, text)))


def broken_link(con: sqlite3.Connection) -> int | None:
    """The first log entry that no longer matches its hash, or None if the log is intact."""
    prev = ""
    for r in con.execute("SELECT * FROM audit ORDER BY id"):
        if _link(prev, r["at"], r["actor"], r["action"], r["detail"]) != r["hash"]:
            return r["id"]
        prev = r["hash"]
    return None
