CREATE TABLE settings(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE users(id INTEGER PRIMARY KEY, email TEXT UNIQUE NOT NULL, name TEXT NOT NULL, role TEXT NOT NULL, password TEXT NOT NULL);
CREATE TABLE sessions(token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id), csrf TEXT NOT NULL, expires REAL NOT NULL);
CREATE TABLE audit(id INTEGER PRIMARY KEY, at TEXT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL, detail TEXT NOT NULL, hash TEXT NOT NULL);
CREATE TRIGGER audit_no_edit BEFORE UPDATE ON audit BEGIN SELECT RAISE(ABORT, 'The log cannot be changed'); END;
CREATE TRIGGER audit_no_delete BEFORE DELETE ON audit BEGIN SELECT RAISE(ABORT, 'The log cannot be changed'); END;

CREATE TABLE trains(id TEXT PRIMARY KEY, pattern TEXT NOT NULL, contacts TEXT NOT NULL);
-- `state` is what the device itself holds, including its private key. Only device.py reads inside it.
CREATE TABLE devices(id TEXT PRIMARY KEY, train_id TEXT NOT NULL REFERENCES trains(id), product TEXT NOT NULL, state TEXT NOT NULL);
-- What the back office last heard from the device.
CREATE TABLE reports(device_id TEXT PRIMARY KEY REFERENCES devices(id), day TEXT NOT NULL, version INTEGER NOT NULL, safety_sha TEXT, status TEXT NOT NULL, note TEXT NOT NULL DEFAULT '');
CREATE TABLE certs(serial TEXT PRIMARY KEY, device_id TEXT REFERENCES devices(id), pem TEXT NOT NULL, issued TEXT NOT NULL, expires TEXT NOT NULL, status TEXT NOT NULL CHECK (status IN ('current','replaced','revoked')), reason TEXT, revoked_on TEXT);
CREATE TABLE recoveries(device_id TEXT PRIMARY KEY REFERENCES devices(id), code_hash TEXT NOT NULL, created TEXT NOT NULL, expires TEXT NOT NULL, approved_by TEXT NOT NULL, used TEXT);

-- Demo only. In service, root keys stay offline and the others live in hardware security modules.
CREATE TABLE keys(name TEXT PRIMARY KEY, pem TEXT NOT NULL, holder TEXT);
CREATE TABLE repo(name TEXT PRIMARY KEY, body BLOB NOT NULL);
CREATE TABLE key_changes(id INTEGER PRIMARY KEY, holder TEXT NOT NULL, reason TEXT NOT NULL, asked_by TEXT NOT NULL, confirmed_by TEXT, CHECK (confirmed_by IS NULL OR confirmed_by <> asked_by));

CREATE TABLE releases(id INTEGER PRIMARY KEY, product TEXT NOT NULL, version INTEGER NOT NULL, status TEXT NOT NULL CHECK (status IN ('blocked','assessment','signing','rollout','stopped','complete')),
  created TEXT NOT NULL, created_by TEXT NOT NULL, note TEXT NOT NULL, image BLOB NOT NULL, sha256 TEXT NOT NULL, sbom TEXT NOT NULL, closes TEXT NOT NULL, impact TEXT NOT NULL,
  assessed_by TEXT, assessment TEXT, proposed TEXT, signatures TEXT NOT NULL DEFAULT '{}', rollout TEXT, UNIQUE(product, version));
CREATE TABLE events(id INTEGER PRIMARY KEY, day TEXT NOT NULL, device_id TEXT NOT NULL, kind TEXT NOT NULL, text TEXT NOT NULL);
CREATE INDEX events_device ON events(device_id, id);
CREATE TABLE decisions(id INTEGER PRIMARY KEY, product TEXT NOT NULL, cve TEXT NOT NULL, package TEXT NOT NULL, justification TEXT NOT NULL, detail TEXT NOT NULL, proposed_by TEXT NOT NULL,
  approved_by TEXT, status TEXT NOT NULL DEFAULT 'waiting', at TEXT NOT NULL, UNIQUE(product, cve, package), CHECK (approved_by IS NULL OR approved_by <> proposed_by));
