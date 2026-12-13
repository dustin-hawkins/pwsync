"""SQLite storage. Connection secrets are encrypted with AES-256-GCM under the app key."""
import base64
import hashlib
import json
import os
import sqlite3
import threading
import time
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

SCHEMA = """
CREATE TABLE IF NOT EXISTS connections (
  id INTEGER PRIMARY KEY, name TEXT NOT NULL, type TEXT NOT NULL,
  settings TEXT NOT NULL DEFAULT '{}', secrets BLOB, meta TEXT NOT NULL DEFAULT '{}',
  status TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS jobs (
  id INTEGER PRIMARY KEY, name TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1,
  a_conn INTEGER NOT NULL REFERENCES connections(id), a_scope TEXT NOT NULL DEFAULT '{}',
  b_conn INTEGER NOT NULL REFERENCES connections(id), b_scope TEXT NOT NULL DEFAULT '{}',
  direction TEXT NOT NULL DEFAULT 'a_to_b', options TEXT NOT NULL DEFAULT '{}',
  interval_min INTEGER NOT NULL DEFAULT 0, last_run REAL);
CREATE TABLE IF NOT EXISTS links (
  id INTEGER PRIMARY KEY, job_id INTEGER NOT NULL REFERENCES jobs(id) ON DELETE CASCADE,
  a_id TEXT, b_id TEXT, hash TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS links_job ON links(job_id);
CREATE TABLE IF NOT EXISTS runs (
  id INTEGER PRIMARY KEY, job_id INTEGER REFERENCES jobs(id) ON DELETE CASCADE,
  started REAL, finished REAL, status TEXT, dry_run INTEGER, summary TEXT DEFAULT '', log TEXT DEFAULT '');
"""


def load_key(data_dir):
    key = os.environ.get("PWSYNC_SECRET_KEY")
    key_file = os.environ.get("PWSYNC_SECRET_KEY_FILE")
    if not key and key_file:
        key = Path(key_file).read_text().strip()
    if not key:
        path = Path(data_dir) / "secret.key"
        if not path.exists():
            path.write_text(new_key())
            path.chmod(0o600)
            print(f"WARNING: generated {path}. Anyone with this file and the database can read your "
                  "stored passwords. Prefer PWSYNC_SECRET_KEY_FILE (e.g. a Docker secret).", flush=True)
        key = path.read_text().strip()
    raw = base64.urlsafe_b64decode(key + "=" * (-len(key) % 4))
    if len(raw) != 32:
        raise SystemExit("PWSYNC_SECRET_KEY must be 32 random bytes, base64url-encoded "
                         "(generate: python -m pwsync.keygen)")
    return raw


def new_key():
    return base64.urlsafe_b64encode(os.urandom(32)).decode()


class Cipher:
    """AES-256-GCM; stored blob = 12-byte nonce || ciphertext+tag."""

    def __init__(self, key):
        self.aead = AESGCM(key)

    def encrypt(self, data):
        nonce = os.urandom(12)
        return nonce + self.aead.encrypt(nonce, data, b"pwsync-secrets-v1")

    def decrypt(self, blob):
        return self.aead.decrypt(blob[:12], blob[12:], b"pwsync-secrets-v1")


class DB:
    def __init__(self, data_dir):
        self.dir = Path(data_dir)
        self.dir.mkdir(parents=True, exist_ok=True)
        key = load_key(self.dir)
        self.cipher = Cipher(key)
        self.cipher_key_fingerprint = hashlib.sha256(b"pwsync-fp" + key).digest()
        self.lock = threading.RLock()
        self.cx = sqlite3.connect(self.dir / "pwsync.db", check_same_thread=False)
        self.cx.row_factory = sqlite3.Row
        self.cx.execute("PRAGMA foreign_keys=ON")
        self.cx.executescript(SCHEMA)
        # a crashed process leaves runs marked running
        self.cx.execute("UPDATE runs SET status='interrupted' WHERE status IN ('running','queued')")
        self.cx.commit()

    def q(self, sql, *args):
        with self.lock:
            cur = self.cx.execute(sql, args)
            self.cx.commit()
            return cur

    def all(self, sql, *args):
        return [dict(r) for r in self.q(sql, *args).fetchall()]

    def one(self, sql, *args):
        r = self.q(sql, *args).fetchone()
        return dict(r) if r else None

    # ---- connections
    def _conn_out(self, r, with_secrets):
        r["settings"] = json.loads(r["settings"])
        r["meta"] = json.loads(r["meta"])
        secrets = json.loads(self.cipher.decrypt(r["secrets"])) if r["secrets"] else {}
        r["secret_keys"] = [k for k, v in secrets.items() if v]
        r["secrets"] = secrets if with_secrets else None
        return r

    def connections(self):
        return [self._conn_out(r, False) for r in self.all("SELECT * FROM connections ORDER BY name")]

    def connection(self, cid, with_secrets=False):
        r = self.one("SELECT * FROM connections WHERE id=?", cid)
        return self._conn_out(r, with_secrets) if r else None

    def save_connection(self, cid, name, ctype, settings, secrets):
        """secrets: only non-empty values replace stored ones."""
        old = self.connection(cid, True)["secrets"] if cid else {}
        merged = {**old, **{k: v for k, v in secrets.items() if v}}
        enc = self.cipher.encrypt(json.dumps(merged).encode())
        if cid:
            self.q("UPDATE connections SET name=?, type=?, settings=?, secrets=? WHERE id=?",
                   name, ctype, json.dumps(settings), enc, cid)
            return cid
        return self.q("INSERT INTO connections(name,type,settings,secrets) VALUES(?,?,?,?)",
                      name, ctype, json.dumps(settings), enc).lastrowid

    def set_connection_status(self, cid, status, meta=None):
        if meta is None:
            self.q("UPDATE connections SET status=? WHERE id=?", status, cid)
        else:
            self.q("UPDATE connections SET status=?, meta=? WHERE id=?", status, json.dumps(meta), cid)

    def delete_connection(self, cid):
        if self.one("SELECT id FROM jobs WHERE a_conn=? OR b_conn=?", cid, cid):
            raise ValueError("connection is used by a job")
        self.q("DELETE FROM connections WHERE id=?", cid)

    # ---- jobs
    def _job_out(self, r):
        for k in ("a_scope", "b_scope", "options"):
            r[k] = json.loads(r[k])
        return r

    def jobs(self):
        return [self._job_out(r) for r in self.all("SELECT * FROM jobs ORDER BY name")]

    def job(self, jid):
        r = self.one("SELECT * FROM jobs WHERE id=?", jid)
        return self._job_out(r) if r else None

    def save_job(self, jid, **f):
        cols = ("name", "enabled", "a_conn", "a_scope", "b_conn", "b_scope", "direction", "options", "interval_min")
        vals = [json.dumps(f[c]) if c in ("a_scope", "b_scope", "options") else f[c] for c in cols]
        if jid:
            self.q(f"UPDATE jobs SET {', '.join(c + '=?' for c in cols)} WHERE id=?", *vals, jid)
            return jid
        return self.q(f"INSERT INTO jobs({','.join(cols)}) VALUES({','.join('?' * len(cols))})", *vals).lastrowid

    def delete_job(self, jid):
        self.q("DELETE FROM jobs WHERE id=?", jid)

    def link_count(self, jid):
        return self.one("SELECT COUNT(*) n FROM links WHERE job_id=?", jid)["n"]

    def reset_links(self, jid):
        self.q("DELETE FROM links WHERE job_id=?", jid)

    # ---- runs
    def start_run(self, jid, dry_run):
        return self.q("INSERT INTO runs(job_id,started,status,dry_run) VALUES(?,?,?,?)",
                      jid, time.time(), "running", int(dry_run)).lastrowid

    def append_log(self, rid, line):
        self.q("UPDATE runs SET log = log || ? WHERE id=?", line + "\n", rid)

    def finish_run(self, rid, status, summary):
        self.q("UPDATE runs SET finished=?, status=?, summary=? WHERE id=?", time.time(), status, summary, rid)

    def runs(self, limit=50, job_id=None):
        sql = ("SELECT runs.*, jobs.name job_name FROM runs LEFT JOIN jobs ON jobs.id=runs.job_id "
               + ("WHERE job_id=? " if job_id else "") + "ORDER BY runs.id DESC LIMIT ?")
        return self.all(sql, *([job_id] if job_id else []), limit)

    def run(self, rid):
        return self.one("SELECT runs.*, jobs.name job_name FROM runs LEFT JOIN jobs ON jobs.id=runs.job_id "
                        "WHERE runs.id=?", rid)

    def last_runs(self):
        rows = self.all("SELECT r.* FROM runs r JOIN (SELECT job_id, MAX(id) m FROM runs GROUP BY job_id) x "
                        "ON r.id = x.m")
        return {r["job_id"]: r for r in rows}


class LinkStore:
    """Engine-facing view of one job's links."""

    def __init__(self, db, jid):
        self.db, self.jid = db, jid

    def rows(self):
        return self.db.all("SELECT id, a_id, b_id, hash FROM links WHERE job_id=?", self.jid)

    def add(self, a_id, b_id, h):
        self.db.q("INSERT INTO links(job_id,a_id,b_id,hash) VALUES(?,?,?,?)", self.jid, a_id, b_id, h)

    def update(self, link_id, **kw):
        cols = [k for k in kw if k in ("a_id", "b_id", "hash")]
        self.db.q(f"UPDATE links SET {', '.join(c + '=?' for c in cols)} WHERE id=?",
                  *[kw[c] for c in cols], link_id)

    def delete(self, link_id):
        self.db.q("DELETE FROM links WHERE id=?", link_id)
