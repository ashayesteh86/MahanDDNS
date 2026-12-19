"""SQLite storage. One file in DATA_DIR; tokens are encrypted with a key kept beside it."""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken

DATA_DIR = Path(os.environ.get("DATA_DIR", "./data"))
_lock = threading.RLock()

SCHEMA = """
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, password TEXT NOT NULL, created_at TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'viewer', enabled INTEGER NOT NULL DEFAULT 1,
  session_no INTEGER NOT NULL DEFAULT 0, last_login TEXT,
  zones TEXT);  -- allowed zone names joined by spaces; NULL = all
CREATE TABLE IF NOT EXISTS accounts (
  id INTEGER PRIMARY KEY, name TEXT NOT NULL, token_enc TEXT NOT NULL, created_at TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT '', checked_at TEXT);
CREATE TABLE IF NOT EXISTS records (
  id INTEGER PRIMARY KEY,
  account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  zone_id TEXT NOT NULL, zone_name TEXT NOT NULL,
  name TEXT NOT NULL, type TEXT NOT NULL CHECK (type IN ('A','AAAA')),
  proxied INTEGER NOT NULL DEFAULT 0, ttl INTEGER NOT NULL DEFAULT 1,
  create_missing INTEGER NOT NULL DEFAULT 1, enabled INTEGER NOT NULL DEFAULT 1,
  cf_record_id TEXT, last_ip TEXT, last_sync TEXT, verified_at TEXT,
  status TEXT NOT NULL DEFAULT 'pending', last_error TEXT,
  created_at TEXT NOT NULL,
  UNIQUE (zone_id, name, type));
CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY, at TEXT NOT NULL, kind TEXT NOT NULL, record TEXT, old_ip TEXT, new_ip TEXT, message TEXT,
  zone TEXT);
CREATE INDEX IF NOT EXISTS events_at ON events(at);
CREATE TABLE IF NOT EXISTS certificates (
  id INTEGER PRIMARY KEY,
  account_id INTEGER REFERENCES accounts(id) ON DELETE SET NULL,
  domains TEXT NOT NULL, key_type TEXT NOT NULL DEFAULT 'rsa2048', env TEXT NOT NULL DEFAULT 'production',
  auto_renew INTEGER NOT NULL DEFAULT 1, status TEXT NOT NULL DEFAULT 'pending', last_error TEXT, log TEXT,
  cert_pem TEXT, key_enc TEXT, issuer TEXT, serial TEXT, not_before TEXT, not_after TEXT,
  issued_at TEXT, last_attempt TEXT, created_at TEXT NOT NULL,
  zones TEXT);
"""

DEFAULTS = {
    "interval": "300",          # seconds between checks
    "verify_interval": "3600",  # re-read each record from Cloudflare at least this often
    "ipv4_enabled": "1",
    "ipv6_enabled": "1",
    "telegram_token": "",
    "telegram_chat": "",
    "notify_change": "1",
    "notify_error": "1",
    "public_ipv4": "",
    "public_ipv6": "",
    "last_check": "",
    "last_check_error": "",
    "acme_email": "",
    "renew_days": "30",
    "notify_cert": "1",
    "lang": "en" if os.environ.get("DEFAULT_LANG", "").lower() == "en" else "fa",
}


def now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def db_path() -> Path:
    return DATA_DIR / "ddns.db"


@contextmanager
def conn():
    with _lock:
        c = sqlite3.connect(db_path())
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA foreign_keys = ON")
        try:
            yield c
            c.commit()
        finally:
            c.close()


def init() -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    with conn() as c:
        c.executescript(SCHEMA)
        if "role" not in {r["name"] for r in c.execute("PRAGMA table_info(users)")}:  # before 1.5.0 everyone was an admin
            c.execute("ALTER TABLE users ADD COLUMN role TEXT NOT NULL DEFAULT 'viewer'")
            c.execute("ALTER TABLE users ADD COLUMN enabled INTEGER NOT NULL DEFAULT 1")
            c.execute("ALTER TABLE users ADD COLUMN session_no INTEGER NOT NULL DEFAULT 0")
            c.execute("ALTER TABLE users ADD COLUMN last_login TEXT")
            c.execute("UPDATE users SET role='admin'")
        cols = lambda table: {r["name"] for r in c.execute(f"PRAGMA table_info({table})")}
        for table in ("users", "certificates"):  # before 1.6.0
            if "zones" not in cols(table):
                c.execute(f"ALTER TABLE {table} ADD COLUMN zones TEXT")
        if "zone" not in cols("events"):
            c.execute("ALTER TABLE events ADD COLUMN zone TEXT")
            c.execute("""UPDATE events SET zone=(SELECT lower(r.zone_name) FROM records r
                         WHERE r.name || ' (' || r.type || ')' = events.record)""")
        for k, v in DEFAULTS.items():
            c.execute("INSERT OR IGNORE INTO settings(key, value) VALUES (?, ?)", (k, v))


# ---- secrets -------------------------------------------------------------

def _key_file(name: str) -> bytes:
    p = DATA_DIR / name
    if not p.exists():
        p.write_bytes(Fernet.generate_key())
        p.chmod(0o600)
    return p.read_bytes().strip()


def fernet() -> Fernet:
    env = os.environ.get("DDNS_ENC_KEY")
    return Fernet(env.encode() if env else _key_file("secret.key"))


def session_secret() -> str:
    return os.environ.get("DDNS_SESSION_SECRET") or _key_file("session.key").decode()


def encrypt(s: str) -> str:
    return fernet().encrypt(s.encode()).decode()


def decrypt(s: str) -> str:
    try:
        return fernet().decrypt(s.encode()).decode()
    except InvalidToken:
        return ""


def hash_password(pw: str) -> str:
    salt = secrets.token_bytes(16)
    h = hashlib.scrypt(pw.encode(), salt=salt, n=2**14, r=8, p=1)
    return "scrypt$" + base64.b64encode(salt).decode() + "$" + base64.b64encode(h).decode()


def check_password(pw: str, stored: str) -> bool:
    try:
        _, salt, h = stored.split("$")
        got = hashlib.scrypt(pw.encode(), salt=base64.b64decode(salt), n=2**14, r=8, p=1)
        return hmac.compare_digest(got, base64.b64decode(h))
    except Exception:
        return False


# ---- settings ------------------------------------------------------------

def get_settings() -> dict[str, str]:
    with conn() as c:
        return {r["key"]: r["value"] for r in c.execute("SELECT key, value FROM settings")}


def get_setting(key: str) -> str:
    with conn() as c:
        r = c.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
        return r["value"] if r else DEFAULTS.get(key, "")


def set_settings(values: dict[str, str]) -> None:
    with conn() as c:
        for k, v in values.items():
            c.execute("INSERT INTO settings(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                      (k, str(v)))


def add_event(kind: str, record: str | None = None, old_ip: str | None = None, new_ip: str | None = None,
              message: str | None = None, zone: str | None = None) -> None:
    """zone: the zone names (joined by spaces) this is about; a user limited to some domains sees only those."""
    with conn() as c:
        c.execute("INSERT INTO events(at, kind, record, old_ip, new_ip, message, zone) VALUES (?,?,?,?,?,?,?)",
                  (now(), kind, record, old_ip, new_ip, message, (zone or "").lower() or None))
        # keep the log bounded
        c.execute("DELETE FROM events WHERE id NOT IN (SELECT id FROM events ORDER BY id DESC LIMIT 5000)")
