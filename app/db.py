"""SQLite-Speicher, Konfiguration und Verschlüsselung der Zugangsdaten."""
import os
import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken

DATA_DIR = Path(os.environ.get("DATA_DIR", "./data")).resolve()
DATA_DIR.mkdir(parents=True, exist_ok=True)
DB_PATH = DATA_DIR / "guard.db"
KEY_PATH = DATA_DIR / "secret.key"

DEFAULT_EXCLUDES = "\n".join([
    "cache/",
    "tmp/",
    "administrator/cache/",
    "administrator/logs/",
    "logs/",
    ".git/",
])

_lock = threading.RLock()


def _load_key() -> bytes:
    if not KEY_PATH.exists():
        KEY_PATH.write_bytes(Fernet.generate_key())
        os.chmod(KEY_PATH, 0o600)
    return KEY_PATH.read_bytes()


_fernet = Fernet(_load_key())


def encrypt(value: str) -> str:
    if not value:
        return ""
    return _fernet.encrypt(value.encode()).decode()


def decrypt(value: str) -> str:
    if not value:
        return ""
    try:
        return _fernet.decrypt(value.encode()).decode()
    except InvalidToken:
        return ""


SCHEMA = """
CREATE TABLE IF NOT EXISTS sites (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    protocol TEXT NOT NULL DEFAULT 'ftp',      -- ftp | ftps | sftp
    host TEXT NOT NULL,
    port INTEGER NOT NULL DEFAULT 21,
    username TEXT NOT NULL DEFAULT '',
    password_enc TEXT NOT NULL DEFAULT '',
    remote_root TEXT NOT NULL DEFAULT '/',
    excludes TEXT NOT NULL DEFAULT '',
    interval_minutes INTEGER NOT NULL DEFAULT 60,
    full_check_hours INTEGER NOT NULL DEFAULT 24,
    connections INTEGER NOT NULL DEFAULT 3,
    enabled INTEGER NOT NULL DEFAULT 1,
    last_run TEXT,
    last_full_run TEXT,
    last_status TEXT,
    last_message TEXT,
    last_notified_hash TEXT
);
CREATE TABLE IF NOT EXISTS runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    site_id INTEGER NOT NULL,
    started TEXT NOT NULL,
    finished TEXT,
    mode TEXT,
    status TEXT,
    message TEXT,
    pending INTEGER DEFAULT 0,
    suspicious INTEGER DEFAULT 0
);
CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT
);
"""

SECRET_SETTINGS = {"smtp_password", "telegram_token"}


@contextmanager
def conn():
    with _lock:
        c = sqlite3.connect(DB_PATH)
        c.row_factory = sqlite3.Row
        try:
            yield c
            c.commit()
        finally:
            c.close()


def init():
    with conn() as c:
        c.executescript(SCHEMA)
        cols = {r["name"] for r in c.execute("PRAGMA table_info(sites)")}
        if "connections" not in cols:
            c.execute("ALTER TABLE sites ADD COLUMN connections INTEGER NOT NULL DEFAULT 3")
        # Läufe, die durch einen Neustart unterbrochen wurden
        c.execute("UPDATE runs SET status='abgebrochen', message='Durch Neustart unterbrochen – "
                  "wird beim nächsten Lauf fortgesetzt.' WHERE status='läuft'")


# ---------- Sites ----------

def list_sites():
    with conn() as c:
        return [dict(r) for r in c.execute("SELECT * FROM sites ORDER BY name")]


def get_site(site_id: int):
    with conn() as c:
        r = c.execute("SELECT * FROM sites WHERE id=?", (site_id,)).fetchone()
        return dict(r) if r else None


def save_site(data: dict, site_id: int | None = None) -> int:
    fields = ["name", "protocol", "host", "port", "username", "remote_root",
              "excludes", "interval_minutes", "full_check_hours", "connections", "enabled"]
    values = [data[f] for f in fields]
    with conn() as c:
        if site_id is None:
            cur = c.execute(
                f"INSERT INTO sites ({','.join(fields)}, password_enc) VALUES ({','.join('?' * len(fields))}, ?)",
                values + [encrypt(data.get("password", ""))])
            return cur.lastrowid
        c.execute(f"UPDATE sites SET {','.join(f + '=?' for f in fields)} WHERE id=?", values + [site_id])
        if data.get("password"):
            c.execute("UPDATE sites SET password_enc=? WHERE id=?", (encrypt(data["password"]), site_id))
        return site_id


def update_site(site_id: int, **kw):
    if not kw:
        return
    with conn() as c:
        c.execute(f"UPDATE sites SET {','.join(k + '=?' for k in kw)} WHERE id=?", list(kw.values()) + [site_id])


def delete_site(site_id: int):
    with conn() as c:
        c.execute("DELETE FROM sites WHERE id=?", (site_id,))
        c.execute("DELETE FROM runs WHERE site_id=?", (site_id,))


def site_password(site: dict) -> str:
    return decrypt(site.get("password_enc", ""))


# ---------- Runs ----------

def add_run(site_id: int, started: str, mode: str) -> int:
    with conn() as c:
        return c.execute("INSERT INTO runs (site_id, started, mode, status) VALUES (?,?,?,?)",
                         (site_id, started, mode, "läuft")).lastrowid


def finish_run(run_id: int, **kw):
    with conn() as c:
        c.execute(f"UPDATE runs SET {','.join(k + '=?' for k in kw)} WHERE id=?", list(kw.values()) + [run_id])


def list_runs(site_id: int, limit: int = 30):
    with conn() as c:
        return [dict(r) for r in c.execute(
            "SELECT * FROM runs WHERE site_id=? ORDER BY id DESC LIMIT ?", (site_id, limit))]


# ---------- Settings ----------

def get_settings() -> dict:
    with conn() as c:
        s = {r["key"]: r["value"] for r in c.execute("SELECT key, value FROM settings")}
    for k in SECRET_SETTINGS:
        if k in s:
            s[k] = decrypt(s[k])
    s.setdefault("notify_level", "all")
    s.setdefault("smtp_port", "587")
    s.setdefault("smtp_security", "starttls")
    return s


def save_settings(values: dict):
    with conn() as c:
        for k, v in values.items():
            if k in SECRET_SETTINGS:
                if not v:
                    continue  # leeres Feld = bisheriges Passwort behalten
                v = encrypt(v)
            c.execute("INSERT INTO settings (key, value) VALUES (?, ?) "
                      "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (k, v))
