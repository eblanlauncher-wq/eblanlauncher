"""Small central account API. Put behind an HTTPS reverse proxy for public use."""
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote, urlsplit

HOST = os.environ.get("EBLAN_ACCOUNT_HOST", "0.0.0.0" if os.environ.get("PORT") else "127.0.0.1")
PORT = int(os.environ.get("PORT") or os.environ.get("EBLAN_ACCOUNT_PORT", "8765"))
ADMIN_TOKEN = os.environ.get("EBLAN_ADMIN_TOKEN", "")
DATA_DIR = Path(os.environ.get("EBLAN_ACCOUNT_DATA") or (Path.home() / ".eblanlauncher"))
DB_PATH = DATA_DIR / "accounts.sqlite3"
SESSION_DAYS = 30


def connect():
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(DB_PATH, timeout=15)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA journal_mode=WAL")
    db.execute("""CREATE TABLE IF NOT EXISTS users (
        username TEXT PRIMARY KEY COLLATE NOCASE,
        salt BLOB NOT NULL, password_hash BLOB NOT NULL,
        allowed INTEGER NOT NULL DEFAULT 1,
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
        last_login TEXT
    )""")
    db.execute("""CREATE TABLE IF NOT EXISTS logins (
        id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL,
        success INTEGER NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )""")
    db.execute("""CREATE TABLE IF NOT EXISTS sessions (
        token_hash TEXT PRIMARY KEY, username TEXT NOT NULL,
        expires_at INTEGER NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )""")
    return db


def password_hash(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 310_000)


class Handler(BaseHTTPRequestHandler):
    server_version = "EblanAccountService/1.0"

    def log_message(self, fmt, *args):
        # Do not log request bodies, passwords, or authorization headers.
        super().log_message(fmt, *args)

    def send_json(self, status, data):
        raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    def read_json(self):
        length = int(self.headers.get("Content-Length", "0"))
        if length > 8192:
            raise ValueError("Request is too large")
        return json.loads(self.rfile.read(length).decode("utf-8"))

    def admin_ok(self):
        supplied = self.headers.get("Authorization", "")
        expected = "Bearer " + ADMIN_TOKEN
        return bool(ADMIN_TOKEN) and hmac.compare_digest(supplied, expected)

    def find_user_session(self, db):
        auth = self.headers.get("Authorization", "")
        token = auth[7:] if auth.startswith("Bearer ") else ""
        if not token:
            return None
        key = hashlib.sha256(token.encode("utf-8")).hexdigest()
        row = db.execute(
            "SELECT s.token_hash,s.expires_at,u.username,u.allowed "
            "FROM sessions s JOIN users u ON u.username=s.username WHERE s.token_hash=?",
            (key,)
        ).fetchone()
        if not row:
            return None
        if row["expires_at"] <= int(time.time()) or not row["allowed"]:
            db.execute("DELETE FROM sessions WHERE token_hash=?", (key,))
            return None
        return row

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/health":
            return self.send_json(200, {"ok": True})
        if path == "/api/session":
            with connect() as db:
                session = self.find_user_session(db)
            if not session:
                return self.send_json(401, {"error": "Session expired; please sign in again"})
            return self.send_json(200, {"ok": True, "username": session["username"]})
        if path.startswith("/api/admin/"):
            if not self.admin_ok():
                return self.send_json(401, {"error": "Admin authentication failed"})
            with connect() as db:
                if path == "/api/admin/users":
                    rows = db.execute("SELECT username,allowed,created_at,last_login FROM users ORDER BY username COLLATE NOCASE")
                    return self.send_json(200, {"users": [dict(r) for r in rows]})
                if path == "/api/admin/logins":
                    rows = db.execute("SELECT username,success,created_at FROM logins ORDER BY id DESC LIMIT 200")
                    return self.send_json(200, {"logins": [dict(r) for r in rows]})
        return self.send_json(404, {"error": "Not found"})

    def do_POST(self):
        path = urlsplit(self.path).path
        try:
            data = self.read_json()
            if path == "/api/register":
                username = str(data.get("username", "")).strip()
                password = str(data.get("password", ""))
                if not re.fullmatch(r"[A-Za-z0-9_]{3,16}", username):
                    return self.send_json(400, {"error": "Username must be 3–16 letters, numbers, or underscores"})
                if len(password) < 8 or len(password) > 256:
                    return self.send_json(400, {"error": "Password must be 8–256 characters"})
                salt = secrets.token_bytes(16)
                try:
                    with connect() as db:
                        db.execute("INSERT INTO users(username,salt,password_hash) VALUES(?,?,?)",
                                   (username, salt, password_hash(password, salt)))
                except sqlite3.IntegrityError:
                    return self.send_json(409, {"error": "That username is already registered"})
                return self.send_json(201, {"ok": True, "username": username})
            if path == "/api/login":
                username = str(data.get("username", "")).strip()
                password = str(data.get("password", ""))
                with connect() as db:
                    row = db.execute("SELECT * FROM users WHERE username=? COLLATE NOCASE", (username,)).fetchone()
                    ok = bool(row and row["allowed"] and hmac.compare_digest(
                        row["password_hash"], password_hash(password, row["salt"])
                    ))
                    db.execute("INSERT INTO logins(username,success) VALUES(?,?)", (username or "(empty)", int(ok)))
                    if ok:
                        db.execute("UPDATE users SET last_login=CURRENT_TIMESTAMP WHERE username=?", (row["username"],))
                if not ok:
                    return self.send_json(401, {"error": "Invalid login or blocked account"})
                session_token = secrets.token_urlsafe(32)
                expires_at = int(time.time()) + SESSION_DAYS * 24 * 60 * 60
                with connect() as db:
                    db.execute("INSERT INTO sessions(token_hash,username,expires_at) VALUES(?,?,?)",
                               (hashlib.sha256(session_token.encode("utf-8")).hexdigest(), row["username"], expires_at))
                return self.send_json(200, {
                    "ok": True, "username": row["username"],
                    "session_token": session_token, "expires_at": expires_at,
                })
            if path == "/api/logout":
                auth = self.headers.get("Authorization", "")
                token = auth[7:] if auth.startswith("Bearer ") else ""
                key = hashlib.sha256(token.encode("utf-8")).hexdigest() if token else ""
                with connect() as db:
                    db.execute("DELETE FROM sessions WHERE token_hash=?", (key,))
                return self.send_json(200, {"ok": True})
            if path.startswith("/api/admin/users/"):
                if not self.admin_ok():
                    return self.send_json(401, {"error": "Admin authentication failed"})
                username = unquote(path.rsplit("/", 1)[-1])
                allowed = bool(data.get("allowed"))
                with connect() as db:
                    cur = db.execute("UPDATE users SET allowed=? WHERE username=?", (int(allowed), username))
                    if cur.rowcount and not allowed:
                        db.execute("DELETE FROM sessions WHERE username=? COLLATE NOCASE", (username,))
                return self.send_json(200 if cur.rowcount else 404, {"ok": bool(cur.rowcount)})
            return self.send_json(404, {"error": "Not found"})
        except (ValueError, json.JSONDecodeError, UnicodeDecodeError) as exc:
            return self.send_json(400, {"error": str(exc)})

    def do_DELETE(self):
        path = urlsplit(self.path).path
        if not path.startswith("/api/admin/users/") or not self.admin_ok():
            return self.send_json(401, {"error": "Admin authentication failed"})
        username = unquote(path.rsplit("/", 1)[-1])
        with connect() as db:
            db.execute("DELETE FROM sessions WHERE username=? COLLATE NOCASE", (username,))
            cur = db.execute("DELETE FROM users WHERE username=?", (username,))
        return self.send_json(200 if cur.rowcount else 404, {"ok": bool(cur.rowcount)})


if __name__ == "__main__":
    if not ADMIN_TOKEN:
        raise SystemExit("Set EBLAN_ADMIN_TOKEN to a long random secret before starting the account service.")
    if HOST not in ("127.0.0.1", "localhost", "::1") and not os.environ.get("PORT"):
        raise SystemExit("For public binding, set the hosting platform's PORT environment variable.")
    connect().close()
    print(f"Eblan account API listening on http://{HOST}:{PORT}")
    print(f"Account database: {DB_PATH}")
    ThreadingHTTPServer((HOST, PORT), Handler).serve_forever()
