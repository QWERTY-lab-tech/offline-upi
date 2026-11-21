import os
import sqlite3
import time
import base64
import binascii
import hashlib
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey, Ed25519PrivateKey
from flask import Flask, request, jsonify, render_template, send_from_directory, session
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__, template_folder="templates")
app.secret_key = os.environ.get("AIRUPI_SECRET_KEY", "airupi-demo-dev-secret-key-2026-auth-prod")
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

# ---------------------------------------------------------------------------
# Database: browser-side sync ledger (separate from npci_server.py's bank.db)
# ---------------------------------------------------------------------------
SYNC_DB = os.environ.get("AIRUPI_SYNC_DB", "airupi_sync.db")

def get_db():
    """Get a database connection with foreign keys enabled."""
    db_path = os.environ.get("AIRUPI_SYNC_DB", "airupi_sync.db")
    conn = sqlite3.connect(db_path)
    conn.execute("PRAGMA foreign_keys=ON")
    conn.row_factory = sqlite3.Row
    return conn

def get_user_seed(username: str) -> bytes:
    """Deterministically derive a 32-byte Ed25519 seed for a demo account."""
    return hashlib.sha256(f"airupi_seed_{username}".encode("utf-8")).digest()

def get_user_pubkey_b64(username: str) -> str:
    """Return base64-encoded Ed25519 public key derived from demo seed."""
    priv = Ed25519PrivateKey.from_private_bytes(get_user_seed(username))
    return base64.b64encode(priv.public_key().public_bytes_raw()).decode("ascii")

def init_sync_db():
    """Create the sync ledger, users, and audit log tables if they don't exist."""
    conn = get_db()
    c = conn.cursor()
    c.execute("""
        CREATE TABLE IF NOT EXISTS payer_transactions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            device_id TEXT NOT NULL,
            payer TEXT NOT NULL,
            payee TEXT NOT NULL,
            amount INTEGER NOT NULL,
            nonce INTEGER NOT NULL,
            timestamp INTEGER NOT NULL,
            pub_key TEXT NOT NULL,
            signature TEXT NOT NULL,
            received_at INTEGER NOT NULL,
            UNIQUE(pub_key, nonce)
        )
    """)
    c.execute("""
        CREATE TABLE IF NOT EXISTS merchant_transactions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            device_id TEXT NOT NULL,
            payer TEXT NOT NULL,
            payee TEXT NOT NULL,
            amount INTEGER NOT NULL,
            nonce INTEGER NOT NULL,
            timestamp INTEGER NOT NULL,
            pub_key TEXT NOT NULL,
            signature TEXT NOT NULL,
            received_at INTEGER NOT NULL,
            UNIQUE(pub_key, nonce)
        )
    """)
    c.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            name TEXT NOT NULL,
            vpa TEXT UNIQUE NOT NULL,
            role TEXT NOT NULL,
            balance INTEGER NOT NULL DEFAULT 10000,
            pub_key TEXT NOT NULL,
            created_at INTEGER NOT NULL
        )
    """)
    c.execute("""
        CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp INTEGER NOT NULL,
            user_id INTEGER,
            username TEXT,
            action TEXT NOT NULL,
            details TEXT NOT NULL,
            ip_address TEXT
        )
    """)

    # Seed demo accounts if not already present
    existing_users = set(row[0] for row in c.execute("SELECT username FROM users").fetchall())
    demo_accounts = [
        ("admin", "admin123", "NPCI Switch Admin", "admin@airupi", "admin", 0),
        ("sender", "sender123", "Aarav Sharma (Sender)", "sender@airupi", "sender", 15000),
        ("receiver", "receiver123", "Priya Patel (Receiver)", "receiver@airupi", "receiver", 5000),
        ("merchant", "merchant123", "Kiran Supermarket", "merchant@airupi", "merchant", 50000),
        ("rishi", "rishi123", "Rishi (Demo Payer)", "rishi@airupi", "sender", 10000)
    ]
    now = int(time.time())
    for uname, pwd, name, vpa, role, bal in demo_accounts:
        if uname in existing_users:
            continue
        pub = get_user_pubkey_b64(uname)
        pwd_hash = generate_password_hash(pwd)
        c.execute("""
            INSERT OR IGNORE INTO users (username, password_hash, name, vpa, role, balance, pub_key, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (uname, pwd_hash, name, vpa, role, bal, pub, now))

    conn.commit()
    conn.close()

init_sync_db()

# ---------------------------------------------------------------------------
# Audit Logger Helper
# ---------------------------------------------------------------------------
def log_audit(action: str, details: str, user_id=None, username=None, conn=None):
    close_after = False
    try:
        if conn is None:
            conn = get_db()
            close_after = True
        ip = request.remote_addr if request else "127.0.0.1"
        conn.execute(
            "INSERT INTO audit_logs (timestamp, user_id, username, action, details, ip_address) VALUES (?, ?, ?, ?, ?, ?)",
            (int(time.time()), user_id, username, action, details, ip)
        )
        if close_after:
            conn.commit()
    except Exception:
        pass
    finally:
        if close_after and conn is not None:
            try:
                conn.close()
            except Exception:
                pass

def get_current_user(conn=None):
    """Get the currently authenticated user from session or header."""
    user_id = session.get("user_id")
    if not user_id:
        return None
    close_after = False
    try:
        if conn is None:
            conn = get_db()
            close_after = True
        row = conn.execute("SELECT id, username, name, vpa, role, balance, pub_key FROM users WHERE id = ?", (user_id,)).fetchone()
        return dict(row) if row else None
    finally:
        if close_after and conn is not None:
            try:
                conn.close()
            except Exception:
                pass

# ---------------------------------------------------------------------------
# Routes: Core Shell & Assets
# ---------------------------------------------------------------------------

@app.route("/")
def index():
    return render_template("index.html")

@app.route("/manifest.json")
def manifest():
    return send_from_directory("static", "manifest.json", mimetype="application/manifest+json")

@app.route("/sw.js")
def service_worker():
    response = send_from_directory("static/js", "sw.js", mimetype="application/javascript")
    response.headers["Cache-Control"] = "no-cache"
    return response

# ---------------------------------------------------------------------------
# Auth API
# ---------------------------------------------------------------------------
@app.route("/api/auth/login", methods=["POST"])
def auth_login():
    data = request.get_json(silent=True) or {}
    username = data.get("username", "").strip()
    password = data.get("password", "").strip()

    if not username or not password:
        return jsonify(error="Username and password required"), 400

    conn = get_db()
    user_row = conn.execute("SELECT * FROM users WHERE LOWER(username) = LOWER(?) OR LOWER(vpa) = LOWER(?)", (username, username)).fetchone()
    conn.close()

    if not user_row or not check_password_hash(user_row["password_hash"], password):
        log_audit("LOGIN_FAILED", f"Invalid credentials for '{username}'")
        return jsonify(error="Invalid username or password"), 401

    session["user_id"] = user_row["id"]
    session["username"] = user_row["username"]
    session["role"] = user_row["role"]

    log_audit("LOGIN_SUCCESS", f"User logged in: {user_row['username']} ({user_row['role']})", user_row["id"], user_row["username"])

    user_data = {
        "id": user_row["id"],
        "username": user_row["username"],
        "name": user_row["name"],
        "vpa": user_row["vpa"],
        "role": user_row["role"],
        "balance": user_row["balance"],
        "pub_key": user_row["pub_key"]
    }
    return jsonify(status="ok", user=user_data)

@app.route("/api/auth/logout", methods=["POST"])
def auth_logout():
    user = get_current_user()
    if user:
        log_audit("LOGOUT", f"User logged out: {user['username']}", user["id"], user["username"])
    session.clear()
    return jsonify(status="ok")

@app.route("/api/auth/me", methods=["GET"])
def auth_me():
    user = get_current_user()
    if not user:
        return jsonify(error="Unauthenticated"), 401
    return jsonify(status="ok", user=user)

@app.route("/api/auth/users/public", methods=["GET"])
def auth_users_public():
    """Return public directory of registered demo accounts and their public keys."""
    conn = get_db()
    rows = conn.execute("SELECT username, name, vpa, role, pub_key FROM users ORDER BY id ASC").fetchall()
    conn.close()
    return jsonify(users=[dict(r) for r in rows])

# ---------------------------------------------------------------------------
# User Isolated Data API
# ---------------------------------------------------------------------------
@app.route("/api/user/transactions", methods=["GET"])
def user_transactions():
    user = get_current_user()
    if not user:
        return jsonify(error="Unauthenticated"), 401

    conn = get_db()
    vpa = user["vpa"]
    cur = conn.cursor()

    payer_txs = [dict(r) for r in cur.execute("SELECT *, 'payer' as role_side FROM payer_transactions WHERE payer = ? OR payee = ? ORDER BY id DESC", (vpa, vpa)).fetchall()]
    merchant_txs = [dict(r) for r in cur.execute("SELECT *, 'merchant' as role_side FROM merchant_transactions WHERE payer = ? OR payee = ? ORDER BY id DESC", (vpa, vpa)).fetchall()]
    conn.close()

    return jsonify(status="ok", transactions=payer_txs + merchant_txs)

# ---------------------------------------------------------------------------
# Admin API
# ---------------------------------------------------------------------------
@app.route("/api/admin/users", methods=["GET"])
def admin_users():
    user = get_current_user()
    if not user or user["role"] != "admin":
        return jsonify(error="Forbidden: Admin access required"), 403

    conn = get_db()
    rows = conn.execute("SELECT id, username, name, vpa, role, balance, pub_key, created_at FROM users ORDER BY id ASC").fetchall()
    conn.close()
    return jsonify(status="ok", users=[dict(r) for r in rows])

@app.route("/api/admin/audit", methods=["GET"])
def admin_audit():
    user = get_current_user()
    if not user or user["role"] != "admin":
        return jsonify(error="Forbidden: Admin access required"), 403

    conn = get_db()
    rows = conn.execute("SELECT * FROM audit_logs ORDER BY id DESC LIMIT 200").fetchall()
    conn.close()
    return jsonify(status="ok", audit_logs=[dict(r) for r in rows])

# ---------------------------------------------------------------------------
# Cryptographic Validation & Identity Binding
# ---------------------------------------------------------------------------
def identity(rec):
    return f"{rec['pub']}:{rec['n']}"

def validate(rec, conn=None):
    required = {"v", "payer", "payee", "amt", "n", "t", "pub", "sig"}
    if not isinstance(rec, dict) or not required.issubset(rec) or rec["v"] != "1":
        raise ValueError("invalid voucher schema or version")
    for field in ("payer", "payee"):
        value = rec[field]
        if not isinstance(value, str) or not 1 <= len(value) <= 100 or "|" in value or any(ord(c) < 32 for c in value):
            raise ValueError("invalid party")
    for field, limit in (("amt", 1000000), ("n", 2**53-1), ("t", 2**53-1)):
        if type(rec[field]) is not int or not 1 <= rec[field] <= limit:
            raise ValueError("invalid " + field)
    try:
        pub = base64.b64decode(rec["pub"], validate=True)
        sig = base64.b64decode(rec["sig"], validate=True)
        if len(pub) != 32 or len(sig) != 64 or base64.b64encode(pub).decode() != rec["pub"] or base64.b64encode(sig).decode() != rec["sig"]:
            raise ValueError("invalid key encoding")
        canonical = f"{rec['payer']}|{rec['payee']}|{rec['amt']}|{rec['n']}|{rec['t']}".encode("utf-8")
        Ed25519PublicKey.from_public_bytes(pub).verify(sig, canonical)
    except (ValueError, TypeError, binascii.Error) as exc:
        raise ValueError("invalid key or signature") from exc
    except Exception as exc:
        raise ValueError("invalid signature") from exc

    # Enforce Key Binding for registered demo identities:
    # If payer is one of the registered accounts, the voucher public key MUST match the registered bound key!
    if rec["payer"] in ("sender@airupi", "receiver@airupi", "merchant@airupi", "admin@airupi"):
        close_after = False
        try:
            if conn is None:
                conn = get_db()
                close_after = True
            user_row = conn.execute("SELECT pub_key FROM users WHERE vpa = ?", (rec["payer"],)).fetchone()
            if user_row and user_row["pub_key"] != rec["pub"]:
                raise ValueError(f"unauthorized public key for registered identity {rec['payer']}")
        finally:
            if close_after and conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass

def sync(role):
    data = request.get_json(silent=True)
    if request.content_length and request.content_length > 100000:
        return jsonify(error="batch too large"), 413
    if not isinstance(data, dict) or not isinstance(data.get("records"), list) or len(data["records"]) > 100:
        return jsonify(error="records must be an array of at most 100"), 400
    device = data.get("deviceId", "UNKNOWN")
    if not isinstance(device, str) or len(device) > 100:
        return jsonify(error="invalid deviceId"), 400
    results = []
    conn = get_db()
    try:
        conn.execute("BEGIN IMMEDIATE")
        for rec in data["records"]:
            try:
                validate(rec, conn=conn)
                row = conn.execute(f"SELECT * FROM {role}_transactions WHERE pub_key=? AND nonce=?", (rec["pub"], rec["n"])).fetchone()
                if row:
                    same = all(row[col] == rec[field] for col, field in (("payer", "payer"), ("payee", "payee"), ("amount", "amt"), ("timestamp", "t"), ("signature", "sig")))
                    status = "already_received" if same else "conflict"
                else:
                    conn.execute(f"INSERT INTO {role}_transactions (device_id,payer,payee,amount,nonce,timestamp,pub_key,signature,received_at) VALUES (?,?,?,?,?,?,?,?,?)",
                                 (device, rec["payer"], rec["payee"], rec["amt"], rec["n"], rec["t"], rec["pub"], rec["sig"], int(time.time())))
                    status = "received"
                    log_audit("VOUCHER_RECEIVED", f"{role.upper()} voucher #{rec['n']} of INR {rec['amt']} from {rec['payer']} on {device}", conn=conn)
                results.append({"identity": identity(rec), "status": status})
            except (ValueError, TypeError, KeyError) as exc:
                ident = identity(rec) if isinstance(rec, dict) and isinstance(rec.get("pub"), str) and type(rec.get("n")) is int else None
                results.append({"identity": ident, "status": "rejected", "reason": str(exc)})
                log_audit("VOUCHER_REJECTED", f"Rejected {role} record {ident}: {str(exc)}", conn=conn)
        conn.commit()
    finally:
        conn.close()
    return jsonify(results=results)

# ---------------------------------------------------------------------------
# Sync API: Payer
# ---------------------------------------------------------------------------
@app.route("/api/sync/payer", methods=["POST"])
def sync_payer():
    return sync("payer")

# ---------------------------------------------------------------------------
# Sync API: Merchant
# ---------------------------------------------------------------------------
@app.route("/api/sync/merchant", methods=["POST"])
def sync_merchant():
    return sync("merchant")

# ---------------------------------------------------------------------------
# Reconciliation API: compare payer and merchant observations
# ---------------------------------------------------------------------------
@app.route("/api/reconciliation")
def reconciliation():
    conn = get_db()
    try:
        payer = {(r["pub_key"], r["nonce"]): r for r in conn.execute("SELECT * FROM payer_transactions")}
        merchant = {(r["pub_key"], r["nonce"]): r for r in conn.execute("SELECT * FROM merchant_transactions")}
    finally:
        conn.close()
    results = []
    for pub, nonce in sorted(payer.keys() | merchant.keys()):
        a, b = payer.get((pub, nonce)), merchant.get((pub, nonce))
        status = "missing_payer" if not a else "missing_merchant" if not b else "reconciled" if all(a[k] == b[k] for k in ("payer", "payee", "amount", "timestamp", "signature")) else "conflict"
        results.append({
            "identity": f"{pub}:{nonce}",
            "status": status
        })
    return jsonify(results=results)

@app.route("/api/ledger/full", methods=["GET"])
def get_full_ledger():
    try:
        conn = get_db()
        cur = conn.cursor()

        cur.execute("SELECT * FROM payer_transactions ORDER BY id DESC")
        payer_data = [dict(row) for row in cur.fetchall()]

        cur.execute("SELECT * FROM merchant_transactions ORDER BY id DESC")
        merchant_data = [dict(row) for row in cur.fetchall()]

        conn.close()

        return jsonify({
            "status": "SUCCESS",
            "database": SYNC_DB,
            "payers": payer_data,
            "merchants": merchant_data
        })

    except Exception as e:
        return jsonify({
            "status": "ERROR",
            "error_message": str(e)
        }), 500

# ---------------------------------------------------------------------------
if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)
