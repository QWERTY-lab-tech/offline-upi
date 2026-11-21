import os
import sqlite3
import time
import base64
import binascii
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from flask import Flask, request, jsonify, render_template, send_from_directory

app = Flask(__name__, template_folder="templates")
# Same-origin PWA; cross-origin posting is intentionally disabled.

# ---------------------------------------------------------------------------
# Database: browser-side sync ledger (separate from npci_server.py's bank.db)
# ---------------------------------------------------------------------------
SYNC_DB = os.environ.get("AIRUPI_SYNC_DB", "airupi_sync.db")

def get_db():
    """Get a database connection with WAL mode and foreign keys enabled."""
    conn = sqlite3.connect(SYNC_DB)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    conn.row_factory = sqlite3.Row
    return conn

def init_sync_db():
    """Create the sync ledger tables if they don't exist."""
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
    conn.commit()
    conn.close()

init_sync_db()

# ---------------------------------------------------------------------------
# Routes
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

def identity(rec):
    return f"{rec['pub']}:{rec['n']}"

def validate(rec):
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
                validate(rec)
                row = conn.execute(f"SELECT * FROM {role}_transactions WHERE pub_key=? AND nonce=?", (rec["pub"], rec["n"])).fetchone()
                if row:
                    same = all(row[col] == rec[field] for col, field in (("payer", "payer"), ("payee", "payee"), ("amount", "amt"), ("timestamp", "t"), ("signature", "sig")))
                    status = "already_received" if same else "conflict"
                else:
                    conn.execute(f"INSERT INTO {role}_transactions (device_id,payer,payee,amount,nonce,timestamp,pub_key,signature,received_at) VALUES (?,?,?,?,?,?,?,?,?)",
                                 (device, rec["payer"], rec["payee"], rec["amt"], rec["n"], rec["t"], rec["pub"], rec["sig"], int(time.time())))
                    status = "received"
                results.append({"identity": identity(rec), "status": status})
            except (ValueError, TypeError, KeyError) as exc:
                results.append({"identity": identity(rec) if isinstance(rec, dict) and isinstance(rec.get("pub"), str) and type(rec.get("n")) is int else None,
                                "status": "rejected", "reason": str(exc)})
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
# Ledger API: read all synced transactions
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
        results.append({"identity": f"{pub}:{nonce}", "status": status})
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
