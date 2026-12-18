import os
import sqlite3
import time
import base64
import binascii
import hashlib
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey, Ed25519PrivateKey
from flask import Flask, request, jsonify, render_template, send_from_directory, session
from werkzeug.security import generate_password_hash, check_password_hash

LEGACY_COMPROMISED_SECRETS = {
    "airupi-demo-dev-secret-key-2026-auth-prod",
}


def require_secret_key() -> str:
    """Require an explicit, non-compromised session signing secret at startup."""
    secret = os.environ.get("AIRUPI_SECRET_KEY", "").strip()
    if len(secret) < 32 or secret in LEGACY_COMPROMISED_SECRETS:
        raise RuntimeError(
            "AIRUPI_SECRET_KEY must be set to a strong, non-default secret of at least 32 characters."
        )
    return secret


IS_PRODUCTION = os.environ.get("AIRUPI_ENV", "").strip().lower() == "production"
ALLOW_DEMO_ACCOUNTS = os.environ.get(
    "AIRUPI_DEMO_ACCOUNTS", "0" if IS_PRODUCTION else "1"
).strip().lower() in ("1", "true", "yes")
try:
    _raw_init_bal = int(os.environ.get("AIRUPI_INITIAL_BALANCE", "10000"))
except ValueError:
    _raw_init_bal = 10000
DEFAULT_INITIAL_BALANCE = 0 if IS_PRODUCTION else max(0, _raw_init_bal)

app = Flask(__name__, template_folder="templates")
app.secret_key = require_secret_key()
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = IS_PRODUCTION or (
    os.environ.get("AIRUPI_SESSION_SECURE", "").strip().lower() in ("1", "true", "yes")
)
app.config["TEMPLATES_AUTO_RELOAD"] = True

@app.after_request
def add_security_headers(response):
    """Enforce strict CSP, framing, MIME, and cache-control headers."""
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        "font-src 'self' https://fonts.gstatic.com; "
        "img-src 'self' data: blob:; "
        "connect-src 'self'; "
        "object-src 'none'; "
        "base-uri 'self'; "
        "frame-ancestors 'none'; "
        "form-action 'self'"
    )
    if request.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
        response.headers["Pragma"] = "no-cache"
        response.headers["Expires"] = "0"
    return response


@app.errorhandler(400)
@app.errorhandler(404)
@app.errorhandler(405)
@app.errorhandler(413)
@app.errorhandler(500)
def handle_api_errors(err):
    """Return consistent non-leaking JSON errors for API routes."""
    code = getattr(err, "code", 500) or 500
    if request.path.startswith("/api/"):
        msg = getattr(err, "description", "Request failed") if code < 500 else "Internal server error"
        return jsonify(error=msg), code
    return err

# ---------------------------------------------------------------------------
# Database: browser-side sync ledger (separate from npci_server.py's bank.db)
# ---------------------------------------------------------------------------
SYNC_DB = os.environ.get("AIRUPI_SYNC_DB", "airupi_sync.db")

def get_db():
    """Get a database connection with foreign keys and busy timeout enabled."""
    db_path = os.environ.get("AIRUPI_SYNC_DB", "airupi_sync.db")
    conn = sqlite3.connect(db_path, timeout=15.0)
    conn.execute("PRAGMA busy_timeout=15000")
    conn.execute("PRAGMA foreign_keys=ON")
    conn.row_factory = sqlite3.Row
    return conn

def get_user_seed(username: str) -> bytes:
    """Deterministically derive a 32-byte Ed25519 seed for demo accounts only."""
    if not ALLOW_DEMO_ACCOUNTS:
        raise RuntimeError("Deterministic demo seeds are disabled when demo accounts are disabled.")
    return hashlib.sha256(f"airupi_seed_{username}".encode("utf-8")).digest()

def get_user_pubkey_b64(username: str) -> str:
    """Return base64-encoded Ed25519 public key derived from demo seed."""
    priv = Ed25519PrivateKey.from_private_bytes(get_user_seed(username))
    return base64.b64encode(priv.public_key().public_bytes_raw()).decode("ascii")

def parse_ed25519_pubkey(pub_key: str) -> str:
    """Validate canonical base64 encoding of a 32-byte Ed25519 public key."""
    if not isinstance(pub_key, str) or len(pub_key) != 44:
        raise ValueError("invalid public key length")
    try:
        raw = base64.b64decode(pub_key, validate=True)
        if len(raw) != 32 or base64.b64encode(raw).decode("ascii") != pub_key:
            raise ValueError("non-canonical public key encoding")
        Ed25519PublicKey.from_public_bytes(raw)
    except Exception as exc:
        raise ValueError("invalid Ed25519 public key") from exc
    return pub_key

def init_sync_db():
    """Create and migrate the sync ledger, users, settlement, and audit tables."""
    conn = get_db()
    c = conn.cursor()
    try:
        c.execute("PRAGMA journal_mode=WAL")
    except sqlite3.Error:
        pass
    c.execute("BEGIN IMMEDIATE")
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
            submitted_by INTEGER REFERENCES users(id),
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
            submitted_by INTEGER REFERENCES users(id),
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
            key_bound INTEGER NOT NULL DEFAULT 1,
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
    c.execute("""
        CREATE TABLE IF NOT EXISTS settlements (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            pub_key TEXT NOT NULL,
            nonce INTEGER NOT NULL,
            payer_vpa TEXT NOT NULL,
            payee_vpa TEXT NOT NULL,
            amount_rupees INTEGER NOT NULL,
            amount_paise INTEGER NOT NULL,
            settled_at INTEGER NOT NULL,
            status TEXT NOT NULL,
            retry_count INTEGER NOT NULL DEFAULT 0,
            last_attempt_at INTEGER,
            failure_reason TEXT,
            UNIQUE(pub_key, nonce)
        )
    """)

    c.execute("""
        CREATE TABLE IF NOT EXISTS pending_payment_locks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            payer_id INTEGER NOT NULL REFERENCES users(id),
            payer_vpa TEXT NOT NULL,
            payee_vpa TEXT NOT NULL,
            tx_id TEXT NOT NULL,
            pub_key TEXT NOT NULL,
            nonce INTEGER NOT NULL,
            amount INTEGER NOT NULL,
            created_at INTEGER NOT NULL,
            updated_at INTEGER NOT NULL,
            status TEXT NOT NULL DEFAULT 'PENDING',
            release_reason TEXT,
            UNIQUE(pub_key, nonce)
        )
    """)
    c.execute("""
        CREATE UNIQUE INDEX IF NOT EXISTS idx_one_active_pending_payer
        ON pending_payment_locks(payer_id) WHERE status = 'PENDING'
    """)
    c.execute("""
        CREATE INDEX IF NOT EXISTS idx_pending_locks_vpa_status
        ON pending_payment_locks(LOWER(payer_vpa), status)
    """)

    # Backward-compatible non-destructive migrations for pre-existing databases
    for table in ("payer_transactions", "merchant_transactions"):
        cols = {row[1] for row in c.execute(f"PRAGMA table_info({table})").fetchall()}
        if "submitted_by" not in cols:
            c.execute(f"ALTER TABLE {table} ADD COLUMN submitted_by INTEGER REFERENCES users(id)")
        if "tx_id" not in cols:
            c.execute(f"ALTER TABLE {table} ADD COLUMN tx_id TEXT")
        c.execute(f"CREATE INDEX IF NOT EXISTS idx_{table}_payer ON {table}(LOWER(payer))")
        c.execute(f"CREATE INDEX IF NOT EXISTS idx_{table}_payee ON {table}(LOWER(payee))")
        c.execute(f"CREATE INDEX IF NOT EXISTS idx_{table}_tx_id ON {table}(tx_id)")

    user_cols = {row[1] for row in c.execute("PRAGMA table_info(users)").fetchall()}
    if "key_bound" not in user_cols:
        c.execute("ALTER TABLE users ADD COLUMN key_bound INTEGER NOT NULL DEFAULT 1")

    sett_cols = {row[1] for row in c.execute("PRAGMA table_info(settlements)").fetchall()}
    if "retry_count" not in sett_cols:
        c.execute("ALTER TABLE settlements ADD COLUMN retry_count INTEGER NOT NULL DEFAULT 0")
    if "last_attempt_at" not in sett_cols:
        c.execute("ALTER TABLE settlements ADD COLUMN last_attempt_at INTEGER")
    if "failure_reason" not in sett_cols:
        c.execute("ALTER TABLE settlements ADD COLUMN failure_reason TEXT")
    c.execute("CREATE INDEX IF NOT EXISTS idx_settlements_status ON settlements(status)")

    if ALLOW_DEMO_ACCOUNTS:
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
                INSERT OR IGNORE INTO users (username, password_hash, name, vpa, role, balance, pub_key, key_bound, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?)
            """, (uname, pwd_hash, name, vpa, role, bal, pub, now))

    conn.commit()
    conn.close()

init_sync_db()

# ---------------------------------------------------------------------------
# Authoritative Atomic Settlement Engine (Integer Paise & Rupees)
# ---------------------------------------------------------------------------
def process_settlements(conn=None):
    """
    Atomically settle matching authenticated payer/merchant vouchers.
    Requires both sides to be authenticated and key-bound to registered users.
    Failed insufficient-funds attempts record a retryable 'failed_insufficient_funds'
    state without blocking future recovery once funded, while 'settled' rows are final.
    """
    close_after = False
    manage_tx = False
    if conn is None:
        conn = get_db()
        close_after = True
    try:
        if not conn.in_transaction:
            conn.execute("BEGIN IMMEDIATE")
            manage_tx = True
        cur = conn.cursor()
        # Detect cross-table conflicting signed payloads sharing (pub_key, nonce)
        conflict_rows = cur.execute("""
            SELECT p.pub_key, p.nonce, p.payer, p.payee, p.amount,
                   sender.id AS payer_id, sender.vpa AS sender_vpa
            FROM payer_transactions p
            INNER JOIN merchant_transactions m
                ON p.pub_key = m.pub_key AND p.nonce = m.nonce
            LEFT JOIN users sender
                ON LOWER(sender.vpa) = LOWER(p.payer)
            WHERE NOT (
                p.payer = m.payer
                AND p.payee = m.payee
                AND p.amount = m.amount
                AND p.timestamp = m.timestamp
                AND p.signature = m.signature
            )
              AND NOT EXISTS (
                SELECT 1 FROM settlements s
                WHERE s.pub_key = p.pub_key AND s.nonce = p.nonce AND s.status = 'settled'
            )
        """).fetchall()
        now_conflict = int(time.time())
        for crow in conflict_rows:
            conn.execute("""
                INSERT INTO settlements (
                    pub_key, nonce, payer_vpa, payee_vpa, amount_rupees, amount_paise,
                    settled_at, status, retry_count, last_attempt_at, failure_reason
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 'conflict', 1, ?, ?)
                ON CONFLICT(pub_key, nonce) DO UPDATE SET
                    status = 'conflict',
                    last_attempt_at = excluded.last_attempt_at,
                    failure_reason = excluded.failure_reason
                WHERE settlements.status != 'settled'
            """, (
                crow["pub_key"], crow["nonce"], crow["payer"], crow["payee"],
                crow["amount"], crow["amount"] * 100, now_conflict, now_conflict,
                "Conflicting payer and merchant voucher observations",
            ))
            conn.execute(
                "UPDATE pending_payment_locks SET status = 'REJECTED', release_reason = 'conflict', updated_at = ? WHERE pub_key = ? AND nonce = ? AND status = 'PENDING'",
                (now_conflict, crow["pub_key"], crow["nonce"]),
            )

        query = """
            SELECT p.pub_key, p.nonce, p.payer, p.payee, p.amount,
                   sender.id AS payer_id, sender.vpa AS sender_vpa,
                   recipient.id AS payee_id, recipient.vpa AS recipient_vpa
            FROM payer_transactions p
            INNER JOIN merchant_transactions m
                ON p.pub_key = m.pub_key AND p.nonce = m.nonce
            INNER JOIN users sender
                ON sender.id = p.submitted_by
               AND LOWER(sender.vpa) = LOWER(p.payer)
               AND sender.pub_key = p.pub_key
            INNER JOIN users recipient
                ON recipient.id = m.submitted_by
               AND LOWER(recipient.vpa) = LOWER(m.payee)
            LEFT JOIN settlements existing_s
                ON existing_s.pub_key = p.pub_key AND existing_s.nonce = p.nonce
            WHERE p.payer = m.payer
              AND p.payee = m.payee
              AND p.amount = m.amount
              AND p.timestamp = m.timestamp
              AND p.signature = m.signature
              AND sender.id <> recipient.id
              AND sender.role <> 'admin'
              AND recipient.role <> 'admin'
              AND (existing_s.status IS NULL OR existing_s.status NOT IN ('settled', 'conflict', 'rejected_superseded'))
            ORDER BY p.id ASC
        """
        pending = cur.execute(query).fetchall()
        while pending:
            deferred = []
            credited_ids = set()
            settled_any = False
            for tx in pending:
                pub_key = tx["pub_key"]
                nonce = tx["nonce"]
                payer_id = tx["payer_id"]
                payee_id = tx["payee_id"]
                payer_vpa = tx["sender_vpa"]
                payee_vpa = tx["recipient_vpa"]
                amt_rupees = tx["amount"]
                amt_paise = amt_rupees * 100
                now = int(time.time())

                payer_row = conn.execute("SELECT id, balance FROM users WHERE id = ?", (payer_id,)).fetchone()
                if not payer_row:
                    continue

                if payer_row["balance"] < amt_rupees:
                    deferred.append(tx)
                    continue

                # Atomic balance transfer bounded by sender's live balance inside BEGIN IMMEDIATE
                debit_cur = conn.execute(
                    "UPDATE users SET balance = balance - ? WHERE id = ? AND balance >= ?",
                    (amt_rupees, payer_id, amt_rupees),
                )
                if debit_cur.rowcount != 1:
                    raise RuntimeError("Atomic payer debit failed due to concurrent balance change")

                credit_cur = conn.execute(
                    "UPDATE users SET balance = balance + ? WHERE id = ?",
                    (amt_rupees, payee_id),
                )
                if credit_cur.rowcount != 1:
                    raise RuntimeError("Atomic payee credit failed")

                settle_cur = conn.execute("""
                    INSERT INTO settlements (
                        pub_key, nonce, payer_vpa, payee_vpa, amount_rupees, amount_paise,
                        settled_at, status, retry_count, last_attempt_at, failure_reason
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, 'settled', 0, ?, NULL)
                    ON CONFLICT(pub_key, nonce) DO UPDATE SET
                        payer_vpa = excluded.payer_vpa,
                        payee_vpa = excluded.payee_vpa,
                        amount_rupees = excluded.amount_rupees,
                        amount_paise = excluded.amount_paise,
                        settled_at = excluded.settled_at,
                        status = 'settled',
                        last_attempt_at = excluded.last_attempt_at,
                        failure_reason = NULL
                    WHERE settlements.status != 'settled'
                """, (pub_key, nonce, payer_vpa, payee_vpa, amt_rupees, amt_paise, now, now))
                if settle_cur.rowcount != 1:
                    raise RuntimeError("Duplicate settlement attempt blocked")

                conn.execute(
                    "UPDATE pending_payment_locks SET status = 'SETTLED', release_reason = 'settled', updated_at = ? WHERE pub_key = ? AND nonce = ?",
                    (now, pub_key, nonce),
                )

                settled_any = True
                credited_ids.add(payee_id)
                log_audit(
                    "SETTLEMENT_COMPLETED",
                    f"Settled ₹{amt_rupees} from {payer_vpa} to {payee_vpa}",
                    user_id=payer_id,
                    username=payer_vpa,
                    conn=conn,
                )

            if settled_any and any(tx["payer_id"] in credited_ids for tx in deferred):
                pending = deferred
                continue

            now = int(time.time())
            for tx in deferred:
                payer_row = conn.execute("SELECT balance FROM users WHERE id = ?", (tx["payer_id"],)).fetchone()
                avail = payer_row["balance"] if payer_row else 0
                reason = f"Insufficient funds for {tx['sender_vpa']}: available ₹{avail}, required ₹{tx['amount']}"
                conn.execute("""
                    INSERT INTO settlements (
                        pub_key, nonce, payer_vpa, payee_vpa, amount_rupees, amount_paise,
                        settled_at, status, retry_count, last_attempt_at, failure_reason
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, 'failed_insufficient_funds', 1, ?, ?)
                    ON CONFLICT(pub_key, nonce) DO UPDATE SET
                        payer_vpa = excluded.payer_vpa,
                        payee_vpa = excluded.payee_vpa,
                        amount_rupees = excluded.amount_rupees,
                        amount_paise = excluded.amount_paise,
                        settled_at = excluded.settled_at,
                        status = 'failed_insufficient_funds',
                        retry_count = settlements.retry_count + 1,
                        last_attempt_at = excluded.last_attempt_at,
                        failure_reason = excluded.failure_reason
                    WHERE settlements.status != 'settled'
                """, (tx["pub_key"], tx["nonce"], tx["sender_vpa"], tx["recipient_vpa"], tx["amount"], tx["amount"] * 100, now, now, reason))
                conn.execute(
                    "UPDATE pending_payment_locks SET status = 'REJECTED', release_reason = 'failed_insufficient_funds', updated_at = ? WHERE pub_key = ? AND nonce = ? AND status = 'PENDING'",
                    (now, tx["pub_key"], tx["nonce"]),
                )
                log_audit(
                    "SETTLEMENT_FAILED_INSUFFICIENT_FUNDS",
                    reason,
                    user_id=tx["payer_id"],
                    username=tx["sender_vpa"],
                    conn=conn,
                )
            break

        if manage_tx or close_after:
            conn.commit()
    except Exception:
        if conn is not None and conn.in_transaction:
            conn.rollback()
        raise
    finally:
        if close_after and conn is not None:
            try:
                conn.close()
            except Exception:
                pass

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
    """Get the currently authenticated user from the server-verified session."""
    user_id = session.get("user_id")
    if not user_id:
        return None
    close_after = False
    try:
        if conn is None:
            conn = get_db()
            close_after = True
        row = conn.execute(
            "SELECT id, username, name, vpa, role, balance, pub_key, key_bound FROM users WHERE id = ?",
            (user_id,),
        ).fetchone()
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
@app.route("/api/auth/register", methods=["POST"])
def auth_register():
    data = request.get_json(silent=True) or {}
    name = (data.get("name") or "").strip() if isinstance(data.get("name"), str) else ""
    username = (data.get("username") or "").strip().lower() if isinstance(data.get("username"), str) else ""
    password = (data.get("password") or "").strip() if isinstance(data.get("password"), str) else ""
    pub_key = (data.get("pub_key") or "").strip() if isinstance(data.get("pub_key"), str) else ""

    if not name or len(name) < 2 or len(name) > 60 or any(ord(c) < 32 or c in "<>" for c in name):
        return jsonify(error="Name must be 2-60 safe characters"), 400
    if not username or len(username) < 3 or len(username) > 30 or not username.isascii() or not username.replace("_", "").isalnum():
        return jsonify(error="Username must be 3-30 ASCII alphanumeric characters"), 400
    if username in ("admin", "root", "system"):
        return jsonify(error="This username is reserved"), 400
    if not password or len(password) < 6 or len(password) > 128:
        return jsonify(error="Password must be between 6 and 128 characters"), 400

    key_bound = 0
    if pub_key:
        try:
            pub_key = parse_ed25519_pubkey(pub_key)
        except ValueError:
            return jsonify(error="Invalid Ed25519 public key"), 400
        key_bound = 1
    else:
        # API registrations without a client device key get a receive-only placeholder public key
        # until a device key is explicitly enrolled once with password + proof-of-possession.
        priv = Ed25519PrivateKey.generate()
        pub_key = base64.b64encode(priv.public_key().public_bytes_raw()).decode("ascii")

    vpa = f"{username}@airupi"
    conn = get_db()
    try:
        conn.execute("BEGIN IMMEDIATE")
        existing = conn.execute(
            "SELECT id FROM users WHERE LOWER(username) = LOWER(?) OR LOWER(vpa) = LOWER(?)",
            (username, vpa),
        ).fetchone()
        if existing:
            conn.rollback()
            return jsonify(error="Username or VPA already registered"), 409

        existing_pub = conn.execute("SELECT id FROM users WHERE pub_key = ?", (pub_key,)).fetchone()
        if existing_pub:
            conn.rollback()
            return jsonify(error="Public key is already bound to another account"), 409

        pwd_hash = generate_password_hash(password)
        initial_balance = DEFAULT_INITIAL_BALANCE
        now = int(time.time())

        cur = conn.cursor()
        cur.execute("""
            INSERT INTO users (username, password_hash, name, vpa, role, balance, pub_key, key_bound, created_at)
            VALUES (?, ?, ?, ?, 'user', ?, ?, ?, ?)
        """, (username, pwd_hash, name, vpa, initial_balance, pub_key, key_bound, now))
        new_id = cur.lastrowid
        conn.commit()
    except Exception:
        if conn.in_transaction:
            conn.rollback()
        raise
    finally:
        conn.close()

    session.clear()
    session["user_id"] = new_id
    session["username"] = username
    session["role"] = "user"

    log_audit("REGISTER_SUCCESS", f"New user registered: {username} ({vpa})", new_id, username)

    user_data = {
        "id": new_id,
        "username": username,
        "name": name,
        "vpa": vpa,
        "role": "user",
        "balance": initial_balance,
        "pub_key": pub_key,
        "key_bound": bool(key_bound),
    }
    return jsonify(
        status="ok",
        user=user_data,
        pending_lock=None,
        has_pending_payment=False,
    ), 201

@app.route("/api/auth/enroll-key", methods=["POST"])
def auth_enroll_key():
    user = get_current_user()
    if not user:
        return jsonify(error="Unauthenticated"), 401
    data = request.get_json(silent=True) or {}
    pub_key = (data.get("pub_key") or "").strip() if isinstance(data.get("pub_key"), str) else ""
    try:
        pub_key = parse_ed25519_pubkey(pub_key)
    except ValueError:
        return jsonify(error="Invalid Ed25519 public key"), 400

    conn = get_db()
    try:
        conn.execute("BEGIN IMMEDIATE")
        owner = conn.execute("SELECT id FROM users WHERE pub_key = ? AND id != ?", (pub_key, user["id"])).fetchone()
        if owner:
            conn.rollback()
            log_audit("KEY_ENROLLMENT_BLOCKED", f"Public key collision for {user['username']}", user["id"], user["username"])
            return jsonify(error="Public key is already registered to another account"), 409

        row = conn.execute(
            "SELECT password_hash, pub_key, key_bound FROM users WHERE id = ?",
            (user["id"],),
        ).fetchone()
        if not row:
            conn.rollback()
            return jsonify(error="User not found"), 404

        if row["key_bound"]:
            if pub_key == row["pub_key"]:
                conn.rollback()
                return jsonify(status="ok", pub_key=pub_key)
            conn.rollback()
            log_audit("KEY_ENROLLMENT_BLOCKED", f"Attempted key replacement on bound account {user['username']}", user["id"], user["username"])
            return jsonify(error="Device public key replacement is disabled for bound accounts"), 409

        # First-time device key binding for accounts registered without a client public key
        # requires account password re-verification and Ed25519 proof-of-possession.
        password = (data.get("password") or "").strip() if isinstance(data.get("password"), str) else ""
        sig_b64 = (data.get("sig") or "").strip() if isinstance(data.get("sig"), str) else ""
        if not password or not check_password_hash(row["password_hash"], password):
            conn.rollback()
            log_audit("KEY_ENROLLMENT_BLOCKED", f"Invalid password during initial key enrollment for {user['username']}", user["id"], user["username"])
            return jsonify(error="Current password verification required for key enrollment"), 403

        try:
            sig = base64.b64decode(sig_b64, validate=True)
            if len(sig) != 64:
                raise ValueError("invalid signature length")
            pub_raw = base64.b64decode(pub_key, validate=True)
            challenge = f"ENROLL:{user['vpa']}:{pub_key}".encode("utf-8")
            Ed25519PublicKey.from_public_bytes(pub_raw).verify(sig, challenge)
        except Exception:
            conn.rollback()
            return jsonify(error="Valid Ed25519 proof-of-possession signature is required"), 400

        conn.execute("UPDATE users SET pub_key = ?, key_bound = 1 WHERE id = ?", (pub_key, user["id"]))
        conn.commit()
    except Exception:
        if conn.in_transaction:
            conn.rollback()
        raise
    finally:
        conn.close()

    log_audit("KEY_ENROLLED", f"Enrolled public key for user {user['username']}", user["id"], user["username"])
    return jsonify(status="ok", pub_key=pub_key)

@app.route("/api/auth/login", methods=["POST"])
def auth_login():
    data = request.get_json(silent=True) or {}
    username = (data.get("username") or "").strip() if isinstance(data.get("username"), str) else ""
    password = (data.get("password") or "").strip() if isinstance(data.get("password"), str) else ""

    if not username or not password or len(password) > 128:
        return jsonify(error="Valid username and password required"), 400

    conn = get_db()
    user_row = conn.execute(
        "SELECT * FROM users WHERE LOWER(username) = LOWER(?) OR LOWER(vpa) = LOWER(?)",
        (username, username),
    ).fetchone()
    conn.close()

    if not user_row or not check_password_hash(user_row["password_hash"], password):
        safe_uname = "".join(c for c in username[:40] if ord(c) >= 32)
        log_audit("LOGIN_FAILED", f"Invalid credentials for '{safe_uname}'")
        return jsonify(error="Invalid username or password"), 401

    session.clear()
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
        "pub_key": user_row["pub_key"],
        "key_bound": bool(user_row["key_bound"]),
    }
    if ALLOW_DEMO_ACCOUNTS and user_row["username"] in ("admin", "sender", "receiver", "merchant", "rishi"):
        try:
            if user_row["pub_key"] == get_user_pubkey_b64(user_row["username"]):
                user_data["demo_seed"] = base64.b64encode(get_user_seed(user_row["username"])).decode("ascii")
        except Exception:
            pass
    conn = get_db()
    try:
        process_settlements(conn=conn)
        pending_lock = get_active_pending_lock(conn, user_row["id"], user_row["vpa"])
    finally:
        conn.close()

    return jsonify(
        status="ok",
        user=user_data,
        pending_lock=pending_lock,
        has_pending_payment=bool(pending_lock),
    )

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
    user["key_bound"] = bool(user["key_bound"])
    conn = get_db()
    try:
        process_settlements(conn=conn)
        pending_lock = get_active_pending_lock(conn, user["id"], user["vpa"])
    finally:
        conn.close()
    return jsonify(
        status="ok",
        user=user,
        pending_lock=pending_lock,
        has_pending_payment=bool(pending_lock),
    )

@app.route("/api/auth/users/public", methods=["GET"])
def auth_users_public():
    """Return authenticated recipient directory without exposing account keys."""
    user = get_current_user()
    if not user:
        return jsonify(error="Unauthenticated"), 401
    conn = get_db()
    rows = conn.execute(
        "SELECT name, vpa, role FROM users WHERE role != 'admin' ORDER BY id ASC"
    ).fetchall()
    conn.close()
    return jsonify(users=[dict(r) for r in rows])

# ---------------------------------------------------------------------------
# User Isolated Data & Strict Single-Pending-Payment Lock API
# ---------------------------------------------------------------------------
TERMINAL_SETTLEMENT_STATUSES = (
    "settled",
    "conflict",
    "failed_insufficient_funds",
    "rejected_insufficient_funds",
    "rejected_superseded",
)


def get_active_pending_lock(conn, payer_id: int, payer_vpa: str):
    """Return the authoritative active unresolved outgoing payment for payer, or None."""
    row = conn.execute(
        """
        SELECT l.payer_id, l.payer_vpa, l.payee_vpa, l.tx_id, l.pub_key, l.nonce,
               l.amount, l.created_at, l.updated_at, l.status,
               s.status AS settlement_status,
               p.id AS payer_tx_id, m.id AS merchant_tx_id
        FROM pending_payment_locks l
        LEFT JOIN settlements s ON s.pub_key = l.pub_key AND s.nonce = l.nonce
        LEFT JOIN payer_transactions p ON p.pub_key = l.pub_key AND p.nonce = l.nonce
        LEFT JOIN merchant_transactions m ON m.pub_key = l.pub_key AND m.nonce = l.nonce
        WHERE l.payer_id = ? AND l.status = 'PENDING'
        LIMIT 1
        """,
        (payer_id,),
    ).fetchone()
    if row:
        if row["settlement_status"] in TERMINAL_SETTLEMENT_STATUSES:
            return None
        tx_status = "awaiting_recipient"
        if row["payer_tx_id"] and row["merchant_tx_id"]:
            tx_status = "reconciled"
        elif not row["payer_tx_id"]:
            tx_status = "pending_lock"
        return {
            "tx_id": row["tx_id"],
            "pub_key": row["pub_key"],
            "nonce": row["nonce"],
            "payer_vpa": row["payer_vpa"],
            "payee_vpa": row["payee_vpa"],
            "amount": row["amount"],
            "created_at": row["created_at"],
            "status": "PENDING",
            "server_tx_status": row["settlement_status"] or tx_status,
        }

    # Fallback check for any unresolved legacy/direct payer_transactions row
    legacy = conn.execute(
        """
        SELECT p.pub_key, p.nonce, p.payer, p.payee, p.amount, p.timestamp, p.signature,
               p.received_at, p.tx_id, m.id AS merchant_tx_id, s.status AS settlement_status,
               m.payer AS m_payer, m.payee AS m_payee, m.amount AS m_amount,
               m.timestamp AS m_timestamp, m.signature AS m_signature
        FROM payer_transactions p
        LEFT JOIN merchant_transactions m ON m.pub_key = p.pub_key AND m.nonce = p.nonce
        LEFT JOIN settlements s ON s.pub_key = p.pub_key AND s.nonce = p.nonce
        WHERE LOWER(p.payer) = LOWER(?) AND p.submitted_by IS NOT NULL
        ORDER BY p.id DESC
        """,
        (payer_vpa,),
    ).fetchall()
    for r in legacy:
        if r["settlement_status"] in TERMINAL_SETTLEMENT_STATUSES:
            continue
        if r["merchant_tx_id"] is not None and not (
            r["payer"] == r["m_payer"]
            and r["payee"] == r["m_payee"]
            and r["amount"] == r["m_amount"]
            and r["timestamp"] == r["m_timestamp"]
            and r["signature"] == r["m_signature"]
        ):
            continue
        computed_id = r["tx_id"] or compute_tx_id({
            "v": "1", "payer": r["payer"], "payee": r["payee"], "amt": r["amount"],
            "n": r["nonce"], "t": r["timestamp"], "pub": r["pub_key"], "sig": r["signature"],
        })
        return {
            "tx_id": computed_id,
            "pub_key": r["pub_key"],
            "nonce": r["nonce"],
            "payer_vpa": r["payer"],
            "payee_vpa": r["payee"],
            "amount": r["amount"],
            "created_at": r["received_at"],
            "status": "PENDING",
            "server_tx_status": "reconciled" if r["merchant_tx_id"] else "awaiting_recipient",
        }
    return None


def compute_pending_outgoing(conn, vpa: str) -> int:
    """Compute active unsettled outgoing amount reserved by payer_transactions / active lock without double-counting."""
    rows = conn.execute("""
        SELECT p.pub_key, p.nonce, p.amount, p.payer, p.payee, p.timestamp, p.signature,
               m.payer AS m_payer, m.payee AS m_payee, m.amount AS m_amount,
               m.timestamp AS m_timestamp, m.signature AS m_signature,
               s.status AS s_status
        FROM payer_transactions p
        LEFT JOIN merchant_transactions m
            ON m.pub_key = p.pub_key AND m.nonce = p.nonce
        LEFT JOIN settlements s
            ON s.pub_key = p.pub_key AND s.nonce = p.nonce
        WHERE LOWER(p.payer) = LOWER(?)
          AND p.submitted_by IS NOT NULL
    """, (vpa,)).fetchall()
    seen_keys = set()
    total = 0
    for r in rows:
        seen_keys.add((r["pub_key"], r["nonce"]))
        if r["s_status"] in TERMINAL_SETTLEMENT_STATUSES:
            continue
        if r["m_signature"] is not None and not (
            r["payer"] == r["m_payer"]
            and r["payee"] == r["m_payee"]
            and r["amount"] == r["m_amount"]
            and r["timestamp"] == r["m_timestamp"]
            and r["signature"] == r["m_signature"]
        ):
            continue
        total += r["amount"]

    lock_rows = conn.execute("""
        SELECT l.pub_key, l.nonce, l.amount, s.status AS s_status
        FROM pending_payment_locks l
        LEFT JOIN settlements s ON s.pub_key = l.pub_key AND s.nonce = l.nonce
        WHERE LOWER(l.payer_vpa) = LOWER(?) AND l.status = 'PENDING'
    """, (vpa,)).fetchall()
    for lr in lock_rows:
        if (lr["pub_key"], lr["nonce"]) in seen_keys:
            continue
        if lr["s_status"] in TERMINAL_SETTLEMENT_STATUSES:
            continue
        total += lr["amount"]
    return total


@app.route("/api/user/transactions", methods=["GET"])
def user_transactions():
    user = get_current_user()
    if not user:
        return jsonify(error="Unauthenticated"), 401

    conn = get_db()
    try:
        vpa = user["vpa"]

        # Process any pending or retryable settlements atomically before reading snapshot
        process_settlements(conn=conn)

        conn.execute("BEGIN")
        cur = conn.cursor()

        u_row = conn.execute("SELECT balance FROM users WHERE id = ?", (user["id"],)).fetchone()
        current_balance = u_row["balance"] if u_row else user["balance"]
        pending_outgoing = compute_pending_outgoing(conn, vpa)
        available_balance = max(0, current_balance - pending_outgoing)

        payer_txs = [
            dict(r)
            for r in cur.execute(
                "SELECT *, 'payer' as role_side FROM payer_transactions WHERE LOWER(payer) = LOWER(?) OR LOWER(payee) = LOWER(?) ORDER BY id DESC",
                (vpa, vpa),
            ).fetchall()
        ]
        merchant_txs = [
            dict(r)
            for r in cur.execute(
                "SELECT *, 'merchant' as role_side FROM merchant_transactions WHERE LOWER(payer) = LOWER(?) OR LOWER(payee) = LOWER(?) ORDER BY id DESC",
                (vpa, vpa),
            ).fetchall()
        ]

        settlement_map = {
            (r["pub_key"], r["nonce"]): r["status"]
            for r in cur.execute("SELECT pub_key, nonce, status FROM settlements").fetchall()
        }
        payer_map = {
            (r["pub_key"], r["nonce"]): r
            for r in cur.execute("SELECT pub_key, nonce, payer, payee, amount, timestamp, signature FROM payer_transactions").fetchall()
        }
        merchant_map = {
            (r["pub_key"], r["nonce"]): r
            for r in cur.execute("SELECT pub_key, nonce, payer, payee, amount, timestamp, signature FROM merchant_transactions").fetchall()
        }

        all_txs = []
        seen = set()
        for tx in payer_txs + merchant_txs:
            key = (tx["pub_key"], tx["nonce"])
            if key in seen:
                continue
            seen.add(key)
            p_obs = payer_map.get(key)
            m_obs = merchant_map.get(key)
            if key in settlement_map:
                tx["status"] = settlement_map[key]
            elif p_obs and m_obs:
                same_obs = all(
                    p_obs[k] == m_obs[k] for k in ("payer", "payee", "amount", "timestamp", "signature")
                )
                tx["status"] = "reconciled" if same_obs else "conflict"
            elif p_obs and not m_obs:
                tx["status"] = "awaiting_recipient"
            elif m_obs and not p_obs:
                tx["status"] = "awaiting_payer"
            else:
                tx["status"] = "pending"
            all_txs.append(tx)

        pending_lock = get_active_pending_lock(conn, user["id"], vpa)
        for tx in all_txs:
            if not tx.get("tx_id"):
                tx["tx_id"] = compute_tx_id({
                    "v": "1",
                    "payer": tx["payer"],
                    "payee": tx["payee"],
                    "amt": tx["amount"],
                    "n": tx["nonce"],
                    "t": tx["timestamp"],
                    "pub": tx["pub_key"],
                    "sig": tx["signature"],
                })
        all_txs.sort(key=lambda x: x["timestamp"], reverse=True)
        conn.commit()
    finally:
        conn.close()

    return jsonify(
        status="ok",
        balance=current_balance,
        pending_outgoing=pending_outgoing,
        available_balance=available_balance,
        pending_lock=pending_lock,
        has_pending_payment=bool(pending_lock),
        transactions=all_txs,
    )


@app.route("/api/payments/pending", methods=["GET"])
def payments_pending_status():
    """Return authoritative single-pending-payment lock state for the authenticated user."""
    user = get_current_user()
    if not user:
        return jsonify(error="Unauthenticated"), 401
    if user["role"] == "admin":
        return jsonify(error="Forbidden: Admin accounts cannot hold payment locks"), 403

    conn = get_db()
    try:
        process_settlements(conn=conn)
        conn.execute("BEGIN")
        u_row = conn.execute("SELECT balance FROM users WHERE id = ?", (user["id"],)).fetchone()
        balance = u_row["balance"] if u_row else user["balance"]
        pending_outgoing = compute_pending_outgoing(conn, user["vpa"])
        active_payment = get_active_pending_lock(conn, user["id"], user["vpa"])
        conn.commit()
    finally:
        conn.close()

    return jsonify(
        status="ok",
        locked=bool(active_payment),
        active_payment=active_payment,
        balance=balance,
        pending_outgoing=pending_outgoing,
        available_balance=max(0, balance - pending_outgoing),
    )


@app.route("/api/payments/pending/lock", methods=["POST"])
def payments_acquire_pending_lock():
    """Atomically acquire the strict single-pending-payment lock for a payer's new QR."""
    user = get_current_user()
    if not user:
        return jsonify(error="Unauthenticated"), 401
    if user["role"] == "admin":
        return jsonify(error="Forbidden: Admin accounts cannot originate payments"), 403

    data = request.get_json(silent=True) or {}
    rec = data.get("voucher")
    device = data.get("deviceId", "WEB-PWA")
    if not isinstance(device, str) or not device or len(device) > 100 or any(ord(c) < 32 for c in device):
        return jsonify(error="invalid deviceId"), 400
    if not isinstance(rec, dict):
        return jsonify(error="voucher payload required"), 400

    conn = get_db()
    try:
        conn.execute("BEGIN IMMEDIATE")
        process_settlements(conn=conn)
        try:
            payer_row, _ = validate(rec, conn=conn)
        except (ValueError, TypeError, KeyError) as exc:
            conn.rollback()
            log_audit("PENDING_LOCK_REJECTED", f"Invalid voucher in lock request: {exc}", user["id"], user["username"], conn=None)
            return jsonify(error=str(exc), code="INVALID_VOUCHER"), 400

        if user["id"] != payer_row["id"]:
            conn.rollback()
            return jsonify(error="Authenticated participant does not match voucher payer", code="UNAUTHORIZED_PAYER"), 403

        tx_id = compute_tx_id(rec)
        client_tx_id = rec.get("tx_id") or rec.get("txId")
        if client_tx_id is not None and client_tx_id != tx_id:
            conn.rollback()
            return jsonify(error="Mismatched transaction identifier", code="INVALID_TX_ID"), 400

        sett_row = conn.execute(
            "SELECT status FROM settlements WHERE pub_key = ? AND nonce = ?",
            (rec["pub"], rec["n"]),
        ).fetchone()
        if sett_row and sett_row["status"] in TERMINAL_SETTLEMENT_STATUSES:
            conn.rollback()
            return jsonify(error=f"Voucher already resolved ({sett_row['status']})", code="ALREADY_RESOLVED"), 409

        active_lock = get_active_pending_lock(conn, payer_row["id"], payer_row["vpa"])
        if active_lock:
            if active_lock["pub_key"] == rec["pub"] and active_lock["nonce"] == rec["n"] and active_lock["tx_id"] == tx_id:
                conn.execute(
                    "INSERT INTO payer_transactions (device_id,payer,payee,amount,nonce,timestamp,pub_key,signature,received_at,submitted_by,tx_id) VALUES (?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(pub_key, nonce) DO NOTHING",
                    (device, rec["payer"], rec["payee"], rec["amt"], rec["n"], rec["t"], rec["pub"], rec["sig"], int(time.time()), user["id"], tx_id),
                )
                process_settlements(conn=conn)
                refreshed = get_active_pending_lock(conn, payer_row["id"], payer_row["vpa"])
                conn.commit()
                return jsonify(status="ok", locked=bool(refreshed), idempotent=True, active_payment=refreshed or active_lock, tx_id=tx_id)
            conn.rollback()
            log_audit(
                "PENDING_PAYMENT_LOCK_BLOCKED",
                f"Blocked duplicate QR request for {payer_row['vpa']}; active lock {active_lock['tx_id'][:12]}",
                user["id"],
                user["username"],
            )
            return jsonify(
                error="An active unresolved payment already exists. Wait for server SETTLED or REJECTED confirmation.",
                code="PENDING_PAYMENT_LOCKED",
                locked=True,
                active_payment=active_lock,
            ), 409

        live_bal = conn.execute("SELECT balance FROM users WHERE id = ?", (payer_row["id"],)).fetchone()["balance"]
        pending_out = compute_pending_outgoing(conn, payer_row["vpa"])
        avail = max(0, live_bal - pending_out)
        if rec["amt"] > avail:
            conn.rollback()
            log_audit(
                "PENDING_LOCK_INSUFFICIENT_FUNDS",
                f"Rejected QR lock of ₹{rec['amt']} for {payer_row['vpa']} (available ₹{avail})",
                user["id"],
                user["username"],
            )
            return jsonify(
                error=f"Insufficient available balance (₹{avail} available, ₹{rec['amt']} requested)",
                code="INSUFFICIENT_BALANCE",
                available_balance=avail,
            ), 400

        now = int(time.time())
        conn.execute(
            "UPDATE settlements SET status = 'rejected_superseded', failure_reason = 'Superseded by new payer payment' WHERE LOWER(payer_vpa) = LOWER(?) AND status IN ('failed_insufficient_funds', 'rejected_insufficient_funds')",
            (payer_row["vpa"],),
        )
        conn.execute(
            """
            INSERT INTO pending_payment_locks (
                payer_id, payer_vpa, payee_vpa, tx_id, pub_key, nonce, amount, created_at, updated_at, status, release_reason
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'PENDING', NULL)
            """,
            (payer_row["id"], rec["payer"], rec["payee"], tx_id, rec["pub"], rec["n"], rec["amt"], now, now),
        )
        conn.execute(
            "INSERT INTO payer_transactions (device_id,payer,payee,amount,nonce,timestamp,pub_key,signature,received_at,submitted_by,tx_id) VALUES (?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(pub_key, nonce) DO NOTHING",
            (device, rec["payer"], rec["payee"], rec["amt"], rec["n"], rec["t"], rec["pub"], rec["sig"], now, user["id"], tx_id),
        )
        process_settlements(conn=conn)
        refreshed = get_active_pending_lock(conn, payer_row["id"], payer_row["vpa"])
        log_audit(
            "PENDING_PAYMENT_LOCKED",
            f"Locked single pending payment #{rec['n']} (INR {rec['amt']}) from {rec['payer']} to {rec['payee']}",
            user["id"],
            user["username"],
            conn=conn,
        )
        conn.commit()
        return jsonify(
            status="ok",
            locked=bool(refreshed),
            active_payment=refreshed,
            tx_id=tx_id,
        )
    except sqlite3.IntegrityError:
        if conn.in_transaction:
            conn.rollback()
        existing = get_active_pending_lock(conn, user["id"], user["vpa"])
        return jsonify(
            error="Concurrent pending payment lock conflict. Wait for active payment resolution.",
            code="PENDING_PAYMENT_LOCKED",
            locked=bool(existing),
            active_payment=existing,
        ), 409
    except Exception:
        if conn.in_transaction:
            conn.rollback()
        raise
    finally:
        conn.close()

@app.route("/api/settlement/process", methods=["POST"])
def settlement_process():
    user = get_current_user()
    if not user:
        return jsonify(error="Unauthenticated"), 401
    if user["role"] != "admin":
        log_audit("ADMIN_ACCESS_DENIED", f"Non-admin {user['username']} attempted /api/settlement/process", user["id"], user["username"])
        return jsonify(error="Forbidden: Admin access required"), 403
    conn = get_db()
    try:
        process_settlements(conn=conn)
        return jsonify(status="ok")
    finally:
        conn.close()

# ---------------------------------------------------------------------------
# Admin API
# ---------------------------------------------------------------------------
@app.route("/api/admin/users", methods=["GET"])
def admin_users():
    user = get_current_user()
    if not user or user["role"] != "admin":
        if user:
            log_audit("ADMIN_ACCESS_DENIED", f"Non-admin {user['username']} attempted /api/admin/users", user["id"], user["username"])
        return jsonify(error="Forbidden: Admin access required"), 403

    conn = get_db()
    rows = conn.execute("SELECT id, username, name, vpa, role, balance, pub_key, key_bound, created_at FROM users ORDER BY id ASC").fetchall()
    conn.close()
    return jsonify(status="ok", users=[dict(r) for r in rows])

@app.route("/api/admin/audit", methods=["GET"])
def admin_audit():
    user = get_current_user()
    if not user or user["role"] != "admin":
        if user:
            log_audit("ADMIN_ACCESS_DENIED", f"Non-admin {user['username']} attempted /api/admin/audit", user["id"], user["username"])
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


def compute_tx_id(rec) -> str:
    """Compute canonical cryptographic SHA-256 transaction identifier over signed fields."""
    payload = f"{rec['v']}|{rec['payer']}|{rec['payee']}|{rec['amt']}|{rec['n']}|{rec['t']}|{rec['pub']}|{rec['sig']}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()

def validate(rec, conn=None):
    required = {"v", "payer", "payee", "amt", "n", "t", "pub", "sig"}
    if not isinstance(rec, dict) or not required.issubset(rec) or rec["v"] != "1":
        raise ValueError("invalid voucher schema or version")
    for field in ("payer", "payee"):
        value = rec[field]
        if (
            not isinstance(value, str)
            or not 1 <= len(value) <= 100
            or any(ord(c) < 32 or c.isspace() or c in "|<>\"'`" for c in value)
        ):
            raise ValueError("invalid party")
    for field, limit in (("amt", 1000000), ("n", 2**53 - 1), ("t", 2**53 - 1)):
        if type(rec[field]) is not int or not 1 <= rec[field] <= limit:
            raise ValueError("invalid " + field)
    if rec["t"] > int(time.time()) + 300:
        raise ValueError("voucher timestamp too far in the future")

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

    # Enforce uniform registered identity and exact public-key ownership for every participant.
    close_after = conn is None
    if close_after:
        conn = get_db()
    try:
        payer_row = conn.execute(
            "SELECT id, vpa, role, balance, pub_key, key_bound FROM users WHERE LOWER(vpa) = LOWER(?)",
            (rec["payer"],),
        ).fetchone()
        payee_row = conn.execute(
            "SELECT id, vpa, role FROM users WHERE LOWER(vpa) = LOWER(?)",
            (rec["payee"],),
        ).fetchone()
        if not payer_row:
            raise ValueError(f"unregistered payer identity {rec['payer']}")
        if payer_row["role"] == "admin":
            raise ValueError("admin account cannot act as payer")
        if payer_row["pub_key"] != rec["pub"]:
            raise ValueError(f"unauthorized public key for registered identity {rec['payer']}")
        if not payee_row:
            raise ValueError(f"unregistered recipient identity {rec['payee']}")
        if payee_row["role"] == "admin":
            raise ValueError("admin account cannot receive vouchers")
        if payer_row["id"] == payee_row["id"]:
            raise ValueError("payer and recipient cannot be the same account")
        return payer_row, payee_row
    finally:
        if close_after and conn is not None:
            try:
                conn.close()
            except Exception:
                pass

def sync(role):
    if role not in ("payer", "merchant"):
        return jsonify(error="invalid sync role"), 400
    user = get_current_user()
    if not user:
        return jsonify(error="Unauthenticated"), 401
    if user["role"] == "admin":
        return jsonify(error="Forbidden: Admin accounts cannot sync payment vouchers"), 403

    raw_body = request.get_data(cache=True)
    if (request.content_length and request.content_length > 100000) or len(raw_body) > 100000:
        return jsonify(error="batch too large"), 413

    data = request.get_json(silent=True)
    if not isinstance(data, dict) or not isinstance(data.get("records"), list) or len(data["records"]) > 100:
        return jsonify(error="records must be an array of at most 100"), 400
    device = data.get("deviceId", "UNKNOWN")
    if not isinstance(device, str) or len(device) > 100 or any(ord(c) < 32 for c in device):
        return jsonify(error="invalid deviceId"), 400

    results = []
    conn = get_db()
    try:
        conn.execute("BEGIN IMMEDIATE")
        for rec in data["records"]:
            try:
                payer_row, payee_row = validate(rec, conn=conn)
                tx_id = compute_tx_id(rec)
                client_tx_id = rec.get("tx_id") or rec.get("txId")
                if client_tx_id is not None and client_tx_id != tx_id:
                    raise ValueError("mismatched client transaction identifier")
                expected_user_id = payer_row["id"] if role == "payer" else payee_row["id"]
                if user["id"] != expected_user_id:
                    raise ValueError("authenticated participant does not match voucher " + ("payer" if role == "payer" else "recipient"))

                row = conn.execute(
                    f"SELECT * FROM {role}_transactions WHERE pub_key=? AND nonce=?",
                    (rec["pub"], rec["n"]),
                ).fetchone()
                if row:
                    same = all(
                        row[col] == rec[field]
                        for col, field in (("payer", "payer"), ("payee", "payee"), ("amount", "amt"), ("timestamp", "t"), ("signature", "sig"))
                    )
                    if same:
                        if row["submitted_by"] is None:
                            conn.execute(
                                f"UPDATE {role}_transactions SET submitted_by = ?, tx_id = COALESCE(tx_id, ?) WHERE pub_key = ? AND nonce = ? AND submitted_by IS NULL",
                                (user["id"], tx_id, rec["pub"], rec["n"]),
                            )
                        elif row["submitted_by"] != user["id"]:
                            raise ValueError("voucher ownership conflict on retry")
                        status = "already_received"
                    else:
                        status = "conflict"
                        log_audit(
                            "VOUCHER_CONFLICT",
                            f"Conflicting {role} voucher for {identity(rec)} submitted by {user['username']}",
                            user_id=user["id"],
                            username=user["username"],
                            conn=conn,
                        )
                else:
                    if role == "payer":
                        active_lock = get_active_pending_lock(conn, payer_row["id"], payer_row["vpa"])
                        if active_lock and (active_lock["pub_key"], active_lock["nonce"]) != (rec["pub"], rec["n"]):
                            log_audit(
                                "PENDING_PAYMENT_LIMIT_BLOCKED",
                                f"Rejected second concurrent unresolved voucher #{rec['n']} for {payer_row['vpa']}; active lock #{active_lock['nonce']}",
                                user["id"],
                                user["username"],
                                conn=conn,
                            )
                            raise ValueError("Active unresolved payment exists; wait for SETTLED or REJECTED confirmation")
                        now_sync = int(time.time())
                        conn.execute(
                            "UPDATE settlements SET status = 'rejected_superseded', failure_reason = 'Superseded by new payer payment' WHERE LOWER(payer_vpa) = LOWER(?) AND NOT (pub_key = ? AND nonce = ?) AND status IN ('failed_insufficient_funds', 'rejected_insufficient_funds')",
                            (payer_row["vpa"], rec["pub"], rec["n"]),
                        )
                        conn.execute(
                            """
                            INSERT INTO pending_payment_locks (
                                payer_id, payer_vpa, payee_vpa, tx_id, pub_key, nonce, amount, created_at, updated_at, status, release_reason
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'PENDING', NULL)
                            ON CONFLICT(pub_key, nonce) DO NOTHING
                            """,
                            (payer_row["id"], rec["payer"], rec["payee"], tx_id, rec["pub"], rec["n"], rec["amt"], now_sync, now_sync),
                        )
                    conn.execute(
                        f"INSERT INTO {role}_transactions (device_id,payer,payee,amount,nonce,timestamp,pub_key,signature,received_at,submitted_by,tx_id) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                        (device, rec["payer"], rec["payee"], rec["amt"], rec["n"], rec["t"], rec["pub"], rec["sig"], int(time.time()), user["id"], tx_id),
                    )
                    status = "received"
                    log_audit(
                        "VOUCHER_RECEIVED",
                        f"{role.upper()} voucher #{rec['n']} of INR {rec['amt']} from {rec['payer']} on {device}",
                        user_id=user["id"],
                        username=user["username"],
                        conn=conn,
                    )
                    if role == "payer":
                        pending_out = compute_pending_outgoing(conn, payer_row["vpa"])
                        live_bal = conn.execute("SELECT balance FROM users WHERE id = ?", (payer_row["id"],)).fetchone()["balance"]
                        if pending_out > live_bal:
                            log_audit(
                                "OVERSPEND_RISK_DETECTED",
                                f"Pending outgoing ₹{pending_out} exceeds balance ₹{live_bal} for {payer_row['vpa']}",
                                user_id=payer_row["id"],
                                username=payer_row["vpa"],
                                conn=conn,
                            )
                results.append({"identity": identity(rec), "tx_id": tx_id, "pub_key": rec["pub"], "nonce": rec["n"], "status": status})
            except (ValueError, TypeError, KeyError) as exc:
                ident = identity(rec) if isinstance(rec, dict) and isinstance(rec.get("pub"), str) and type(rec.get("n")) is int else None
                results.append({"identity": ident, "status": "rejected", "reason": str(exc)})
                log_audit(
                    "VOUCHER_REJECTED",
                    f"Rejected {role} record {ident}: {str(exc)}",
                    user_id=user["id"],
                    username=user["username"],
                    conn=conn,
                )

        # Atomically settle any matching authenticated vouchers in the same BEGIN IMMEDIATE transaction
        process_settlements(conn=conn)
        # Attach authoritative settlement statuses to each result entry so callers know immediately
        for res_item in results:
            if "pub_key" in res_item and "nonce" in res_item:
                s_row = conn.execute(
                    "SELECT status, failure_reason FROM settlements WHERE pub_key = ? AND nonce = ?",
                    (res_item.pop("pub_key"), res_item.pop("nonce")),
                ).fetchone()
                if s_row:
                    res_item["settlement_status"] = s_row["status"]
                    if s_row["failure_reason"]:
                        res_item["settlement_reason"] = s_row["failure_reason"]
                else:
                    res_item["settlement_status"] = "pending" if res_item["status"] in ("received", "already_received") else res_item["status"]
        conn.commit()
    except Exception:
        if conn.in_transaction:
            conn.rollback()
        raise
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
# Reconciliation API: compare payer and merchant observations (Admin Only)
# ---------------------------------------------------------------------------
@app.route("/api/reconciliation")
def reconciliation():
    user = get_current_user()
    if not user:
        return jsonify(error="Unauthenticated"), 401
    if user["role"] != "admin":
        log_audit("ADMIN_ACCESS_DENIED", f"Non-admin {user['username']} attempted /api/reconciliation", user["id"], user["username"])
        return jsonify(error="Forbidden: Admin access required"), 403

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
    user = get_current_user()
    if not user:
        return jsonify(error="Unauthenticated"), 401
    if user["role"] != "admin":
        log_audit("ADMIN_ACCESS_DENIED", f"Non-admin {user['username']} attempted /api/ledger/full", user["id"], user["username"])
        return jsonify(error="Forbidden: Admin access required"), 403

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
            "database": "configured",
            "payers": payer_data,
            "merchants": merchant_data
        })

    except Exception:
        return jsonify({
            "status": "ERROR",
            "error_message": "Internal server error"
        }), 500

# ---------------------------------------------------------------------------
if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)
