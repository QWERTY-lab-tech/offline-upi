import os
import json
import secrets
import sqlite3
import threading
import time
import base64
import binascii
import hashlib
from urllib.parse import urlparse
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
ALLOW_LEGACY_V1 = os.environ.get(
    "AIRUPI_ALLOW_LEGACY_V1", "0" if IS_PRODUCTION else "1"
).strip().lower() in ("1", "true", "yes")
try:
    SETTLEMENT_GRACE_SECONDS = max(0, min(3600, int(os.environ.get("AIRUPI_SETTLEMENT_GRACE_SECONDS", "0"))))
except ValueError:
    SETTLEMENT_GRACE_SECONDS = 0

CUSTOMER_ROLES = frozenset({"user", "sender", "receiver"})
NON_WALLET_ROLES = frozenset({"admin", "bank_operator"})
ASSIGNABLE_ROLES = frozenset({"user", "merchant", "bank_operator"})
RESERVED_USERNAMES = frozenset({"admin", "root", "system", "bank", "operator"})
try:
    _raw_init_bal = int(os.environ.get("AIRUPI_INITIAL_BALANCE", "10000"))
except ValueError:
    _raw_init_bal = 10000
DEFAULT_INITIAL_BALANCE = 0 if IS_PRODUCTION else max(0, _raw_init_bal)
try:
    VOUCHER_EXPIRY_SECONDS = max(30, min(3600, int(os.environ.get("AIRUPI_VOUCHER_EXPIRY_SECONDS", "300"))))
except ValueError:
    VOUCHER_EXPIRY_SECONDS = 300
try:
    OFFLINE_PER_VOUCHER_CAP = max(1, min(1000000, int(os.environ.get("AIRUPI_PER_VOUCHER_CAP", "5000"))))
except ValueError:
    OFFLINE_PER_VOUCHER_CAP = 5000
try:
    OFFLINE_SPENDING_LIMIT = max(1, min(1000000, int(os.environ.get("AIRUPI_OFFLINE_LIMIT", "10000"))))
except ValueError:
    OFFLINE_SPENDING_LIMIT = 10000
try:
    _raw_reg_limit = int(os.environ.get("AIRUPI_REG_RATE_LIMIT", "60"))
except ValueError:
    _raw_reg_limit = 60
REG_RATE_LIMIT = max(1, min(1000, _raw_reg_limit))
PIN_MAX_FAILURES = 5
PIN_LOCK_SECONDS = 60


class SlidingWindowLimiter:
    """Thread-safe bounded in-memory sliding-window rate limiter for auth endpoints."""

    def __init__(self, max_keys: int = 2048):
        self._lock = threading.Lock()
        self._buckets = {}
        self._max_keys = max_keys

    def _prune_locked(self, now: float, window_seconds: int):
        if len(self._buckets) < self._max_keys:
            return
        cutoff = now - max(window_seconds, 60)
        expired_keys = [k for k, vals in self._buckets.items() if not vals or vals[-1] <= cutoff]
        for k in expired_keys:
            self._buckets.pop(k, None)
        while len(self._buckets) >= self._max_keys:
            oldest_key = next(iter(self._buckets), None)
            if oldest_key is None:
                break
            self._buckets.pop(oldest_key, None)

    def is_limited(self, key: str, limit: int, window_seconds: int = 60) -> bool:
        now = time.time()
        cutoff = now - window_seconds
        with self._lock:
            hits = [t for t in self._buckets.get(key, []) if t > cutoff]
            if hits:
                self._buckets[key] = hits
            else:
                self._buckets.pop(key, None)
            return len(hits) >= limit

    def allow(self, key: str, limit: int, window_seconds: int = 60) -> bool:
        now = time.time()
        cutoff = now - window_seconds
        with self._lock:
            self._prune_locked(now, window_seconds)
            hits = [t for t in self._buckets.get(key, []) if t > cutoff]
            if len(hits) >= limit:
                self._buckets[key] = hits
                return False
            hits.append(now)
            self._buckets[key] = hits
            return True

    def reset(self, key: str):
        with self._lock:
            self._buckets.pop(key, None)


_RATE_LIMITER = SlidingWindowLimiter()


def ensure_csrf_token() -> str:
    tok = session.get("csrf_token")
    if not tok:
        tok = secrets.token_urlsafe(24)
        session["csrf_token"] = tok
    return tok


def is_valid_upi_pin(pin) -> bool:
    return isinstance(pin, str) and pin.isascii() and pin.isdigit() and 4 <= len(pin) <= 6


app = Flask(__name__, template_folder="templates")
app.secret_key = require_secret_key()
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = IS_PRODUCTION or (
    os.environ.get("AIRUPI_SESSION_SECURE", "").strip().lower() in ("1", "true", "yes")
)
app.config["TEMPLATES_AUTO_RELOAD"] = True


@app.before_request
def enforce_csrf_and_origin():
    """Reject cross-site mutating browser requests to /api/* endpoints."""
    if request.method in ("POST", "PUT", "PATCH", "DELETE") and request.path.startswith("/api/"):
        sec_fetch = (request.headers.get("Sec-Fetch-Site") or "").strip().lower()
        if sec_fetch == "cross-site":
            return jsonify(error="Cross-site request blocked"), 403
        origin = request.headers.get("Origin")
        if origin:
            origin_host = urlparse(origin).netloc.lower()
            if origin_host and origin_host != request.host.lower():
                return jsonify(error="Origin mismatch rejected"), 403
            expected_tok = session.get("csrf_token")
            if expected_tok and request.path not in ("/api/auth/login", "/api/auth/register"):
                provided = request.headers.get("X-CSRF-Token")
                if provided is not None and not secrets.compare_digest(provided, expected_tok):
                    return jsonify(error="Invalid CSRF token"), 403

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
    if "upi_pin_hash" not in user_cols:
        c.execute("ALTER TABLE users ADD COLUMN upi_pin_hash TEXT")
    if "pin_failed_attempts" not in user_cols:
        c.execute("ALTER TABLE users ADD COLUMN pin_failed_attempts INTEGER NOT NULL DEFAULT 0")
    if "pin_locked_until" not in user_cols:
        c.execute("ALTER TABLE users ADD COLUMN pin_locked_until INTEGER NOT NULL DEFAULT 0")
    if "is_flagged" not in user_cols:
        c.execute("ALTER TABLE users ADD COLUMN is_flagged INTEGER NOT NULL DEFAULT 0")
    if "flag_reason" not in user_cols:
        c.execute("ALTER TABLE users ADD COLUMN flag_reason TEXT")
    if "flagged_at" not in user_cols:
        c.execute("ALTER TABLE users ADD COLUMN flagged_at INTEGER")
    if "offline_limit" not in user_cols:
        c.execute(f"ALTER TABLE users ADD COLUMN offline_limit INTEGER NOT NULL DEFAULT {OFFLINE_SPENDING_LIMIT}")
    if "account_status" not in user_cols:
        c.execute("ALTER TABLE users ADD COLUMN account_status TEXT NOT NULL DEFAULT 'active'")

    c.execute("""
        CREATE TABLE IF NOT EXISTS merchant_requests (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL REFERENCES users(id),
            business_name TEXT NOT NULL,
            reason TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'pending',
            created_at INTEGER NOT NULL,
            reviewed_by INTEGER REFERENCES users(id),
            reviewed_at INTEGER,
            review_note TEXT
        )
    """)
    c.execute("CREATE INDEX IF NOT EXISTS idx_merchant_requests_status ON merchant_requests(status)")

    lock_cols = {row[1] for row in c.execute("PRAGMA table_info(pending_payment_locks)").fetchall()}
    if "state" not in lock_cols:
        c.execute("ALTER TABLE pending_payment_locks ADD COLUMN state TEXT")
    if "expires_at" not in lock_cols:
        c.execute("ALTER TABLE pending_payment_locks ADD COLUMN expires_at INTEGER")
    if "idempotency_key" not in lock_cols:
        c.execute("ALTER TABLE pending_payment_locks ADD COLUMN idempotency_key TEXT")
    if "merchant_receipt_json" not in lock_cols:
        c.execute("ALTER TABLE pending_payment_locks ADD COLUMN merchant_receipt_json TEXT")
    if "reservation_version" not in lock_cols:
        c.execute("ALTER TABLE pending_payment_locks ADD COLUMN reservation_version INTEGER NOT NULL DEFAULT 1")
    c.execute("""
        CREATE UNIQUE INDEX IF NOT EXISTS idx_pending_locks_idempotency
        ON pending_payment_locks(idempotency_key) WHERE idempotency_key IS NOT NULL
    """)

    sett_cols = {row[1] for row in c.execute("PRAGMA table_info(settlements)").fetchall()}
    if "retry_count" not in sett_cols:
        c.execute("ALTER TABLE settlements ADD COLUMN retry_count INTEGER NOT NULL DEFAULT 0")
    if "last_attempt_at" not in sett_cols:
        c.execute("ALTER TABLE settlements ADD COLUMN last_attempt_at INTEGER")
    if "failure_reason" not in sett_cols:
        c.execute("ALTER TABLE settlements ADD COLUMN failure_reason TEXT")
    if "tx_id" not in sett_cols:
        c.execute("ALTER TABLE settlements ADD COLUMN tx_id TEXT")
    if "receipt_json" not in sett_cols:
        c.execute("ALTER TABLE settlements ADD COLUMN receipt_json TEXT")
    if "settled_by_role" not in sett_cols:
        c.execute("ALTER TABLE settlements ADD COLUMN settled_by_role TEXT")
    c.execute("CREATE INDEX IF NOT EXISTS idx_settlements_status ON settlements(status)")

    if ALLOW_DEMO_ACCOUNTS:
        existing_users = set(row[0] for row in c.execute("SELECT username FROM users").fetchall())
        demo_accounts = [
            ("admin", "admin123", "NPCI Switch Admin", "admin@airupi", "admin", 0),
            ("bank", "bank123", "Demo Bank Operator", "bank@airupi", "bank_operator", 0),
            ("sender", "sender123", "Aarav Sharma (Sender)", "sender@airupi", "sender", 15000),
            ("receiver", "receiver123", "Priya Patel (Receiver)", "receiver@airupi", "receiver", 5000),
            ("merchant", "merchant123", "Kiran Supermarket", "merchant@airupi", "merchant", 50000),
            ("rishi", "rishi123", "Rishi (Demo Payer)", "rishi@airupi", "sender", 10000)
        ]
        now = int(time.time())
        demo_pin_hash = generate_password_hash("1234")
        for uname, pwd, name, vpa, role, bal in demo_accounts:
            if uname in existing_users:
                c.execute(
                    "UPDATE users SET upi_pin_hash = ? WHERE username = ? AND upi_pin_hash IS NULL",
                    (demo_pin_hash, uname),
                )
                continue
            pub = get_user_pubkey_b64(uname)
            pwd_hash = generate_password_hash(pwd)
            c.execute("""
                INSERT OR IGNORE INTO users (
                    username, password_hash, upi_pin_hash, name, vpa, role, balance,
                    pub_key, key_bound, offline_limit, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
            """, (uname, pwd_hash, demo_pin_hash, name, vpa, role, bal, pub, OFFLINE_SPENDING_LIMIT, now))

    conn.commit()
    conn.close()

init_sync_db()

# ---------------------------------------------------------------------------
# Risk Flagging, PIN Verification & Reservation Expiry Helpers
# ---------------------------------------------------------------------------
MC2_VALID_TRANSITIONS = {
    "CREATED": {"RESERVED", "CANCELLED", "EXPIRED"},
    "RESERVED": {"VOUCHER_ISSUED", "CANCELLED", "EXPIRED", "REJECTED"},
    "VOUCHER_ISSUED": {"MERCHANT_ACCEPTED", "RECEIPT_ISSUED", "PENDING_SETTLEMENT", "SETTLED", "REJECTED", "EXPIRED", "CANCELLED", "DOUBLE_SPEND"},
    "MERCHANT_ACCEPTED": {"RECEIPT_ISSUED", "PENDING_SETTLEMENT", "SETTLED", "REJECTED", "EXPIRED", "DOUBLE_SPEND"},
    "RECEIPT_ISSUED": {"PENDING_SETTLEMENT", "SETTLED", "REJECTED", "EXPIRED", "DOUBLE_SPEND"},
    "PENDING_SETTLEMENT": {"SETTLED", "REJECTED", "EXPIRED", "DOUBLE_SPEND"},
    "SETTLED": set(),
    "REJECTED": {"SETTLED"},
    "EXPIRED": set(),
    "CANCELLED": set(),
    "DOUBLE_SPEND": set(),
}


def flag_payer_risk(conn, payer_id: int, payer_vpa: str, reason: str):
    """Flag a payer account for suspicious double-spend or policy violations."""
    now = int(time.time())
    conn.execute(
        "UPDATE users SET is_flagged = 1, flag_reason = ?, flagged_at = ? WHERE id = ?",
        (reason[:200], now, payer_id),
    )
    log_audit("PAYER_FLAGGED", f"Flagged {payer_vpa}: {reason}", user_id=payer_id, username=payer_vpa, conn=conn)


def verify_user_upi_pin(conn, user_id: int, pin: str):
    """Verify hashed UPI PIN with DB-backed attempt throttling. Never logs PIN."""
    row = conn.execute(
        "SELECT id, username, upi_pin_hash, pin_failed_attempts, pin_locked_until FROM users WHERE id = ?",
        (user_id,),
    ).fetchone()
    if not row:
        return False, "User not found", 404
    now = int(time.time())
    if (row["pin_locked_until"] or 0) > now:
        wait = row["pin_locked_until"] - now
        return False, f"UPI PIN temporarily locked after repeated failures. Retry in {wait}s.", 429
    if not row["upi_pin_hash"]:
        return False, "UPI PIN not configured for this account. Set a 4-6 digit PIN first.", 400
    if not is_valid_upi_pin(pin):
        return False, "UPI PIN must be 4 to 6 numeric digits.", 400
    if not check_password_hash(row["upi_pin_hash"], pin):
        fails = (row["pin_failed_attempts"] or 0) + 1
        locked_until = now + PIN_LOCK_SECONDS if fails >= PIN_MAX_FAILURES else 0
        conn.execute(
            "UPDATE users SET pin_failed_attempts = ?, pin_locked_until = ? WHERE id = ?",
            (fails, locked_until, user_id),
        )
        log_audit("UPI_PIN_FAILED", f"Failed UPI PIN attempt ({fails}/{PIN_MAX_FAILURES})", user_id=user_id, username=row["username"], conn=conn)
        if locked_until:
            return False, f"Too many invalid UPI PIN attempts. Locked for {PIN_LOCK_SECONDS}s.", 429
        return False, f"Incorrect UPI PIN (attempt {fails}/{PIN_MAX_FAILURES}).", 403
    if (row["pin_failed_attempts"] or 0) > 0 or (row["pin_locked_until"] or 0) > 0:
        conn.execute(
            "UPDATE users SET pin_failed_attempts = 0, pin_locked_until = 0 WHERE id = ?",
            (user_id,),
        )
    return True, "OK", 200


def expire_stale_reservations(conn, payer_id=None) -> int:
    """Release expired pending reservations (strictly those with explicit expires_at < now) and tombstone them."""
    now = int(time.time())
    if payer_id is not None:
        rows = conn.execute(
            """
            SELECT l.id, l.payer_id, l.payer_vpa, l.payee_vpa, l.tx_id, l.pub_key, l.nonce, l.amount
            FROM pending_payment_locks l
            WHERE l.status = 'PENDING' AND l.expires_at IS NOT NULL AND l.expires_at < ? AND l.payer_id = ?
            """,
            (now, payer_id),
        ).fetchall()
    else:
        rows = conn.execute(
            """
            SELECT l.id, l.payer_id, l.payer_vpa, l.payee_vpa, l.tx_id, l.pub_key, l.nonce, l.amount
            FROM pending_payment_locks l
            WHERE l.status = 'PENDING' AND l.expires_at IS NOT NULL AND l.expires_at < ?
            """,
            (now,),
        ).fetchall()
    released = 0
    for r in rows:
        sett = conn.execute(
            "SELECT status FROM settlements WHERE pub_key = ? AND nonce = ?",
            (r["pub_key"], r["nonce"]),
        ).fetchone()
        if sett and sett["status"] == "settled":
            conn.execute(
                "UPDATE pending_payment_locks SET status = 'SETTLED', state = 'SETTLED', release_reason = 'settled', updated_at = ? WHERE id = ?",
                (now, r["id"]),
            )
            continue
        conn.execute(
            "UPDATE pending_payment_locks SET status = 'EXPIRED', state = 'EXPIRED', release_reason = 'expired', updated_at = ? WHERE id = ? AND status = 'PENDING'",
            (now, r["id"]),
        )
        conn.execute(
            """
            INSERT INTO settlements (
                pub_key, nonce, payer_vpa, payee_vpa, amount_rupees, amount_paise,
                settled_at, status, retry_count, last_attempt_at, failure_reason, tx_id
            ) VALUES (?, ?, ?, ?, ?, ?, ?, 'expired', 0, ?, 'Voucher expired before settlement', ?)
            ON CONFLICT(pub_key, nonce) DO NOTHING
            """,
            (r["pub_key"], r["nonce"], r["payer_vpa"], r["payee_vpa"], r["amount"], r["amount"] * 100, now, now, r["tx_id"]),
        )
        log_audit("RESERVATION_EXPIRED", f"Released expired reservation #{r['nonce']} (INR {r['amount']})", r["payer_id"], r["payer_vpa"], conn=conn)
        released += 1
    return released


def compute_offline_spent_24h(conn, payer_vpa: str, exclude_key=None) -> int:
    """Compute cumulative settled + active reserved spend over trailing 24 hours."""
    cutoff = int(time.time()) - 86400
    rows = conn.execute(
        """
        SELECT pub_key, nonce, amount_rupees, status, settled_at
        FROM settlements
        WHERE LOWER(payer_vpa) = LOWER(?) AND settled_at >= ?
        """,
        (payer_vpa, cutoff),
    ).fetchall()
    seen = set()
    total = 0
    for r in rows:
        key = (r["pub_key"], r["nonce"])
        if exclude_key and key == exclude_key:
            continue
        if r["status"] == "settled":
            seen.add(key)
            total += r["amount_rupees"]
    locks = conn.execute(
        "SELECT pub_key, nonce, amount FROM pending_payment_locks WHERE LOWER(payer_vpa) = LOWER(?) AND status = 'PENDING'",
        (payer_vpa,),
    ).fetchall()
    for lrow in locks:
        key = (lrow["pub_key"], lrow["nonce"])
        if exclude_key and key == exclude_key:
            continue
        if key not in seen:
            total += lrow["amount"]
    return total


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
        expire_stale_reservations(conn)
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
                "UPDATE pending_payment_locks SET status = 'REJECTED', state = 'DOUBLE_SPEND', release_reason = 'conflict', updated_at = ? WHERE pub_key = ? AND nonce = ? AND status = 'PENDING'",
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
              AND sender.role NOT IN ('admin', 'bank_operator')
              AND recipient.role NOT IN ('admin', 'bank_operator')
              AND COALESCE(sender.account_status, 'active') = 'active'
              AND COALESCE(recipient.account_status, 'active') = 'active'
              AND (existing_s.status IS NULL OR existing_s.status NOT IN ('settled', 'conflict', 'double_spend', 'expired', 'cancelled', 'rejected_superseded'))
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
                    "UPDATE pending_payment_locks SET status = 'SETTLED', state = 'SETTLED', release_reason = 'settled', updated_at = ? WHERE pub_key = ? AND nonce = ?",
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
                    "UPDATE pending_payment_locks SET status = 'REJECTED', state = 'REJECTED', release_reason = 'failed_insufficient_funds', updated_at = ? WHERE pub_key = ? AND nonce = ? AND status = 'PENDING'",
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
            "SELECT id, username, name, vpa, role, balance, pub_key, key_bound, COALESCE(account_status, 'active') AS account_status FROM users WHERE id = ?",
            (user_id,),
        ).fetchone()
        if not row or row["account_status"] != "active":
            return None
        return dict(row)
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
    upi_pin = (data.get("upi_pin") or "").strip() if isinstance(data.get("upi_pin"), str) else ""
    if not _RATE_LIMITER.allow(f"reg:{request.remote_addr or 'local'}", limit=REG_RATE_LIMIT, window_seconds=60):
        return jsonify(error="Too many registration requests. Please retry shortly."), 429

    if not name or len(name) < 2 or len(name) > 60 or any(ord(c) < 32 or c in "<>" for c in name):
        return jsonify(error="Name must be 2-60 safe characters"), 400
    if not username or len(username) < 3 or len(username) > 30 or not username.isascii() or not username.replace("_", "").isalnum():
        return jsonify(error="Username must be 3-30 ASCII alphanumeric characters"), 400
    if username in RESERVED_USERNAMES:
        return jsonify(error="This username is reserved"), 400
    if not password or len(password) < 6 or len(password) > 128:
        return jsonify(error="Password must be between 6 and 128 characters"), 400
    upi_pin_hash = None
    if upi_pin:
        if not is_valid_upi_pin(upi_pin):
            return jsonify(error="UPI PIN must be 4 to 6 numeric digits"), 400
        upi_pin_hash = generate_password_hash(upi_pin)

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
            INSERT INTO users (
                username, password_hash, upi_pin_hash, name, vpa, role, balance,
                pub_key, key_bound, offline_limit, created_at
            )
            VALUES (?, ?, ?, ?, ?, 'user', ?, ?, ?, ?, ?)
        """, (username, pwd_hash, upi_pin_hash, name, vpa, initial_balance, pub_key, key_bound, OFFLINE_SPENDING_LIMIT, now))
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
    csrf_tok = ensure_csrf_token()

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
        "has_upi_pin": bool(upi_pin_hash),
        "is_flagged": False,
        "offline_limit": OFFLINE_SPENDING_LIMIT,
        "account_status": "active",
    }
    return jsonify(
        status="ok",
        user=user_data,
        csrf_token=csrf_tok,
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
                return jsonify(status="ok", pub_key=pub_key, key_bound=True, already_bound=True)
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
    return jsonify(status="ok", pub_key=pub_key, key_bound=True, already_bound=False)

@app.route("/api/auth/login", methods=["POST"])
def auth_login():
    data = request.get_json(silent=True) or {}
    username = (data.get("username") or "").strip() if isinstance(data.get("username"), str) else ""
    password = (data.get("password") or "").strip() if isinstance(data.get("password"), str) else ""

    if not username or not password or len(password) > 128:
        return jsonify(error="Valid username and password required"), 400
    ip_addr = request.remote_addr or "local"
    if not _RATE_LIMITER.allow(f"login_ip:{ip_addr}", limit=120, window_seconds=60):
        return jsonify(error="Too many login requests. Please retry shortly."), 429
    fail_key = f"login_fail:{ip_addr}:{username.lower()}"
    if _RATE_LIMITER.is_limited(fail_key, limit=10, window_seconds=60):
        return jsonify(error="Account login temporarily locked after repeated failures. Try again in 60 seconds."), 429

    conn = get_db()
    user_row = conn.execute(
        "SELECT * FROM users WHERE LOWER(username) = LOWER(?) OR LOWER(vpa) = LOWER(?)",
        (username, username),
    ).fetchone()
    conn.close()

    if not user_row or not check_password_hash(user_row["password_hash"], password):
        _RATE_LIMITER.allow(fail_key, limit=10, window_seconds=60)
        safe_uname = "".join(c for c in username[:40] if ord(c) >= 32)
        log_audit("LOGIN_FAILED", f"Invalid credentials for '{safe_uname}'")
        if _RATE_LIMITER.is_limited(fail_key, limit=10, window_seconds=60):
            return jsonify(error="Too many failed login attempts. Try again in 60 seconds."), 429
        return jsonify(error="Invalid username or password"), 401

    acct_status = user_row["account_status"] if "account_status" in user_row.keys() and user_row["account_status"] else "active"
    if acct_status != "active":
        log_audit("LOGIN_SUSPENDED_BLOCKED", f"Blocked login for suspended account '{user_row['username']}'", user_row["id"], user_row["username"])
        return jsonify(error="This account has been suspended by an administrator."), 403
    _RATE_LIMITER.reset(fail_key)

    session.clear()
    session["user_id"] = user_row["id"]
    session["username"] = user_row["username"]
    session["role"] = user_row["role"]
    csrf_tok = ensure_csrf_token()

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
        "has_upi_pin": bool(user_row["upi_pin_hash"]),
        "is_flagged": bool(user_row["is_flagged"]),
        "offline_limit": user_row["offline_limit"] or OFFLINE_SPENDING_LIMIT,
        "account_status": acct_status,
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
        csrf_token=csrf_tok,
        pending_lock=pending_lock,
        has_pending_payment=bool(pending_lock),
    )


@app.route("/api/auth/set-pin", methods=["POST"])
def auth_set_pin():
    """Set or rotate hashed 4-6 digit UPI PIN after account password verification."""
    user = get_current_user()
    if not user:
        return jsonify(error="Unauthenticated"), 401
    data = request.get_json(silent=True) or {}
    password = (data.get("password") or "").strip() if isinstance(data.get("password"), str) else ""
    upi_pin = (data.get("upi_pin") or "").strip() if isinstance(data.get("upi_pin"), str) else ""
    if not password or not is_valid_upi_pin(upi_pin):
        return jsonify(error="Account password and 4-6 digit numeric UPI PIN required"), 400
    conn = get_db()
    try:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute("SELECT password_hash FROM users WHERE id = ?", (user["id"],)).fetchone()
        if not row or not check_password_hash(row["password_hash"], password):
            conn.rollback()
            log_audit("UPI_PIN_SET_DENIED", "Invalid account password for PIN change", user["id"], user["username"])
            return jsonify(error="Incorrect account password"), 403
        conn.execute(
            "UPDATE users SET upi_pin_hash = ?, pin_failed_attempts = 0, pin_locked_until = 0 WHERE id = ?",
            (generate_password_hash(upi_pin), user["id"]),
        )
        log_audit("UPI_PIN_UPDATED", f"Updated hashed UPI PIN for {user['username']}", user["id"], user["username"], conn=conn)
        conn.commit()
    finally:
        conn.close()
    return jsonify(status="ok", has_upi_pin=True)


@app.route("/api/auth/change-password", methods=["POST"])
def auth_change_password():
    """Change authenticated user's password after current-password verification."""
    user = get_current_user()
    if not user:
        return jsonify(error="Unauthenticated"), 401
    data = request.get_json(silent=True) or {}
    current_pwd = (data.get("current_password") or "").strip() if isinstance(data.get("current_password"), str) else ""
    new_pwd = (data.get("new_password") or "").strip() if isinstance(data.get("new_password"), str) else ""
    if not current_pwd or not new_pwd or len(new_pwd) < 6 or len(new_pwd) > 128:
        return jsonify(error="Current password and new password (6-128 characters) are required"), 400
    if current_pwd == new_pwd:
        return jsonify(error="New password must differ from current password"), 400
    conn = get_db()
    try:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute("SELECT password_hash FROM users WHERE id = ?", (user["id"],)).fetchone()
        if not row or not check_password_hash(row["password_hash"], current_pwd):
            conn.rollback()
            log_audit("PASSWORD_CHANGE_DENIED", f"Invalid current password for {user['username']}", user["id"], user["username"])
            return jsonify(error="Current password is incorrect"), 403
        conn.execute("UPDATE users SET password_hash = ? WHERE id = ?", (generate_password_hash(new_pwd), user["id"]))
        log_audit("PASSWORD_CHANGED", f"Account password rotated for {user['username']}", user["id"], user["username"], conn=conn)
        conn.commit()
    finally:
        conn.close()
    return jsonify(status="ok")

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
        u_extra = conn.execute(
            "SELECT upi_pin_hash, is_flagged, flag_reason, offline_limit FROM users WHERE id = ?",
            (user["id"],),
        ).fetchone()
        if u_extra:
            user["has_upi_pin"] = bool(u_extra["upi_pin_hash"])
            user["is_flagged"] = bool(u_extra["is_flagged"])
            user["flag_reason"] = u_extra["flag_reason"]
            user["offline_limit"] = u_extra["offline_limit"] or OFFLINE_SPENDING_LIMIT
        pending_lock = get_active_pending_lock(conn, user["id"], user["vpa"])
    finally:
        conn.close()
    return jsonify(
        status="ok",
        user=user,
        csrf_token=ensure_csrf_token(),
        pending_lock=pending_lock,
        has_pending_payment=bool(pending_lock),
    )


@app.route("/api/merchants/lookup", methods=["GET"])
def merchants_lookup():
    """Validate a simulated UPI ID against registered users/merchants and return verified display name + public key."""
    user = get_current_user()
    if not user:
        return jsonify(error="Unauthenticated"), 401
    vpa = (request.args.get("vpa") or "").strip()
    if not vpa or len(vpa) > 100 or "@" not in vpa or any(ord(c) < 32 or c.isspace() or c in "|<>\"'`" for c in vpa):
        return jsonify(error="Enter a valid UPI ID (e.g. merchant@airupi)"), 400
    if vpa.lower() == user["vpa"].lower():
        return jsonify(error="Cannot pay your own UPI ID"), 400
    conn = get_db()
    try:
        row = conn.execute(
            "SELECT name, vpa, role, pub_key FROM users WHERE LOWER(vpa) = LOWER(?) AND role NOT IN ('admin', 'bank_operator') AND COALESCE(account_status, 'active') = 'active'",
            (vpa,),
        ).fetchone()
    finally:
        conn.close()
    if not row:
        return jsonify(error=f"UPI ID '{vpa}' is not registered"), 404
    return jsonify(
        status="ok",
        found=True,
        merchant={
            "name": row["name"],
            "vpa": row["vpa"],
            "role": row["role"],
            "is_merchant": row["role"] == "merchant",
            "pub_key": row["pub_key"],
        },
    )


@app.route("/api/wallet/balance", methods=["POST"])
def wallet_balance_pin():
    """PIN-authenticated authoritative balance & reservation breakdown (POST body only)."""
    user = get_current_user()
    if not user:
        return jsonify(error="Unauthenticated"), 401
    if user["role"] in NON_WALLET_ROLES:
        return jsonify(error="Forbidden: Operator/admin accounts do not hold payment wallets"), 403
    data = request.get_json(silent=True) or {}
    upi_pin = (data.get("upi_pin") or "").strip() if isinstance(data.get("upi_pin"), str) else ""
    conn = get_db()
    try:
        conn.execute("BEGIN IMMEDIATE")
        ok, msg, code = verify_user_upi_pin(conn, user["id"], upi_pin)
        if not ok:
            conn.commit()
            return jsonify(error=msg, code="PIN_ERROR"), code
        process_settlements(conn=conn)
        u_row = conn.execute(
            "SELECT balance, is_flagged, flag_reason, offline_limit FROM users WHERE id = ?",
            (user["id"],),
        ).fetchone()
        settled_bal = u_row["balance"] if u_row else user["balance"]
        reserved_bal = compute_pending_outgoing(conn, user["vpa"])
        available_bal = max(0, settled_bal - reserved_bal)
        offline_spent = compute_offline_spent_24h(conn, user["vpa"])
        active_res = get_active_pending_lock(conn, user["id"], user["vpa"])
        pending_cnt = conn.execute(
            "SELECT COUNT(*) FROM pending_payment_locks WHERE payer_id = ? AND status = 'PENDING'",
            (user["id"],),
        ).fetchone()[0]
        conn.commit()
    finally:
        conn.close()
    return jsonify(
        status="ok",
        settled_balance=settled_bal,
        reserved_balance=reserved_bal,
        available_balance=available_bal,
        offline_limit=u_row["offline_limit"] or OFFLINE_SPENDING_LIMIT,
        per_voucher_cap=OFFLINE_PER_VOUCHER_CAP,
        offline_spent_24h=offline_spent,
        voucher_expiry_seconds=VOUCHER_EXPIRY_SECONDS,
        pending_count=pending_cnt,
        is_flagged=bool(u_row["is_flagged"]),
        flag_reason=u_row["flag_reason"],
        active_reservation=active_res,
    )

@app.route("/api/auth/users/public", methods=["GET"])
def auth_users_public():
    """Return authenticated recipient directory without exposing account keys."""
    user = get_current_user()
    if not user:
        return jsonify(error="Unauthenticated"), 401
    conn = get_db()
    rows = conn.execute(
        "SELECT name, vpa, role FROM users WHERE role NOT IN ('admin', 'bank_operator') AND COALESCE(account_status, 'active') = 'active' ORDER BY id ASC"
    ).fetchall()
    conn.close()
    return jsonify(users=[dict(r) for r in rows])

# ---------------------------------------------------------------------------
# User Isolated Data & Strict Single-Pending-Payment Lock API
# ---------------------------------------------------------------------------
TERMINAL_SETTLEMENT_STATUSES = (
    "settled",
    "conflict",
    "double_spend",
    "expired",
    "cancelled",
    "failed_insufficient_funds",
    "rejected_insufficient_funds",
    "rejected_superseded",
)


def get_active_pending_lock(conn, payer_id: int, payer_vpa: str):
    """Return the authoritative active unresolved outgoing payment for payer, or None."""
    row = conn.execute(
        """
        SELECT l.payer_id, l.payer_vpa, l.payee_vpa, l.tx_id, l.pub_key, l.nonce,
               l.amount, l.created_at, l.updated_at, l.status, l.state, l.expires_at,
               l.idempotency_key, l.merchant_receipt_json,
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
            "expires_at": row["expires_at"],
            "idempotency_key": row["idempotency_key"],
            "status": "PENDING",
            "state": row["state"] or "VOUCHER_ISSUED",
            "server_tx_status": row["settlement_status"] or tx_status,
            "has_receipt": bool(row["merchant_receipt_json"]),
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

        u_row = conn.execute(
            "SELECT balance, is_flagged, flag_reason, offline_limit, upi_pin_hash FROM users WHERE id = ?",
            (user["id"],),
        ).fetchone()
        current_balance = u_row["balance"] if u_row else user["balance"]
        pending_outgoing = compute_pending_outgoing(conn, vpa)
        available_balance = max(0, current_balance - pending_outgoing)
        offline_spent = compute_offline_spent_24h(conn, vpa)
        is_flagged = bool(u_row["is_flagged"]) if u_row else False
        flag_reason = u_row["flag_reason"] if u_row else None
        user_offline_limit = (u_row["offline_limit"] if u_row and u_row["offline_limit"] else OFFLINE_SPENDING_LIMIT)
        has_upi_pin = bool(u_row["upi_pin_hash"]) if u_row else False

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

        settlement_rows = {
            (r["pub_key"], r["nonce"]): dict(r)
            for r in cur.execute("SELECT pub_key, nonce, status, failure_reason, settled_by_role, settled_at, tx_id, receipt_json FROM settlements").fetchall()
        }
        lock_rows_meta = {
            (r["pub_key"], r["nonce"]): dict(r)
            for r in cur.execute("SELECT pub_key, nonce, state, expires_at, merchant_receipt_json, release_reason, tx_id FROM pending_payment_locks").fetchall()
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
            s_meta = settlement_rows.get(key)
            l_meta = lock_rows_meta.get(key)
            if s_meta:
                tx["status"] = s_meta["status"]
                if s_meta.get("failure_reason"):
                    tx["failure_reason"] = s_meta["failure_reason"]
                if s_meta.get("settled_by_role"):
                    tx["settled_by_role"] = s_meta["settled_by_role"]
                if s_meta.get("settled_at"):
                    tx["settled_at"] = s_meta["settled_at"]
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
            if l_meta:
                if l_meta.get("state"):
                    tx["state"] = l_meta["state"]
                if l_meta.get("expires_at"):
                    tx["exp"] = l_meta["expires_at"]
                if l_meta.get("merchant_receipt_json"):
                    tx["has_receipt"] = True
                if l_meta.get("release_reason") and not tx.get("failure_reason"):
                    tx["release_reason"] = l_meta["release_reason"]
            if s_meta and s_meta.get("receipt_json"):
                tx["has_receipt"] = True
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
        settled_balance=current_balance,
        pending_outgoing=pending_outgoing,
        reserved_balance=pending_outgoing,
        available_balance=available_balance,
        offline_limit=user_offline_limit,
        per_voucher_cap=OFFLINE_PER_VOUCHER_CAP,
        offline_spent_24h=offline_spent,
        voucher_expiry_seconds=VOUCHER_EXPIRY_SECONDS,
        is_flagged=is_flagged,
        flag_reason=flag_reason,
        has_upi_pin=has_upi_pin,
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
    if user["role"] in NON_WALLET_ROLES:
        return jsonify(error="Forbidden: Operator/admin accounts cannot hold payment locks"), 403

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
    if user["role"] in NON_WALLET_ROLES:
        return jsonify(error="Forbidden: Operator/admin accounts cannot originate payments"), 403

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

        payer_meta = conn.execute("SELECT balance, is_flagged FROM users WHERE id = ?", (payer_row["id"],)).fetchone()
        if payer_meta["is_flagged"]:
            conn.rollback()
            log_audit(
                "PENDING_LOCK_BLOCKED_FLAGGED_PAYER",
                f"Blocked new payment lock for flagged payer {payer_row['vpa']}",
                user["id"],
                user["username"],
            )
            return jsonify(
                error="Account is flagged for suspicious double-spend activity. Contact an administrator to review and clear the risk flag.",
                code="ACCOUNT_FLAGGED",
                is_flagged=True,
            ), 403
        live_bal = payer_meta["balance"]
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
                payer_id, payer_vpa, payee_vpa, tx_id, pub_key, nonce, amount,
                created_at, updated_at, status, state, release_reason
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'PENDING', 'VOUCHER_ISSUED', NULL)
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

@app.route("/api/payments/reserve", methods=["POST"])
def payments_reserve():
    """MC-2 PIN-authenticated atomic reservation & signed v2 voucher registration with expiry."""
    user = get_current_user()
    if not user:
        return jsonify(error="Unauthenticated"), 401
    if user["role"] in NON_WALLET_ROLES:
        return jsonify(error="Forbidden: Operator/admin accounts cannot originate payments"), 403

    data = request.get_json(silent=True) or {}
    rec = data.get("voucher")
    upi_pin = (data.get("upi_pin") or "").strip() if isinstance(data.get("upi_pin"), str) else ""
    idem_key = (data.get("idempotency_key") or "").strip() if isinstance(data.get("idempotency_key"), str) else ""
    device = data.get("deviceId", "WEB-PWA")
    if not isinstance(device, str) or not device or len(device) > 100 or any(ord(c) < 32 for c in device):
        return jsonify(error="invalid deviceId"), 400
    if not isinstance(rec, dict) or rec.get("v") != "2":
        return jsonify(error="Signed v2 voucher with explicit expiry required", code="INVALID_VOUCHER"), 400
    if not idem_key or len(idem_key) < 8 or len(idem_key) > 128:
        return jsonify(error="Valid idempotency_key required", code="INVALID_IDEMPOTENCY_KEY"), 400

    conn = get_db()
    try:
        conn.execute("BEGIN IMMEDIATE")
        expire_stale_reservations(conn, user["id"])
        process_settlements(conn=conn)

        ok, pin_msg, pin_code = verify_user_upi_pin(conn, user["id"], upi_pin)
        if not ok:
            conn.commit()
            return jsonify(error=pin_msg, code="PIN_ERROR"), pin_code

        # Idempotent retry check before validating duplicate active lock
        idem_row = conn.execute(
            "SELECT * FROM pending_payment_locks WHERE idempotency_key = ? AND payer_id = ?",
            (idem_key, user["id"]),
        ).fetchone()
        if idem_row:
            u_row = conn.execute("SELECT balance FROM users WHERE id = ?", (user["id"],)).fetchone()
            reserved = compute_pending_outgoing(conn, user["vpa"])
            conn.commit()
            return jsonify(
                status="ok",
                idempotent=True,
                state=idem_row["state"] or idem_row["status"],
                tx_id=idem_row["tx_id"],
                expires_at=idem_row["expires_at"],
                settled_balance=u_row["balance"],
                reserved_balance=reserved,
                available_balance=max(0, u_row["balance"] - reserved),
                active_reservation=get_active_pending_lock(conn, user["id"], user["vpa"]),
            )

        try:
            payer_row, payee_row = validate(rec, conn=conn, check_expiry=True)
        except (ValueError, TypeError, KeyError) as exc:
            conn.rollback()
            log_audit("RESERVE_REJECTED", f"Invalid voucher on reserve: {exc}", user["id"], user["username"])
            return jsonify(error=str(exc), code="INVALID_VOUCHER"), 400

        if user["id"] != payer_row["id"]:
            conn.rollback()
            return jsonify(error="Authenticated participant does not match voucher payer", code="UNAUTHORIZED_PAYER"), 403

        tx_id = compute_tx_id(rec)
        client_tx_id = rec.get("tx_id") or rec.get("txId")
        if client_tx_id is not None and client_tx_id != tx_id:
            conn.rollback()
            return jsonify(error="Mismatched transaction identifier", code="INVALID_TX_ID"), 400

        if rec["amt"] > OFFLINE_PER_VOUCHER_CAP:
            conn.rollback()
            return jsonify(
                error=f"Amount exceeds offline per-voucher limit of ₹{OFFLINE_PER_VOUCHER_CAP}",
                code="PER_VOUCHER_CAP_EXCEEDED",
                per_voucher_cap=OFFLINE_PER_VOUCHER_CAP,
            ), 400

        u_meta = conn.execute("SELECT balance, offline_limit, is_flagged FROM users WHERE id = ?", (payer_row["id"],)).fetchone()
        if u_meta["is_flagged"]:
            conn.rollback()
            log_audit(
                "RESERVATION_BLOCKED_FLAGGED_PAYER",
                f"Blocked new QR reservation for flagged payer {payer_row['vpa']}",
                user["id"],
                user["username"],
            )
            return jsonify(
                error="Account is flagged for suspicious double-spend activity. Contact an administrator to review and clear the risk flag.",
                code="ACCOUNT_FLAGGED",
                is_flagged=True,
            ), 403
        offline_limit = u_meta["offline_limit"] or OFFLINE_SPENDING_LIMIT
        spent_24h = compute_offline_spent_24h(conn, payer_row["vpa"])
        if spent_24h + rec["amt"] > offline_limit:
            conn.rollback()
            return jsonify(
                error=f"Exceeds offline spending limit (₹{offline_limit - spent_24h} remaining of ₹{offline_limit})",
                code="OFFLINE_LIMIT_EXCEEDED",
                offline_limit=offline_limit,
                offline_spent_24h=spent_24h,
            ), 400

        active_lock = get_active_pending_lock(conn, payer_row["id"], payer_row["vpa"])
        if active_lock:
            conn.rollback()
            return jsonify(
                error="An active payment reservation already exists. Complete, expire, or cancel it first.",
                code="PENDING_PAYMENT_LOCKED",
                active_reservation=active_lock,
            ), 409

        reserved_now = compute_pending_outgoing(conn, payer_row["vpa"])
        avail = max(0, u_meta["balance"] - reserved_now)
        if rec["amt"] > avail:
            conn.rollback()
            return jsonify(
                error=f"Insufficient available balance (₹{avail} available, ₹{rec['amt']} requested)",
                code="INSUFFICIENT_BALANCE",
                available_balance=avail,
            ), 400

        sett_row = conn.execute(
            "SELECT status FROM settlements WHERE pub_key = ? AND nonce = ?",
            (rec["pub"], rec["n"]),
        ).fetchone()
        if sett_row:
            conn.rollback()
            return jsonify(error=f"Voucher nonce already used ({sett_row['status']})", code="DOUBLE_SPEND"), 409

        now = int(time.time())
        conn.execute(
            "UPDATE settlements SET status = 'rejected_superseded', failure_reason = 'Superseded by new reservation' WHERE LOWER(payer_vpa) = LOWER(?) AND status IN ('failed_insufficient_funds', 'rejected_insufficient_funds')",
            (payer_row["vpa"],),
        )
        conn.execute(
            """
            INSERT INTO pending_payment_locks (
                payer_id, payer_vpa, payee_vpa, tx_id, pub_key, nonce, amount,
                created_at, updated_at, status, state, expires_at, idempotency_key, release_reason
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'PENDING', 'VOUCHER_ISSUED', ?, ?, NULL)
            """,
            (payer_row["id"], rec["payer"], rec["payee"], tx_id, rec["pub"], rec["n"], rec["amt"], now, now, rec["exp"], idem_key),
        )
        conn.execute(
            "INSERT INTO payer_transactions (device_id,payer,payee,amount,nonce,timestamp,pub_key,signature,received_at,submitted_by,tx_id) VALUES (?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(pub_key, nonce) DO NOTHING",
            (device, rec["payer"], rec["payee"], rec["amt"], rec["n"], rec["t"], rec["pub"], rec["sig"], now, user["id"], tx_id),
        )
        log_audit("RESERVATION_CREATED", f"Reserved INR {rec['amt']} (#{rec['n']}) to {rec['payee']} exp={rec['exp']}", user["id"], user["username"], conn=conn)
        refreshed = get_active_pending_lock(conn, payer_row["id"], payer_row["vpa"])
        reserved_after = compute_pending_outgoing(conn, payer_row["vpa"])
        payee_info = conn.execute("SELECT name, vpa, role, pub_key FROM users WHERE id = ?", (payee_row["id"],)).fetchone()
        conn.commit()
        return jsonify(
            status="ok",
            state="VOUCHER_ISSUED",
            tx_id=tx_id,
            expires_at=rec["exp"],
            settled_balance=u_meta["balance"],
            reserved_balance=reserved_after,
            available_balance=max(0, u_meta["balance"] - reserved_after),
            merchant=dict(payee_info),
            active_reservation=refreshed,
        )
    except sqlite3.IntegrityError:
        if conn.in_transaction:
            conn.rollback()
        existing = get_active_pending_lock(conn, user["id"], user["vpa"])
        return jsonify(error="Concurrent reservation conflict", code="PENDING_PAYMENT_LOCKED", active_reservation=existing), 409
    finally:
        conn.close()


@app.route("/api/payments/cancel", methods=["POST"])
def payments_cancel():
    """Cancel payer's active un-settled reservation and write a terminal tombstone so the QR cannot settle later."""
    user = get_current_user()
    if not user:
        return jsonify(error="Unauthenticated"), 401
    if user["role"] == "admin":
        return jsonify(error="Forbidden"), 403
    data = request.get_json(silent=True) or {}
    tx_id = (data.get("tx_id") or "").strip() if isinstance(data.get("tx_id"), str) else ""
    conn = get_db()
    try:
        conn.execute("BEGIN IMMEDIATE")
        expire_stale_reservations(conn, user["id"])
        row = conn.execute(
            "SELECT * FROM pending_payment_locks WHERE payer_id = ? AND status = 'PENDING'",
            (user["id"],),
        ).fetchone()
        if not row:
            conn.rollback()
            return jsonify(error="No active reservation to cancel"), 404
        if tx_id and row["tx_id"] != tx_id:
            conn.rollback()
            return jsonify(error="Reservation tx_id mismatch"), 409
        sett = conn.execute(
            "SELECT status FROM settlements WHERE pub_key = ? AND nonce = ?",
            (row["pub_key"], row["nonce"]),
        ).fetchone()
        if sett and sett["status"] == "settled":
            conn.rollback()
            return jsonify(error="Payment already settled on bank server; cannot cancel"), 409
        if row["merchant_receipt_json"]:
            conn.rollback()
            return jsonify(error="Merchant receipt already recorded; cannot cancel"), 409
        now = int(time.time())
        conn.execute(
            "UPDATE pending_payment_locks SET status = 'CANCELLED', state = 'CANCELLED', release_reason = 'cancelled', updated_at = ? WHERE id = ?",
            (now, row["id"]),
        )
        conn.execute(
            """
            INSERT INTO settlements (
                pub_key, nonce, payer_vpa, payee_vpa, amount_rupees, amount_paise,
                settled_at, status, retry_count, last_attempt_at, failure_reason, tx_id
            ) VALUES (?, ?, ?, ?, ?, ?, ?, 'cancelled', 0, ?, 'Cancelled by payer before receipt', ?)
            ON CONFLICT(pub_key, nonce) DO NOTHING
            """,
            (row["pub_key"], row["nonce"], row["payer_vpa"], row["payee_vpa"], row["amount"], row["amount"] * 100, now, now, row["tx_id"]),
        )
        log_audit("RESERVATION_CANCELLED", f"Cancelled reservation #{row['nonce']} (INR {row['amount']})", user["id"], user["username"], conn=conn)
        u_bal = conn.execute("SELECT balance FROM users WHERE id = ?", (user["id"],)).fetchone()["balance"]
        reserved_after = compute_pending_outgoing(conn, user["vpa"])
        conn.commit()
        return jsonify(
            status="CANCELLED",
            tx_id=row["tx_id"],
            settled_balance=u_bal,
            reserved_balance=reserved_after,
            available_balance=max(0, u_bal - reserved_after),
        )
    finally:
        conn.close()


@app.route("/api/settlement/submit", methods=["POST"])
def settlement_submit_package():
    """
    One-device-online atomic settlement endpoint.
    Accepts {voucher, receipt} from EITHER authenticated payer OR merchant without requiring
    the counterpart device to be online simultaneously. Independently verifies BOTH Ed25519
    signatures against registered DB keys, enforces expiry, double-spend detection, risk
    flagging, idempotency, and atomic ledger balance updates inside BEGIN IMMEDIATE.
    """
    user = get_current_user()
    if not user:
        return jsonify(error="Unauthenticated"), 401
    if user["role"] in NON_WALLET_ROLES:
        return jsonify(error="Forbidden: Operator/admin accounts cannot submit user settlements"), 403
    data = request.get_json(silent=True) or {}
    voucher = data.get("voucher")
    receipt = data.get("receipt")
    device = data.get("deviceId", "WEB-PWA")
    if not isinstance(device, str) or not device or len(device) > 100 or any(ord(c) < 32 for c in device):
        return jsonify(error="invalid deviceId"), 400
    if not isinstance(voucher, dict) or not isinstance(receipt, dict):
        return jsonify(error="Both signed voucher and signed merchant receipt are required"), 400

    conn = get_db()
    try:
        conn.execute("BEGIN IMMEDIATE")
        try:
            payer_row, payee_row = validate(voucher, conn=conn, check_expiry=False)
            tx_id = compute_tx_id(voucher)
            client_tx_id = voucher.get("tx_id") or voucher.get("txId")
            if client_tx_id is not None and client_tx_id != tx_id:
                raise ValueError("mismatched voucher tx_id")
            if user["id"] not in (payer_row["id"], payee_row["id"]):
                conn.rollback()
                return jsonify(error="Only voucher payer or merchant may submit settlement package", code="FORBIDDEN"), 403
            validate_receipt(receipt, voucher, payee_row)
        except (ValueError, TypeError, KeyError) as exc:
            conn.rollback()
            log_audit("SETTLEMENT_PACKAGE_REJECTED", f"Invalid package: {exc}", user["id"], user["username"])
            return jsonify(error=str(exc), status="REJECTED", reason_code="INVALID_PACKAGE"), 400

        submitter_role = "payer" if user["id"] == payer_row["id"] else "merchant"
        now = int(time.time())
        receipt_json = json.dumps(receipt, separators=(",", ":"), sort_keys=True)

        # Check existing settlement records first (idempotency & double-spend detection)
        existing_s = conn.execute(
            "SELECT * FROM settlements WHERE pub_key = ? AND nonce = ?",
            (voucher["pub"], voucher["n"]),
        ).fetchone()
        if existing_s:
            if existing_s["status"] == "settled":
                same_tx = (
                    existing_s["payer_vpa"].lower() == voucher["payer"].lower()
                    and existing_s["payee_vpa"].lower() == voucher["payee"].lower()
                    and existing_s["amount_rupees"] == voucher["amt"]
                    and (not existing_s["tx_id"] or existing_s["tx_id"] == tx_id)
                )
                if same_tx:
                    u_bal = conn.execute("SELECT balance FROM users WHERE id = ?", (user["id"],)).fetchone()["balance"]
                    conn.commit()
                    return jsonify(status="SETTLED", idempotent=True, tx_id=tx_id, settled_at=existing_s["settled_at"], balance=u_bal)
                flag_payer_risk(conn, payer_row["id"], payer_row["vpa"], f"Double-spend attempt on settled nonce #{voucher['n']}")
                log_audit("DOUBLE_SPEND_DETECTED", f"Conflicting package on settled nonce #{voucher['n']}", user["id"], user["username"], conn=conn)
                conn.commit()
                return jsonify(status="DOUBLE_SPEND", reason_code="DOUBLE_SPEND", error="Voucher nonce already settled with different details"), 409
            if existing_s["status"] in ("conflict", "double_spend"):
                flag_payer_risk(conn, payer_row["id"], payer_row["vpa"], f"Repeated conflict on nonce #{voucher['n']}")
                conn.commit()
                return jsonify(status="DOUBLE_SPEND", reason_code="DOUBLE_SPEND", error="Conflicting double-spend detected"), 409
            if existing_s["status"] == "expired":
                conn.commit()
                return jsonify(status="EXPIRED", reason_code="EXPIRED", error="Voucher expired before settlement"), 409
            if existing_s["status"] == "cancelled":
                conn.commit()
                return jsonify(status="CANCELLED", reason_code="CANCELLED", error="Voucher reservation was cancelled"), 409

        # Check conflicting prior observations in payer_transactions or merchant_transactions
        for tbl in ("payer_transactions", "merchant_transactions"):
            obs = conn.execute(
                f"SELECT payer, payee, amount, timestamp, signature FROM {tbl} WHERE pub_key = ? AND nonce = ?",
                (voucher["pub"], voucher["n"]),
            ).fetchone()
            if obs and not (
                obs["payer"].lower() == voucher["payer"].lower()
                and obs["payee"].lower() == voucher["payee"].lower()
                and obs["amount"] == voucher["amt"]
                and obs["timestamp"] == voucher["t"]
                and obs["signature"] == voucher["sig"]
            ):
                conn.execute(
                    """
                    INSERT INTO settlements (
                        pub_key, nonce, payer_vpa, payee_vpa, amount_rupees, amount_paise,
                        settled_at, status, retry_count, last_attempt_at, failure_reason, tx_id, receipt_json, settled_by_role
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, 'double_spend', 1, ?, 'Conflicting voucher details for same key and nonce', ?, ?, ?)
                    ON CONFLICT(pub_key, nonce) DO UPDATE SET
                        status = 'double_spend',
                        last_attempt_at = excluded.last_attempt_at,
                        failure_reason = excluded.failure_reason
                    WHERE settlements.status != 'settled'
                    """,
                    (voucher["pub"], voucher["n"], voucher["payer"], voucher["payee"], voucher["amt"], voucher["amt"] * 100, now, now, tx_id, receipt_json, submitter_role),
                )
                conn.execute(
                    "UPDATE pending_payment_locks SET status = 'DOUBLE_SPEND', state = 'DOUBLE_SPEND', release_reason = 'double_spend', updated_at = ? WHERE pub_key = ? AND nonce = ? AND status = 'PENDING'",
                    (now, voucher["pub"], voucher["n"]),
                )
                flag_payer_risk(conn, payer_row["id"], payer_row["vpa"], f"Conflicting signed vouchers sharing nonce #{voucher['n']}")
                log_audit("DOUBLE_SPEND_DETECTED", f"Double-spend conflict on nonce #{voucher['n']} for {payer_row['vpa']}", user["id"], user["username"], conn=conn)
                conn.commit()
                return jsonify(status="DOUBLE_SPEND", reason_code="DOUBLE_SPEND", error="Double-spend conflict detected"), 409

        # Enforce voucher expiry independently on the bank server (optional bounded grace window; default 0)
        if voucher.get("v") == "2" and now > voucher["exp"] + SETTLEMENT_GRACE_SECONDS:
            conn.execute(
                """
                INSERT INTO settlements (
                    pub_key, nonce, payer_vpa, payee_vpa, amount_rupees, amount_paise,
                    settled_at, status, retry_count, last_attempt_at, failure_reason, tx_id, receipt_json, settled_by_role
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 'expired', 0, ?, 'Voucher expired before bank settlement', ?, ?, ?)
                ON CONFLICT(pub_key, nonce) DO UPDATE SET
                    status = 'expired',
                    last_attempt_at = excluded.last_attempt_at,
                    failure_reason = excluded.failure_reason
                WHERE settlements.status != 'settled'
                """,
                (voucher["pub"], voucher["n"], voucher["payer"], voucher["payee"], voucher["amt"], voucher["amt"] * 100, now, now, tx_id, receipt_json, submitter_role),
            )
            conn.execute(
                "UPDATE pending_payment_locks SET status = 'EXPIRED', state = 'EXPIRED', release_reason = 'expired', updated_at = ? WHERE pub_key = ? AND nonce = ? AND status = 'PENDING'",
                (now, voucher["pub"], voucher["n"]),
            )
            log_audit("VOUCHER_EXPIRED", f"Expired voucher #{voucher['n']} rejected at settlement", user["id"], user["username"], conn=conn)
            conn.commit()
            return jsonify(status="EXPIRED", reason_code="EXPIRED", error="Voucher expired before settlement; reservation released"), 409

        # Enforce per-voucher offline cap on v2 vouchers even when submitted without online pre-reservation
        if voucher.get("v") == "2" and voucher["amt"] > OFFLINE_PER_VOUCHER_CAP:
            flag_payer_risk(conn, payer_row["id"], payer_row["vpa"], f"Offline per-voucher cap exceeded (₹{voucher['amt']} > ₹{OFFLINE_PER_VOUCHER_CAP})")
            log_audit("PER_VOUCHER_CAP_EXCEEDED", f"Rejected v2 voucher #{voucher['n']} of ₹{voucher['amt']} exceeding cap ₹{OFFLINE_PER_VOUCHER_CAP}", user["id"], user["username"], conn=conn)
            conn.commit()
            return jsonify(status="REJECTED", reason_code="PER_VOUCHER_CAP_EXCEEDED", error=f"Amount exceeds offline per-voucher cap of ₹{OFFLINE_PER_VOUCHER_CAP}"), 409

        # Check live payer balance (authoritative server check)
        live_payer = conn.execute("SELECT balance, offline_limit, is_flagged FROM users WHERE id = ?", (payer_row["id"],)).fetchone()
        if live_payer["balance"] < voucher["amt"]:
            reason = f"Insufficient funds: available ₹{live_payer['balance']}, required ₹{voucher['amt']}"
            conn.execute(
                """
                INSERT INTO settlements (
                    pub_key, nonce, payer_vpa, payee_vpa, amount_rupees, amount_paise,
                    settled_at, status, retry_count, last_attempt_at, failure_reason, tx_id, receipt_json, settled_by_role
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 'failed_insufficient_funds', 1, ?, ?, ?, ?, ?)
                ON CONFLICT(pub_key, nonce) DO UPDATE SET
                    status = 'failed_insufficient_funds',
                    retry_count = settlements.retry_count + 1,
                    last_attempt_at = excluded.last_attempt_at,
                    failure_reason = excluded.failure_reason
                WHERE settlements.status != 'settled'
                """,
                (voucher["pub"], voucher["n"], voucher["payer"], voucher["payee"], voucher["amt"], voucher["amt"] * 100, now, now, reason, tx_id, receipt_json, submitter_role),
            )
            conn.execute(
                "UPDATE pending_payment_locks SET status = 'REJECTED', state = 'REJECTED', release_reason = 'insufficient', updated_at = ? WHERE pub_key = ? AND nonce = ? AND status = 'PENDING'",
                (now, voucher["pub"], voucher["n"]),
            )
            log_audit("SETTLEMENT_FAILED_INSUFFICIENT_FUNDS", reason, payer_row["id"], payer_row["vpa"], conn=conn)
            conn.commit()
            return jsonify(status="REJECTED", reason_code="INSUFFICIENT", error=reason), 409

        # Flag if offline spending limit exceeded via unreserved offline submission (still honors valid funded spend or flags? Reject unreserved cap breach safely!)
        offline_limit = live_payer["offline_limit"] or OFFLINE_SPENDING_LIMIT
        spent_24h = compute_offline_spent_24h(conn, payer_row["vpa"], exclude_key=(voucher["pub"], voucher["n"]))
        if spent_24h + voucher["amt"] > offline_limit:
            flag_payer_risk(conn, payer_row["id"], payer_row["vpa"], f"Offline spending limit exceeded ({spent_24h + voucher['amt']} > {offline_limit})")

        # Atomic debit + credit + dual ledger record + settlement commit + reservation consumption
        debit_cur = conn.execute(
            "UPDATE users SET balance = balance - ? WHERE id = ? AND balance >= ?",
            (voucher["amt"], payer_row["id"], voucher["amt"]),
        )
        if debit_cur.rowcount != 1:
            raise RuntimeError("Atomic payer debit failed")
        credit_cur = conn.execute(
            "UPDATE users SET balance = balance + ? WHERE id = ?",
            (voucher["amt"], payee_row["id"]),
        )
        if credit_cur.rowcount != 1:
            raise RuntimeError("Atomic payee credit failed")

        conn.execute(
            "INSERT INTO payer_transactions (device_id,payer,payee,amount,nonce,timestamp,pub_key,signature,received_at,submitted_by,tx_id) VALUES (?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(pub_key, nonce) DO NOTHING",
            (device if submitter_role == "payer" else "RECEIPT-PKG", voucher["payer"], voucher["payee"], voucher["amt"], voucher["n"], voucher["t"], voucher["pub"], voucher["sig"], now, payer_row["id"], tx_id),
        )
        conn.execute(
            "INSERT INTO merchant_transactions (device_id,payer,payee,amount,nonce,timestamp,pub_key,signature,received_at,submitted_by,tx_id) VALUES (?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(pub_key, nonce) DO NOTHING",
            (device if submitter_role == "merchant" else "RECEIPT-PKG", voucher["payer"], voucher["payee"], voucher["amt"], voucher["n"], voucher["t"], voucher["pub"], voucher["sig"], now, payee_row["id"], tx_id),
        )
        conn.execute(
            """
            INSERT INTO settlements (
                pub_key, nonce, payer_vpa, payee_vpa, amount_rupees, amount_paise,
                settled_at, status, retry_count, last_attempt_at, failure_reason, tx_id, receipt_json, settled_by_role
            ) VALUES (?, ?, ?, ?, ?, ?, ?, 'settled', 0, ?, NULL, ?, ?, ?)
            ON CONFLICT(pub_key, nonce) DO UPDATE SET
                status = 'settled',
                settled_at = excluded.settled_at,
                last_attempt_at = excluded.last_attempt_at,
                failure_reason = NULL,
                tx_id = excluded.tx_id,
                receipt_json = excluded.receipt_json,
                settled_by_role = excluded.settled_by_role
            WHERE settlements.status != 'settled'
            """,
            (voucher["pub"], voucher["n"], payer_row["vpa"], payee_row["vpa"], voucher["amt"], voucher["amt"] * 100, now, now, tx_id, receipt_json, submitter_role),
        )
        upd_lock = conn.execute(
            "UPDATE pending_payment_locks SET status = 'SETTLED', state = 'SETTLED', release_reason = 'settled', merchant_receipt_json = ?, updated_at = ? WHERE pub_key = ? AND nonce = ?",
            (receipt_json, now, voucher["pub"], voucher["n"]),
        )
        if upd_lock.rowcount == 0:
            conn.execute(
                """
                INSERT INTO pending_payment_locks (
                    payer_id, payer_vpa, payee_vpa, tx_id, pub_key, nonce, amount,
                    created_at, updated_at, status, state, expires_at, merchant_receipt_json, release_reason
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'SETTLED', 'SETTLED', ?, ?, 'settled')
                ON CONFLICT(pub_key, nonce) DO UPDATE SET status = 'SETTLED', state = 'SETTLED', merchant_receipt_json = excluded.merchant_receipt_json, updated_at = excluded.updated_at
                """,
                (payer_row["id"], voucher["payer"], voucher["payee"], tx_id, voucher["pub"], voucher["n"], voucher["amt"], voucher["t"], now, voucher["exp"], receipt_json),
            )
        if live_payer["is_flagged"]:
            log_audit(
                "SETTLEMENT_FLAGGED_PAYER_MONITORED",
                f"Non-conflicting voucher #{voucher['n']} (₹{voucher['amt']}) from flagged payer {payer_row['vpa']} settled to protect merchant",
                user["id"],
                user["username"],
                conn=conn,
            )
        log_audit(
            "SETTLEMENT_COMPLETED_SINGLE_DEVICE",
            f"Settled ₹{voucher['amt']} from {payer_row['vpa']} to {payee_row['vpa']} via {submitter_role} package",
            user["id"],
            user["username"],
            conn=conn,
        )
        new_bal = conn.execute("SELECT balance FROM users WHERE id = ?", (user["id"],)).fetchone()["balance"]
        conn.commit()
        return jsonify(status="SETTLED", idempotent=False, tx_id=tx_id, settled_at=now, settled_by=submitter_role, balance=new_bal)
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
# Merchant Enrollment Request API (Authenticated Customers)
# ---------------------------------------------------------------------------
@app.route("/api/merchant/request", methods=["POST"])
def merchant_request_create():
    user = get_current_user()
    if not user:
        return jsonify(error="Unauthenticated"), 401
    if user["role"] in NON_WALLET_ROLES:
        return jsonify(error="Operator/admin accounts cannot request merchant status"), 403
    if user["role"] == "merchant":
        return jsonify(error="Account is already a merchant"), 409
    data = request.get_json(silent=True) or {}
    biz_name = (data.get("business_name") or "").strip() if isinstance(data.get("business_name"), str) else ""
    reason = (data.get("reason") or "").strip() if isinstance(data.get("reason"), str) else ""
    if not biz_name or len(biz_name) < 2 or len(biz_name) > 80 or any(ord(c) < 32 or c in "<>" for c in biz_name):
        return jsonify(error="Business name must be 2-80 safe characters"), 400
    if len(reason) > 240 or any(ord(c) < 32 or c in "<>" for c in reason):
        return jsonify(error="Note must be at most 240 safe characters"), 400
    conn = get_db()
    try:
        conn.execute("BEGIN IMMEDIATE")
        existing = conn.execute(
            "SELECT id, status FROM merchant_requests WHERE user_id = ? AND status = 'pending'",
            (user["id"],),
        ).fetchone()
        if existing:
            conn.rollback()
            return jsonify(error="A merchant upgrade request is already pending admin review"), 409
        now = int(time.time())
        cur = conn.execute(
            "INSERT INTO merchant_requests (user_id, business_name, reason, status, created_at) VALUES (?, ?, ?, 'pending', ?)",
            (user["id"], biz_name, reason or "Requested via Profile", now),
        )
        req_id = cur.lastrowid
        log_audit("MERCHANT_REQUEST_SUBMITTED", f"{user['username']} requested merchant role ({biz_name})", user["id"], user["username"], conn=conn)
        conn.commit()
    finally:
        conn.close()
    return jsonify(status="ok", request={"id": req_id, "business_name": biz_name, "status": "pending", "created_at": now}), 201


@app.route("/api/merchant/request/me", methods=["GET"])
def merchant_request_me():
    user = get_current_user()
    if not user:
        return jsonify(error="Unauthenticated"), 401
    conn = get_db()
    try:
        rows = conn.execute(
            "SELECT id, business_name, reason, status, created_at, reviewed_at, review_note FROM merchant_requests WHERE user_id = ? ORDER BY id DESC LIMIT 10",
            (user["id"],),
        ).fetchall()
    finally:
        conn.close()
    return jsonify(status="ok", requests=[dict(r) for r in rows])


# ---------------------------------------------------------------------------
# Admin API (Strictly role == 'admin')
# ---------------------------------------------------------------------------
@app.route("/api/admin/overview", methods=["GET"])
def admin_overview():
    user = get_current_user()
    if not user:
        return jsonify(error="Unauthenticated"), 401
    if user["role"] != "admin":
        log_audit("ADMIN_ACCESS_DENIED", f"Non-admin {user['username']} attempted /api/admin/overview", user["id"], user["username"])
        return jsonify(error="Forbidden: Admin access required"), 403

    conn = get_db()
    try:
        role_rows = conn.execute("SELECT role, COUNT(*) as c FROM users GROUP BY role").fetchall()
        role_counts = {r["role"]: r["c"] for r in role_rows}
        total_users = sum(role_counts.values())
        customers = sum(role_counts.get(r, 0) for r in CUSTOMER_ROLES)
        merchants = role_counts.get("merchant", 0)
        operators = role_counts.get("bank_operator", 0)
        admins = role_counts.get("admin", 0)
        flagged_users = conn.execute("SELECT COUNT(*) FROM users WHERE is_flagged = 1").fetchone()[0]
        suspended_users = conn.execute("SELECT COUNT(*) FROM users WHERE COALESCE(account_status, 'active') != 'active'").fetchone()[0]
        sett_rows = conn.execute("SELECT status, COUNT(*) as c, COALESCE(SUM(amount_rupees), 0) as vol FROM settlements GROUP BY status").fetchall()
        sett_counts = {r["status"]: r["c"] for r in sett_rows}
        settled_vol = sum(r["vol"] for r in sett_rows if r["status"] == "settled")
        pending_locks = conn.execute("SELECT COUNT(*) FROM pending_payment_locks WHERE status = 'PENDING'").fetchone()[0]
        pending_mreq = conn.execute("SELECT COUNT(*) FROM merchant_requests WHERE status = 'pending'").fetchone()[0]
        total_obs = conn.execute("SELECT (SELECT COUNT(*) FROM payer_transactions) + (SELECT COUNT(*) FROM merchant_transactions)").fetchone()[0]
        journal_mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
        recent_audit = [dict(r) for r in conn.execute("SELECT * FROM audit_logs ORDER BY id DESC LIMIT 20").fetchall()]
    finally:
        conn.close()
    return jsonify(
        status="ok",
        metrics={
            "total_users": total_users,
            "customers": customers,
            "merchants": merchants,
            "bank_operators": operators,
            "admins": admins,
            "flagged_users": flagged_users,
            "suspended_users": suspended_users,
            "total_observations": total_obs,
            "settled": sett_counts.get("settled", 0),
            "settled_volume": settled_vol,
            "pending": pending_locks,
            "failed": sett_counts.get("failed_insufficient_funds", 0) + sett_counts.get("expired", 0) + sett_counts.get("cancelled", 0),
            "conflicts": sett_counts.get("conflict", 0) + sett_counts.get("double_spend", 0),
            "pending_merchant_requests": pending_mreq,
        },
        health={
            "database": "ok",
            "journal_mode": journal_mode,
            "demo_mode": ALLOW_DEMO_ACCOUNTS,
            "legacy_v1_allowed": ALLOW_LEGACY_V1,
            "voucher_expiry_seconds": VOUCHER_EXPIRY_SECONDS,
            "per_voucher_cap": OFFLINE_PER_VOUCHER_CAP,
            "offline_limit": OFFLINE_SPENDING_LIMIT,
            "settlement_grace_seconds": SETTLEMENT_GRACE_SECONDS,
            "server_time": int(time.time()),
        },
        recent_audit=recent_audit,
    )


@app.route("/api/admin/users", methods=["GET"])
def admin_users():
    user = get_current_user()
    if not user or user["role"] != "admin":
        if user:
            log_audit("ADMIN_ACCESS_DENIED", f"Non-admin {user['username']} attempted /api/admin/users", user["id"], user["username"])
        return jsonify(error="Forbidden: Admin access required"), 403

    conn = get_db()
    rows = conn.execute(
        "SELECT id, username, name, vpa, role, balance, pub_key, key_bound, is_flagged, flag_reason, offline_limit, COALESCE(account_status, 'active') AS account_status, created_at FROM users ORDER BY id ASC"
    ).fetchall()
    conn.close()
    return jsonify(status="ok", users=[dict(r) for r in rows])


@app.route("/api/admin/users/<int:target_id>/status", methods=["POST"])
def admin_update_user_status(target_id: int):
    user = get_current_user()
    if not user:
        return jsonify(error="Unauthenticated"), 401
    if user["role"] != "admin":
        log_audit("ADMIN_ACCESS_DENIED", f"Non-admin {user['username']} attempted status change", user["id"], user["username"])
        return jsonify(error="Forbidden: Admin access required"), 403
    if target_id == user["id"]:
        return jsonify(error="Cannot suspend your own administrator account"), 400
    data = request.get_json(silent=True) or {}
    new_status = (data.get("account_status") or "").strip().lower()
    if new_status not in ("active", "suspended"):
        return jsonify(error="account_status must be 'active' or 'suspended'"), 400
    conn = get_db()
    try:
        conn.execute("BEGIN IMMEDIATE")
        target = conn.execute("SELECT id, username, role FROM users WHERE id = ?", (target_id,)).fetchone()
        if not target:
            conn.rollback()
            return jsonify(error="User not found"), 404
        if target["role"] == "admin":
            conn.rollback()
            return jsonify(error="Cannot suspend another administrator account"), 403
        conn.execute("UPDATE users SET account_status = ? WHERE id = ?", (new_status, target_id))
        log_audit("ADMIN_USER_STATUS_UPDATED", f"Set {target['username']} status={new_status}", user["id"], user["username"], conn=conn)
        conn.commit()
    finally:
        conn.close()
    return jsonify(status="ok", user_id=target_id, account_status=new_status)


@app.route("/api/admin/users/<int:target_id>/role", methods=["POST"])
def admin_update_user_role(target_id: int):
    user = get_current_user()
    if not user:
        return jsonify(error="Unauthenticated"), 401
    if user["role"] != "admin":
        log_audit("ADMIN_ACCESS_DENIED", f"Non-admin {user['username']} attempted role change", user["id"], user["username"])
        return jsonify(error="Forbidden: Admin access required"), 403
    if target_id == user["id"]:
        return jsonify(error="Cannot change your own administrator role"), 400
    data = request.get_json(silent=True) or {}
    new_role = (data.get("role") or "").strip().lower()
    if new_role not in ASSIGNABLE_ROLES:
        return jsonify(error="Role must be one of: user, merchant, bank_operator"), 400
    conn = get_db()
    try:
        conn.execute("BEGIN IMMEDIATE")
        target = conn.execute("SELECT id, username, role FROM users WHERE id = ?", (target_id,)).fetchone()
        if not target:
            conn.rollback()
            return jsonify(error="User not found"), 404
        if target["role"] == "admin":
            conn.rollback()
            return jsonify(error="Cannot demote administrator accounts via API"), 403
        conn.execute("UPDATE users SET role = ? WHERE id = ?", (new_role, target_id))
        log_audit("ADMIN_USER_ROLE_UPDATED", f"Changed {target['username']} role {target['role']} -> {new_role}", user["id"], user["username"], conn=conn)
        conn.commit()
    finally:
        conn.close()
    return jsonify(status="ok", user_id=target_id, role=new_role)


@app.route("/api/admin/users/<int:target_id>/flag", methods=["POST"])
def admin_update_user_flag(target_id: int):
    user = get_current_user()
    if not user:
        return jsonify(error="Unauthenticated"), 401
    if user["role"] != "admin":
        return jsonify(error="Forbidden: Admin access required"), 403
    data = request.get_json(silent=True) or {}
    is_flagged = 1 if bool(data.get("is_flagged")) else 0
    reason = (data.get("reason") or "").strip()[:200] if isinstance(data.get("reason"), str) else ""
    conn = get_db()
    try:
        conn.execute("BEGIN IMMEDIATE")
        target = conn.execute("SELECT id, username FROM users WHERE id = ?", (target_id,)).fetchone()
        if not target:
            conn.rollback()
            return jsonify(error="User not found"), 404
        conn.execute(
            "UPDATE users SET is_flagged = ?, flag_reason = ?, flagged_at = ? WHERE id = ?",
            (is_flagged, (reason or "Reviewed by admin") if is_flagged else None, int(time.time()) if is_flagged else None, target_id),
        )
        log_audit("ADMIN_RISK_FLAG_UPDATED", f"Set {target['username']} is_flagged={is_flagged} ({reason or 'cleared'})", user["id"], user["username"], conn=conn)
        conn.commit()
    finally:
        conn.close()
    return jsonify(status="ok", user_id=target_id, is_flagged=bool(is_flagged))


@app.route("/api/admin/merchant-requests", methods=["GET"])
def admin_merchant_requests():
    user = get_current_user()
    if not user:
        return jsonify(error="Unauthenticated"), 401
    if user["role"] != "admin":
        return jsonify(error="Forbidden: Admin access required"), 403
    conn = get_db()
    try:
        rows = conn.execute("""
            SELECT mr.id, mr.user_id, u.username, u.vpa, u.name, mr.business_name, mr.reason, mr.status, mr.created_at, mr.reviewed_at, mr.review_note
            FROM merchant_requests mr
            JOIN users u ON u.id = mr.user_id
            ORDER BY CASE WHEN mr.status = 'pending' THEN 0 ELSE 1 END, mr.id DESC
        """).fetchall()
    finally:
        conn.close()
    return jsonify(status="ok", requests=[dict(r) for r in rows])


@app.route("/api/admin/merchant-requests/<int:req_id>/review", methods=["POST"])
def admin_review_merchant_request(req_id: int):
    user = get_current_user()
    if not user:
        return jsonify(error="Unauthenticated"), 401
    if user["role"] != "admin":
        return jsonify(error="Forbidden: Admin access required"), 403
    data = request.get_json(silent=True) or {}
    decision = (data.get("decision") or "").strip().lower()
    note = (data.get("note") or "").strip()[:200] if isinstance(data.get("note"), str) else ""
    if decision not in ("approved", "rejected"):
        return jsonify(error="decision must be 'approved' or 'rejected'"), 400
    conn = get_db()
    try:
        conn.execute("BEGIN IMMEDIATE")
        mr = conn.execute("SELECT mr.*, u.username, u.role FROM merchant_requests mr JOIN users u ON u.id = mr.user_id WHERE mr.id = ?", (req_id,)).fetchone()
        if not mr:
            conn.rollback()
            return jsonify(error="Request not found"), 404
        if mr["status"] != "pending":
            conn.rollback()
            return jsonify(error="Request already reviewed"), 409
        now = int(time.time())
        conn.execute(
            "UPDATE merchant_requests SET status = ?, reviewed_by = ?, reviewed_at = ?, review_note = ? WHERE id = ?",
            (decision, user["id"], now, note or None, req_id),
        )
        if decision == "approved" and mr["role"] not in NON_WALLET_ROLES:
            conn.execute("UPDATE users SET role = 'merchant' WHERE id = ?", (mr["user_id"],))
        log_audit("ADMIN_MERCHANT_REQUEST_REVIEWED", f"{decision.upper()} merchant request #{req_id} for {mr['username']}", user["id"], user["username"], conn=conn)
        conn.commit()
    finally:
        conn.close()
    return jsonify(status="ok", request_id=req_id, decision=decision)


@app.route("/api/admin/transactions", methods=["GET"])
def admin_transactions():
    user = get_current_user()
    if not user:
        return jsonify(error="Unauthenticated"), 401
    if user["role"] != "admin":
        return jsonify(error="Forbidden: Admin access required"), 403
    status_filter = (request.args.get("status") or "").strip().lower()
    q = (request.args.get("q") or "").strip().lower()
    conn = get_db()
    try:
        rows = conn.execute(
            "SELECT id, tx_id, payer_vpa, payee_vpa, amount_rupees, nonce, status, settled_by_role, settled_at, failure_reason, receipt_json IS NOT NULL AS has_receipt FROM settlements ORDER BY id DESC LIMIT 200"
        ).fetchall()
        items = [dict(r) for r in rows]
        if status_filter and status_filter != "all":
            items = [i for i in items if (i["status"] or "").lower() == status_filter]
        if q:
            items = [i for i in items if q in (i["payer_vpa"] or "").lower() or q in (i["payee_vpa"] or "").lower() or q in (i["tx_id"] or "").lower()]
    finally:
        conn.close()
    return jsonify(status="ok", transactions=items)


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
# Simulated Bank Operator API (Strictly role == 'bank_operator')
# Cannot forge vouchers/receipts, bypass PIN, or arbitrarily edit balances.
# ---------------------------------------------------------------------------
def _require_bank_operator():
    user = get_current_user()
    if not user:
        return None, (jsonify(error="Unauthenticated"), 401)
    if user["role"] != "bank_operator":
        log_audit("BANK_ACCESS_DENIED", f"Non-operator {user['username']} ({user['role']}) attempted bank endpoint", user["id"], user["username"])
        return None, (jsonify(error="Forbidden: Bank operator access required"), 403)
    return user, None


@app.route("/api/bank/overview", methods=["GET"])
def bank_overview():
    user, err = _require_bank_operator()
    if err:
        return err
    conn = get_db()
    try:
        sett_rows = conn.execute("SELECT status, COUNT(*) as c, COALESCE(SUM(amount_rupees), 0) as vol FROM settlements GROUP BY status").fetchall()
        counts = {r["status"]: r["c"] for r in sett_rows}
        settled_vol = sum(r["vol"] for r in sett_rows if r["status"] == "settled")
        pending_locks = conn.execute("SELECT COUNT(*), COALESCE(SUM(amount), 0) FROM pending_payment_locks WHERE status = 'PENDING'").fetchone()
        recent_setts = [dict(r) for r in conn.execute(
            "SELECT id, tx_id, payer_vpa, payee_vpa, amount_rupees, nonce, status, settled_by_role, settled_at, failure_reason, receipt_json IS NOT NULL AS has_receipt FROM settlements ORDER BY id DESC LIMIT 15"
        ).fetchall()]
        payer_only = conn.execute("""
            SELECT COUNT(*) FROM payer_transactions p
            LEFT JOIN merchant_transactions m ON p.pub_key = m.pub_key AND p.nonce = m.nonce
            WHERE m.id IS NULL
        """).fetchone()[0]
        merchant_only = conn.execute("""
            SELECT COUNT(*) FROM merchant_transactions m
            LEFT JOIN payer_transactions p ON p.pub_key = m.pub_key AND p.nonce = m.nonce
            WHERE p.id IS NULL
        """).fetchone()[0]
    finally:
        conn.close()
    return jsonify(
        status="ok",
        simulated_bank=True,
        bank_name="Air-UPI Simulated Demo Bank Switch",
        operator={"username": user["username"], "name": user["name"], "vpa": user["vpa"]},
        metrics={
            "settled": counts.get("settled", 0),
            "settled_volume": settled_vol,
            "pending_locks": pending_locks[0],
            "pending_volume": pending_locks[1],
            "failed": counts.get("failed_insufficient_funds", 0) + counts.get("expired", 0) + counts.get("cancelled", 0),
            "conflicts": counts.get("conflict", 0) + counts.get("double_spend", 0),
            "awaiting_recipient_obs": payer_only,
            "awaiting_payer_obs": merchant_only,
        },
        recent_settlements=recent_setts,
    )


@app.route("/api/bank/settlements", methods=["GET"])
def bank_settlements():
    user, err = _require_bank_operator()
    if err:
        return err
    status_filter = (request.args.get("status") or "all").strip().lower()
    q = (request.args.get("q") or "").strip().lower()
    conn = get_db()
    try:
        rows = conn.execute(
            "SELECT id, tx_id, payer_vpa, payee_vpa, amount_rupees, nonce, status, settled_by_role, settled_at, retry_count, failure_reason, receipt_json IS NOT NULL AS has_receipt FROM settlements ORDER BY id DESC LIMIT 250"
        ).fetchall()
        pending_rows = conn.execute(
            "SELECT id, tx_id, payer_vpa, payee_vpa, amount AS amount_rupees, nonce, state AS status, created_at, expires_at, merchant_receipt_json IS NOT NULL AS has_receipt FROM pending_payment_locks WHERE status = 'PENDING' ORDER BY id DESC LIMIT 100"
        ).fetchall()
    finally:
        conn.close()
    items = [dict(r) for r in rows]
    pending_items = [dict(r) for r in pending_rows]
    if status_filter == "pending":
        items = pending_items
    elif status_filter != "all":
        items = [i for i in items if (i["status"] or "").lower() == status_filter]
    if q:
        items = [i for i in items if q in (i.get("payer_vpa") or "").lower() or q in (i.get("payee_vpa") or "").lower() or q in (i.get("tx_id") or "").lower()]
    return jsonify(status="ok", simulated_bank=True, settlements=items, pending_queue=pending_items)


@app.route("/api/bank/reconciliation", methods=["GET"])
def bank_reconciliation():
    user, err = _require_bank_operator()
    if err:
        return err
    conn = get_db()
    try:
        payer = {(r["pub_key"], r["nonce"]): r for r in conn.execute("SELECT * FROM payer_transactions")}
        merchant = {(r["pub_key"], r["nonce"]): r for r in conn.execute("SELECT * FROM merchant_transactions")}
        setts = {(r["pub_key"], r["nonce"]): r["status"] for r in conn.execute("SELECT pub_key, nonce, status FROM settlements")}
    finally:
        conn.close()
    results = []
    for pub, nonce in sorted(payer.keys() | merchant.keys()):
        a, b = payer.get((pub, nonce)), merchant.get((pub, nonce))
        rec_status = "missing_payer" if not a else "missing_merchant" if not b else "reconciled" if all(a[k] == b[k] for k in ("payer", "payee", "amount", "timestamp", "signature")) else "conflict"
        results.append({
            "identity": f"{pub[:14]}...:{nonce}",
            "payer_vpa": (a or b)["payer"],
            "payee_vpa": (a or b)["payee"],
            "amount": (a or b)["amount"],
            "reconciliation_status": rec_status,
            "settlement_status": setts.get((pub, nonce), "pending"),
            "payer_observed": bool(a),
            "merchant_observed": bool(b),
        })
    return jsonify(status="ok", simulated_bank=True, results=results[:250])


@app.route("/api/bank/settlement/process", methods=["POST"])
def bank_settlement_process():
    user, err = _require_bank_operator()
    if err:
        return err
    conn = get_db()
    try:
        process_settlements(conn=conn)
        log_audit("BANK_SETTLEMENT_RUN", f"Bank operator {user['username']} triggered atomic settlement queue run", user["id"], user["username"])
        return jsonify(status="ok", simulated_bank=True, message="Atomic settlement queue processed.")
    finally:
        conn.close()


@app.route("/api/bank/audit", methods=["GET"])
def bank_audit():
    user, err = _require_bank_operator()
    if err:
        return err
    conn = get_db()
    try:
        rows = conn.execute(
            "SELECT id, timestamp, username, action, details FROM audit_logs WHERE action LIKE '%SETTLE%' OR action LIKE '%RESERVATION%' OR action LIKE '%DOUBLE_SPEND%' OR action LIKE '%VOUCHER%' OR action LIKE '%BANK%' ORDER BY id DESC LIMIT 150"
        ).fetchall()
    finally:
        conn.close()
    return jsonify(status="ok", simulated_bank=True, audit_logs=[dict(r) for r in rows])

# ---------------------------------------------------------------------------
# Cryptographic Validation & Identity Binding
# ---------------------------------------------------------------------------
def identity(rec):
    return f"{rec['pub']}:{rec['n']}"


def compute_tx_id(rec) -> str:
    """Compute canonical cryptographic SHA-256 transaction identifier over signed fields."""
    if rec.get("v") == "2":
        payload = f"2|{rec['payer']}|{rec['payee']}|{rec['amt']}|{rec['n']}|{rec['t']}|{rec['exp']}|{rec['pub']}|{rec['sig']}"
    else:
        payload = f"{rec['v']}|{rec['payer']}|{rec['payee']}|{rec['amt']}|{rec['n']}|{rec['t']}|{rec['pub']}|{rec['sig']}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def validate_receipt(receipt, voucher, payee_row):
    """Validate merchant's Ed25519 receipt signature bound to voucher tx_id and expiry."""
    required = {"v", "type", "tx_id", "payer", "payee", "amt", "n", "t", "voucher_t", "exp", "merchant_pub", "sig"}
    if not isinstance(receipt, dict) or not required.issubset(receipt):
        raise ValueError("invalid merchant receipt schema")
    if receipt["v"] != "2" or receipt["type"] != "receipt":
        raise ValueError("invalid merchant receipt version or type")
    expected_tx_id = compute_tx_id(voucher)
    if receipt["tx_id"] != expected_tx_id:
        raise ValueError("receipt tx_id does not match voucher")
    if receipt["payer"].lower() != voucher["payer"].lower() or receipt["payee"].lower() != voucher["payee"].lower():
        raise ValueError("receipt party mismatch")
    if receipt["amt"] != voucher["amt"] or receipt["n"] != voucher["n"] or receipt["exp"] != voucher["exp"] or receipt["voucher_t"] != voucher["t"]:
        raise ValueError("receipt terms mismatch")
    if type(receipt["t"]) is not int or receipt["t"] < voucher["t"] - 60 or receipt["t"] > voucher["exp"] or receipt["t"] > int(time.time()) + 300:
        raise ValueError("receipt timestamp outside valid voucher window")
    if receipt["merchant_pub"] != payee_row["pub_key"]:
        raise ValueError("receipt signer does not match registered merchant key")
    try:
        pub = base64.b64decode(receipt["merchant_pub"], validate=True)
        sig = base64.b64decode(receipt["sig"], validate=True)
        if len(pub) != 32 or len(sig) != 64 or base64.b64encode(pub).decode() != receipt["merchant_pub"] or base64.b64encode(sig).decode() != receipt["sig"]:
            raise ValueError("invalid receipt key/signature encoding")
        canonical = f"RECEIPT|2|{receipt['tx_id']}|{receipt['payer']}|{receipt['payee']}|{receipt['amt']}|{receipt['n']}|{receipt['t']}|{receipt['exp']}".encode("utf-8")
        Ed25519PublicKey.from_public_bytes(pub).verify(sig, canonical)
    except Exception as exc:
        raise ValueError("invalid merchant receipt signature") from exc


def validate(rec, conn=None, check_expiry=False):
    required = {"v", "payer", "payee", "amt", "n", "t", "pub", "sig"}
    if not isinstance(rec, dict) or not required.issubset(rec) or rec["v"] not in ("1", "2"):
        raise ValueError("invalid voucher schema or version")
    is_v2 = rec["v"] == "2"
    if not is_v2 and not ALLOW_LEGACY_V1:
        raise ValueError("legacy v1 vouchers are disabled in this environment")
    if is_v2 and "exp" not in rec:
        raise ValueError("v2 voucher requires exp timestamp")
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
    now_ts = int(time.time())
    if rec["t"] > now_ts + 300:
        raise ValueError("voucher timestamp too far in the future")
    if is_v2:
        if type(rec["exp"]) is not int or rec["exp"] <= rec["t"] or rec["exp"] > rec["t"] + 3600:
            raise ValueError("invalid voucher expiry")
        if check_expiry and now_ts > rec["exp"]:
            raise ValueError("voucher expired")

    try:
        pub = base64.b64decode(rec["pub"], validate=True)
        sig = base64.b64decode(rec["sig"], validate=True)
        if len(pub) != 32 or len(sig) != 64 or base64.b64encode(pub).decode() != rec["pub"] or base64.b64encode(sig).decode() != rec["sig"]:
            raise ValueError("invalid key encoding")
        if is_v2:
            canonical = f"2|{rec['payer']}|{rec['payee']}|{rec['amt']}|{rec['n']}|{rec['t']}|{rec['exp']}".encode("utf-8")
        else:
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
            "SELECT id, vpa, role, balance, pub_key, key_bound, COALESCE(account_status, 'active') AS account_status FROM users WHERE LOWER(vpa) = LOWER(?)",
            (rec["payer"],),
        ).fetchone()
        payee_row = conn.execute(
            "SELECT id, vpa, role, pub_key, COALESCE(account_status, 'active') AS account_status FROM users WHERE LOWER(vpa) = LOWER(?)",
            (rec["payee"],),
        ).fetchone()
        if not payer_row:
            raise ValueError(f"unregistered payer identity {rec['payer']}")
        if payer_row["role"] in NON_WALLET_ROLES:
            raise ValueError("admin or bank operator account cannot act as payer")
        if payer_row["account_status"] != "active":
            raise ValueError(f"payer account {rec['payer']} is suspended")
        if payer_row["pub_key"] != rec["pub"]:
            raise ValueError(f"unauthorized public key for registered identity {rec['payer']}")
        if not payee_row:
            raise ValueError(f"unregistered recipient identity {rec['payee']}")
        if payee_row["role"] in NON_WALLET_ROLES:
            raise ValueError("admin or bank operator account cannot receive vouchers")
        if payee_row["account_status"] != "active":
            raise ValueError(f"recipient account {rec['payee']} is suspended")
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
    if user["role"] in NON_WALLET_ROLES:
        return jsonify(error="Forbidden: Admin/bank operator accounts cannot sync payment vouchers"), 403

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
        expire_stale_reservations(conn)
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
                                payer_id, payer_vpa, payee_vpa, tx_id, pub_key, nonce, amount,
                                created_at, updated_at, status, state, expires_at, release_reason
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'PENDING', 'VOUCHER_ISSUED', ?, NULL)
                            ON CONFLICT(pub_key, nonce) DO NOTHING
                            """,
                            (payer_row["id"], rec["payer"], rec["payee"], tx_id, rec["pub"], rec["n"], rec["amt"], now_sync, now_sync, rec.get("exp")),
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
