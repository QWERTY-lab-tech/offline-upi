# AirUPI · Team PayPals (HackWithAditya 2026)

Offline QR payment **prototype** for the December 18–20, 2026 hackathon. This is not UPI or a real bank payment system. The browser PWA signs `v2` vouchers with an explicit expiry (`exp`) using a local Ed25519 key (TweetNaCl seed sealed in IndexedDB with `PBKDF2-SHA256` 310k + `AES-256-GCM`). A merchant verifies the voucher offline and emits a signed merchant receipt QR (`RECEIPT|2|...`). Once **either** device reconnects, it submits `{voucher, receipt}` to Flask `/api/settlement/submit`, which independently verifies both Ed25519 signatures and atomically settles balances inside SQLite `BEGIN IMMEDIATE`. Legacy `v1` observation reconciliation via `/api/sync/{payer,merchant}` and `/api/reconciliation` remains supported for backward compatibility.

## One-Command Startup (Windows PowerShell 5.1)

```powershell
cd C:\Users\B.Rishi\offline-upi
.\start_airupi.ps1
```

`start_airupi.ps1` checks Python / `.venv`, installs missing runtime packages from `requirements.txt` only if absent, preserves any existing `AIRUPI_SECRET_KEY` (or generates an ephemeral 64-hex key without overwriting user config), starts `server.py` on `http://localhost:5000`, and prints the access URL. Pass `-Production` to disable seeded demo accounts and enforce `Secure` session cookies.

## Manual Setup & Environment Variables

```powershell
cd C:\Users\B.Rishi\offline-upi
python -m venv .venv
.\.venv\Scripts\python -m pip install -r requirements.txt
$env:AIRUPI_SECRET_KEY = "replace-with-a-random-32-plus-char-secret-key"
$env:AIRUPI_INITIAL_BALANCE = "10000"
.\.venv\Scripts\python server.py
```

- `AIRUPI_SECRET_KEY` (required, ≥32 chars; no hardcoded fallback exists).
- `AIRUPI_ENV`: `development` (default) or `production` (disables demo accounts, sets `Secure` cookie).
- `AIRUPI_DEMO_ACCOUNTS`: `1` in dev to seed demo accounts (`sender`, `receiver`, `merchant`, `rishi`, `admin`, `bank`).
- `AIRUPI_VOUCHER_EXPIRY_SECONDS` (default `300`), `AIRUPI_PER_VOUCHER_CAP` (default `5000`), `AIRUPI_OFFLINE_LIMIT` (default `10000`), `AIRUPI_REG_RATE_LIMIT` (default `60`/min/IP).
- `AIRUPI_SYNC_DB`: path to SQLite DB (default `airupi_sync.db`, WAL mode).

The PWA enforces strict CSP (`script-src 'self'`), serves scripts from `static/js/{theme-init,i18n,app}.js`, caches static shell assets via `static/js/sw.js` (`airupi-static-v21`), supports **English / తెలుగు / हिन्दी**, Web Speech API voice alerts (`en-IN` / `te-IN` / `hi-IN`), and a replayable 5-step onboarding guide. UPI PINs are stored exclusively as Werkzeug hashes (`users.upi_pin_hash`) with 5-attempt / 60s throttling.

## Testing, Coverage & Benchmarks

```powershell
# API, security, RBAC, MC-2, and stdlib line-coverage measurement (isolated temp DBs)
.\.venv\Scripts\python.exe run_all_tests.py --coverage

# Include all sequential Playwright browser suites
.\.venv\Scripts\python.exe run_all_tests.py --browser --coverage

# Standalone performance & 20/5 double-spend benchmark
.\.venv\Scripts\python.exe bench_performance.py
```

`requests` in `requirements.txt` is only needed for the legacy CLI scripts (`payer.py`, `merchant_pos.py`), not the main Flask PWA.

## Architecture & Documentation

- One-page architecture & sequence diagrams: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- Physical two-phone 12-scenario test checklist: [docs/TWO_PHONE_TEST_PLAN.md](docs/TWO_PHONE_TEST_PLAN.md)
- 3-minute hackathon demo script & GitHub release steps: [docs/DEMO_SCRIPT.md](docs/DEMO_SCRIPT.md)
- Developer protocol handoff: [DEVELOPING.md](DEVELOPING.md)

## Security & Architectural Notes

- **Two-device sync & risk flagging:** A payer holds at most one unresolved outgoing payment (`pending_payment_locks`). Conflicting vouchers sharing `(pub_key, nonce)` return `409 DOUBLE_SPEND` and set `users.is_flagged = 1`, which **blocks new QR reservations (`403 ACCOUNT_FLAGGED`)** until an administrator clears the flag; pre-existing non-conflicting vouchers may still settle with `SETTLEMENT_FLAGGED_PAYER_MONITORED` audit logging to protect innocent merchants.
- **Keystore boundary:** TweetNaCl Ed25519 seeds are sealed in IndexedDB via WebCrypto `PBKDF2-SHA256` (310k) + `AES-256-GCM`, unsealed briefly in memory to sign, and zeroed afterward — this is encrypted browser storage, **not** a native non-extractable Ed25519 `CryptoKey`.
- **Offline double-spend boundary:** While two merchants are completely disconnected simultaneously, a cloned offline device could still present competing vouchers; the switch rejects conflicts/overdrafts during sync and conserves funds atomically.
- **Historical artifacts:** Legacy demo files (`bank_private.key`, `payer_wallet.json`, `bank.db`, `bank_pub.key`) remain tracked from early commits and must be treated as compromised demo artifacts (never use real money).
- **Physical phone camera note:** Plain LAN HTTP disables camera and service workers on mobile browsers. Use HTTPS (e.g., Cloudflare Tunnel) and install/reload once while online before toggling Airplane Mode.
