# AirUPI · Team PayPals

Offline QR payment **prototype** for the December 18–20, 2026 hackathon. This is not UPI or a bank payment system. The browser PWA signs `v2` vouchers with an explicit expiry (`exp`) using a local Ed25519 key (sealed in IndexedDB with `PBKDF2-SHA256` 310k + `AES-256-GCM`). A merchant verifies the voucher offline and emits a signed merchant receipt QR (`RECEIPT|2|...`). Once **either** device reconnects, it submits the `{voucher, receipt}` package to Flask `/api/settlement/submit`, which independently verifies both Ed25519 signatures and atomically settles balances inside SQLite `BEGIN IMMEDIATE`. Legacy `v1` observation reconciliation via `/api/sync/{payer,merchant}` and `/api/reconciliation` remains supported for backward compatibility.

## Architecture and status

Browser payer → signed `v2` QR (with `exp` + DB reservation via `/api/payments/reserve`) → browser merchant (offline verification + signed `RECEIPT|2` QR) → either device online → Flask `/api/settlement/submit` (atomic double-signature verification, debit/credit, double-spend detection & payer risk flagging) → SQLite `settlements` + `pending_payment_locks`.

`VOUCHER_ISSUED` / `Offline — Pending` means a voucher is stored locally (and optionally reserved on the switch with a live expiry countdown); `RECEIPT_ISSUED` / `PENDING_SETTLEMENT` means the merchant cryptographically acknowledged the voucher offline; `Uploaded — Awaiting Bank` means one side uploaded a `v1` observation or unreceipted `v2` voucher; `Bank Settled` (`SETTLED`) means the bank simulator atomically committed both debit and credit. A conflicting voucher sharing `(pub_key, nonce)` triggers `DOUBLE_SPEND` detection and flags the payer account (`users.is_flagged = 1`). Exact retries are idempotent. The separate FastAPI Python bank demo (`npci_server.py`) uses another format and returns 503 on legacy unsafe mutating endpoints.

## One-Page Architecture Diagram

```mermaid
flowchart LR
  subgraph Payer["Payer Device (PWA / Offline)"]
    PK["IndexedDB Keystore<br/>(PBKDF2 310k + AES-256-GCM)"]
    PV["Sign v2 Voucher QR<br/>(Ed25519 + exp + nonce)"]
    PL["Local Ledger &<br/>Single-Pending Lock"]
    TTS1["i18n (EN/HI/TE) +<br/>TTS + 4-Step Guide"]
  end

  subgraph Merchant["Merchant Device (PWA / Offline)"]
    MS["jsQR Scanner +<br/>Offline Ed25519 Verify"]
    MR["Sign RECEIPT|2 QR<br/>(Bound to tx_id)"]
    ML["Replay Set &<br/>Local Ledger"]
  end

  subgraph Switch["Flask NPCI Simulator (server.py)"]
    API["Auth + CSRF + RBAC +<br/>Rate Limiter (429)"]
    SET["/api/settlement/submit<br/>BEGIN IMMEDIATE Atomic"]
    DB[("SQLite WAL<br/>users · settlements · ledger_entries<br/>pending_payment_locks · audit_logs")]
    ADM["Admin Console<br/>/api/admin/{users,audit,ledger}<br/>/api/reconciliation"]
  end

  PK --> PV --> PL
  PV -- "Optical QR (Zero-RF)" --> MS
  MS --> MR --> ML
  MR -. "Receipt QR (Zero-RF)" .-> PL
  PL -- "Reconnect (1st device)" --> API
  ML -- "Reconnect (1st device)" --> API
  API --> SET --> DB
  DB --> ADM
```

## Quick Start (One-Line Command)

> **Prerequisites:** Python 3.10+ (plus `git`, or automatic GitHub archive download if `git` is absent). Both bootstrap scripts create an isolated `.venv` inside `./offline-upi`, install only the pinned runtime packages, generate an ephemeral `AIRUPI_SECRET_KEY`, and launch on `http://127.0.0.1:5000`.

### Remote Install & Run (Single Line)

- **Windows PowerShell:**
  ```powershell
  irm https://raw.githubusercontent.com/QWERTY-lab-tech/offline-upi/phase2/i18n-security-audit/install.ps1 | iex
  ```
- **Windows CMD:**
  ```cmd
  powershell -NoProfile -ExecutionPolicy Bypass -Command "irm https://raw.githubusercontent.com/QWERTY-lab-tech/offline-upi/phase2/i18n-security-audit/install.ps1 | iex"
  ```
- **macOS / Linux / Git Bash:**
  ```bash
  curl -fsSL https://raw.githubusercontent.com/QWERTY-lab-tech/offline-upi/phase2/i18n-security-audit/install.sh | bash
  ```

### Direct `git clone` One-Liners (No Piped Remote Script)

- **Windows PowerShell:**
  ```powershell
  git clone --depth 1 -b phase2/i18n-security-audit https://github.com/QWERTY-lab-tech/offline-upi.git; if ($?) { Set-Location offline-upi; powershell -NoProfile -ExecutionPolicy Bypass -File .\start.ps1 }
  ```
- **Windows CMD:**
  ```cmd
  git clone --depth 1 -b phase2/i18n-security-audit https://github.com/QWERTY-lab-tech/offline-upi.git && cd offline-upi && start.bat
  ```
- **macOS / Linux:**
  ```bash
  git clone --depth 1 -b phase2/i18n-security-audit https://github.com/QWERTY-lab-tech/offline-upi.git && cd offline-upi && bash start.sh
  ```

### Already Cloned (Local Run)

- **Windows PowerShell:** `.\start.ps1` (optional: `-Port 5001`, `-HostAddr 0.0.0.0`)
- **Windows CMD:** `start.bat`
- **macOS / Linux / Git Bash:** `bash start.sh` (optional: `--port 5001`, `--host 0.0.0.0`)
- **Docker Compose:** `docker compose up --build`
- **Custom port:** If port `5000` is occupied (for example by macOS AirPlay Receiver), set `AIRUPI_PORT=5001` before running the one-liner or pass `-Port 5001` / `--port 5001`.
- **Environment variables:** Copy `.env.example` to `.env` (never commit `.env`). `start.ps1` and `start.sh` automatically load `.env` without overwriting already-set variables. `AIRUPI_SECRET_KEY` (32+ chars) is required at startup (auto-generated ephemerally by the launchers if omitted). Set `AIRUPI_ENV=production` to disable demo accounts and enforce `Secure` cookies + HSTS.

## Features Added in Phase-2
- **Multilingual UI:** English, Hindi (`हिन्दी`), and Telugu (`తెలుగు`) switcher in **Profile**, with 165 matching keys in `static/js/app.js` and Noto Sans Devanagari/Telugu font stacks.
- **Voice Alerts (TTS):** Web Speech API readouts in `en-IN` / `hi-IN` / `te-IN` with automatic voice fallback when a device lacks a Telugu/Hindi voice, toggleable in **Profile**.
- **Replayable Onboarding:** 4-step first-run guide (`Skip` / `Back` / `Next` / `Done`) plus **Replay Guide** button in **Profile**.
- **Double-Entry Ledger:** Non-destructive `ledger_entries` table recording balanced `DEBIT`/`CREDIT` pairs atomically per settlement (`GET /api/admin/ledger`).
- **Hardened API Security:** Strict CSRF enforcement when `Origin` is present, `key_bound` revocation enforcement, pre-hash login lockout + dummy hash timing shield, rate limiting on auth/PIN/lookup endpoints, `get_json_object()` validation, `MAX_CONTENT_LENGTH = 256 KB`, and `Permissions-Policy`.

## Testing, Coverage & Real Benchmarks

```powershell
$env:AIRUPI_SECRET_KEY = "test-secret-key-for-local-unit-tests-0123456789abcdef"
.\.venv\Scripts\python.exe -m unittest test_phase1_security test_phase2_security test_secure_sync test_multiuser test_server test_security_audit test_20_vouchers_reconciliation -v
.\.venv\Scripts\python.exe test_crypto_compat.py
```

Measured results (local Python 3.14 `.venv`, SQLite WAL):
- **Unit & security tests:** 45 total (`44 passed`, `1 skipped` because Node.js is not installed)
- **20-voucher / 5 double-spend test (`test_20_vouchers_reconciliation`):** `15/15` settled, `5/5 (100%)` double-spends detected, payer flagged, `100%` payer/merchant reconciliation match, balanced double-entry ledger (`150000` paise debits == credits)
- **Backend coverage (`server.py` AST statements via stdlib `trace`):** `1097/1397 = 78.5%` (exceeds `>= 60%`)
- **Offline crypto cycle (sign + verify + receipt sign + verify):** `2.561 ms` (well under `< 5 s`)
- **100 vouchers settled via `/api/settlement/submit`:** `100/100` in `6.320 s` (`63.2 ms/voucher`, under `< 10 s`)

## Windows setup

```powershell
cd C:\Users\B.Rishi\offline-upi
python -m venv .venv
.\.venv\Scripts\python -m pip install -r requirements.txt
$env:AIRUPI_SECRET_KEY = "replace-with-a-random-32-plus-char-secret-key"
$env:AIRUPI_INITIAL_BALANCE = "10000"
.\.venv\Scripts\python server.py
```

`AIRUPI_SECRET_KEY` is required at startup (at least 32 characters; no hardcoded fallback exists). Optional tuning vars: `AIRUPI_VOUCHER_EXPIRY_SECONDS` (default `300`), `AIRUPI_PER_VOUCHER_CAP` (default `5000`), `AIRUPI_OFFLINE_LIMIT` (default `10000`), `AIRUPI_REG_RATE_LIMIT` (default `60`/min/IP). Set `AIRUPI_ENV=production` to disable seeded demo accounts and enforce `Secure` session cookies. Open `http://localhost:5000` on the same machine. Flask creates `airupi_sync.db` (WAL mode) on first start. The PWA enforces a strict Content Security Policy (`script-src 'self'`), serves application scripts from `static/js/app.js`, caches only static shell assets via `static/js/sw.js` (`airupi-static-v11`), and seals user Ed25519 signing seeds in IndexedDB (`airupi_secure_store`) encrypted with `PBKDF2-SHA256` (310,000 iterations) + `AES-256-GCM` derived from the user's password. UPI PINs are stored exclusively as Werkzeug hashes (`users.upi_pin_hash`) with 5-attempt / 60s throttling. For another phone use HTTPS with a locally trusted certificate or a secure tunnel; plain LAN HTTP does not enable camera and service worker in most mobile browsers. Install and load the page and all its local JavaScript once while online, then reload once before disconnecting.

```powershell
.\.venv\Scripts\python -m unittest test_phase1_security test_phase2_security test_secure_sync test_multiuser test_server -v
```

`test_server.py` is a compatibility entry point for the signed sync tests. `test_crypto_compat.py` checks the version 1 `payer|payee|amt|nonce|timestamp` UTF-8 canonical bytes.

## Demo and limits

**Two-device sync & strict single-pending-payment lock:** A payer can hold at most one unresolved outgoing payment at a time (enforced locally in IndexedDB/`localStorage` across reloads/logouts/QR expiry and atomically on the server via `pending_payment_locks` at `/api/payments/pending/lock` and `/api/sync/payer`) until the switch confirms `SETTLED` or terminal `REJECTED`. Merchants verify scanned QR recipient VPA, canonical signature, timestamp window, and replay nonces locally before accepting `VERIFIED OFFLINE`; local acceptance is never presented as authoritative settlement.

**Architectural boundary:** While multiple merchants are completely offline simultaneously, a cloned offline device without server access could still hand out an unauthorized competing voucher that two disconnected merchants locally verify offline; the server rejects concurrent/excess transactions during synchronization and atomically settles at most the available balance without overdraft. Clock drift outside `-600s..+60s` rejects vouchers during offline scan.

Keep `.recovery` and existing database files private. Historical tracked files (`bank_private.key`, `payer_wallet.json`, `bank.db`, `__pycache__/*.pyc`) remain in earlier Git commits and must be treated as compromised demo artifacts; updating `.gitignore` blocks future accidental commits, while full remediation requires credential rotation and a reviewed Git history rewrite (`git filter-repo` + force-push coordination) in a separate cleanup task. Do not use real money.

## Troubleshooting

- Camera unavailable: use HTTPS or localhost, grant permission, and check another app is not using the camera.
- Offline screen unavailable: visit while online and wait for service worker installation; reload once before disconnecting.
- Sync pending: reconnect and keep the page open; response loss can be retried safely.
- Reconciliation shows `missing_payer` or `missing_merchant`: reconnect the other device and sync its ledger.

See [DEVELOPING.md](DEVELOPING.md) for the protocol and developer handoff.
