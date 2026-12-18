# AirUPI · Team PayPals

Offline QR payment **prototype** for the December 18–20, 2026 hackathon. This is not UPI or a bank payment system. The browser PWA signs vouchers with a local Ed25519 key and a merchant can verify and record a QR without connectivity. On reconnect, the Flask server independently verifies the signature and records payer and merchant observations. Matching observations are **reconciled**, never settled.

## Architecture and status

Browser payer → signed version 1 QR → browser merchant (offline verification and local receipt) → Flask `/api/sync/{payer,merchant}` → SQLite observations → `/api/reconciliation`.

`ISSUED` is a QR stored by the payer; `VERIFIED_OFFLINE` is a merchant signature check and local receipt; `RECEIVED` means a valid record stored by Flask; `RECONCILED` means matching payer and merchant records on that server. None proves funds exist. A different voucher signed with the same payer key and nonce conflicts. An exact retry is idempotent. The separate FastAPI Python bank demo uses another format. Its unsafe legacy escrow issuance and settlement endpoints return 503 until a certificate-bound, atomic protocol is built.

## Windows setup

```powershell
cd C:\Users\B.Rishi\offline-upi
python -m venv .venv
.\.venv\Scripts\python -m pip install -r requirements.txt
$env:AIRUPI_SECRET_KEY = "replace-with-a-random-32-plus-char-secret-key"
$env:AIRUPI_INITIAL_BALANCE = "10000"
.\.venv\Scripts\python server.py
```

`AIRUPI_SECRET_KEY` is required at startup (at least 32 characters; no hardcoded fallback exists). Set `AIRUPI_ENV=production` to disable seeded demo accounts and enforce `Secure` session cookies. Open `http://localhost:5000` on the same machine. Flask creates `airupi_sync.db` (WAL mode) on first start. The PWA enforces a strict Content Security Policy (`script-src 'self'`), serves application scripts from `static/js/app.js`, caches only static shell assets via `static/js/sw.js` (`airupi-static-v5`), and seals user Ed25519 signing seeds in IndexedDB (`airupi_secure_store`) encrypted with `PBKDF2-SHA256` (310,000 iterations) + `AES-256-GCM` derived from the user's password. For another phone use HTTPS with a locally trusted certificate or a secure tunnel; plain LAN HTTP does not enable camera and service worker in most mobile browsers. Install and load the page and all its local JavaScript once while online, then reload once before disconnecting.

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
