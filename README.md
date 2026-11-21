# AirUPI · Team PayPals

Offline QR payment **prototype** for the December 18–20, 2026 hackathon. This is not UPI or a bank payment system. The browser PWA signs vouchers with a local Ed25519 key and a merchant can verify and record a QR without connectivity. On reconnect, the Flask server independently verifies the signature and records payer and merchant observations. Matching observations are **reconciled**, never settled.

## Architecture and status

Browser payer → signed version 1 QR → browser merchant (offline verification and local receipt) → Flask `/api/sync/{payer,merchant}` → SQLite observations → `/api/reconciliation`.

`ISSUED` is a QR stored by the payer; `VERIFIED_OFFLINE` is a merchant signature check and local receipt; `RECEIVED` means a valid record stored by Flask; `RECONCILED` means matching payer and merchant records on that server. None proves funds exist. A different voucher signed with the same payer key and nonce conflicts. An exact retry is idempotent. The separate FastAPI Python bank demo uses another format. Its unsafe legacy escrow issuance and settlement endpoints return 503 until a certificate-bound, atomic protocol is built.

## Windows setup

```powershell
cd C:\Users\B.Rishi\offline-upi
python -m venv .venv
.\.venv\Scripts\python -m pip install flask cryptography
.\.venv\Scripts\python server.py
```

Open `http://localhost:5000` on the same machine. Flask creates `airupi_sync.db` on first start. For another phone use HTTPS with a locally trusted certificate or a secure tunnel; plain LAN HTTP does not enable camera and service worker in most mobile browsers. Install and load the page and all its local JavaScript once while online. Verify the service worker controls the page before disconnecting. Camera access must be granted. After deployment, reconnect and reload to acquire the new cache version.

```powershell
.\.venv\Scripts\python -m unittest test_secure_sync
```

`test_server.py` is a compatibility entry point for the signed sync tests. `test_crypto_compat.py` checks the version 1 `payer|payee|amt|nonce|timestamp` UTF-8 canonical bytes.

## Demo and limits

Use payer to issue a whole INR amount, redisplay the most recent QR, and scan in merchant mode. The simulated balance in browser storage is editable and is **not bank escrow**. The merchant rejects vouchers older than ten minutes or more than one minute ahead according to its own clock; clock drift can reject legitimate vouchers. Local replay protection is per browser storage, and disconnected merchants cannot detect each other's accepted vouchers. Browser keys in localStorage can be copied by someone with device access. Local ledger and nonce writes are not atomic; device crashes or storage eviction can lose receipts. No production bank identity, trusted funding, cross-device double-spend prevention, or settlement exists. Do not use real money.

Keep `.recovery` and existing database files private. A private key was previously committed and must be treated as compromised; ignoring it now does not erase Git history. Rotate any keys used outside this demo and coordinate a separate, reviewed history cleanup if needed.

## Troubleshooting

- Camera unavailable: use HTTPS or localhost, grant permission, and check another app is not using the camera.
- Offline screen unavailable: visit while online and wait for service worker installation; reload once before disconnecting.
- Sync pending: reconnect and keep the page open; response loss can be retried safely.
- Reconciliation shows `missing_payer` or `missing_merchant`: reconnect the other device and sync its ledger.

See [DEVELOPING.md](DEVELOPING.md) for the protocol and developer handoff.
