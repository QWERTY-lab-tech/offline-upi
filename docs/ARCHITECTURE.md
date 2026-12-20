# Air-UPI Architecture (One-Page Overview)

> **Prototype Disclosure:** Air-UPI is a hackathon offline-QR payment **prototype** with a simulated bank switch. It is not connected to real UPI, NPCI, or any bank network.

## System Topology

```mermaid
flowchart LR
  subgraph Payer["Payer Phone (PWA)"]
    PK["IndexedDB Keystore (PBKDF2-310k + AES-256-GCM)"]
    PUI["Home / Send / Receive / History / Profile (en, te, hi + TTS)"]
    PLED["Scoped Local Ledger + Pending Lock"]
  end

  subgraph Merchant["Merchant Phone (PWA)"]
    MK["IndexedDB Keystore (PBKDF2-310k + AES-256-GCM)"]
    MSC["QR Scanner (BarcodeDetector + throttled jsQR)"]
    MLED["Scoped Local Ledger + Replay Set"]
  end

  subgraph Switch["Flask Backend + Simulated Bank Switch (server.py)"]
    AUTH["Auth, RBAC (4 roles), PIN/Login Rate Limiter"]
    RES["Reservation Lock (/api/payments/reserve)"]
    SETT["Atomic Settlement (/api/settlement/submit)"]
    RECON["Reconciliation & Audit (/api/reconciliation, /api/bank/*)"]
    DB[("SQLite WAL (airupi_sync.db)")]
  end

  PUI -->|"1. Reserve (online optional)"| RES
  PUI -->|"2. Signed v2 Voucher QR (with exp)"| MSC
  MSC -->|"3. Offline Ed25519 verify + Signed RECEIPT|2 QR"| PUI
  PLED -.->|"4a. Payer reconnects first"| SETT
  MLED -.->|"4b. Merchant reconnects first"| SETT
  AUTH --> DB
  RES --> DB
  SETT -->|"BEGIN IMMEDIATE double-sig check"| DB
  RECON --> DB
```

## Two-Device Either-Side-Online Settlement Flow

```mermaid
sequenceDiagram
  participant P as "Payer PWA"
  participant M as "Merchant PWA"
  participant S as "Flask Bank Simulator"

  Note over P,M: Offline exchange (no internet required)
  P->>P: Sign v2 voucher (2|payer|payee|amt|nonce|t|exp)
  P->>M: Display voucher QR
  M->>M: Verify Ed25519 sig, payee, exp, replay nonce
  M->>M: Sign receipt (RECEIPT|2|tx_id|...)
  M->>P: Display signed receipt QR
  P->>P: Verify receipt sig & tx_id; persist {voucher, receipt}

  Note over P,S: Either phone reconnects first
  P->>S: POST /api/settlement/submit {voucher, receipt}
  S->>S: Verify BOTH DB-bound Ed25519 keys, expiry, cap, conflicts, balance
  S->>S: Atomic debit payer + credit merchant + dual ledger + unlock
  S-->>P: 200 SETTLED (or 409 DOUBLE_SPEND / EXPIRED / INSUFFICIENT)

  Note over M,S: Second phone reconnects later
  M->>S: POST /api/settlement/submit (or /api/user/transactions)
  S-->>M: 200 SETTLED (idempotent=true, zero double debit)
```

## Key Security & Data Layers
- **Frontend shell:** `templates/index.html`, `static/css/app.css`, `static/js/{theme-init,i18n,app,sw}.js` (`airupi-static-v21`). Strict CSP (`script-src 'self'`), zero inline scripts/handlers, zero `innerHTML`.
- **Key protection (honest note):** Ed25519 signing seeds (TweetNaCl `nacl-fast.min.js`) are encrypted using WebCrypto `PBKDF2-SHA256` (310,000 iterations) + `AES-256-GCM` derived from the user's password and stored in IndexedDB (`airupi_secure_store`). The raw Ed25519 seed is briefly unsealed in memory to sign and zeroed afterward; it is **not** a hardware-backed or native non-extractable Ed25519 `CryptoKey`.
- **Database tables (`airupi_sync.db`):** `users`, `pending_payment_locks`, `payer_transactions`, `merchant_transactions`, `settlements`, `merchant_requests`, `audit_logs`.
- **Risk flagging (`is_flagged`):** Double-spend conflicts set `users.is_flagged = 1`, which **blocks** new `/api/payments/reserve` and `/api/payments/pending/lock` requests (`403 ACCOUNT_FLAGGED`), while still permitting non-conflicting prior offline vouchers to settle with `SETTLEMENT_FLAGGED_PAYER_MONITORED` audit logging to protect innocent merchants until an admin reviews and clears the flag.
