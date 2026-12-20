# Air-UPI Two-Phone Physical Device Test Plan

> **Status:** Automated tests and desktop Chromium Playwright simulations have passed against isolated temporary databases. **Physical phone execution of the 12 scenarios below is still pending human testing over HTTPS.**

## Pre-Test Setup
1. Start the server over HTTPS (e.g., `.\start_airupi.ps1` + Cloudflare Quick Tunnel or locally trusted HTTPS cert). Plain LAN HTTP disables camera and service-worker caching on mobile browsers.
2. Open the HTTPS URL on **Phone A (Payer)** and **Phone B (Merchant)** while online, sign in once to each account, wait for the service worker (`airupi-static-v21`) to install, and reload once before disconnecting.
3. Keep a laptop logged into `admin` (or `bank`) to observe reconciliation and risk flags.

## 12-Scenario Test Checklist

| # | Scenario | Procedure | Expected Result |
|---|---|---|---|
| 1 | Both phones online | Payer enters/scans Merchant Static or Amount QR, enters amount & PIN, generates QR; Merchant scans & shows Receipt QR; Payer scans Receipt QR. | Both devices converge to `Bank Settled`, balances update once, lock releases. |
| 2 | Both phones offline | Enable Airplane Mode on both phones; confirm header shows `Offline`; complete QR exchange. | No network errors block flow; both show `Offline — Pending`, never `Bank Settled`. |
| 3 | Voucher generation offline | On Phone A (offline), generate a `₹150` payment QR. | QR renders within `< 5s` with expiry countdown; available balance not prematurely debited. |
| 4 | Merchant scanning offline | On Phone B (offline), open `Scan Payment QR` and scan Phone A's QR. | Verifies Ed25519 signature, payee, amount, expiry, and nonce offline; plays chime/TTS; displays `Signed Merchant Receipt QR`. |
| 5 | Receipt exchange offline | On Phone A (offline), tap `Scan Receipt QR` and scan Phone B's Receipt QR. | Receipt attaches to matching `tx_id`; Phone A shows `Offline — Pending`; reloads preserve the receipt. |
| 6 | Merchant reconnects first | Disable Airplane Mode **only** on Phone B; wait for sync. | Phone B submits `{voucher, receipt}` to `/api/settlement/submit` → `SETTLED`; Phone A stays offline until reconnected. |
| 7 | Payer reconnects first | Repeat offline payment; disable Airplane Mode **only** on Phone A. | Phone A alone submits `{voucher, receipt}` → `SETTLED`; Phone B stays offline until reconnected. |
| 8 | Both reconnect | Complete offline payment, then disable Airplane Mode on both phones together. | Exactly one debit/credit occurs; both converge to `Bank Settled`. |
| 9 | Duplicate voucher submission | Re-scan the same voucher on Phone B, and retry sync after a brief drop. | Duplicate scan is blocked locally (`DOUBLE-SPEND BLOCKED`); server retry returns `idempotent: true` with zero extra debit. |
| 10 | Expired voucher | Wait past the 5-minute expiry countdown, then attempt scan/settlement. | Merchant rejects expired QR offline; server rejects late package with `409 EXPIRED` and releases reservation. |
| 11 | Insufficient balance | Attempt a voucher exceeding payer's balance (e.g., via unreserved offline spend after draining balance online). | Server returns `409 REJECTED` (`INSUFFICIENT`), releases lock, allows retry after top-up. |
| 12 | Double-spend conflict | With two offline merchant phones (or API script), reuse the same nonce for a second merchant. | Second settlement returns `409 DOUBLE_SPEND`, conserves funds (`sum` unchanged), sets `is_flagged = 1`, and blocks new `/api/payments/reserve` calls (`403 ACCOUNT_FLAGGED`) until Admin clears the flag. |

## Accessibility & Localization Checks (Phones)
- Switch **English → తెలుగు → हिन्दी** in Profile and verify Telugu (`te-IN`) / Hindi (`hi-IN`) wrapping at `360px` width and voice alerts (when supported by device TTS engine).
- Verify camera focus, low-light scan speed, and `Enter UPI ID Manually` fallback.
- Verify **Quick Guide / Show Onboarding Guide** renders all 5 steps cleanly and persists completion across reload.
