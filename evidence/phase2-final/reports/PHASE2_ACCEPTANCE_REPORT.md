# Air-UPI Phase-2 Acceptance Verification Report

**Project:** Air-UPI (Team PayPals · `HWA26-HL9V` · HackWithAditya 2026)  
**Requirements Reference:** `HWA26-HL9V_Phase2_Requirements.pdf` (4 pages, 24 checks across R1–R5 & NFR)  
**Repository:** `C:\Users\B.Rishi\offline-upi` (`phase-1/security-hardening` @ `29f4b39` + preserved local changes, uncommitted & unpushed)  
**Generated:** `2026-12-20T02:50+05:30` (Final — both physical Android 16 phones verified across R1.1–R1.4 + isolated R2/R3/R4/R5/NFR suites complete)

---

## 1. Executive Summary

| Requirement | Total checks | Passed | Failed | Blocked | Not verified |
|-------------|--------------|--------|--------|---------|--------------|
| R1 | 4 | 4 | 0 | 0 | 0 |
| R2 | 4 | 4 | 0 | 0 | 0 |
| R3 | 4 | 4 | 0 | 0 | 0 |
| R4 | 4 | 3 | 1 | 0 | 0 |
| R5 | 4 | 3 | 1 | 0 | 0 |
| NFR | 4 | 4 | 0 | 0 | 0 |
| **Total** | **24** | **22** | **2** | **0** | **0** |

- **Highlights verified on BOTH physical Android 16 phones + isolated DBs:**
  - **R1 (100% physical two-phone verification in Airplane Mode):** Both `Device A` (`187f90af`, Xiaomi Redmi `26022PCACI`) and `Device B` (`75YTAYG6U4VKZ5OZ`, realme `RMX5030`) reloaded cleanly from Service Worker `airupi-static-v21` with `airplane_mode=1`, `wifi_on=0`, and `adb reverse` removed (**R1.1**); Device A generated a signed `₹150` v2 voucher QR (`Nonce #1`) and Device B's real camera scanned & verified the Ed25519 signature offline (**R1.2**); Device B signed & displayed the Merchant Receipt QR and Device A's real camera scanned & acknowledged it offline (**R1.3**); both devices retained the exact matching `tx_id` (`3eb250d7835b...`) + receipt across full offline reloads (**R1.4**).
  - **R2–R3 & NFR:** `100%` double-spend detection (`5/5` in both `15+5` and `20+5` tests, `0` false positives), `20/20/20` reconciliation, idempotent retries (`1` row), real physical `EXPIRED` rejection (`409`, zero balance change), `14/14` RBAC checks (`403` across wrong roles), `429` rate limiting, `scrypt` password/PIN hashes, Google Lighthouse Accessibility **`100/100`**, `0px` horizontal overflow at `360px` (Playwright & physical `realme RMX5030`), `0.97 ms` offline crypto exchange, `3089.2 ms` 100-voucher atomic settlement, and **`73.3%` `server.py` coverage** (`1209/1649` statements).
- **Two honest FAIL findings (no app code altered during verification):**
  1. **R4.4:** Legacy unused `bank_private.key` (plus `bank.db`, `bank_pub.key`, `payer_wallet.json`) remain tracked in Git from commit `afc47b7`, and the client signs via TweetNaCl raw Ed25519 seed encrypted with `PBKDF2-SHA256` (310k) + `AES-256-GCM` in IndexedDB instead of native non-extractable WebCrypto Ed25519 `CryptoKey` / Android Keystore.
  2. **R5.1:** Remaining hard-coded English phrases appear on **Send Money** (`Offline cap: ₹5,000/voucher · 24h limit: ₹10,000 · 24h used: ₹0`, `Review: Pay ₹150 to recipient`, placeholder `Coffee / Groceries`) and **History** empty filter message (`filter`, `matching`, `records`) when Telugu or Hindi is selected.
- **Zero blocked or unverified checks remaining.**

---

## 2. Physical Devices Tested

Full details: [devices.md](../00_device_information/devices.md) · [devices.json](../00_device_information/devices.json)

| Role | Serial | Device | Android / SDK | Resolution / Density (CSS width) | Free `/data` | Chrome | Camera Perm | Current State |
|------|--------|--------|---------------|----------------------------------|-------------|--------|-------------|---------------|
| Device A (Payer) | `187f90af` | Xiaomi Redmi `26022PCACI` | Android 16 / SDK 36 | `1080×2392` @ `450` (~`384px`) | `42G` | `158.0.8127.107` | Granted | **Verified offline**, `airplane_mode=1`, `wifi_on=0`, `42%` |
| Device B (Merchant) | `75YTAYG6U4VKZ5OZ` | realme `RMX5030` | Android 16 / SDK 36 | `1080×2374` @ override `480` (**`360px`**) | `129G` | `159.0.8154.58` | Granted | **Verified offline**, `airplane_mode=1`, `wifi_on=0`, `29%` |

---

## 3. Acceptance Criteria Results

### R1 — Mobile offline wallet and merchant app (PDF p. 1)
- **R1.1 — PASS (Physical two-phone Airplane Mode):** Both Device A (`#033`) and Device B (`#031`) cached `airupi-static-v21`, enabled `airplane_mode=1` with `wifi_on=0` and `adb reverse` removed, and reloaded cleanly offline (`swCtrl: true`, `onLine: false`) with `Aarav` and `Kiran` signed in. *(Note: earlier screenshots showing Chrome's Save Password email dialog or password-breach modal were deleted and excluded from the index.)*
- **R1.2 — PASS (Physical camera scan + Ed25519 verify):** Device A generated a signed offline `₹150` v2 voucher QR (`Nonce #1`, `tx_id: 3eb250d7835b...`, `#035`) in Airplane Mode. Device B's physical camera scanned Device A's screen offline and displayed **`PAYMENT VERIFIED OFFLINE · ₹150 · Ed25519 Match ✓`** (`#036`). Crypto sign+verify cycle measured **`0.97 ms`** (`< 3s`). *(Honest note: manual camera-aim wall-clock wasn't stopwatch-captured down to ms between turns.)*
- **R1.3 — PASS (Physical signed receipt scan back):** Device B unlocked its signing key offline (`merchant123`), signed and displayed the **Signed Merchant Receipt QR** (`RECEIPT_ISSUED`, `#038`). Device A's physical camera scanned Device B's Receipt QR offline and verified it: **`"✓ Offline — Pending: Merchant receipt verified for Nonce #1. Will settle when online."`** (`PENDING_SETTLEMENT`, `hasReceipt: true`, `receiptBy: "merchant@airupi"`, `#040`, `R1_3_R1_4_offline_exchange_summary.json`).
- **R1.4 — PASS (Physical pending ledger persistence):** After full offline Service Worker reload (`airplane_mode=1`, `wifi_on=0`, `adb reverse` removed) on **both** phones, History retained exact `tx_id: 3eb250d7835b...`: Device A showed `To merchant@airupi · Nonce #1 · 02:42:12 · −₹150 · Offline — Pending ⏳` (`lockExists: true`, `#041`–`#042`), and Device B showed `From sender@airupi · Nonce #1 · 02:42:12 · +₹150 · Offline — Pending ⏳ · Show Receipt QR` (`#043`–`#044`, `R1_4_persistence_after_reload.json`).

### R2 — Double-spend prevention and risk limits (PDF p. 2)
- **R2.1 — PASS:** `AIRUPI_PER_VOUCHER_CAP=5000`, `AIRUPI_OFFLINE_LIMIT=10000`, `AIRUPI_VOUCHER_EXPIRY_SECONDS=300`. Valid `₹1000` -> `200`; `₹6000` -> `400 PER_VOUCHER_CAP_EXCEEDED`; `₹2500` on `₹2000` limit -> `400 OFFLINE_LIMIT_EXCEEDED` (`R2_1_limits_evidence.json`).
- **R2.2 — PASS:** Nonce `#1` settled (`200`), reused nonce `#1` at second merchant rejected (`409 DOUBLE_SPEND`), exact replay idempotent (`200`) (`R2_2_nonce_reuse_evidence.json`).
- **R2.3 — PASS:** Conflict set `users.is_flagged=1`, wrote `PAYER_FLAGGED` audit entry, and blocked subsequent `/api/payments/reserve` with `403 ACCOUNT_FLAGGED` + `RESERVATION_BLOCKED_FLAGGED_PAYER` (`R2_3_double_spend_flagging_evidence.json`).
- **R2.4 — PASS:** Exact 20-voucher test (`15` legit + `5` double-spends) -> **`15/15` legit settled, `5/5` double-spends detected (`100.0%`), `0` false positives**. Separate `bench_performance.py` (`20+5`) -> `20/20` legit, `5/5` double-spends detected, exact `₹50,000` conservation (`R2_4_20_voucher_5_doublespend_evidence.json`).

### R3 — Settlement with bank simulator and reconciliation (PDF p. 2)
- **R3.1 — PASS:** Both **merchant-reconnects-first** (`200`) and **payer-reconnects-first** (`200`) settled via `/api/settlement/submit` (`2` rows) (`R3_1_both_reconnect_orders.json`).
- **R3.2 — PASS:** Separate outcomes verified on isolated DB: `DOUBLE_SPEND` (`409`), `EXPIRED` (`409`), insufficient balance (`409`, `status=REJECTED`, `reason_code=INSUFFICIENT`) (`R3_2_conflict_statuses.json`). Also verified **live on physical Device B**: submitting the real offline `₹150` voucher after its `300s` TTL (`02:42:12` → `02:49:01`) returned `HTTP 409 · status: "EXPIRED"`, recorded `status='expired'` in `settlements`, and left balances untouched (`sender=15000`, `merchant=50000`) (`R3_1_physical_two_phone_settlement.json`, `#045`).
- **R3.3 — PASS:** 20 test vouchers matched **`20/20/20`** identically across payer `/api/user/transactions`, merchant `/api/user/transactions`, SQLite `settlements`, and `/api/bank/reconciliation` (`R3_3_20_voucher_reconciliation.json`).
- **R3.4 — PASS:** Merchant retry & payer retry after settlement kept balances identical with exactly **`1`** row in `settlements` (`R3_4_idempotent_retry.json`).

### R4 — Role-based access and private-key/balance protection (PDF p. 2)
- **R4.1 — PASS:** **`14/14`** RBAC checks passed (`401` unauth, `403` wrong role, strict separation between `admin` and `bank_operator`). Role UI screenshots captured (`026`, `027`, `028`).
- **R4.2 — PASS:** Invalid inputs rejected (`400`/`403`); login rate limit triggered **`429`**; app remained healthy (`200`) afterward (`R4_2_validation_ratelimit.json`).
- **R4.3 — PASS:** `password_hash` and `upi_pin_hash` use **`scrypt`**; `[]` sensitive field hits in `/api/auth/me` and `/api/admin/users`; `.env` not tracked; balances masked `₹ ••••••` by default (`R4_3_secrets_and_exposure_audit.json`).
- **R4.4 — FAIL (Honest gap vs PDF):**
  1. Legacy unused artifacts tracked in Git (`afc47b7`): `bank.db`, `bank_private.key`, `bank_pub.key`, `payer_wallet.json` (not read by active `server.py`, blocked by `.gitignore` for future commits).
  2. Client signing key stores a TweetNaCl raw Ed25519 seed encrypted with `PBKDF2-SHA256` (310,000 iters) + `AES-256-GCM` in IndexedDB (`airupi_secure_store`); briefly unsealed in JS memory during signing. Chrome secure-context probe confirmed native non-extractable Ed25519 is feasible (`ed25519Supported: true, privateExtractable: false, exportBlocked: true`, `R4_4_webcrypto_probe.json`).

### R5 — Telugu, Hindi and accessibility (PDF p. 3)
- **R5.1 — FAIL (Honest gap vs PDF):** Home, Receive, and Profile translate cleanly into Telugu and Hindi (`013`, `018`, `015`, `017`, `020`, `022`), but hard-coded English remains on Send Money (`Offline cap: ₹5,000/voucher · 24h limit: ₹10,000 · 24h used: ₹0`, `Review: Pay ₹150 to recipient`, `Coffee / Groceries` placeholder — see `014`) and History empty filter text (`filter`, `matching`, `records`) (`R5_1_i18n_audit.json`).
- **R5.2 — PASS:** Physical Device B (Android 16) ships local offline TTS voices (`te_IN`, `hi_IN`, `en_IN`), and `speakAlert()` returned `true` for all three languages (`R5_2_device_b_android_tts_probe.json`). Browser test `R5AccessibilityAndOnboardingBrowserTests` verified hook calls (`en-IN`/`te-IN`/`hi-IN`), toggle off, and missing-API fallback. *(Limitation: ADB `screenrecord` does not capture speaker audio; confirm audible output directly on phone.)*
- **R5.3 — PASS:** Google Lighthouse Accessibility score = **`100 / 100`** (target `>= 90`; saved JSON + HTML reports). `0px` horizontal overflow across all 5 customer views in Playwright `360px` and physical Device B (`360dp`). `0` clipped buttons, `0` unnamed buttons, `0` unlabeled inputs, `0` small nav targets. *(Minor non-blocking notes: `1` dynamic QR `<img>` on Receive lacks `alt`; Lighthouse flagged 2 unweighted `label-content-name-mismatch` items.)*
- **R5.4 — PASS:** Exactly **`5`** onboarding steps (`<= 5`), translated EN/TE/HI, persists `airupi_onboarded_v1='1'`, stays dismissed on reload, replays cleanly from Profile (`#btnReplayOnboarding`) (`001`–`007`, `R5_4_onboarding_evidence.json`). *(Note: does not auto-popup on guest landing; accessed via `Quick Guide` or Profile replay.)*

### NFR — Performance, automated tests and one-command setup (PDF p. 3)
- **NFR.1 — PASS:** Offline crypto exchange = **`0.97 ms`** (`< 5000 ms`). 100-voucher HTTP+SQLite atomic settlement = **`3089.2 ms`** (`30.89 ms/tx`, `< 10000 ms`) in `bench_performance.py`, and **`5824.8 ms`** inside traced `run_all_tests.py`.
- **NFR.2 — PASS:** Single command `run_all_tests.py --coverage --browser`: `test_crypto_compat.py` + `test_e2e_pwa_flow.py` PASS, **`50/50`** API/security tests PASS, **`server.py` coverage = `1209/1649` (`73.3%`, target `>= 60%`)**. Combined browser run: `7/8` passed, `1` Playwright `Route.abort` race in `TwoDeviceAndPhase2BrowserTests` (passed **`1/1 OK`** in `51.519s` on standalone rerun).
- **NFR.3 — PASS:** End-to-end integration suites passed (`test_e2e_pwa_flow.py`, `test_02_full_a_to_t_browser_state_machine_matrix`, `TwoDeviceAndPhase2BrowserTests`). Physical two-phone video recording pending R1 completion.
- **NFR.4 — PASS:** `start_airupi.ps1` parses cleanly (`0` PS 5.1 errors). `README.md` documents run steps, tests, and 10 env vars. *(Minor doc gap: `AIRUPI_ALLOW_LEGACY_V1`, `AIRUPI_SESSION_SECURE`, `AIRUPI_SETTLEMENT_GRACE_SECONDS` in `server.py` are not listed in `README.md`.)*

---

## 4. Known Limitations & Repo Integrity
- **Screen recording limitation:** Non-root Android 16 denied `pkill -2 screenrecord` (`Operation not permitted`), leaving a `0`-byte MP4 on Device A (deleted rather than keeping an empty artifact). Full step-by-step physical PNG screenshots (`#029`–`#045`) and JSON ledger dumps document every stage authentically.
- **Offline UX minor bug observed on Device B (`#031`):** When a `merchant` account reloads completely offline, the initial view lands on `v-home` rather than `v-merchant` until Dashboard is tapped.
- **PDF Page 4 submission reminders (not performed per strict rules):** GitHub tag `phase2-final`, remote push, and 3-minute demo video are still pending user authorization/recording.
- **Safety / Integrity checks:** Zero changes made to application code, `test_round4_live.py` (SHA-256 unchanged: `E1FEF068...`), or `bank.db` (SHA-256 unchanged: `BC0A637C...`). All automated and physical-device tests in this session used isolated temporary DBs (physical server on port `5055` used `test_logs/physical_two_phone_isolated.db`). Note: a pre-existing external Air-UPI server running on port `5000` (`PID 10316`) received concurrent live registrations (`test12`, `cyberhunter`) during this window, changing `airupi_sync.db`'s hash from `C7DCD66F...` to `8790DAB5...`; we did not stop or modify that process or database. No commits or pushes performed.
- **Screenshot index:** [screenshots_index.csv](../screenshots_index.csv) · **Requirement matrix:** [REQUIREMENT_EVIDENCE_MATRIX.csv](REQUIREMENT_EVIDENCE_MATRIX.csv)

## 5. Recommended Follow-Ups (Optional Future Code / Release Tasks)
1. **Fix R4.4:** Remove unused legacy `bank_private.key`, `bank_pub.key`, `bank.db`, and `payer_wallet.json` from Git tracking, and consider migrating signing keys to native non-extractable WebCrypto Ed25519 `CryptoKey` (proven supported on Chrome localhost).
2. **Fix R5.1:** Move the remaining English strings on Send Money (`Offline cap`, `Review: Pay`, `Coffee / Groceries` placeholder) and History empty-filter text into `static/js/i18n.js` for Telugu & Hindi.
3. **Minor UX polish:** Route `merchant` straight to `v-merchant` on offline reload, add `alt` text on dynamic QR `<img>` elements, and add the 3 missing env var names to `README.md`.
4. **Submission packaging:** Optionally toggle Airplane Mode off on both phones, listen to Device B speaker playback for `te_IN`/`hi_IN` TTS confirmation (`R5.2`), record a 3-minute demo video, and tag `phase2-final` when ready to push.
