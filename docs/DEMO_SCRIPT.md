# Air-UPI Three-Minute Demo Script & Release Checklist

## 3-Minute Live Demo Script

- **0:00 – 0:25 | Problem & Design (Phone A Home + Profile):**
  - Open Air-UPI in dark Black & Warm Yellow theme (`Home`, `History`, `Profile`).
  - Show masked balance (`₹ ••••••`), unlock with UPI PIN to prove privacy-by-default.
  - Mention 3-language support (`English / తెలుగు / हिन्दी`), Web Speech TTS alerts, and 5-step onboarding guide.
- **0:25 – 1:15 | Offline Two-Phone Payment (R1):**
  - Put **both phones in Airplane Mode** (header shows `Offline`).
  - Phone B (Merchant) shows **Amount QR** (`upi://pay?...&am=250&tr=REF-...&exp=...`).
  - Phone A (Payer) scans QR (populates Send Money for review — no auto-pay), enters UPI PIN, generates signed `v2` voucher QR with live expiry countdown.
  - Phone B scans voucher QR → verifies Ed25519 signature offline → displays **Signed Merchant Receipt QR**.
  - Phone A scans receipt QR → both phones show `Offline — Pending` (never fake-settled).
- **1:15 – 1:55 | One-Device-Online Atomic Settlement (R3):**
  - Reconnect **only Phone A (Payer)** while Merchant stays offline.
  - `/api/settlement/submit` verifies both DB-bound Ed25519 signatures and atomically settles (`Bank Settled`).
  - Reconnect Phone B → converges idempotently with zero double-debit.
- **1:55 – 2:30 | Double-Spend & Risk Flagging (R2 + R4):**
  - Show Admin Console (`Overview`, `Approvals`, `Transactions`, `Security`) and Simulated Bank Console (disclosure banner + reconciliation).
  - Run `bench_performance.py` or show recorded numbers: `20/20` legit, `5/5` double-spends detected, `100` atomic settlements in `~3s` (`<10s` target), flagged payer blocked from new reservations (`403 ACCOUNT_FLAGGED`).
- **2:30 – 3:00 | Honest Architecture & Wrap-Up:**
  - Summarize simulated bank boundary, IndexedDB `PBKDF2-310k + AES-256-GCM` keystore sealing, strict CSP, and single-command setup (`.\start_airupi.ps1`).

## GitHub Release Preparation (Manual — Do Not Execute Without Approval)

> Do **not** run `git push` or create remote tags automatically. Once you have reviewed `git diff` and verified the two-phone demo:

```powershell
# 1. Stage and commit intended changes (keep test_round4_live.py and *.db/*.key out of commits)
git status
git add README.md server.py static/ templates/ docs/ bench_performance.py run_all_tests.py start_airupi.ps1 test_phase2_final_requirements.py test_phase2_security.py test_two_device_phase2_browser.py
git commit -m "feat(phase2): finalize risk-flag enforcement, R5 TTS/onboarding, benchmarks, and docs"

# 2. Tag locally after review
git tag -a phase2-final -m "Air-UPI Phase 2 Final — HackWithAditya 2026"

# 3. Push only when explicitly ready
git push origin phase-1/security-hardening
git push origin phase2-final
```
