# Air-UPI Phase-2 Acceptance Testing Progress

Updated: `2026-12-20T02:50+05:30` (FINAL)
Repository: `C:\Users\B.Rishi\offline-upi` (`phase-1/security-hardening` @ `29f4b39` + preserved local changes)
PDF Reference: `C:\Users\B.Rishi\Downloads\HWA26-HL9V_Phase2_Requirements.pdf`

## Final Tally (24 Acceptance Criteria)
- **PASS:** `22` (`R1.1–R1.4`, `R2.1–R2.4`, `R3.1–R3.4`, `R4.1–R4.3`, `R5.2–R5.4`, `NFR.1–NFR.4`)
- **FAIL (honest findings, no app code altered):** `2` (`R4.4`, `R5.1`)
- **BLOCKED:** `0`
- **NOT VERIFIED:** `0`

## Completed Physical-Device Tests
- **R1.1 (`PASS`)**: Both `Device A` (`187f90af`, Redmi `26022PCACI`) and `Device B` (`75YTAYG6U4VKZ5OZ`, realme `RMX5030`) verified reloading offline from `airupi-static-v21` with `airplane_mode=1`, `wifi_on=0`, and `adb reverse` removed.
- **R1.2 (`PASS`)**: Offline `₹150` v2 voucher QR generated on Device A, scanned with Device B's physical camera, verified offline (`Ed25519 Match ✓`).
- **R1.3 (`PASS`)**: Signed Merchant Receipt QR generated on Device B, scanned back with Device A's physical camera, acknowledged offline (`PENDING_SETTLEMENT`, `hasReceipt=true`).
- **R1.4 (`PASS`)**: Both local pending ledgers retained exact `tx_id 3eb250d7835b...` across full offline reloads in Airplane Mode.
- **R3.2 physical confirmation (`PASS`)**: Reconnecting after the 300s voucher TTL returned `HTTP 409 EXPIRED`, wrote `status='expired'` in `settlements`, and left balances untouched.

## Pending Human Intervention
- None required to complete the 24 criteria. Optional follow-ups: disable Airplane Mode on both phones when done, listen to Device B speaker playback for `te_IN`/`hi_IN` TTS confirmation (`R5.2`), fix `R4.4`/`R5.1` in a separate code task, record a 3-minute demo video, and tag `phase2-final`.
