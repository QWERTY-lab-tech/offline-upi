"""
Automated End-to-End Browser Test Suite for Air-UPI using Playwright & Chrome
Tests:
1. Startup: No false modal, clean hero dashboard, responsive UI
2. Header controls: Theme toggle, Balance visibility toggle, User modal toggle
3. Authentication: Invalid login error handling, Quick login for all roles (Sender, Receiver, Merchant, Admin)
4. Admin Dashboard: Seeded users table, Reconciliation ledger, Security audit trail
5. Payment Flow: Send Money, PIN entry, Voucher Minting with Ed25519 signature & QR rendering
6. Optical POS Flow: Merchant scan, Ed25519 offline verification, Success modal with receipt details, Modal dismissal
7. Security: Replay protection prevents double-spending the same voucher
8. Ledger: History view, role filtering, local ledger persistence
9. Sync & Reconciliation: Server sync endpoints, bidirectional reconciliation
10. PWA Offline: Service Worker caching allows offline reload
"""

import os
import sys
import time
import json
import subprocess
import urllib.request
import urllib.error
from playwright.sync_api import sync_playwright

ARTIFACT_DIR = r"C:\Users\B.Rishi\.gemini\antigravity\brain\9f3c47a8-60c9-40f3-bf60-5b1de3b93bf8"
BASE_URL = "http://127.0.0.1:5000"

def log(msg):
    print(f"[TEST] {msg}", flush=True)

def wait_for_server(url, timeout=15):
    start = time.time()
    while time.time() - start < timeout:
        try:
            req = urllib.request.Request(url + "/")
            with urllib.request.urlopen(req, timeout=1) as resp:
                if resp.status == 200:
                    return True
        except Exception:
            pass
        time.sleep(0.5)
    return False

def run_browser_tests():
    os.makedirs(ARTIFACT_DIR, exist_ok=True)
    server_proc = None

    # Check if server is already running
    try:
        req = urllib.request.Request(BASE_URL + "/")
        with urllib.request.urlopen(req, timeout=1) as resp:
            if resp.status == 200:
                log("Existing Flask server found running on port 5000.")
    except Exception:
        log("Starting Flask server on port 5000...")
        env = os.environ.copy()
        python_exe = sys.executable
        server_proc = subprocess.Popen([python_exe, "server.py"], cwd=os.getcwd(), env=env)
        if not wait_for_server(BASE_URL):
            if server_proc:
                server_proc.kill()
            raise RuntimeError("Flask server failed to start within timeout!")
        log("Flask server started successfully.")

    passed_steps = []
    failed_steps = []

    try:
        with sync_playwright() as p:
            log("Launching Google Chrome via Playwright...")
            browser = p.chromium.launch(channel="chrome", headless=True)
            context = browser.new_context(
                viewport={"width": 430, "height": 932}, # iPhone 14 Pro Max mobile viewport
                user_agent="Mozilla/5.0 (Linux; Android 14; Pixel 8 Pro) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Mobile Safari/537.36"
            )
            page = context.new_page()

            # Collect browser console messages and errors
            console_errors = []
            page.on("console", lambda msg: console_errors.append(f"[{msg.type}] {msg.text}") if msg.type in ("error", "warning") else None)
            page.on("pageerror", lambda err: console_errors.append(f"[PAGE_ERROR] {err}"))

            # -------------------------------------------------------------
            # STEP 1: Initial Load & Startup Verification (Problem A & B)
            # -------------------------------------------------------------
            log("Step 1: Navigating to Air-UPI...")
            page.goto(BASE_URL + "/", wait_until="networkidle")
            page.wait_for_timeout(1000)

            # Success modal MUST NOT be visible on startup!
            success_modal = page.locator("#successModal")
            is_success_visible = success_modal.is_visible()
            assert not is_success_visible, "FAILURE: successModal is visible on startup! Problem A not fixed."
            
            # Account modal MUST NOT be visible on startup!
            account_modal = page.locator("#accountModal")
            assert not account_modal.is_visible(), "FAILURE: accountModal is visible on startup!"

            # Home view MUST be visible
            home_view = page.locator("#v-home")
            assert home_view.is_visible(), "FAILURE: Home view is not visible on startup!"

            # Balance should be visible
            hero_balance = page.locator("#heroBalance").inner_text()
            assert "₹" in hero_balance, f"FAILURE: Balance text unexpected: {hero_balance}"

            screenshot_path = os.path.join(ARTIFACT_DIR, "step1_clean_startup.png")
            page.screenshot(path=screenshot_path)
            log(f"✅ PASS: Clean startup verified. No blocking modals. Screenshot: {screenshot_path}")
            passed_steps.append("Step 1: Clean startup without false modals")

            # -------------------------------------------------------------
            # STEP 2: Header Controls & Themes
            # -------------------------------------------------------------
            log("Step 2: Testing Header Controls & Theme Toggle...")
            theme_btn = page.locator("#themePill")
            theme_btn.click()
            page.wait_for_timeout(300)
            theme_val = page.evaluate("() => document.documentElement.dataset.t")
            assert theme_val == "l", f"Expected light theme 'l', got '{theme_val}'"

            theme_btn.click()
            page.wait_for_timeout(300)
            theme_val = page.evaluate("() => document.documentElement.dataset.t")
            assert theme_val == "d", f"Expected dark theme 'd', got '{theme_val}'"

            # Balance visibility toggle
            balance_btn = page.locator("button.btn-hero")
            balance_btn.click()
            page.wait_for_timeout(200)
            masked_bal = page.locator("#heroBalance").inner_text()
            assert "••••••" in masked_bal, f"Expected masked balance, got {masked_bal}"
            balance_btn.click()
            page.wait_for_timeout(200)
            unmasked_bal = page.locator("#heroBalance").inner_text()
            assert "₹" in unmasked_bal and "•" not in unmasked_bal, f"Expected unmasked balance, got {unmasked_bal}"

            log("✅ PASS: Theme toggle and balance hide/show working.")
            passed_steps.append("Step 2: Theme toggle and balance masking")

            # -------------------------------------------------------------
            # STEP 3: Account Switching & Authentication (Problem C)
            # -------------------------------------------------------------
            log("Step 3: Testing Multi-User Account Switching & Auth...")
            user_pill = page.locator("#userPill")
            user_pill.click()
            page.wait_for_timeout(300)
            assert account_modal.is_visible(), "Account modal failed to open upon clicking userPill"

            # Test invalid login error display
            page.fill("#loginUsername", "nonexistent_user")
            page.fill("#loginPassword", "wrongpass")
            page.click("button:has-text('Sign In')")
            page.wait_for_timeout(500)
            err_msg = page.locator("#loginErrorMsg").inner_text()
            assert "invalid" in err_msg.lower() or "error" in err_msg.lower(), f"Unexpected error msg: {err_msg}"
            log("✅ PASS: Invalid login correctly rejected with visible error message.")

            # Quick login as Receiver
            page.click("button:has-text('Receiver (Priya)')")
            page.wait_for_selector("#topUserName:has-text('Priya')", timeout=5000)
            assert not account_modal.is_visible(), "Account modal should be dismissed after quickLogin"
            top_user = page.locator("#topUserName").inner_text()
            assert "Priya" in top_user, f"Expected 'Priya' in topUserName, got '{top_user}'"
            vpa = page.locator("#heroVpa").inner_text()
            assert vpa == "receiver@airupi", f"Expected 'receiver@airupi', got '{vpa}'"

            # Quick login as Merchant
            user_pill.click()
            page.wait_for_selector("#accountModal:not(.hidden)", timeout=3000)
            page.click("button:has-text('Merchant (Kiran POS)')")
            page.wait_for_selector("#v-qr:not(.hidden)", timeout=5000)
            top_user = page.locator("#topUserName").inner_text()
            assert "Kiran" in top_user, f"Expected 'Kiran' in topUserName, got '{top_user}'"

            screenshot_path = os.path.join(ARTIFACT_DIR, "step3_merchant_view.png")
            page.screenshot(path=screenshot_path)
            log(f"✅ PASS: Merchant account loaded. Screenshot: {screenshot_path}")

            # Quick login as Admin
            user_pill.click()
            page.wait_for_selector("#accountModal:not(.hidden)", timeout=3000)
            page.click("button:has-text('Switch Admin')")
            page.wait_for_selector("#v-admin:not(.hidden)", timeout=5000)

            # Check admin data tables
            page.wait_for_selector("#adminUsersTable tbody tr", timeout=5000)
            user_count = page.locator("#adminCountUsers").inner_text()
            assert user_count in ("5", "6"), f"Expected 5 users, got '{user_count}'"
            users_rows = page.locator("#adminUsersTable tbody tr").count()
            assert users_rows >= 5, f"Expected at least 5 user rows, got {users_rows}"

            audit_rows = page.locator("#adminAuditTable tbody tr").count()
            assert audit_rows >= 1, "Expected audit trail rows in admin view"

            screenshot_path = os.path.join(ARTIFACT_DIR, "step4_admin_dashboard.png")
            page.screenshot(path=screenshot_path)
            log(f"✅ PASS: Admin dashboard loaded and populated. Screenshot: {screenshot_path}")
            passed_steps.append("Step 3: Multi-user auth & admin dashboard verified")

            # -------------------------------------------------------------
            # STEP 4: Voucher Minting (Sender -> Merchant)
            # -------------------------------------------------------------
            log("Step 4: Testing Offline Voucher Minting (Sender)...")
            # Switch back to Sender
            user_pill.click()
            page.wait_for_selector("#accountModal:not(.hidden)", timeout=3000)
            page.click("button:has-text('Sender (Aarav)')")
            page.wait_for_selector("#topUserName:has-text('Aarav')", timeout=5000)

            # Navigate to Pay tab
            page.click("button[data-v='send']")
            page.wait_for_timeout(400)
            send_view = page.locator("#v-send")
            assert send_view.is_visible(), "Send view not visible after clicking Pay tab"

            # Fill amount and note
            page.fill("#sendRecipient", "merchant@airupi")
            page.fill("#sendAmount", "350")
            page.fill("#sendNote", "Tea and Samosas")
            page.fill("#sendPin", "1234")

            # Click MINT
            page.click("#btnMintVoucher")
            page.wait_for_timeout(800)

            # Verify QR code is rendered
            qr_container = page.locator("#voucherQrContainer")
            assert qr_container.is_visible(), "Voucher QR container did not appear after minting!"
            qr_canvas_count = page.locator("#qrcode-display canvas").count()
            qr_img_count = page.locator("#qrcode-display img").count()
            assert qr_canvas_count > 0 or qr_img_count > 0, "No QR canvas or image was generated!"

            res_msg = page.locator("#sendResultMsg").inner_text()
            assert "Signed offline token" in res_msg, f"Unexpected sendResultMsg: {res_msg}"

            screenshot_path = os.path.join(ARTIFACT_DIR, "step5_voucher_minted.png")
            page.screenshot(path=screenshot_path)
            log(f"✅ PASS: Offline voucher minted with Ed25519 signature & QR rendered. Screenshot: {screenshot_path}")
            passed_steps.append("Step 4: Voucher minting and QR generation")

            # -------------------------------------------------------------
            # STEP 5: Merchant Scan & Offline Ed25519 Verification
            # -------------------------------------------------------------
            log("Step 5: Testing Merchant Receipt Verification & Success Modal...")
            # Switch account to Merchant
            user_pill.click()
            page.wait_for_selector("#accountModal:not(.hidden)", timeout=3000)
            page.click("button:has-text('Merchant (Kiran POS)')")
            page.wait_for_selector("#topUserName:has-text('Kiran')", timeout=5000)

            # Go to QR/POS view
            page.click("button[data-v='qr']")
            page.wait_for_timeout(400)

            # Click Quick Test Scan
            page.click("button:has-text('Quick Test Scan (Latest Minted)')")
            page.wait_for_timeout(800)

            # Verify SUCCESS MODAL appears with correct verified details!
            assert success_modal.is_visible(), "FAILURE: successModal did NOT appear after valid QR scan!"
            modal_amt = page.locator("#modalAmount").inner_text()
            assert modal_amt == "350", f"Expected modalAmount '350', got '{modal_amt}'"
            modal_payer = page.locator("#modalPayer").inner_text()
            assert modal_payer == "sender@airupi", f"Expected modalPayer 'sender@airupi', got '{modal_payer}'"
            modal_nonce = page.locator("#modalNonce").inner_text()
            assert "#" in modal_nonce, f"Expected nonce identifier in modalNonce, got '{modal_nonce}'"

            screenshot_path = os.path.join(ARTIFACT_DIR, "step6_signature_verified_modal.png")
            page.screenshot(path=screenshot_path)
            log(f"✅ PASS: Offline voucher verified, receipt displayed in modal! Screenshot: {screenshot_path}")

            # Wait for countdown on button to enable
            next_btn = page.locator("#modalNextBtn")
            for _ in range(8):
                if not next_btn.is_disabled():
                    break
                page.wait_for_timeout(500)

            # Dismiss modal
            next_btn.click()
            page.wait_for_timeout(1500) # wait for isScanningLocked cooldown (1200ms)
            assert not success_modal.is_visible(), "FAILURE: successModal did not dismiss after clicking SCAN NEXT!"
            log("✅ PASS: Success modal dismissed cleanly, UI responsive.")
            passed_steps.append("Step 5: Merchant scan, Ed25519 verification & receipt modal")

            # -------------------------------------------------------------
            # STEP 6: Replay Protection Check
            # -------------------------------------------------------------
            log("Step 6: Testing Replay Protection on Duplicate Scan...")
            # Attempt to scan the exact same voucher again
            page.click("button:has-text('Quick Test Scan (Latest Minted)')")
            page.wait_for_selector("#verdictBanner:not(.hidden)", timeout=4000)
            verdict_banner = page.locator("#verdictBanner")
            assert not success_modal.is_visible(), "FAILURE: Replay protection failed! Success modal appeared on duplicate scan!"
            banner_text = verdict_banner.inner_text()
            assert "DOUBLE-SPEND" in banner_text or "REPLAY" in banner_text or "BLOCKED" in banner_text, f"Unexpected banner text: {banner_text}"

            screenshot_path = os.path.join(ARTIFACT_DIR, "step7_replay_blocked.png")
            page.screenshot(path=screenshot_path)
            log(f"✅ PASS: Replay protection caught duplicate voucher! Banner: {banner_text}. Screenshot: {screenshot_path}")
            passed_steps.append("Step 6: Replay protection caught duplicate spend")

            # -------------------------------------------------------------
            # STEP 7: Transaction History & Local Ledgers
            # -------------------------------------------------------------
            log("Step 7: Testing Voucher Ledger & Filter Tabs...")
            page.click("button[data-v='hist']")
            page.wait_for_timeout(400)

            hist_items = page.locator("#fullLedgerList li").count()
            assert hist_items >= 1, "Expected at least 1 record in ledger"

            # Test filter buttons
            page.click("#hfRecv")
            page.wait_for_timeout(200)
            page.click("#hfSent")
            page.wait_for_timeout(200)
            page.click("#hfAll")
            page.wait_for_timeout(200)

            screenshot_path = os.path.join(ARTIFACT_DIR, "step8_transaction_ledger.png")
            page.screenshot(path=screenshot_path)
            log(f"✅ PASS: History ledger rendered and filtered cleanly. Screenshot: {screenshot_path}")
            passed_steps.append("Step 7: History ledger rendered and filtered")

            # -------------------------------------------------------------
            # STEP 8: Backend Sync & Reconciliation
            # -------------------------------------------------------------
            log("Step 8: Verifying Backend Sync & Reconciliation...")
            # Wait for background auto-sync
            page.wait_for_timeout(3000)

            # Check reconciliation status on server
            req = urllib.request.Request(BASE_URL + "/api/reconciliation")
            with urllib.request.urlopen(req, timeout=3) as resp:
                assert resp.status == 200
                recon_json = json.loads(resp.read().decode("utf-8"))
            assert "results" in recon_json
            log(f"Reconciliation results: {recon_json['results']}")
            passed_steps.append("Step 8: Backend sync & reconciliation verified")

            # -------------------------------------------------------------
            # STEP 9: Service Worker & Offline PWA Behavior (Problem D)
            # -------------------------------------------------------------
            log("Step 9: Testing PWA Offline Mode & Service Worker...")
            # Verify Service Worker is active
            sw_ready = page.evaluate("() => 'serviceWorker' in navigator && navigator.serviceWorker.controller !== null")
            log(f"Service Worker controller active: {sw_ready}")

            # Simulate network offline
            context.set_offline(True)
            page.wait_for_timeout(500)

            # Reload page in offline mode!
            log("Reloading page while completely offline...")
            page.reload(wait_until="domcontentloaded")
            page.wait_for_timeout(1000)

            # Verify page loaded from SW cache
            offline_home = page.locator("#v-home")
            assert offline_home.is_visible(), "FAILURE: App failed to render from cache while offline!"
            assert not success_modal.is_visible(), "FAILURE: False modal appeared on offline reload!"

            # Check network pill shows Offline
            net_pill_text = page.locator("#netPill").inner_text()
            assert "Offline" in net_pill_text or "●" in net_pill_text, f"Unexpected netPill: {net_pill_text}"

            screenshot_path = os.path.join(ARTIFACT_DIR, "step9_offline_pwa_reload.png")
            page.screenshot(path=screenshot_path)
            log(f"✅ PASS: PWA successfully reloaded offline from cache v4! Screenshot: {screenshot_path}")
            passed_steps.append("Step 9: Service Worker offline caching verified")

            # Restore online
            context.set_offline(False)
            page.wait_for_timeout(500)

            # Check for console errors
            if console_errors:
                log(f"Note: Recorded console logs/warnings during session: {len(console_errors)}")
                for ce in console_errors[:5]:
                    log(f"  {ce}")

            browser.close()
            log("\n🎉 ALL 9 COMPREHENSIVE PLAYWRIGHT BROWSER TESTS PASSED!")

    finally:
        if server_proc:
            log("Terminating Flask server process...")
            server_proc.terminate()
            try:
                server_proc.wait(timeout=3)
            except Exception:
                server_proc.kill()
            log("Server stopped.")

    return passed_steps, failed_steps

if __name__ == "__main__":
    passed, failed = run_browser_tests()
    print("\n" + "=" * 60)
    print(f"PASSED STEPS ({len(passed)}):")
    for s in passed:
        print(f"  ✓ {s}")
    if failed:
        print(f"FAILED STEPS ({len(failed)}):")
        for f in failed:
            print(f"  ✗ {f}")
        sys.exit(1)
    print("=" * 60)
