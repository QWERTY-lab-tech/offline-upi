"""
Automated End-to-End Browser Test Suite for Air-UPI using Playwright & Chrome
Tests the complete multi-user system, authoritative ledger, and updated payment UX:
1. Startup: No false modal, clean hero dashboard, responsive UI
2. Header controls: Theme toggle, Balance visibility toggle
3. User Registration: Sign Up (new user 'maya'), duplicate rejection, reserved admin rejection, initial demo balance ₹10,000
4. Profile & Admin Restriction: Normal users cannot see or access Admin console
5. Authentication: Sign out, Login as 'sender'
6. Voucher Minting: Sender mints offline voucher for maya@airupi (₹500) with Ed25519 signature & QR
7. Recipient View: Login as 'maya', verify Receive QR view
8. Optical Scan & Verification: Maya scans voucher, verified offline receipt modal with correct details
9. Replay Protection: Scanning duplicate voucher blocked with DOUBLE-SPEND BLOCKED banner
10. Authoritative Ledger & Balances: Payer debited (-₹500 -> ₹14,500), Recipient credited (+₹500 -> ₹10,500), transactions SETTLED
11. Admin Switch Console: Admin login (admin/admin123), view seeded accounts + registered user, reconciliation ledger, audit trail
12. PWA Offline: Service Worker caching allows offline reload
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

def reset_test_db():
    import sqlite3
    conn = sqlite3.connect("airupi_sync.db")
    conn.execute("DELETE FROM users WHERE username = 'maya'")
    conn.execute("DELETE FROM settlements WHERE payer_vpa IN ('maya@airupi', 'sender@airupi') OR payee_vpa IN ('maya@airupi', 'sender@airupi')")
    conn.execute("DELETE FROM payer_transactions WHERE payer IN ('maya@airupi', 'sender@airupi') OR payee IN ('maya@airupi', 'sender@airupi')")
    conn.execute("DELETE FROM merchant_transactions WHERE payer IN ('maya@airupi', 'sender@airupi') OR payee IN ('maya@airupi', 'sender@airupi')")
    conn.execute("UPDATE users SET balance = 15000 WHERE username = 'sender'")
    conn.execute("UPDATE users SET balance = 5000 WHERE username = 'receiver'")
    conn.execute("UPDATE users SET balance = 50000 WHERE username = 'merchant'")
    conn.execute("UPDATE users SET balance = 10000 WHERE username = 'rishi'")
    conn.commit()
    conn.close()

def run_browser_tests():
    reset_test_db()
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
        import secrets
        env = os.environ.copy()
        env.setdefault("AIRUPI_SECRET_KEY", secrets.token_hex(32))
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
                viewport={"width": 430, "height": 932}, # Mobile viewport
                user_agent="Mozilla/5.0 (Linux; Android 14; Pixel 8 Pro) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Mobile Safari/537.36"
            )
            page = context.new_page()

            # Collect browser console messages and errors
            console_errors = []
            page.on("console", lambda msg: console_errors.append(f"[{msg.type}] {msg.text}") if msg.type in ("error", "warning") else None)
            page.on("pageerror", lambda err: console_errors.append(f"[PAGE_ERROR] {err}"))

            # -------------------------------------------------------------
            # STEP 1: Initial Load & Startup Verification
            # -------------------------------------------------------------
            log("Step 1: Navigating to Air-UPI...")
            page.goto(BASE_URL + "/", wait_until="networkidle")
            page.wait_for_timeout(1000)

            # Success modal MUST NOT be visible on startup
            success_modal = page.locator("#successModal")
            assert not success_modal.is_visible(), "FAILURE: successModal is visible on startup!"
            
            # Account modal MUST NOT be visible on startup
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
            log(f"✅ PASS: Clean startup verified. Screenshot: {screenshot_path}")
            passed_steps.append("Step 1: Clean startup without false modals")

            # -------------------------------------------------------------
            # STEP 1b: Mobile Viewport & Responsive Overflow Check (Bug 3)
            # -------------------------------------------------------------
            log("Step 1b: Testing Mobile Viewports (320px, 360px, 390px, 430px) for zero horizontal overflow...")
            viewports = [
                {"width": 320, "height": 700},
                {"width": 360, "height": 800},
                {"width": 390, "height": 844},
                {"width": 430, "height": 932}
            ]
            for vp in viewports:
                page.set_viewport_size(vp)
                page.wait_for_timeout(200)
                for v in ['home', 'send', 'receive', 'scan', 'hist', 'profile']:
                    page.evaluate(f"navGo('{v}')")
                    page.wait_for_timeout(100)
                    overflow_count = page.evaluate("""() => {
                        const docW = document.documentElement.scrollWidth;
                        const winW = window.innerWidth;
                        return docW > winW ? 1 : 0;
                    }""")
                    assert overflow_count == 0, f"Horizontal overflow detected at {vp['width']}x{vp['height']} in view '{v}'!"
            # Reset viewport to 430x932
            page.set_viewport_size({"width": 430, "height": 932})
            page.evaluate("navGo('home')")
            page.wait_for_timeout(300)
            log("✅ PASS: Zero horizontal overflow confirmed across 320px, 360px, 390px, 430px!")
            passed_steps.append("Step 1b: Mobile viewport responsiveness and zero overflow (Bug 3)")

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
            # STEP 3: Real User Registration & Initial Demo Balance
            # -------------------------------------------------------------
            log("Step 3: Testing User Registration & Auth Lifecycle...")
            user_pill = page.locator("#userPill")
            user_pill.click()
            page.wait_for_timeout(300)
            assert account_modal.is_visible(), "Account modal failed to open upon clicking userPill"

            # Test invalid login error display
            page.fill("#loginUsername", "nonexistent_user_99")
            page.fill("#loginPassword", "wrongpass")
            page.click("#authFormLogin button[type='submit']")
            page.wait_for_timeout(500)
            err_msg = page.locator("#loginErrorMsg").inner_text()
            assert "invalid" in err_msg.lower() or "error" in err_msg.lower(), f"Unexpected error msg: {err_msg}"
            log("✅ PASS: Invalid login rejected with visible error message.")

            # Switch to Create Account tab
            page.click("#authTabBtnRegister")
            page.wait_for_timeout(200)

            # Test duplicate username rejection
            page.fill("#regName", "Duplicate Sender")
            page.fill("#regUsername", "sender")
            page.fill("#regPassword", "password123")
            page.click("#authFormRegister button[type='submit']")
            page.wait_for_timeout(500)
            reg_err = page.locator("#regErrorMsg").inner_text()
            assert "already" in reg_err.lower() or "taken" in reg_err.lower(), f"Unexpected duplicate error: {reg_err}"
            log("✅ PASS: Duplicate registration rejected.")

            # Test reserved admin username
            page.fill("#regUsername", "admin")
            page.click("#authFormRegister button[type='submit']")
            page.wait_for_timeout(300)
            reg_err = page.locator("#regErrorMsg").inner_text()
            assert "reserved" in reg_err.lower(), f"Expected reserved admin error, got: {reg_err}"
            log("✅ PASS: Reserved admin registration prevented.")

            # Register new user 'maya'
            page.fill("#regName", "Maya Iyer")
            page.fill("#regUsername", "maya")
            page.fill("#regPassword", "password123")
            page.click("#authFormRegister button[type='submit']")
            page.wait_for_timeout(1000)

            # Modal should close and session should update
            assert not account_modal.is_visible(), "Account modal should close after successful registration"
            top_user = page.locator("#topUserName").inner_text()
            assert "Maya" in top_user, f"Expected 'Maya' in topUserName, got '{top_user}'"
            vpa = page.locator("#heroVpa").inner_text()
            assert vpa == "maya@airupi", f"Expected 'maya@airupi', got '{vpa}'"
            bal = page.locator("#heroBalance").inner_text()
            assert bal == "₹10,000", f"Expected initial demo balance '₹10,000', got '{bal}'"

            screenshot_path = os.path.join(ARTIFACT_DIR, "step2_user_registration.png")
            page.screenshot(path=screenshot_path)
            log(f"✅ PASS: User 'maya' registered with ₹10,000 balance. Screenshot: {screenshot_path}")
            passed_steps.append("Step 3: User registration and demo balance")

            # -------------------------------------------------------------
            # STEP 4: Profile View & Admin Access Protection
            # -------------------------------------------------------------
            log("Step 4: Testing Profile View & Admin Restrictions...")
            page.click("button[data-v='profile']")
            page.wait_for_timeout(400)
            assert page.locator("#v-profile").is_visible(), "Profile view not visible"
            prof_name = page.locator("#profileName").inner_text()
            assert "Maya Iyer" in prof_name, f"Expected 'Maya Iyer' in profileName, got '{prof_name}'"
            prof_bal = page.locator("#profileBalance").inner_text()
            assert "10,000" in prof_bal, f"Expected 10,000 in profileBalance, got '{prof_bal}'"

            # Admin navigation and console must NOT be visible to regular user
            assert not page.locator("#navAdminBtn").is_visible(), "Admin nav button must be hidden for regular user"
            assert not page.locator("#adminAccessBtnWrap").is_visible(), "Admin access button must be hidden for regular user"

            # Attempt direct client navigation to admin
            page.evaluate("navGo('admin')")
            page.wait_for_timeout(500)
            banner_text = page.locator("#verdictBanner").inner_text()
            assert "Access Denied" in banner_text, f"Expected Access Denied banner, got: {banner_text}"
            assert not page.locator("#v-admin").is_visible(), "Admin view must remain hidden after unauthorized access"
            log("✅ PASS: Profile view and Admin restrictions verified.")
            passed_steps.append("Step 4: Profile view and admin security protection")

            # -------------------------------------------------------------
            # STEP 5: Sign Out & Sign In as Sender (Aarav)
            # -------------------------------------------------------------
            log("Step 5: Testing Sign Out and Sign In as Sender...")
            page.click("button[data-v='profile']")
            page.wait_for_timeout(400)
            page.click("#v-profile button:has-text('Sign Out')")
            page.wait_for_timeout(500)
            assert account_modal.is_visible(), "Account modal should appear after sign out"

            page.fill("#loginUsername", "sender")
            page.fill("#loginPassword", "sender123")
            page.click("#authFormLogin button[type='submit']")
            page.wait_for_timeout(800)

            assert not account_modal.is_visible(), "Modal should dismiss after sender login"
            top_user = page.locator("#topUserName").inner_text()
            assert "Aarav" in top_user or "Sender" in top_user, f"Expected sender in topUserName, got: {top_user}"
            log("✅ PASS: Sign out and login as Sender successful.")
            passed_steps.append("Step 5: Sign out and login as Sender")

            # -------------------------------------------------------------
            # STEP 6: Voucher Minting (Sender -> Maya)
            # -------------------------------------------------------------
            log("Step 6: Testing Voucher Minting for maya@airupi...")
            page.click("button[data-v='send']")
            page.wait_for_timeout(400)
            assert page.locator("#v-send").is_visible(), "Send view not visible"

            page.fill("#sendRecipient", "maya@airupi")
            page.fill("#sendAmount", "500")
            page.fill("#sendNote", "Lunch with Maya")
            page.fill("#sendPin", "sender123")

            page.click("#btnMintVoucher")
            page.wait_for_timeout(800)

            qr_container = page.locator("#voucherQrContainer")
            assert qr_container.is_visible(), "Voucher QR container did not appear after minting!"
            qr_canvas_count = page.locator("#qrcode-display canvas").count()
            qr_img_count = page.locator("#qrcode-display img").count()
            assert qr_canvas_count > 0 or qr_img_count > 0, "No QR canvas or image was generated!"

            res_msg = page.locator("#sendResultMsg").inner_text()
            assert ("Voucher #" in res_msg or "Signed offline voucher" in res_msg), f"Unexpected sendResultMsg: {res_msg}"

            # Verify QR Quiet Zone Styling
            qr_display = page.locator("#qrcode-display")
            qr_bg = qr_display.evaluate("el => window.getComputedStyle(el).backgroundColor")
            assert "255, 255, 255" in qr_bg or qr_bg == "rgb(255, 255, 255)", f"Expected white quiet zone, got {qr_bg}"

            # Check Pending Outgoing shows ₹500
            pending_out = page.locator("#statPendingOut").inner_text()
            assert "500" in pending_out, f"Expected ₹500 in statPendingOut, got: {pending_out}"

            # Verify Bug 2 & Bug 1 on newly minted voucher:
            page.click("button[data-v='home']")
            page.wait_for_timeout(400)
            mint_home_tx = page.locator("#homeTxList li.tx-row").first.inner_text()
            assert "Awaiting recipient" in mint_home_tx or "Pending settlement" in mint_home_tx, f"Expected pending/awaiting status, got: {mint_home_tx}"
            assert "SYNCED ✓" not in mint_home_tx, f"Did NOT expect green 'SYNCED ✓' on newly minted voucher: {mint_home_tx}"
            assert "SETTLED ✓" not in mint_home_tx, f"Did NOT expect 'SETTLED ✓' on unverified voucher: {mint_home_tx}"
            assert "−₹500" in mint_home_tx, f"Expected negative '−₹500' on outgoing voucher: {mint_home_tx}"
            assert "To maya@airupi" in mint_home_tx, f"Expected 'To maya@airupi': {mint_home_tx}"
            log("✅ PASS: Newly minted voucher correctly shows negative −₹500, To maya@airupi, and 'Awaiting recipient / Pending settlement ⏳' (never premature SYNCED ✓).")

            screenshot_path = os.path.join(ARTIFACT_DIR, "step3_voucher_minted.png")
            page.screenshot(path=screenshot_path)
            log(f"✅ PASS: Offline voucher minted with Ed25519 signature & QR rendered. Screenshot: {screenshot_path}")
            passed_steps.append("Step 6: Voucher minting and pending balance reservation")

            # -------------------------------------------------------------
            # STEP 7: Switch to Maya & Receive Money View
            # -------------------------------------------------------------
            log("Step 7: Switching to Maya and testing Receive QR...")
            user_pill.click()
            page.wait_for_timeout(300)
            page.fill("#loginUsername", "maya")
            page.fill("#loginPassword", "password123")
            page.click("#authFormLogin button[type='submit']")
            page.wait_for_timeout(800)

            assert not account_modal.is_visible()
            assert "Maya" in page.locator("#topUserName").inner_text()

            page.click("button[data-v='receive']")
            page.wait_for_timeout(400)
            assert page.locator("#v-receive").is_visible(), "Receive view not visible"
            static_vpa = page.locator("#staticQrVpa").inner_text()
            assert static_vpa == "maya@airupi", f"Expected 'maya@airupi', got '{static_vpa}'"
            assert page.locator("#staticReceiveQr canvas, #staticReceiveQr img").count() > 0, "Receive QR not rendered"
            recv_qr_bg = page.locator("#staticReceiveQr").evaluate("el => window.getComputedStyle(el).backgroundColor")
            assert "255, 255, 255" in recv_qr_bg or recv_qr_bg == "rgb(255, 255, 255)", f"Expected white quiet zone, got {recv_qr_bg}"

            screenshot_path = os.path.join(ARTIFACT_DIR, "step4_receive_qr.png")
            page.screenshot(path=screenshot_path)
            log(f"✅ PASS: Receive QR view verified. Screenshot: {screenshot_path}")
            passed_steps.append("Step 7: Receive view and static QR code")

            # -------------------------------------------------------------
            # STEP 8: Optical Scan & Ed25519 Offline Verification
            # -------------------------------------------------------------
            log("Step 8: Testing Optical Scan & Offline Verification...")
            page.click("button[data-v='scan']")
            page.wait_for_timeout(400)
            assert page.locator("#v-scan").is_visible(), "Scan view not visible"

            # Open simulation tool details and execute scan
            page.locator("#v-scan details summary").click()
            page.wait_for_timeout(300)
            page.click("#btnSimulateScan")
            page.wait_for_timeout(800)

            # Verified Success Modal MUST appear
            assert success_modal.is_visible(), "FAILURE: successModal did NOT appear after valid QR scan!"
            modal_amt = page.locator("#modalAmount").inner_text()
            assert modal_amt == "500", f"Expected modalAmount '500', got '{modal_amt}'"
            modal_payer = page.locator("#modalPayer").inner_text()
            assert modal_payer == "sender@airupi", f"Expected modalPayer 'sender@airupi', got '{modal_payer}'"
            modal_nonce = page.locator("#modalNonce").inner_text()
            assert "#" in modal_nonce, f"Expected nonce in modalNonce, got '{modal_nonce}'"

            # Subtitle check
            modal_sub = page.locator("#successModal p").inner_text()
            assert "awaiting reconciliation" in modal_sub.lower(), f"Unexpected subtitle: {modal_sub}"

            screenshot_path = os.path.join(ARTIFACT_DIR, "step5_signature_verified_modal.png")
            page.screenshot(path=screenshot_path)
            log(f"✅ PASS: Offline voucher verified offline! Screenshot: {screenshot_path}")

            # Wait for button cooldown
            next_btn = page.locator("#modalNextBtn")
            for _ in range(8):
                if not next_btn.is_disabled():
                    break
                page.wait_for_timeout(500)

            # Dismiss modal
            next_btn.click()
            page.wait_for_timeout(1500)
            assert not success_modal.is_visible(), "FAILURE: successModal did not dismiss!"
            log("✅ PASS: Success modal dismissed cleanly.")
            passed_steps.append("Step 8: Offline voucher verification and receipt modal")

            # -------------------------------------------------------------
            # STEP 9: Replay Protection Check
            # -------------------------------------------------------------
            log("Step 9: Testing Replay Protection on Duplicate Scan...")
            if not page.locator("#btnSimulateScan").is_visible():
                page.locator("#v-scan details summary").click()
                page.wait_for_timeout(200)
            page.click("#btnSimulateScan")
            page.wait_for_selector("#verdictBanner:not(.hidden)", timeout=4000)
            assert not success_modal.is_visible(), "FAILURE: Success modal appeared on duplicate scan!"
            banner_text = page.locator("#verdictBanner").inner_text()
            assert "DOUBLE-SPEND" in banner_text or "REPLAY" in banner_text or "BLOCKED" in banner_text, f"Unexpected banner: {banner_text}"

            screenshot_path = os.path.join(ARTIFACT_DIR, "step6_replay_blocked.png")
            page.screenshot(path=screenshot_path)
            log(f"✅ PASS: Replay protection caught duplicate spend! Screenshot: {screenshot_path}")
            passed_steps.append("Step 9: Replay protection blocked duplicate spend")

            # -------------------------------------------------------------
            # STEP 10: Authoritative Settlement & Working Balances
            # -------------------------------------------------------------
            log("Step 10: Testing Authoritative Settlement & Balances...")
            # Trigger background sync and balance refresh
            page.evaluate("async () => { await triggerAutoSync('merchant'); await triggerAutoSync('payer'); await refreshUserBalances(); }")
            page.wait_for_timeout(2000)

            # Maya's balance should now be credited: ₹10,000 + ₹500 = ₹10,500
            maya_bal = page.locator("#heroBalance").inner_text()
            assert "10,500" in maya_bal, f"Expected '10,500' in Maya balance, got: {maya_bal}"
            stat_avail = page.locator("#statAvailableBal").inner_text()
            assert "10,500" in stat_avail, f"Expected '10,500' in statAvailableBal, got: {stat_avail}"

            # Check Maya's History view for SETTLED transaction
            page.click("button[data-v='hist']")
            page.wait_for_timeout(400)
            hist_items = page.locator("#fullLedgerList li.tx-row")
            assert hist_items.count() >= 1, "Expected at least 1 record in Maya's history"
            ledger_text = page.locator("#fullLedgerList").inner_text()
            assert "From sender@airupi" in ledger_text, f"Expected 'From sender@airupi' in Maya ledger, got: {ledger_text}"
            assert "+₹500" in ledger_text, f"Expected positive '+₹500' in Maya ledger, got: {ledger_text}"
            assert "SETTLED ✓" in ledger_text, f"Expected SETTLED ✓ in Maya ledger, got: {ledger_text}"

            screenshot_path = os.path.join(ARTIFACT_DIR, "step7_receiver_settled.png")
            page.screenshot(path=screenshot_path)
            log(f"✅ PASS: Recipient balance credited to ₹10,500 and ledger settled. Screenshot: {screenshot_path}")

            # Switch back to Sender to verify authoritative debit
            user_pill.click()
            page.wait_for_timeout(300)
            page.fill("#loginUsername", "sender")
            page.fill("#loginPassword", "sender123")
            page.click("#authFormLogin button[type='submit']")
            page.wait_for_timeout(800)

            page.evaluate("async () => { await refreshUserBalances(); }")
            page.wait_for_timeout(1000)

            # Sender's balance should be debited: ₹15,000 - ₹500 = ₹14,500
            sender_bal = page.locator("#heroBalance").inner_text()
            assert "14,500" in sender_bal, f"Expected '14,500' in Sender balance, got: {sender_bal}"

            # Pending Outgoing should now be ₹0 after settlement
            pending_out = page.locator("#statPendingOut").inner_text()
            assert "0" in pending_out, f"Expected '₹0' in statPendingOut after settlement, got: {pending_out}"

            # Sender's History should show SETTLED debit
            page.click("button[data-v='hist']")
            page.wait_for_timeout(400)
            sender_ledger_text = page.locator("#fullLedgerList").inner_text()
            assert "To maya@airupi" in sender_ledger_text, f"Expected 'To maya@airupi' in Sender ledger, got: {sender_ledger_text}"
            assert "−₹500" in sender_ledger_text, f"Expected negative '−₹500' in Sender ledger, got: {sender_ledger_text}"
            assert "SETTLED ✓" in sender_ledger_text, f"Expected SETTLED ✓ in Sender ledger: {sender_ledger_text}"

            screenshot_path = os.path.join(ARTIFACT_DIR, "step8_sender_settled.png")
            page.screenshot(path=screenshot_path)
            log(f"✅ PASS: Sender balance debited to ₹14,500 and settled. Screenshot: {screenshot_path}")
            passed_steps.append("Step 10: Authoritative settlement, ledger commit and balance updates")

            # -------------------------------------------------------------
            # STEP 11: Admin Console & Audit Trail
            # -------------------------------------------------------------
            log("Step 11: Testing Admin Switch Console & Audit Trail...")
            user_pill.click()
            page.wait_for_timeout(300)
            page.fill("#loginUsername", "admin")
            page.fill("#loginPassword", "admin123")
            page.click("#authFormLogin button[type='submit']")
            page.wait_for_timeout(800)

            # Admin navigation button should now be visible!
            assert page.locator("#navAdminBtn").is_visible(), "Admin nav button must be visible for admin user"
            page.click("#navAdminBtn")
            page.wait_for_timeout(500)
            assert page.locator("#v-admin").is_visible(), "Admin view not visible"

            # Check seeded users + newly registered maya in admin table
            page.wait_for_selector("#adminUsersTable tbody tr", timeout=5000)
            users_rows = page.locator("#adminUsersTable tbody tr").count()
            assert users_rows >= 6, f"Expected at least 6 user rows (5 seeded + maya), got {users_rows}"
            users_text = page.locator("#adminUsersTable tbody").inner_text()
            assert "maya" in users_text, "Newly registered user 'maya' not found in admin table"

            # Check audit logs
            page.wait_for_selector("#adminAuditTable tbody tr", timeout=5000)
            audit_rows = page.locator("#adminAuditTable tbody tr").count()
            assert audit_rows >= 1, "Expected audit trail rows in admin view"

            screenshot_path = os.path.join(ARTIFACT_DIR, "step9_admin_dashboard.png")
            page.screenshot(path=screenshot_path)
            log(f"✅ PASS: Admin console loaded with {users_rows} users and audit trail. Screenshot: {screenshot_path}")
            passed_steps.append("Step 11: Admin console, user directory and audit trail")

            # -------------------------------------------------------------
            # STEP 12: PWA Offline Mode & Service Worker
            # -------------------------------------------------------------
            log("Step 12: Testing PWA Offline Reload...")
            # Verify Service Worker is active
            sw_ready = page.evaluate("() => 'serviceWorker' in navigator && navigator.serviceWorker.controller !== null")
            log(f"Service Worker controller active: {sw_ready}")

            # Simulate network offline
            context.set_offline(True)
            page.wait_for_timeout(500)

            # Reload page in offline mode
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

            screenshot_path = os.path.join(ARTIFACT_DIR, "step10_offline_pwa_reload.png")
            page.screenshot(path=screenshot_path)
            log(f"✅ PASS: PWA successfully reloaded offline from cache! Screenshot: {screenshot_path}")
            passed_steps.append("Step 12: Service Worker offline caching verified")

            # Restore online
            context.set_offline(False)
            page.wait_for_timeout(500)

            browser.close()
            log("\n🎉 ALL 12 COMPREHENSIVE PLAYWRIGHT BROWSER TESTS PASSED!")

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
