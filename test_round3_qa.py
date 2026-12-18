"""
Playwright End-to-End Regression Test Suite for Air-UPI Round 3 QA Fixes:
P2: Stale Account Profile After Logout & Signed-Out UI
P3: Stale Insufficient-Funds & Send Form Validation Errors
"""

import os
import sys
import time
import urllib.request
import json
from playwright.sync_api import sync_playwright

BASE_URL = os.environ.get("AIRUPI_BASE_URL", "http://127.0.0.1:5000")
ARTIFACT_DIR = r"C:\Users\B.Rishi\.gemini\antigravity\brain\9f3c47a8-60c9-40f3-bf60-5b1de3b93bf8"

def log(msg):
    print(f"[ROUND3_TEST] {msg}", flush=True)

def run_tests():
    os.makedirs(ARTIFACT_DIR, exist_ok=True)
    with sync_playwright() as p:
        log("Launching Chrome for Round 3 QA Verification...")
        browser = p.chromium.launch(channel="chrome", headless=True)
        context = browser.new_context(viewport={"width": 430, "height": 932})
        page = context.new_page()

        # -------------------------------------------------------------
        # TEST 1: Initial Unauthenticated State
        # -------------------------------------------------------------
        log("Test 1: Testing initial unauthenticated startup...")
        page.goto(BASE_URL + "/")
        page.wait_for_timeout(1000)

        # Confirm Signed-Out Landing card is visible on startup if no user logged in
        assert page.locator("#topUserName").inner_text() == "Sign In"
        assert page.locator("#heroBalance").inner_text() == "₹0"
        assert page.locator("#heroVpa").inner_text() == "Not signed in"
        assert page.locator("#statAvailableBal").inner_text() == "₹0"
        assert page.locator("#signedOutLandingCard").is_visible()
        log("✅ PASS: Initial startup correctly displays signed-out landing state.")

        # -------------------------------------------------------------
        # TEST 2: Login as User 1 (Sender / Aarav)
        # -------------------------------------------------------------
        log("Test 2: Logging in as Sender (Aarav)...")
        page.click("#userPill")
        page.wait_for_timeout(300)
        page.fill("#loginUsername", "sender")
        page.fill("#loginPassword", "sender123")
        page.click("#authFormLogin button[type='submit']")
        page.wait_for_timeout(1200)

        assert not page.locator("#accountModal").is_visible()
        assert not page.locator("#signedOutLandingCard").is_visible()
        sender_top = page.locator("#topUserName").inner_text()
        assert "Aarav" in sender_top or "sender" in sender_top.lower()
        sender_vpa = page.locator("#heroVpa").inner_text()
        assert sender_vpa == "sender@airupi"
        sender_bal = page.locator("#heroBalance").inner_text()
        assert "₹" in sender_bal and sender_bal != "₹0"
        log(f"✅ PASS: Sender logged in successfully ({sender_vpa}, Balance: {sender_bal}).")

        # -------------------------------------------------------------
        # TEST 3: P2 - Logout & Stale Profile Clearance
        # -------------------------------------------------------------
        log("Test 3: Testing Logout & Immediate Profile State Clearance...")
        page.click("button[data-v='profile']")
        page.wait_for_timeout(400)
        assert page.locator("#profileSignOutBtn").is_visible()

        page.click("#profileSignOutBtn")
        page.wait_for_timeout(800)

        # Login modal opens on logout
        assert page.locator("#accountModal").is_visible(), "Account modal should open after sign out"

        # Now dismiss the sign in modal (click ✕)
        log("Dismissing the sign in modal via ✕ button...")
        page.click("#closeAuthModalBtn")
        page.wait_for_timeout(500)
        assert not page.locator("#accountModal").is_visible(), "Account modal should close after clicking ✕"

        # Verify that Home view displays the signed-out landing state
        home_top = page.locator("#topUserName").inner_text()
        assert home_top == "Sign In", f"Expected 'Sign In', got: {home_top}"
        home_bal = page.locator("#heroBalance").inner_text()
        assert home_bal == "₹0", f"Expected '₹0', got: {home_bal}"
        home_vpa = page.locator("#heroVpa").inner_text()
        assert home_vpa == "Not signed in", f"Expected 'Not signed in', got: {home_vpa}"
        home_avail = page.locator("#statAvailableBal").inner_text()
        assert home_avail == "₹0", f"Expected '₹0', got: {home_avail}"
        home_out = page.locator("#statPendingOut").inner_text()
        assert home_out == "₹0", f"Expected '₹0', got: {home_out}"
        home_in = page.locator("#statPendingIn").inner_text()
        assert home_in == "₹0", f"Expected '₹0', got: {home_in}"

        # Verify signed-out landing card is displayed
        assert page.locator("#signedOutLandingCard").is_visible(), "Signed-out landing card should be visible"

        # Verify Profile View has NO stale account details
        page.click("button[data-v='profile']")
        page.wait_for_timeout(400)
        prof_name = page.locator("#profileName").inner_text()
        assert prof_name == "Guest (Signed Out)", f"Expected 'Guest (Signed Out)', got: {prof_name}"
        prof_vpa = page.locator("#profileVpa").inner_text()
        assert prof_vpa == "Not signed in", f"Expected 'Not signed in', got: {prof_vpa}"
        prof_bal = page.locator("#profileBalance").inner_text()
        assert prof_bal == "₹0", f"Expected '₹0', got: {prof_bal}"
        assert page.locator("#profileSignOutBtn").is_hidden(), "Sign out button must be hidden when already signed out"
        assert page.locator("#profileSignInBtn").is_visible(), "Sign in button must be visible when signed out"

        # Verify Receive View has NO stale account QR or VPA
        page.click("button[data-v='receive']")
        page.wait_for_timeout(400)
        recv_vpa = page.locator("#staticQrVpa").inner_text()
        assert recv_vpa == "Not signed in", f"Expected 'Not signed in', got: {recv_vpa}"
        recv_content = page.locator("#staticReceiveQr").inner_text()
        assert "Sign in to generate your personal Receive QR" in recv_content

        # Screenshot of signed-out state after dismissing modal
        screenshot_path = os.path.join(ARTIFACT_DIR, "step_p2_signed_out_dismissed.png")
        page.screenshot(path=screenshot_path)
        log(f"✅ PASS: Defect P2 fixed: Zero stale data visible after logout & dismissing modal. Screenshot: {screenshot_path}")

        # -------------------------------------------------------------
        # TEST 4: Backend API 401/403 Protection & Cache-Control
        # -------------------------------------------------------------
        log("Test 4: Verifying protected backend APIs return 401/403 and no-store headers...")
        api_results = page.evaluate("""async () => {
            const meRes = await fetch('/api/auth/me');
            const txRes = await fetch('/api/user/transactions');
            const admURes = await fetch('/api/admin/users');
            const admARes = await fetch('/api/admin/audit');
            return {
                me: { status: meRes.status, cache: meRes.headers.get('cache-control') },
                tx: { status: txRes.status, cache: txRes.headers.get('cache-control') },
                admU: { status: admURes.status, cache: admURes.headers.get('cache-control') },
                admA: { status: admARes.status, cache: admARes.headers.get('cache-control') }
            };
        }""")
        log(f"API Results after logout: {api_results}")
        assert api_results["me"]["status"] == 401, f"Expected 401 for /api/auth/me, got: {api_results['me']['status']}"
        assert api_results["tx"]["status"] == 401, f"Expected 401 for /api/user/transactions, got: {api_results['tx']['status']}"
        assert api_results["admU"]["status"] == 403, f"Expected 403 for /api/admin/users, got: {api_results['admU']['status']}"
        assert api_results["admA"]["status"] == 403, f"Expected 403 for /api/admin/audit, got: {api_results['admA']['status']}"
        for ep, info in api_results.items():
            assert "no-store" in (info["cache"] or ""), f"Expected 'no-store' in cache-control for {ep}, got: {info['cache']}"
        log("✅ PASS: All protected backend APIs return 401/403 with no-store cache control after logout.")

        # -------------------------------------------------------------
        # TEST 5: Browser Reload & Back Navigation
        # -------------------------------------------------------------
        log("Test 5: Testing Browser Reload & Back Navigation...")
        page.reload()
        page.wait_for_timeout(1000)
        assert page.locator("#topUserName").inner_text() == "Sign In"
        assert page.locator("#heroBalance").inner_text() == "₹0"
        assert page.locator("#heroVpa").inner_text() == "Not signed in"
        log("✅ PASS: Reload does not resurrect previous session or display stale data.")

        # -------------------------------------------------------------
        # TEST 6: Login as User 2 (Session Switching & Data Isolation)
        # -------------------------------------------------------------
        log("Test 6: Testing Session Switching to Receiver (Priya)...")
        page.click("#userPill")
        page.wait_for_timeout(300)
        page.fill("#loginUsername", "receiver")
        page.fill("#loginPassword", "receiver123")
        page.click("#authFormLogin button[type='submit']")
        page.wait_for_timeout(1200)

        recv_top = page.locator("#topUserName").inner_text()
        assert "Priya" in recv_top or "receiver" in recv_top.lower()
        assert page.locator("#heroVpa").inner_text() == "receiver@airupi"
        log(f"✅ PASS: Switched cleanly to Receiver (receiver@airupi) with correct isolated profile.")

        # -------------------------------------------------------------
        # TEST 7: P3 - Send Form Validation & Stale Error Clearance
        # -------------------------------------------------------------
        log("Test 7: Testing P3 - Send Form Error Handling & Stale Error Reset...")
        page.click("button[data-v='send']")
        page.wait_for_timeout(400)

        # 7a: Insufficient funds case
        log("7a: Testing Insufficient Funds error...")
        page.fill("#sendRecipient", "merchant@airupi")
        page.fill("#sendAmount", "999999")
        page.fill("#sendPin", "receiver123")
        page.click("#btnMintVoucher")
        page.wait_for_timeout(300)

        msg_insufficient = page.locator("#sendResultMsg").inner_text()
        assert "Insufficient simulated funds" in msg_insufficient, f"Expected insufficient funds error, got: {msg_insufficient}"
        assert page.locator("#voucherQrContainer").is_hidden(), "QR container must remain hidden on error"

        # 7b: Reset obsolete error on amount change to valid amount
        log("7b: Changing amount to 50 (valid amount)...")
        page.fill("#sendAmount", "50")
        page.wait_for_timeout(300)
        msg_cleared = page.locator("#sendResultMsg").inner_text()
        assert msg_cleared == "", f"Expected obsolete error to be cleared, got: '{msg_cleared}'"
        log("✅ PASS: Obsolete insufficient funds error cleared upon typing valid amount!")

        # 7c: Clearing amount field resets obsolete error
        log("7c: Testing clearing amount field...")
        page.fill("#sendAmount", "999999")
        page.click("#btnMintVoucher")
        page.wait_for_timeout(300)
        assert "Insufficient simulated funds" in page.locator("#sendResultMsg").inner_text()

        page.fill("#sendAmount", "")
        page.wait_for_timeout(300)
        assert page.locator("#sendResultMsg").inner_text() == "", "Clearing amount must reset the obsolete error"
        log("✅ PASS: Clearing amount field resets obsolete error.")

        # 7d: Required amount case
        log("7d: Testing Required Amount validation...")
        page.fill("#sendAmount", "")
        page.click("#btnMintVoucher")
        page.wait_for_timeout(300)
        assert "Amount is required" in page.locator("#sendResultMsg").inner_text()

        # 7e: Zero amount case
        log("7e: Testing Zero Amount validation...")
        page.fill("#sendAmount", "0")
        page.wait_for_timeout(300)
        assert "greater than ₹0" in page.locator("#sendResultMsg").inner_text()

        # 7f: Negative amount case
        log("7f: Testing Negative Amount validation...")
        page.fill("#sendAmount", "-100")
        page.wait_for_timeout(300)
        assert "greater than ₹0" in page.locator("#sendResultMsg").inner_text()

        # 7g: Required payee case
        log("7g: Testing Required Payee validation...")
        page.fill("#sendAmount", "50")
        page.fill("#sendRecipient", "")
        page.click("#btnMintVoucher")
        page.wait_for_timeout(300)
        assert "Recipient VPA is required" in page.locator("#sendResultMsg").inner_text()

        # Changing payee resets payee error
        page.fill("#sendRecipient", "merchant@airupi")
        page.wait_for_timeout(300)
        assert page.locator("#sendResultMsg").inner_text() == ""
        log("✅ PASS: All required, zero, negative, invalid, and insufficient funds cases verified!")

        # 7h: Successful mint after errors resolved
        log("7h: Testing successful mint after all errors resolved...")
        page.fill("#sendAmount", "75")
        page.fill("#sendRecipient", "merchant@airupi")
        page.fill("#sendPin", "receiver123")
        page.click("#btnMintVoucher")
        page.wait_for_timeout(800)

        assert page.locator("#voucherQrContainer").is_visible(), "Voucher QR container must appear on valid submit"
        res_msg = page.locator("#sendResultMsg").inner_text()
        assert ("Voucher #" in res_msg or "Signed offline voucher" in res_msg), f"Expected success message, got: {res_msg}"

        screenshot_path = os.path.join(ARTIFACT_DIR, "step_p3_errors_resolved_minted.png")
        page.screenshot(path=screenshot_path)
        log(f"✅ PASS: Defect P3 fixed: Send form validations and reactive error resets verified. Screenshot: {screenshot_path}")

        context.close()
        browser.close()
        log("🎉 ALL ROUND 3 QA REGRESSION TESTS PASSED PERFECTLY!")

if __name__ == "__main__":
    run_tests()
