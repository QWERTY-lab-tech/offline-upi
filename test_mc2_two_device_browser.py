"""
MC-2 Two-Device Browser Verification Suite (Playwright Chrome).
Runs against an isolated temporary SQLite database and random localhost port.
NEVER touches live airupi_sync.db, bank.db, or port 5000.
"""
import json
import os
import secrets
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.request
from playwright.sync_api import sync_playwright


def find_free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_for_server(base_url, timeout=20.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(base_url + "/", timeout=1.0) as resp:
                if resp.status == 200:
                    return True
        except Exception:
            time.sleep(0.25)
    return False


class Mc2TwoDeviceBrowserTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.db_path = os.path.join(cls.tmp.name, "mc2_browser_isolated.db")
        cls.port = find_free_port()
        cls.base_url = f"http://127.0.0.1:{cls.port}"

        env = os.environ.copy()
        env["AIRUPI_SYNC_DB"] = cls.db_path
        env["AIRUPI_SECRET_KEY"] = secrets.token_hex(32)
        env["AIRUPI_DEMO_ACCOUNTS"] = "1"
        runner_code = (
            "import server; "
            f"server.app.run(host='127.0.0.1', port={cls.port}, debug=False, threaded=True)"
        )
        cls.log_path = os.path.join(cls.tmp.name, "flask_mc2_browser.log")
        cls.log_fh = open(cls.log_path, "w", encoding="utf-8")
        cls.proc = subprocess.Popen(
            [sys.executable, "-c", runner_code],
            cwd=os.path.dirname(os.path.abspath(__file__)),
            env=env,
            stdout=cls.log_fh,
            stderr=subprocess.STDOUT,
        )
        if not wait_for_server(cls.base_url):
            cls.proc.kill()
            cls.log_fh.close()
            out = open(cls.log_path, encoding="utf-8", errors="replace").read()
            raise RuntimeError(f"MC-2 isolated server failed:\n{out}")

    @classmethod
    def tearDownClass(cls):
        try:
            cls.proc.terminate()
            cls.proc.wait(timeout=5)
        except Exception:
            try:
                cls.proc.kill()
            except Exception:
                pass
        try:
            if getattr(cls, "log_fh", None):
                cls.log_fh.close()
        except Exception:
            pass
        import gc

        gc.collect()
        try:
            cls.tmp.cleanup()
        except Exception:
            pass

    def ui_login(self, page, username, password):
        page.goto(self.base_url + "/", wait_until="domcontentloaded")
        page.wait_for_function("() => window.__airupiReady === true", timeout=10000)
        page.click("#userPill")
        page.fill("#loginUsername", username)
        page.fill("#loginPassword", password)
        page.click("#authFormLogin button[type='submit']")
        page.wait_for_function(
            "() => document.getElementById('accountModal')?.classList.contains('hidden') && document.getElementById('heroVpa')?.textContent.includes('@')",
            timeout=15000,
        )
        page.wait_for_timeout(300)

    def test_mc2_full_two_device_one_online_and_reservation_lifecycle(self):
        with sync_playwright() as pw:
            try:
                browser = pw.chromium.launch(channel="chrome", headless=True)
            except Exception:
                browser = pw.chromium.launch(headless=True)
            try:
                p_ctx = browser.new_context(viewport={"width": 360, "height": 780})
                m_ctx = browser.new_context(viewport={"width": 360, "height": 780})
                payer = p_ctx.new_page()
                merch = m_ctx.new_page()
                page_errors = []
                for pg in (payer, merch):
                    pg.on("pageerror", lambda err: page_errors.append(str(err)))

                # Login both devices independently
                self.ui_login(payer, "sender", "sender123")
                self.ui_login(merch, "merchant", "merchant123")

                # Accessibility: viewport permits zoom (no user-scalable=no)
                vp_content = payer.locator('meta[name="viewport"]').get_attribute("content")
                self.assertNotIn("user-scalable=no", vp_content)

                # Mobile 360px horizontal overflow check on home
                overflow_home = payer.evaluate("() => document.documentElement.scrollWidth > document.documentElement.clientWidth")
                self.assertFalse(overflow_home, "Horizontal overflow on 360px Home view")

                # Balance must be HIDDEN immediately after login (no automatic reveal!)
                self.assertEqual(payer.locator("#heroBalance").inner_text(), "₹ ••••••")
                self.assertEqual(payer.locator("#statAvailableBal").inner_text(), "₹ ••••••")
                # PIN-authenticated balance check via View Balance button
                payer.click("#btnToggleBalance")
                payer.wait_for_function("() => !document.getElementById('pinBalanceForm')?.classList.contains('hidden')", timeout=5000)
                payer.fill("#pinBalInput", "1234")
                payer.click("#btnCheckPinBalance")
                payer.wait_for_function(
                    "() => document.getElementById('pinBalanceResult')?.textContent.includes('Settled:')",
                    timeout=10000,
                )
                self.assertIn("Settled: ₹15,000", payer.locator("#pinBalanceResult").inner_text())
                self.assertIn("15,000", payer.locator("#heroBalance").inner_text())

                # Verify merchant UPI ID lookup displays registered merchant name
                payer.click("#homeSendBtn")
                payer.fill("#sendRecipient", "merchant@airupi")
                payer.click("#btnVerifyMerchant")
                payer.wait_for_function(
                    "() => !document.getElementById('verifiedMerchantCard')?.classList.contains('hidden')",
                    timeout=10000,
                )
                self.assertIn("Kiran Supermarket", payer.locator("#verifiedMerchantCard").inner_text())
                overflow_send = payer.evaluate("() => document.documentElement.scrollWidth > document.documentElement.clientWidth")
                self.assertFalse(overflow_send, "Horizontal overflow on 360px Send view")

                # Reserve online -> reload -> cancel reservation releases lock cleanly
                payer.fill("#sendAmount", "120")
                payer.fill("#sendUpiPin", "1234")
                payer.click("#btnMintVoucher")
                payer.wait_for_function(
                    "() => !document.getElementById('voucherQrContainer')?.classList.contains('hidden') && !document.getElementById('voucherExpiryBadge')?.classList.contains('hidden')",
                    timeout=15000,
                )
                self.assertTrue(payer.locator("#sendPendingLockBanner").is_visible())
                payer.reload(wait_until="domcontentloaded")
                payer.wait_for_function("() => window.__airupiReady === true", timeout=10000)
                payer.evaluate("() => window.navGo('send')")
                payer.wait_for_timeout(300)
                self.assertTrue(payer.locator("#sendPendingLockBanner").is_visible())
                self.assertTrue(payer.locator("#btnMintVoucher").is_disabled())
                payer.click("#btnCancelReservation")
                payer.wait_for_function("() => !document.getElementById('btnMintVoucher').disabled", timeout=10000)

                # Expiry release: reserve, age expires_at in isolated temp DB, refresh releases & unlocks
                payer.fill("#sendRecipient", "merchant@airupi")
                payer.fill("#sendAmount", "80")
                payer.fill("#sendUpiPin", "1234")
                payer.fill("#sendKeyPassword", "sender123")
                payer.click("#btnMintVoucher")
                payer.wait_for_function(
                    "() => window.getActivePendingPayment()?.source === 'server' && !document.getElementById('sendPendingLockBanner')?.classList.contains('hidden')",
                    timeout=15000,
                )
                conn = sqlite3.connect(self.db_path)
                conn.execute("UPDATE pending_payment_locks SET expires_at = ? WHERE status = 'PENDING'", (int(time.time()) - 5,))
                conn.commit()
                conn.close()
                payer.evaluate("() => window.refreshUserBalances()")
                payer.wait_for_function("() => !document.getElementById('btnMintVoucher').disabled", timeout=10000)

                # ----------------------------------------------------------
                # Scenario A: Both offline -> voucher + signed receipt QR -> ONLY Payer goes online -> SETTLES!
                # ----------------------------------------------------------
                p_ctx.set_offline(True)
                m_ctx.set_offline(True)
                payer.evaluate("() => window.dispatchEvent(new Event('offline'))")
                merch.evaluate("() => window.dispatchEvent(new Event('offline'))")

                prev_n = payer.evaluate("() => window.getLocalLedger('payer')[0]?.n || 0")
                payer.fill("#sendRecipient", "merchant@airupi")
                payer.fill("#sendAmount", "250")
                payer.fill("#sendUpiPin", "1234")
                payer.click("#btnMintVoucher")
                payer.wait_for_function(
                    f"() => (window.getLocalLedger('payer')[0]?.n || 0) > {prev_n}",
                    timeout=10000,
                )
                v_a = payer.evaluate("() => window.toCanonicalVoucher(window.getLocalLedger('payer')[0])")
                self.assertEqual(v_a["v"], "2")

                merch.evaluate("() => window.navGo('scan')")
                merch.evaluate("(txt) => window.processScannedQr(txt)", json.dumps(v_a))
                merch.wait_for_function("() => !document.getElementById('successModal').classList.contains('hidden')", timeout=5000)
                self.assertTrue(merch.locator("#merchantReceiptQrWrap").is_visible())
                rec_a = merch.evaluate("() => window.getLatestMerchantReceipt()")
                self.assertEqual(rec_a["type"], "receipt")
                merch.evaluate("() => window.dismissSuccessAndResume()")

                # Payer scans Merchant's signed receipt QR while both offline
                payer.evaluate("() => window.navGo('scan')")
                payer.evaluate("(txt) => window.processScannedQr(txt)", json.dumps(rec_a))
                payer.wait_for_timeout(400)
                self.assertIn("Offline — Pending", payer.locator("#verdictBanner").inner_text())

                # Regression: simulate stale pre-receipt IndexedDB row (synced=true, awaiting_recipient, no receipt)
                # while localStorage holds the verified receipt -> MUST still call /api/settlement/submit and settle!
                payer.evaluate("""async () => {
                    const k = 'airupi_ledger_v2_payer_sender@airupi';
                    const arr = JSON.parse(localStorage.getItem(k));
                    const stale = [{ ...arr[0], synced: true, status: 'awaiting_recipient', syncStatus: 'awaiting_recipient' }];
                    delete stale[0].receipt;
                    const db = await new Promise(res => { const r = indexedDB.open('airupi_secure_store', 2); r.onsuccess = () => res(r.result); });
                    await new Promise(res => { const tx = db.transaction('ledgers', 'readwrite'); tx.objectStore('ledgers').put({ id: 'sender@airupi:payer', vpa: 'sender@airupi', role: 'payer', records: stale }); tx.oncomplete = res; });
                }""")

                # Track exact API calls for Scenario A (ONLY Payer reconnects; Merchant stays completely offline!)
                p_calls_a = []
                m_calls_a = []
                payer.on("response", lambda r: p_calls_a.append((r.request.method, r.url.replace(self.base_url, ""), r.status)) if "/api/" in r.url else None)
                merch.on("response", lambda r: m_calls_a.append((r.request.method, r.url.replace(self.base_url, ""), r.status)) if "/api/" in r.url else None)

                # ONLY Payer reconnects (Merchant remains offline!)
                p_ctx.set_offline(False)
                payer.evaluate("() => { window.dispatchEvent(new Event('online')); return window.recoverPendingTransactions(); }")
                payer.wait_for_function(
                    "async () => { await window.refreshUserBalances(); return (JSON.parse(localStorage.getItem('airupi_auth_user')||'{}').balance) === 14750; }",
                    timeout=10000,
                )
                self.assertEqual(payer.locator("#heroBalance").inner_text(), "₹ ••••••")
                self.assertFalse(payer.locator("#btnMintVoucher").is_disabled())
                self.assertIn(("POST", "/api/settlement/submit", 200), p_calls_a, f"Expected payer /api/settlement/submit 200, got {p_calls_a}")
                self.assertFalse(any(u == "/api/sync/payer" for _, u, _ in p_calls_a), f"Must not fall back to /api/sync/payer when receipt exists: {p_calls_a}")
                self.assertEqual(m_calls_a, [], f"Merchant must remain completely offline: {m_calls_a}")

                # Verify authoritative DB state: debited payer, credited merchant, exactly 1 settlement row for v_a
                con_a = sqlite3.connect(self.db_path)
                bals_a = {r[0]: r[1] for r in con_a.execute("SELECT username, balance FROM users WHERE username IN ('sender','merchant')")}
                sett_cnt_a = con_a.execute("SELECT COUNT(*) FROM settlements WHERE nonce = ? AND status = 'settled'", (v_a["n"],)).fetchone()[0]
                settled_by_a = con_a.execute("SELECT settled_by_role FROM settlements WHERE nonce = ? AND status = 'settled'", (v_a["n"],)).fetchone()[0]
                con_a.close()
                self.assertEqual(bals_a, {"sender": 14750, "merchant": 50250})
                self.assertEqual(sett_cnt_a, 1)
                self.assertEqual(settled_by_a, "payer")

                # Verify UI pill immediately reads 'Bank Settled'
                payer.click("button[data-v='hist']")
                payer.wait_for_timeout(150)
                self.assertIn("Bank Settled", payer.locator("#fullLedgerList").inner_text())

                # ----------------------------------------------------------
                # Scenario B: Both offline -> voucher + receipt -> ONLY Merchant goes online -> SETTLES!
                # ----------------------------------------------------------
                p_ctx.set_offline(True)
                payer.evaluate("() => window.dispatchEvent(new Event('offline'))")
                prev_n2 = payer.evaluate("() => window.getLocalLedger('payer')[0]?.n || 0")
                payer.evaluate("() => window.navGo('send')")
                payer.fill("#sendRecipient", "merchant@airupi")
                payer.fill("#sendAmount", "350")
                payer.fill("#sendUpiPin", "1234")
                payer.click("#btnMintVoucher")
                payer.wait_for_function(
                    f"() => (window.getLocalLedger('payer')[0]?.n || 0) > {prev_n2}",
                    timeout=10000,
                )
                v_b = payer.evaluate("() => window.toCanonicalVoucher(window.getLocalLedger('payer')[0])")

                merch.wait_for_timeout(1400)  # Wait past scan cooldown
                merch.evaluate("(txt) => window.processScannedQr(txt)", json.dumps(v_b))
                merch.wait_for_function("() => !document.getElementById('successModal').classList.contains('hidden')", timeout=5000)
                merch.evaluate("() => window.dismissSuccessAndResume()")

                p_calls_b = []
                m_calls_b = []
                payer.on("response", lambda r: p_calls_b.append((r.request.method, r.url.replace(self.base_url, ""), r.status)) if "/api/" in r.url else None)
                merch.on("response", lambda r: m_calls_b.append((r.request.method, r.url.replace(self.base_url, ""), r.status)) if "/api/" in r.url else None)

                # ONLY Merchant reconnects (Payer remains offline!) -> settles BOTH v_a (already settled idempotent) and v_b!
                m_ctx.set_offline(False)
                merch.evaluate("() => { window.dispatchEvent(new Event('online')); return window.recoverPendingTransactions(); }")
                merch.wait_for_function(
                    "async () => { await window.refreshUserBalances(); return (JSON.parse(localStorage.getItem('airupi_auth_user')||'{}').balance) === 50600; }",
                    timeout=10000,
                )
                self.assertEqual(merch.locator("#heroBalance").inner_text(), "₹ ••••••")
                self.assertIn(("POST", "/api/settlement/submit", 200), m_calls_b, f"Expected merchant /api/settlement/submit 200, got {m_calls_b}")
                self.assertEqual(p_calls_b, [], f"Payer must remain completely offline: {p_calls_b}")

                con_b = sqlite3.connect(self.db_path)
                bals_b = {r[0]: r[1] for r in con_b.execute("SELECT username, balance FROM users WHERE username IN ('sender','merchant')")}
                sett_cnt_b = con_b.execute("SELECT COUNT(*) FROM settlements WHERE nonce = ? AND status = 'settled'", (v_b["n"],)).fetchone()[0]
                settled_by_b = con_b.execute("SELECT settled_by_role FROM settlements WHERE nonce = ? AND status = 'settled'", (v_b["n"],)).fetchone()[0]
                con_b.close()
                self.assertEqual(bals_b, {"sender": 14400, "merchant": 50600})
                self.assertEqual(sett_cnt_b, 1)
                self.assertEqual(settled_by_b, "merchant")

                # Payer reconnects later and converges to exact final balance & unlocked state
                p_ctx.set_offline(False)
                payer.evaluate("() => { window.dispatchEvent(new Event('online')); return window.recoverPendingTransactions(); }")
                payer.wait_for_function(
                    "async () => { await window.refreshUserBalances(); return (JSON.parse(localStorage.getItem('airupi_auth_user')||'{}').balance) === 14400; }",
                    timeout=10000,
                )
                self.assertEqual(payer.locator("#heroBalance").inner_text(), "₹ ••••••")
                self.assertFalse(payer.locator("#btnMintVoucher").is_disabled())

                # Verify status pill text on payer history reads 'Bank Settled'
                payer.click("button[data-v='hist']")
                payer.wait_for_timeout(200)
                self.assertIn("Bank Settled", payer.locator("#fullLedgerList").inner_text())

                self.assertEqual(page_errors, [], f"Browser page errors: {page_errors}")
            finally:
                browser.close()


if __name__ == "__main__":
    unittest.main()
