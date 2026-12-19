"""
Real Pixel-to-jsQR Merchant Receipt QR & One-Device-Online Settlement Regression Suite.
Renders actual #merchantReceiptQr canvas on the merchant phone, decodes pixels using the
bundled jsQR.min.js inside a simulated phone camera frame, passes the decoded string into
the payer's processScannedQr(), and verifies all 10 required regression scenarios against
an isolated temporary SQLite database.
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


class ReceiptQrRoundTripBrowserTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.db_path = os.path.join(cls.tmp.name, "receipt_qr_roundtrip.db")
        cls.port = find_free_port()
        cls.base_url = f"http://127.0.0.1:{cls.port}"

        env = os.environ.copy()
        env["AIRUPI_SYNC_DB"] = cls.db_path
        env["AIRUPI_SECRET_KEY"] = secrets.token_hex(32)
        env["AIRUPI_DEMO_ACCOUNTS"] = "1"
        cls.log_path = os.path.join(cls.tmp.name, "flask_receipt_qr.log")
        cls.log_fh = open(cls.log_path, "w", encoding="utf-8")
        cls.proc = subprocess.Popen(
            [sys.executable, "-c", f"import server; server.app.run(host='127.0.0.1', port={cls.port}, debug=False, threaded=True)"],
            cwd=os.path.dirname(os.path.abspath(__file__)),
            env=env,
            stdout=cls.log_fh,
            stderr=subprocess.STDOUT,
        )
        if not wait_for_server(cls.base_url):
            cls.proc.kill()
            cls.log_fh.close()
            raise RuntimeError("Isolated server failed to start")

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

    def decode_qr_canvas_with_jsqr(self, page, container_selector):
        """Extract exact rendered QR canvas data URL, paint onto a 1280x720 dark camera frame with quiet zone & slight blur, and decode with bundled jsQR."""
        data_url = page.evaluate(f"""() => {{
            const c = document.querySelector('{container_selector} canvas');
            if (!c) return null;
            return {{ url: c.toDataURL('image/png'), w: c.width, h: c.height }};
        }}""")
        self.assertIsNotNone(data_url, f"Missing rendered canvas inside {container_selector}")
        self.assertGreaterEqual(data_url["w"], 240, f"QR canvas too small for reliable phone scan: {data_url['w']}")
        decoded = page.evaluate("""async (info) => {
            const img = new Image();
            await new Promise((res, rej) => { img.onload = res; img.onerror = rej; img.src = info.url; });
            const frame = document.createElement('canvas');
            frame.width = 1280; frame.height = 720;
            const ctx = frame.getContext('2d');
            ctx.fillStyle = '#0f172a';
            ctx.fillRect(0, 0, 1280, 720);
            const pad = 16;
            const x = Math.floor((1280 - info.w) / 2);
            const y = Math.floor((720 - info.h) / 2);
            ctx.fillStyle = '#ffffff';
            ctx.fillRect(x - pad, y - pad, info.w + pad * 2, info.h + pad * 2);
            ctx.filter = 'blur(0.6px)';
            ctx.drawImage(img, x, y, info.w, info.h);
            ctx.filter = 'none';
            const imgData = ctx.getImageData(0, 0, 1280, 720);
            const code = jsQR(imgData.data, imgData.width, imgData.height, { inversionAttempts: 'attemptBoth' });
            return code ? code.data : null;
        }""", data_url)
        self.assertIsNotNone(decoded, f"jsQR failed to decode rendered {container_selector} canvas")
        return decoded

    def db_snapshot(self):
        con = sqlite3.connect(self.db_path)
        bals = {r[0]: r[1] for r in con.execute("SELECT username, balance FROM users WHERE username IN ('sender','merchant')")}
        setts = list(con.execute("SELECT nonce, amount_rupees, status, settled_by_role FROM settlements ORDER BY nonce ASC"))
        con.close()
        return bals, setts

    def test_all_ten_receipt_qr_and_settlement_regression_cases(self):
        with sync_playwright() as pw:
            try:
                browser = pw.chromium.launch(channel="chrome", headless=True)
            except Exception:
                browser = pw.chromium.launch(headless=True)
            try:
                p_ctx = browser.new_context(viewport={"width": 390, "height": 844})
                m_ctx = browser.new_context(viewport={"width": 390, "height": 844})
                payer = p_ctx.new_page()
                merch = m_ctx.new_page()
                errors = []
                for pg in (payer, merch):
                    pg.on("pageerror", lambda e: errors.append(str(e)))

                self.ui_login(payer, "sender", "sender123")
                self.ui_login(merch, "merchant", "merchant123")

                # ----------------------------------------------------------
                # Round 1: Online reserve -> both offline -> pixel QR voucher ->
                # pixel QR receipt -> invalid/wrong tx_id rejected -> valid receipt attached ->
                # stale IDB survives merge -> network abort retry -> payer-only settles!
                # ----------------------------------------------------------
                payer.evaluate("() => window.navGo('send')")
                payer.fill("#sendRecipient", "merchant@airupi")
                payer.fill("#sendAmount", "200")
                payer.fill("#sendUpiPin", "1234")
                payer.click("#btnMintVoucher")
                payer.wait_for_function("() => !document.getElementById('voucherQrContainer')?.classList.contains('hidden')", timeout=15000)

                # Both offline
                p_ctx.set_offline(True)
                m_ctx.set_offline(True)
                payer.evaluate("() => window.dispatchEvent(new Event('offline'))")
                merch.evaluate("() => window.dispatchEvent(new Event('offline'))")

                # Real pixel decode of payment voucher QR -> merchant scans
                decoded_voucher_1 = self.decode_qr_canvas_with_jsqr(payer, "#qrcode-display")
                merch.evaluate("() => window.navGo('scan')")
                merch.evaluate("(t) => window.processScannedQr(t)", decoded_voucher_1)
                merch.wait_for_function("() => !document.getElementById('successModal').classList.contains('hidden')", timeout=5000)
                self.assertTrue(merch.locator("#merchantReceiptQrWrap").is_visible())

                # 1: Real pixel decode of merchant receipt QR (#merchantReceiptQr)
                decoded_receipt_1 = self.decode_qr_canvas_with_jsqr(merch, "#merchantReceiptQr")
                receipt_obj_1 = json.loads(decoded_receipt_1)
                self.assertEqual(receipt_obj_1["type"], "receipt")
                merch.evaluate("() => window.dismissSuccessAndResume()")

                # 3 & 4: Invalid receipt signature AND wrong tx_id are rejected without attaching
                payer.evaluate("() => window.navGo('scan')")
                bad_sig = dict(receipt_obj_1, sig="A" * 86 + "==")
                payer.evaluate("(t) => window.processScannedQr(t)", json.dumps(bad_sig))
                payer.wait_for_timeout(200)
                self.assertIn("INVALID MERCHANT RECEIPT SIGNATURE", payer.locator("#verdictBanner").inner_text())
                self.assertIsNone(payer.evaluate("() => window.getLocalLedger('payer')[0].receipt || null"))

                payer.wait_for_timeout(2900)  # Clear scan lock
                wrong_tx = dict(receipt_obj_1, tx_id="0" * 64)
                payer.evaluate("(t) => window.processScannedQr(t)", json.dumps(wrong_tx))
                payer.wait_for_timeout(200)
                self.assertIn("DOES NOT MATCH", payer.locator("#verdictBanner").inner_text())
                self.assertIsNone(payer.evaluate("() => window.getLocalLedger('payer')[0].receipt || null"))

                # 1 & 2: Feed ACTUAL pixel-decoded receipt QR to payer scanner -> attached cleanly!
                payer.wait_for_timeout(2900)
                payer.evaluate("(t) => window.processScannedQr(t)", decoded_receipt_1)
                payer.wait_for_timeout(300)
                p_row = payer.evaluate("() => window.getLocalLedger('payer')[0]")
                self.assertIsNotNone(p_row.get("receipt"))
                self.assertEqual(p_row["receipt"]["tx_id"], p_row["tx_id"])
                self.assertEqual(p_row["status"], "pending_settlement")
                self.assertFalse(p_row["synced"])

                # 7: Simulate stale IndexedDB pre-receipt row (synced=true, awaiting_recipient, no receipt)
                payer.evaluate("""async () => {
                    const k = 'airupi_ledger_v2_payer_sender@airupi';
                    const arr = JSON.parse(localStorage.getItem(k));
                    const stale = [{ ...arr[0], synced: true, status: 'awaiting_recipient', syncStatus: 'awaiting_recipient' }];
                    delete stale[0].receipt;
                    const db = await new Promise(res => { const r = indexedDB.open('airupi_secure_store', 2); r.onsuccess = () => res(r.result); });
                    await new Promise(res => { const tx = db.transaction('ledgers', 'readwrite'); tx.objectStore('ledgers').put({ id: 'sender@airupi:payer', vpa: 'sender@airupi', role: 'payer', records: stale }); tx.oncomplete = res; });
                }""")

                # 8: Temporary network failure on first reconnect attempt -> receipt preserved -> retry succeeds!
                p_ctx.set_offline(False)
                attempts = {"n": 0}
                def fail_once_then_pass(route):
                    attempts["n"] += 1
                    if attempts["n"] == 1:
                        route.abort("failed")
                    else:
                        route.continue_()

                payer.route("**/api/settlement/submit", fail_once_then_pass)
                payer.evaluate("() => { window.dispatchEvent(new Event('online')); return window.recoverPendingTransactions(); }")
                payer.wait_for_timeout(500)
                self.assertEqual(attempts["n"], 1)
                self.assertEqual(payer.evaluate("() => window.getLocalLedger('payer')[0].status"), "pending_settlement")
                payer.unroute("**/api/settlement/submit")

                # 5: Only payer retries/reconnects (merchant stays completely offline!)
                payer.evaluate("() => window.recoverPendingTransactions()")
                payer.wait_for_function(
                    "() => window.getLocalLedger('payer')[0].status === 'settled'",
                    timeout=10000,
                )
                # 9: Duplicate re-submission must NOT double-debit
                payer.evaluate("async () => { const r = await fetch('/api/settlement/submit', { method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({ deviceId: 'DUP', voucher: window.toCanonicalVoucher(window.getLocalLedger('payer')[0]), receipt: window.getLocalLedger('payer')[0].receipt }) }); return r.status; }")
                bals1, setts1 = self.db_snapshot()
                self.assertEqual(bals1, {"sender": 14800, "merchant": 50200})
                self.assertEqual(setts1, [(1, 200, "settled", "payer")])

                # ----------------------------------------------------------
                # Round 2: Reverse scenario — both offline, pixel voucher + receipt ->
                # ONLY merchant reconnects -> settles! Both converge to Bank Settled!
                # ----------------------------------------------------------
                p_ctx.set_offline(True)
                payer.evaluate("() => window.dispatchEvent(new Event('offline'))")
                payer.evaluate("() => window.navGo('send')")
                payer.fill("#sendRecipient", "merchant@airupi")
                payer.fill("#sendAmount", "300")
                payer.fill("#sendUpiPin", "1234")
                payer.click("#btnMintVoucher")
                payer.wait_for_function("() => (window.getLocalLedger('payer')[0]?.n || 0) >= 2", timeout=10000)
                decoded_voucher_2 = self.decode_qr_canvas_with_jsqr(payer, "#qrcode-display")

                merch.wait_for_timeout(1400)
                merch.evaluate("(t) => window.processScannedQr(t)", decoded_voucher_2)
                merch.wait_for_function("() => !document.getElementById('successModal').classList.contains('hidden')", timeout=5000)
                merch.evaluate("() => window.dismissSuccessAndResume()")

                # 6: Only merchant reconnects (payer stays offline!)
                m_ctx.set_offline(False)
                merch.evaluate("() => { window.dispatchEvent(new Event('online')); return window.recoverPendingTransactions(); }")
                merch.wait_for_function(
                    "() => window.getLocalLedger('merchant')[0].status === 'settled'",
                    timeout=10000,
                )
                bals2, setts2 = self.db_snapshot()
                self.assertEqual(bals2, {"sender": 14500, "merchant": 50500})
                self.assertEqual(setts2, [(1, 200, "settled", "payer"), (2, 300, "settled", "merchant")])

                # 10: Payer reconnects -> both UIs display Bank Settled!
                p_ctx.set_offline(False)
                payer.evaluate("() => { window.dispatchEvent(new Event('online')); return window.recoverPendingTransactions(); }")
                payer.wait_for_function(
                    "async () => { await window.refreshUserBalances(); return window.getLocalLedger('payer')[0].status === 'settled'; }",
                    timeout=10000,
                )
                payer.click("button[data-v='hist']")
                merch.click("button[data-v='hist']")
                payer.wait_for_timeout(200)
                merch.wait_for_timeout(200)
                self.assertIn("Bank Settled", payer.locator("#fullLedgerList").inner_text())
                self.assertIn("Bank Settled", merch.locator("#fullLedgerList").inner_text())
                self.assertEqual(errors, [], f"Unexpected browser page errors: {errors}")
            finally:
                browser.close()


if __name__ == "__main__":
    unittest.main()
