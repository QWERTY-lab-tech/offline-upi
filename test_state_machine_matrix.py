"""
Complete A–T Two-Device Payment State Machine Verification Matrix.
Tests every single requirement A through T plus clock-skew alignment (+120s),
stale-lock clearing on #btnReceiveOpenScan, and Show/Sign Receipt QR recovery
against an isolated temporary SQLite database with two independent Playwright
browser contexts (and real pixel-to-jsQR decoding).
"""
import base64
import json
import os
import secrets
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from playwright.sync_api import sync_playwright


REQUIRED_RECEIPT_KEYS = {
    "v", "type", "tx_id", "payer", "payee", "amt",
    "n", "t", "voucher_t", "exp", "merchant_pub", "sig",
}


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
            time.sleep(0.2)
    return False


def http_json(url, payload=None, cookie=None, method=None):
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Content-Type": "application/json"}
    if cookie:
        headers["Cookie"] = cookie
    req = urllib.request.Request(url, data=data, headers=headers, method=method or ("POST" if data else "GET"))
    try:
        with urllib.request.urlopen(req, timeout=8.0) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8")), resp.headers.get("Set-Cookie")
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read().decode("utf-8")), None


class StateMachineMatrixTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.db_path = os.path.join(cls.tmp.name, "state_machine_matrix.db")
        cls.port = find_free_port()
        cls.base_url = f"http://127.0.0.1:{cls.port}"

        env = os.environ.copy()
        env["AIRUPI_SYNC_DB"] = cls.db_path
        env["AIRUPI_SECRET_KEY"] = secrets.token_hex(32)
        env["AIRUPI_DEMO_ACCOUNTS"] = "1"
        env["AIRUPI_REG_RATE_LIMIT"] = "200"
        cls.log_path = os.path.join(cls.tmp.name, "flask_matrix.log")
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

    def ui_register(self, page, name, username, password, pin="1234"):
        page.goto(self.base_url + "/", wait_until="domcontentloaded")
        page.wait_for_function("() => window.__airupiReady === true", timeout=10000)
        page.click("#userPill")
        page.click("#authTabBtnRegister")
        page.fill("#regName", name)
        page.fill("#regUsername", username)
        page.fill("#regPassword", password)
        page.fill("#regUpiPin", pin)
        page.click("#authFormRegister button[type='submit']")
        page.wait_for_function(
            "() => document.getElementById('accountModal')?.classList.contains('hidden') && document.getElementById('heroVpa')?.textContent.includes('@')",
            timeout=15000,
        )
        page.wait_for_timeout(250)

    def decode_qr(self, page, selector):
        data_url = page.evaluate(f"""() => {{
            const c = document.querySelector('{selector} canvas');
            if (!c) return null;
            return {{ url: c.toDataURL('image/png'), w: c.width, h: c.height }};
        }}""")
        self.assertIsNotNone(data_url, f"Missing QR canvas inside {selector}")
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
            ctx.drawImage(img, x, y, info.w, info.h);
            const imgData = ctx.getImageData(0, 0, 1280, 720);
            const code = jsQR(imgData.data, imgData.width, imgData.height, { inversionAttempts: 'attemptBoth' });
            return code ? code.data : null;
        }""", data_url)
        self.assertIsNotNone(decoded, f"jsQR failed to decode {selector}")
        return decoded

    def db_balances(self, *usernames):
        con = sqlite3.connect(self.db_path)
        marks = ",".join("?" for _ in usernames)
        bals = {r[0]: r[1] for r in con.execute(f"SELECT username, balance FROM users WHERE username IN ({marks})", usernames)}
        con.close()
        return bals

    def db_settlements(self, payer_vpa):
        con = sqlite3.connect(self.db_path)
        rows = list(con.execute(
            "SELECT nonce, amount_rupees, status, settled_by_role FROM settlements WHERE LOWER(payer_vpa)=LOWER(?) ORDER BY nonce ASC",
            (payer_vpa,),
        ))
        con.close()
        return rows

    def test_01_clock_skew_alignment_and_concurrent_settlement_api(self):
        """Verify +120s receipt clock skew is accepted (matching voucher +300s), >300s rejected, and simultaneous submit settles once."""
        import hashlib
        p_priv = Ed25519PrivateKey.generate()
        p_pub = base64.b64encode(p_priv.public_key().public_bytes_raw()).decode()
        m_priv = Ed25519PrivateKey.generate()
        m_pub = base64.b64encode(m_priv.public_key().public_bytes_raw()).decode()

        st, _, p_ck = http_json(f"{self.base_url}/api/auth/register", {"name": "SkewPayer", "username": "skewp", "password": "password123", "pub_key": p_pub, "upi_pin": "1234"})
        self.assertEqual(st, 201)
        st, _, m_ck = http_json(f"{self.base_url}/api/auth/register", {"name": "SkewMerch", "username": "skewm", "password": "password123", "pub_key": m_pub, "upi_pin": "1234"})
        self.assertEqual(st, 201)

        now = int(time.time())
        exp = now + 300
        # Receipt timestamp +120s ahead of server (within +300s tolerance and <= exp)
        t_rec_ok = now + 120
        canonical_v = f"2|skewp@airupi|skewm@airupi|175|1|{now}|{exp}".encode()
        sig_v = base64.b64encode(p_priv.sign(canonical_v)).decode()
        tx_id = hashlib.sha256(f"2|skewp@airupi|skewm@airupi|175|1|{now}|{exp}|{p_pub}|{sig_v}".encode()).hexdigest()
        voucher = {"v": "2", "payer": "skewp@airupi", "payee": "skewm@airupi", "amt": 175, "n": 1, "t": now, "exp": exp, "pub": p_pub, "sig": sig_v, "tx_id": tx_id}

        # Receipt timestamp > exp must still fail!
        bad_t_rec = exp + 10
        bad_r_sig = base64.b64encode(m_priv.sign(f"RECEIPT|2|{tx_id}|skewp@airupi|skewm@airupi|175|1|{bad_t_rec}|{exp}".encode())).decode()
        bad_receipt = {"v": "2", "type": "receipt", "tx_id": tx_id, "payer": "skewp@airupi", "payee": "skewm@airupi", "amt": 175, "n": 1, "t": bad_t_rec, "voucher_t": now, "exp": exp, "merchant_pub": m_pub, "sig": bad_r_sig}
        st_bad, body_bad, _ = http_json(f"{self.base_url}/api/settlement/submit", {"deviceId": "DEV-P", "voucher": voucher, "receipt": bad_receipt}, cookie=p_ck.split(";")[0])
        self.assertEqual(st_bad, 400)
        self.assertEqual(body_bad["status"], "REJECTED")

        # Valid +120s receipt settled simultaneously by BOTH payer and merchant (Case L)
        ok_r_sig = base64.b64encode(m_priv.sign(f"RECEIPT|2|{tx_id}|skewp@airupi|skewm@airupi|175|1|{t_rec_ok}|{exp}".encode())).decode()
        ok_receipt = {"v": "2", "type": "receipt", "tx_id": tx_id, "payer": "skewp@airupi", "payee": "skewm@airupi", "amt": 175, "n": 1, "t": t_rec_ok, "voucher_t": now, "exp": exp, "merchant_pub": m_pub, "sig": ok_r_sig}

        barrier = threading.Barrier(2)
        results = []
        def submit(cookie, dev):
            barrier.wait()
            results.append(http_json(f"{self.base_url}/api/settlement/submit", {"deviceId": dev, "voucher": voucher, "receipt": ok_receipt}, cookie=cookie.split(";")[0]))

        t1 = threading.Thread(target=submit, args=(p_ck, "DEV-P"))
        t2 = threading.Thread(target=submit, args=(m_ck, "DEV-M"))
        t1.start(); t2.start(); t1.join(); t2.join()
        self.assertEqual([r[0] for r in results], [200, 200])
        self.assertTrue(all(r[1]["status"] == "SETTLED" for r in results))
        self.assertEqual(sorted(bool(r[1]["idempotent"]) for r in results), [False, True])
        self.assertEqual(self.db_balances("skewp", "skewm"), {"skewp": 9825, "skewm": 10175})
        self.assertEqual(len(self.db_settlements("skewp@airupi")), 1)

    def test_02_full_a_to_t_browser_state_machine_matrix(self):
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

                # Register fresh accounts (exercises automatic key enrollment + mixed-case VPA handling)
                self.ui_register(payer, "Matrix Sender", "mx_sender", "password123")
                self.ui_register(merch, "Matrix Receiver", "mx_recv", "password123")

                # ----------------------------------------------------------
                # CASE S: Sender uploads voucher WITHOUT receipt -> stays pending (Uploaded — Awaiting Bank), NEVER settled
                # ----------------------------------------------------------
                payer.click("#homeSendBtn")
                payer.fill("#sendRecipient", "Mx_recv@airupi")  # deliberate mixed case like Rjoy@airupi
                payer.fill("#sendAmount", "100")
                payer.fill("#sendUpiPin", "1234")
                payer.click("#btnMintVoucher")
                payer.wait_for_function("() => !document.getElementById('voucherQrContainer')?.classList.contains('hidden')", timeout=15000)
                payer.wait_for_timeout(400)
                voucher_1_raw = self.decode_qr(payer, "#qrcode-display")
                voucher_1 = json.loads(voucher_1_raw)
                payer.click("button[data-v='hist']")
                payer.wait_for_timeout(300)
                hist_txt = payer.locator("#fullLedgerList").inner_text()
                self.assertIn("Uploaded — Awaiting Bank", hist_txt)
                self.assertNotIn("Bank Settled", hist_txt)
                self.assertEqual(self.db_settlements("mx_sender@airupi"), [])

                # Receiver sees Incoming Payment uploaded by sender AND gets explicit 'Scan Voucher QR' button
                merch.click("#homeReceiveBtn")
                merch.wait_for_function("() => document.getElementById('receiveIncomingList')?.innerText.includes('Scan Voucher QR')", timeout=10000)
                # Clicking #btnReceiveOpenScan clears any stale scan lock & opens scanner
                merch.click("#btnReceiveOpenScan")
                merch.wait_for_function("() => !document.getElementById('v-scan').classList.contains('hidden')", timeout=5000)
                merch.wait_for_timeout(300)

                # Both offline now (CASE T)
                p_ctx.set_offline(True)
                m_ctx.set_offline(True)
                payer.evaluate("() => window.dispatchEvent(new Event('offline'))")
                merch.evaluate("() => window.dispatchEvent(new Event('offline'))")

                # CASE B: Receiver rejects invalid payer signature
                bad_v_sig = dict(voucher_1, sig="A" * 86 + "==")
                merch.evaluate("(t) => window.processScannedQr(t)", json.dumps(bad_v_sig))
                merch.wait_for_timeout(150)
                self.assertIn("INVALID ED25519 SIGNATURE", merch.locator("#verdictBanner").inner_text())
                self.assertEqual(len(merch.evaluate("() => window.getLocalLedger('merchant')")), 0)

                # CASE C: Receiver rejects wrong payee
                merch.wait_for_timeout(2700)
                wrong_payee = dict(voucher_1, payee="merchant@airupi")
                merch.evaluate("(t) => window.processScannedQr(t)", json.dumps(wrong_payee))
                merch.wait_for_timeout(150)
                self.assertIn("WRONG RECIPIENT", merch.locator("#verdictBanner").inner_text())
                self.assertEqual(len(merch.evaluate("() => window.getLocalLedger('merchant')")), 0)

                # CASE D: Receiver rejects expired voucher
                merch.wait_for_timeout(2900)
                old_t = int(time.time()) - 400
                expired_v = dict(voucher_1, t=old_t, exp=old_t + 300)
                merch.evaluate("(t) => window.processScannedQr(t)", json.dumps(expired_v))
                merch.wait_for_timeout(150)
                self.assertIn("EXPIRED OR FUTURE VOUCHER", merch.locator("#verdictBanner").inner_text())
                self.assertEqual(len(merch.evaluate("() => window.getLocalLedger('merchant')")), 0)

                # CASE A: Receiver scans valid payment QR -> accepts -> signs receipt -> displays complete 12-field QR
                merch.wait_for_timeout(2600)
                merch.evaluate("(t) => window.processScannedQr(t)", voucher_1_raw)
                merch.wait_for_function("() => !document.getElementById('successModal').classList.contains('hidden')", timeout=5000)
                self.assertTrue(merch.locator("#merchantReceiptQrWrap").is_visible())
                receipt_1_raw = self.decode_qr(merch, "#merchantReceiptQr")
                receipt_1 = json.loads(receipt_1_raw)
                self.assertEqual(set(receipt_1.keys()), REQUIRED_RECEIPT_KEYS)
                merch.evaluate("() => window.dismissSuccessAndResume()")

                # Verify 'Show Receipt QR' button on Receive view re-opens the exact receipt QR!
                merch.evaluate("() => window.navGo('receive')")
                merch.wait_for_function("() => document.getElementById('receiveIncomingList')?.innerText.includes('Show Receipt QR')", timeout=5000)
                merch.locator("#receiveIncomingList button", has_text="Show Receipt QR").first.click()
                merch.wait_for_function("() => !document.getElementById('successModal').classList.contains('hidden') && !document.getElementById('merchantReceiptQrWrap').classList.contains('hidden')", timeout=5000)
                self.assertEqual(self.decode_qr(merch, "#merchantReceiptQr"), receipt_1_raw)
                merch.evaluate("() => window.dismissSuccessAndResume()")

                # CASE F & G: Sender rejects invalid merchant signature & mismatched tx_id
                payer.evaluate("() => window.navGo('scan')")
                payer.evaluate("(t) => window.processScannedQr(t)", json.dumps(dict(receipt_1, sig="A" * 86 + "==")))
                payer.wait_for_timeout(150)
                self.assertIn("INVALID MERCHANT RECEIPT SIGNATURE", payer.locator("#verdictBanner").inner_text())
                payer.wait_for_timeout(2900)
                payer.evaluate("(t) => window.processScannedQr(t)", json.dumps(dict(receipt_1, tx_id="f" * 64)))
                payer.wait_for_timeout(150)
                self.assertIn("DOES NOT MATCH", payer.locator("#verdictBanner").inner_text())

                # CASE E & T: Sender scans valid receipt QR -> both offline -> safely pending, no DB settlement
                payer.wait_for_timeout(2900)
                payer.evaluate("(t) => window.processScannedQr(t)", receipt_1_raw)
                payer.wait_for_timeout(250)
                p1 = payer.evaluate("() => window.getLocalLedger('payer')[0]")
                self.assertEqual(p1["status"], "pending_settlement")
                self.assertFalse(p1["synced"])
                self.assertEqual(p1["receipt"]["tx_id"], p1["tx_id"])
                self.assertEqual(self.db_settlements("mx_sender@airupi"), [])

                # CASE P: Duplicate receipt scan must NOT create a duplicate transaction
                payer.wait_for_timeout(3300)
                payer.evaluate("(t) => window.processScannedQr(t)", receipt_1_raw)
                payer.wait_for_timeout(200)
                self.assertEqual(len(payer.evaluate("() => window.getLocalLedger('payer')")), 1)

                # CASE Q: Stale IndexedDB record (synced=true, awaiting_recipient, v deleted, receipt deleted) cannot overwrite
                payer.evaluate("""async () => {
                    const arr = window.getLocalLedger('payer');
                    const stale = [{ ...arr[0], synced: true, status: 'awaiting_recipient', syncStatus: 'awaiting_recipient' }];
                    delete stale[0].receipt;
                    delete stale[0].v;
                    const db = await new Promise(res => { const r = indexedDB.open('airupi_secure_store', 2); r.onsuccess = () => res(r.result); });
                    await new Promise(res => { const tx = db.transaction('ledgers', 'readwrite'); tx.objectStore('ledgers').put({ id: 'mx_sender@airupi:payer', vpa: 'mx_sender@airupi', role: 'payer', records: stale }); tx.oncomplete = res; });
                }""")

                # CASE M: Sender reloads WHILE OFFLINE -> receipt + v='2' survive IDB hydration!
                payer.reload(wait_until="domcontentloaded")
                payer.wait_for_function("() => window.__airupiReady === true", timeout=10000)
                p_after_reload = payer.evaluate("() => window.getLocalLedger('payer')[0]")
                self.assertEqual(p_after_reload.get("v"), "2")
                self.assertIsNotNone(p_after_reload.get("receipt"))
                self.assertEqual(p_after_reload.get("status"), "pending_settlement")
                self.assertFalse(p_after_reload.get("synced"))

                # CASE O: Network timeout/abort on first reconnect -> retry succeeds without duplicate debit
                p_ctx.set_offline(False)
                hit_count = {"n": 0}
                def abort_once(route):
                    hit_count["n"] += 1
                    if hit_count["n"] == 1:
                        route.abort("timedout")
                    else:
                        route.continue_()
                payer.route("**/api/settlement/submit", abort_once)
                payer.evaluate("() => { window.dispatchEvent(new Event('online')); return window.recoverPendingTransactions(); }")
                payer.wait_for_timeout(500)
                self.assertEqual(hit_count["n"], 1)
                self.assertEqual(payer.evaluate("() => window.getLocalLedger('payer')[0].status"), "pending_settlement")
                payer.unroute("**/api/settlement/submit")

                # CASE H & J: Sender reconnects FIRST while receiver stays OFFLINE -> settles via 'payer'!
                payer.evaluate("() => window.recoverPendingTransactions()")
                payer.wait_for_function("() => window.getLocalLedger('payer')[0].status === 'settled'", timeout=10000)
                self.assertEqual(self.db_balances("mx_sender", "mx_recv"), {"mx_sender": 9900, "mx_recv": 10100})
                self.assertEqual(self.db_settlements("mx_sender@airupi"), [(1, 100, "settled", "payer")])

                # CASE R: Stale server response returning awaiting_recipient cannot overwrite local terminal 'settled' state
                payer.route("**/api/user/transactions", lambda route: route.fulfill(
                    status=200,
                    content_type="application/json",
                    body=json.dumps({
                        "status": "ok",
                        "balance": 10000,
                        "pending_outgoing": 0,
                        "transactions": [{
                            **p_after_reload,
                            "amount": 100,
                            "nonce": 1,
                            "timestamp": p_after_reload["t"],
                            "pub_key": p_after_reload["pub"],
                            "signature": p_after_reload["sig"],
                            "status": "awaiting_recipient",
                        }],
                    }),
                ))
                payer.evaluate("() => window.refreshUserBalances()")
                payer.wait_for_timeout(250)
                self.assertEqual(payer.evaluate("() => window.getLocalLedger('payer')[0].status"), "settled")
                payer.click("button[data-v='hist']")
                payer.wait_for_timeout(150)
                self.assertIn("Bank Settled", payer.locator("#fullLedgerList").inner_text())
                payer.unroute("**/api/user/transactions")

                # ----------------------------------------------------------
                # Round 2 (CASES I, K, N): Receiver reloads while offline after accepting voucher ->
                # signs receipt via 'Sign Receipt QR' -> receiver reconnects FIRST while sender offline -> settles!
                # ----------------------------------------------------------
                p_ctx.set_offline(True)
                payer.evaluate("() => window.dispatchEvent(new Event('offline'))")
                payer.evaluate("() => window.navGo('send')")
                payer.fill("#sendRecipient", "mx_recv@airupi")
                payer.fill("#sendAmount", "225")
                payer.fill("#sendUpiPin", "1234")
                if payer.locator("#sendKeyPasswordWrap").is_visible():
                    payer.fill("#sendKeyPassword", "password123")
                payer.click("#btnMintVoucher")
                payer.wait_for_function("() => (window.getLocalLedger('payer')[0]?.n || 0) >= 2 && !!document.querySelector('#qrcode-display canvas')", timeout=10000)
                voucher_2_raw = self.decode_qr(payer, "#qrcode-display")

                # Receiver reloads while offline (sessionAesKey cleared -> must sign via 'Sign Receipt QR' button!)
                merch.reload(wait_until="domcontentloaded")
                merch.wait_for_function("() => window.__airupiReady === true", timeout=10000)
                merch.evaluate("() => window.navGo('scan')")
                merch.evaluate("(t) => window.processScannedQr(t)", voucher_2_raw)
                merch.wait_for_function("() => !document.getElementById('receiptUnlockWrap').classList.contains('hidden')", timeout=5000)
                # Close modal BEFORE signing to prove Sign Receipt QR button recovers it!
                merch.evaluate("() => window.dismissSuccessAndResume()")
                merch.evaluate("() => window.navGo('receive')")
                merch.wait_for_function("() => document.getElementById('receiveIncomingList')?.innerText.includes('Sign Receipt QR')", timeout=5000)
                merch.locator("#receiveIncomingList button", has_text="Sign Receipt QR").first.click()
                merch.wait_for_function("() => !document.getElementById('receiptUnlockWrap').classList.contains('hidden')", timeout=5000)
                merch.fill("#receiptUnlockPwd", "password123")
                merch.click("#btnUnlockSignReceipt")
                merch.wait_for_function("() => !document.getElementById('merchantReceiptQrWrap').classList.contains('hidden')", timeout=10000)
                merch.evaluate("() => window.dismissSuccessAndResume()")

                # CASE N: Receiver reloads again while offline -> receipt survives!
                merch.reload(wait_until="domcontentloaded")
                merch.wait_for_function("() => window.__airupiReady === true", timeout=10000)
                m_after_reload = merch.evaluate("() => window.getLocalLedger('merchant')[0]")
                self.assertIsNotNone(m_after_reload.get("receipt"))
                self.assertEqual(m_after_reload.get("v"), "2")

                # CASE I & K: Receiver reconnects FIRST while sender stays OFFLINE -> settles via 'merchant'!
                m_ctx.set_offline(False)
                merch.evaluate("() => { window.dispatchEvent(new Event('online')); return window.recoverPendingTransactions(); }")
                merch.wait_for_function("() => window.getLocalLedger('merchant')[0].status === 'settled'", timeout=10000)
                self.assertEqual(self.db_balances("mx_sender", "mx_recv"), {"mx_sender": 9675, "mx_recv": 10325})
                self.assertEqual(
                    self.db_settlements("mx_sender@airupi"),
                    [(1, 100, "settled", "payer"), (2, 225, "settled", "merchant")],
                )

                # Sender reconnects -> converges cleanly to Bank Settled with lock released
                p_ctx.set_offline(False)
                payer.evaluate("() => { window.dispatchEvent(new Event('online')); return window.recoverPendingTransactions(); }")
                payer.wait_for_function("async () => { await window.refreshUserBalances(); return window.getLocalLedger('payer')[0].status === 'settled'; }", timeout=10000)
                self.assertIsNone(payer.evaluate("() => window.getActivePendingPayment()"))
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
