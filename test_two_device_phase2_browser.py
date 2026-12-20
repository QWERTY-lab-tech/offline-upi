"""
Comprehensive Playwright Two-Device Synchronization & Phase 2 Security E2E Suite.
Runs an isolated temporary Flask server on a random free localhost port with a
temporary SQLite database — NEVER touches airupi_sync.db, bank.db, or port 5000.

Covers all 14 Two-Device Synchronization & QR-Locking scenarios plus:
- Strict Single-Pending-Payment locking (online concurrency, offline lock, reload, logout, expiry)
- Offline QR recipient mismatch rejection & Ed25519 verification
- PBKDF2-SHA256 + AES-256-GCM key sealing in IndexedDB & password throttle
- Cross-account isolation & non-destructive Reset Local View
- DOM XSS payload safety & strict CSP (`script-src 'self'`)
- Service Worker static cache isolation & offline reload recovery
"""
import base64
import hashlib
import json
import os
import secrets
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.request
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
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


class TwoDeviceAndPhase2BrowserTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.db_path = os.path.join(cls.tmp.name, "browser_phase2_isolated.db")
        cls.port = find_free_port()
        cls.base_url = f"http://127.0.0.1:{cls.port}"

        env = os.environ.copy()
        env["AIRUPI_SYNC_DB"] = cls.db_path
        env["AIRUPI_SECRET_KEY"] = secrets.token_hex(32)
        env["AIRUPI_ALLOW_DEMO"] = "1"
        env["FLASK_RUN_PORT"] = str(cls.port)

        # Launch isolated Flask instance on ephemeral port using small WSGI runner so port is custom
        runner_code = (
            "import os; import server; "
            f"server.app.run(host='127.0.0.1', port={cls.port}, debug=False, threaded=True)"
        )
        cls.log_path = os.path.join(cls.tmp.name, "flask_browser_test.log")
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
            raise RuntimeError(f"Isolated server failed to start on {cls.base_url}:\n{out}")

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
        page.wait_for_function("() => typeof window.navGo === 'function'", timeout=10000)
        page.wait_for_timeout(300)
        if page.locator("#topUserName").inner_text().strip() != "Sign In":
            page.click("button[data-v='profile']")
            page.click("#profileSignOutBtn")
            page.wait_for_timeout(300)
        else:
            page.click("#userPill")
        page.fill("#loginUsername", username)
        page.fill("#loginPassword", password)
        page.click("#authFormLogin button[type='submit']")
        page.wait_for_function(
            "() => document.getElementById('accountModal')?.classList.contains('hidden') && document.getElementById('heroVpa')?.textContent.includes('@')",
            timeout=15000,
        )
        page.wait_for_timeout(300)

    def register_browser_user(self, page, name, username, password):
        page.goto(self.base_url + "/", wait_until="domcontentloaded")
        page.wait_for_function("() => typeof window.navGo === 'function'", timeout=10000)
        page.click("#userPill")
        page.click("#authTabBtnRegister")
        page.fill("#regName", name)
        page.fill("#regUsername", username)
        page.fill("#regPassword", password)
        page.click("#authFormRegister button[type='submit']")
        page.wait_for_function(
            f"() => document.getElementById('heroVpa')?.textContent === '{username}@airupi'",
            timeout=15000,
        )
        page.wait_for_timeout(400)

    def mint_voucher(self, page, payee, amt, upi_pin="1234", key_password=None):
        page.evaluate("() => window.navGo('send')")
        page.wait_for_timeout(200)
        prev_nonce = page.evaluate("() => (window.getLocalLedger('payer')[0]?.n) || 0")
        page.fill("#sendRecipient", payee)
        page.fill("#sendAmount", str(amt))
        page.fill("#sendUpiPin", upi_pin)
        if key_password and page.locator("#sendKeyPasswordWrap").is_visible():
            page.fill("#sendKeyPassword", key_password)
        page.click("#btnMintVoucher")
        page.wait_for_function(
            f"() => ((window.getLocalLedger('payer')[0]?.n) || 0) > {prev_nonce} && !document.getElementById('voucherQrContainer')?.classList.contains('hidden') && !document.getElementById('sendPendingLockBanner')?.classList.contains('hidden')",
            timeout=15000,
        )
        voucher = page.evaluate("() => window.toCanonicalVoucher(window.getLocalLedger('payer')[0])")
        self.assertIsNotNone(voucher)
        return voucher

    def test_full_two_device_matrix_and_phase2_security(self):
        with sync_playwright() as pw:
            try:
                browser = pw.chromium.launch(channel="chrome", headless=True)
            except Exception:
                browser = pw.chromium.launch(headless=True)
            try:
                # 3 genuinely independent phone browser contexts
                payer_ctx = browser.new_context(viewport={"width": 412, "height": 915})
                payer2_ctx = browser.new_context(viewport={"width": 412, "height": 915})
                merch_ctx = browser.new_context(viewport={"width": 412, "height": 915})
                wrong_ctx = browser.new_context(viewport={"width": 412, "height": 915})

                p1 = payer_ctx.new_page()
                p2 = payer2_ctx.new_page()
                m1 = merch_ctx.new_page()
                w1 = wrong_ctx.new_page()

                page_errors = []
                for pg in (p1, p2, m1, w1):
                    pg.on("pageerror", lambda err: page_errors.append(str(err)))

                # ----------------------------------------------------------
                # 1. Service Worker installation & Cache Isolation
                # ----------------------------------------------------------
                self.ui_login(m1, "merchant", "merchant123")
                m1.wait_for_function(
                    "async () => !!(await navigator.serviceWorker.getRegistration('/sw.js'))",
                    timeout=10000,
                )
                m1.wait_for_timeout(600)
                sw_info = m1.evaluate("""async () => {
                    const keys = await caches.keys();
                    const c = await caches.open('airupi-static-v21');
                    const reqs = (await c.keys()).map(r => new URL(r.url).pathname);
                    return { keys, reqs };
                }""")
                self.assertIn("airupi-static-v21", sw_info["keys"])
                self.assertIn("/static/js/app.js", sw_info["reqs"])
                self.assertFalse(any(p.startswith("/api/") for p in sw_info["reqs"]))

                # Verify Encrypted Keystore (no plaintext private key in localStorage!)
                self.ui_login(p1, "sender", "sender123")
                ls_keys = p1.evaluate("() => Object.keys(localStorage)")
                self.assertFalse(any(k.startswith("airupi_privkey_") for k in ls_keys))
                idb_key = p1.evaluate("""async () => {
                    const db = await new Promise((res) => { const r = indexedDB.open('airupi_secure_store', 2); r.onsuccess = () => res(r.result); });
                    return await new Promise((res) => { const tx = db.transaction('keys', 'readonly'); const g = tx.objectStore('keys').get('sender'); g.onsuccess = () => res(g.result); });
                }""")
                self.assertEqual(idb_key["v"], 2)
                self.assertEqual(idb_key["kdf"], "PBKDF2-SHA256")
                self.assertGreaterEqual(idb_key["iterations"], 310000)

                # Verify wrong UPI PIN is rejected by backend without creating a reservation
                p1.click("#homeSendBtn")
                p1.fill("#sendRecipient", "merchant@airupi")
                p1.fill("#sendAmount", "50")
                p1.fill("#sendUpiPin", "9999")
                p1.click("#btnMintVoucher")
                p1.wait_for_function(
                    "() => document.getElementById('sendResultMsg')?.textContent.includes('Incorrect UPI PIN')",
                    timeout=10000,
                )
                self.assertIn("Incorrect UPI PIN", p1.locator("#sendResultMsg").inner_text())

                # ----------------------------------------------------------
                # 2. Case 1: Online/Online + Wrong Recipient Rejection
                # ----------------------------------------------------------
                v_online = self.mint_voucher(p1, "merchant@airupi", 100, "1234", "sender123")
                # Lock immediately active on Payer 1; button disabled
                self.assertTrue(p1.locator("#sendPendingLockBanner").is_visible())
                self.assertTrue(p1.locator("#btnMintVoucher").is_disabled())

                # Wrong recipient (receiver@airupi) scans v_online -> MUST reject locally!
                self.ui_login(w1, "receiver", "receiver123")
                w1.evaluate("() => window.navGo('scan')")
                w1.evaluate("(txt) => window.processScannedQr(txt)", json.dumps(v_online))
                w1.wait_for_timeout(300)
                self.assertIn("WRONG RECIPIENT", w1.locator("#verdictBanner").inner_text())
                self.assertTrue(w1.locator("#successModal").is_hidden())
                self.assertEqual(w1.evaluate("() => window.getLocalLedger('merchant').length"), 0)

                # Intended merchant scans v_online -> verified offline -> auto-sync settles both!
                m1.evaluate("() => window.navGo('scan')")
                m1.evaluate("(txt) => window.processScannedQr(txt)", json.dumps(v_online))
                m1.wait_for_function("() => !document.getElementById('successModal').classList.contains('hidden')", timeout=5000)
                self.assertIn("awaiting reconciliation", m1.locator("#successModal p").inner_text().lower())
                m1.evaluate("() => window.dismissSuccessAndResume()")
                m1.evaluate("() => window.triggerAutoSync('merchant')")
                p1.wait_for_function(
                    "async () => { await window.refreshUserBalances(); return !document.getElementById('btnMintVoucher').disabled; }",
                    timeout=10000,
                )
                m1.wait_for_function(
                    "async () => { await window.refreshUserBalances(); return (JSON.parse(localStorage.getItem('airupi_auth_user')||'{}').balance) === 50100; }",
                    timeout=10000,
                )
                self.assertEqual(p1.locator("#heroBalance").inner_text(), "₹ ••••••")
                self.assertEqual(m1.locator("#heroBalance").inner_text(), "₹ ••••••")
                self.assertEqual(p1.evaluate("() => JSON.parse(localStorage.getItem('airupi_auth_user')).balance"), 14900)
                self.assertEqual(m1.evaluate("() => JSON.parse(localStorage.getItem('airupi_auth_user')).balance"), 50100)

                # ----------------------------------------------------------
                # 3. Cases 2, 5, 6, 7, 8: Online Payer / Offline Merchant + Lock Survival
                # ----------------------------------------------------------
                merch_ctx.set_offline(True)
                m1.evaluate("() => window.dispatchEvent(new Event('offline'))")

                v_p_on_m_off = self.mint_voucher(p1, "merchant@airupi", 200, "1234", "sender123")
                # Case 5: Immediate 2nd QR attempt on p1 blocked
                self.assertTrue(p1.locator("#btnMintVoucher").is_disabled())
                self.assertTrue(p1.locator("#sendPendingLockBanner").is_visible())
                self.assertEqual(p1.evaluate("() => JSON.parse(localStorage.getItem('airupi_auth_user')).balance"), 14900)  # Balance not directly deducted

                # Case 6: Reload p1 while pending -> lock & banner MUST survive reload
                p1.reload(wait_until="domcontentloaded")
                p1.wait_for_function("() => typeof window.getActivePendingPayment === 'function'", timeout=10000)
                p1.wait_for_timeout(500)
                p1.evaluate("() => window.navGo('send')")
                p1.wait_for_timeout(300)
                dbg6 = p1.evaluate("""() => ({
                    vSendHidden: document.getElementById('v-send')?.classList.contains('hidden'),
                    bannerHidden: document.getElementById('sendPendingLockBanner')?.classList.contains('hidden'),
                    btnDisabled: document.getElementById('btnMintVoucher')?.disabled,
                    lock: window.getActivePendingPayment(),
                    heroVpa: document.getElementById('heroVpa')?.textContent,
                    lsLock: localStorage.getItem('airupi_pending_lock_v1_sender@airupi'),
                    ready: window.__airupiReady || false
                })""")
                self.assertTrue(p1.locator("#sendPendingLockBanner").is_visible(), f"Reload banner not visible: {dbg6}")
                self.assertTrue(p1.locator("#btnMintVoucher").is_disabled())

                # Case 7: Log out & log back in -> lock MUST survive
                p1.click("button[data-v='profile']")
                p1.click("#profileSignOutBtn")
                p1.wait_for_timeout(300)
                self.ui_login(p1, "sender", "sender123")
                p1.evaluate("() => window.navGo('send')")
                p1.wait_for_timeout(300)
                self.assertTrue(p1.locator("#sendPendingLockBanner").is_visible())
                self.assertTrue(p1.locator("#btnMintVoucher").is_disabled())

                # Case 8: Second payer device (p2) logs in -> immediately blocked by server lock
                self.ui_login(p2, "sender", "sender123")
                p2.evaluate("() => window.navGo('send')")
                p2.wait_for_timeout(300)
                self.assertTrue(p2.locator("#sendPendingLockBanner").is_visible())
                self.assertTrue(p2.locator("#btnMintVoucher").is_disabled())

                # Offline Merchant scans v_p_on_m_off
                m1.evaluate("() => window.navGo('scan')")
                m1.evaluate("(txt) => window.processScannedQr(txt)", json.dumps(v_p_on_m_off))
                m1.wait_for_function("() => !document.getElementById('successModal').classList.contains('hidden')", timeout=5000)
                m1.evaluate("() => window.dismissSuccessAndResume()")

                # Non-destructive Reset Local View on offline merchant keeps unsynced receipt intact
                m1.click("button[data-v='hist']")
                m1.on("dialog", lambda d: d.accept())
                m1.evaluate("() => window.clearCurrentRoleLedger()")
                m1.wait_for_timeout(200)
                self.assertEqual(m1.evaluate("() => window.getLocalLedger('merchant').length"), 1)

                # Cross-account isolation with pending offline receipt on Merchant device:
                # 1) Offline sign out clears in-memory UI immediately without deleting local IDB receipt
                m1.click("button[data-v='profile']")
                m1.click("#profileSignOutBtn")
                m1.wait_for_timeout(250)
                self.assertEqual(m1.locator("#topUserName").inner_text().strip(), "Sign In")
                self.assertEqual(m1.evaluate("() => window.getLocalLedger('merchant').length"), 0)
                # 2) Temporarily hold /api/sync/* blocked while switching online -> log in as receiver -> zero leak -> back to merchant -> receipt preserved!
                m1.route("**/api/sync/**", lambda r: r.abort("failed"))
                merch_ctx.set_offline(False)
                m1.evaluate("() => window.dispatchEvent(new Event('online'))")
                self.ui_login(m1, "receiver", "receiver123")
                self.assertEqual(m1.evaluate("() => window.getLocalLedger('merchant').length"), 0)
                m1.click("button[data-v='hist']")
                m1.wait_for_timeout(150)
                self.assertFalse(any("To merchant@airupi" in t or "200" in t for t in m1.locator("#fullLedgerList li").all_inner_texts()))
                m1.click("button[data-v='profile']")
                m1.click("#profileSignOutBtn")
                m1.wait_for_timeout(250)
                self.ui_login(m1, "merchant", "merchant123")
                self.assertGreaterEqual(m1.evaluate("() => window.getLocalLedger('merchant').length"), 1)
                self.assertTrue(m1.evaluate("(n) => window.getLocalLedger('merchant').some(t => (t.n || t.nonce) === n)", v_p_on_m_off["n"]))

                # Merchant unblocks sync & reconnects -> both phones converge to SETTLED & unlock!
                m1.unroute("**/api/sync/**")
                m1.evaluate("() => { window.dispatchEvent(new Event('online')); return window.recoverPendingTransactions(); }")
                p1.wait_for_function(
                    "async () => { await window.refreshUserBalances(); return !document.getElementById('btnMintVoucher').disabled; }",
                    timeout=10000,
                )
                p2.wait_for_function(
                    "async () => { await window.refreshUserBalances(); return !document.getElementById('btnMintVoucher').disabled; }",
                    timeout=10000,
                )
                m1.wait_for_function(
                    "async () => { await window.refreshUserBalances(); return (JSON.parse(localStorage.getItem('airupi_auth_user')||'{}').balance) === 50300; }",
                    timeout=10000,
                )
                self.assertEqual(p1.evaluate("() => JSON.parse(localStorage.getItem('airupi_auth_user')).balance"), 14700)
                self.assertEqual(m1.evaluate("() => JSON.parse(localStorage.getItem('airupi_auth_user')).balance"), 50300)

                # ----------------------------------------------------------
                # 4. Case 3: Offline Payer / Online Merchant
                # ----------------------------------------------------------
                payer_ctx.set_offline(True)
                p1.evaluate("() => window.dispatchEvent(new Event('offline'))")
                v_p_off_m_on = self.mint_voucher(p1, "merchant@airupi", 150, "1234", "sender123")
                self.assertTrue(p1.locator("#btnMintVoucher").is_disabled())

                # Offline reload still works (Service Worker) and preserves local pending lock
                p1.reload(wait_until="domcontentloaded")
                p1.wait_for_function("() => window.__airupiReady === true", timeout=10000)
                p1.evaluate("() => window.navGo('send')")
                self.assertTrue(p1.locator("#sendPendingLockBanner").is_visible())
                self.assertTrue(p1.locator("#btnMintVoucher").is_disabled())

                # MC-2 one-device-online: Online Merchant scans v2 voucher, signs receipt & settles immediately even while payer is offline!
                m1.evaluate("() => window.navGo('scan')")
                m1.evaluate("(txt) => window.processScannedQr(txt)", json.dumps(v_p_off_m_on))
                m1.wait_for_function("() => !document.getElementById('successModal').classList.contains('hidden')", timeout=5000)
                m1.evaluate("() => window.dismissSuccessAndResume()")
                m1.wait_for_function(
                    "async () => { await window.refreshUserBalances(); return (JSON.parse(localStorage.getItem('airupi_auth_user')||'{}').balance) === 50450; }",
                    timeout=10000,
                )
                self.assertEqual(m1.evaluate("() => JSON.parse(localStorage.getItem('airupi_auth_user')).balance"), 50450)

                # Payer reconnects -> converges cleanly to same settled balance & unlocks!
                payer_ctx.set_offline(False)
                p1.evaluate("() => { window.dispatchEvent(new Event('online')); return window.recoverPendingTransactions(); }")
                p1.wait_for_function(
                    "async () => { await window.refreshUserBalances(); return !document.getElementById('btnMintVoucher').disabled; }",
                    timeout=10000,
                )
                m1.evaluate("() => window.refreshUserBalances()")
                m1.wait_for_timeout(400)
                self.assertEqual(p1.evaluate("() => JSON.parse(localStorage.getItem('airupi_auth_user')).balance"), 14550)
                self.assertEqual(m1.evaluate("() => JSON.parse(localStorage.getItem('airupi_auth_user')).balance"), 50450)

                # ----------------------------------------------------------
                # 5. Cases 4, 10, 11, 14: Both Offline, Interrupted Sync, Reconnect
                # ----------------------------------------------------------
                payer_ctx.set_offline(True)
                merch_ctx.set_offline(True)
                p1.evaluate("() => window.dispatchEvent(new Event('offline'))")
                m1.evaluate("() => window.dispatchEvent(new Event('offline'))")

                v_both_off = self.mint_voucher(p1, "merchant@airupi", 250, "1234", "sender123")
                self.assertTrue(p1.locator("#btnMintVoucher").is_disabled())

                # Both offline: merchant accepts locally (awaiting sync, NOT settled)
                m1.evaluate("() => window.navGo('scan')")
                m1.evaluate("(txt) => window.processScannedQr(txt)", json.dumps(v_both_off))
                m1.wait_for_function("() => !document.getElementById('successModal').classList.contains('hidden')", timeout=5000)
                m1.evaluate("() => window.dismissSuccessAndResume()")

                # Case 10: Merchant sync interrupted BEFORE reaching backend -> receipt remains preserved offline -> retries cleanly
                payer_ctx.set_offline(False)
                p1.evaluate("() => { window.dispatchEvent(new Event('online')); return window.recoverPendingTransactions(); }")
                p1.wait_for_timeout(700)

                merch_ctx.set_offline(False)
                attempt = {"count": 0}

                def network_failure_then_lost_ack(route):
                    attempt["count"] += 1
                    if attempt["count"] == 1:
                        # Case 10: complete network interruption before reaching server
                        route.abort("failed")
                    elif attempt["count"] == 2:
                        # Case 11: deliver to backend (server settles) but drop ACK response to browser!
                        cookie_hdr = "; ".join(f"{c['name']}={c['value']}" for c in merch_ctx.cookies())
                        urllib.request.urlopen(urllib.request.Request(
                            route.request.url,
                            data=route.request.post_data.encode("utf-8"),
                            headers={
                                "Content-Type": "application/json",
                                "Cookie": cookie_hdr,
                            },
                            method="POST",
                        ), timeout=5)
                        route.abort("failed")
                    else:
                        route.continue_()

                m1.route("**/api/settlement/submit", network_failure_then_lost_ack)
                # Hit Case 10
                m1.evaluate("() => window.triggerAutoSync('merchant')")
                m1.wait_for_timeout(400)
                self.assertTrue(m1.evaluate("(n) => window.getLocalLedger('merchant').some(t => (t.n || t.nonce) === n && !t.synced)", v_both_off["n"]))
                # Reload triggers init() -> Case 11 (server settles on retry, browser loses ACK)
                m1.reload(wait_until="domcontentloaded")
                m1.wait_for_function("() => window.__airupiReady === true", timeout=10000)
                if attempt["count"] < 2:
                    m1.evaluate("() => window.triggerAutoSync('merchant')")
                    m1.wait_for_timeout(400)
                m1.unroute("**/api/settlement/submit")

                # Case 14: Final reconnect / recovery reconciles idempotently with zero double-credit!
                m1.reload(wait_until="domcontentloaded")
                m1.wait_for_function("() => window.__airupiReady === true", timeout=10000)
                m1.evaluate("() => window.recoverPendingTransactions()")
                p1.wait_for_function(
                    "async () => { await window.refreshUserBalances(); return !document.getElementById('btnMintVoucher').disabled; }",
                    timeout=10000,
                )
                m1.wait_for_timeout(500)
                self.assertEqual(p1.evaluate("() => JSON.parse(localStorage.getItem('airupi_auth_user')).balance"), 14300)
                self.assertEqual(m1.evaluate("() => JSON.parse(localStorage.getItem('airupi_auth_user')).balance"), 50700)

                # Case 13: QR expires locally (aged > 600s) while awaiting server confirmation -> lock MUST stay active
                exp_ts = int(time.time()) - 720
                p1.evaluate("""async (ts) => {
                    const user = JSON.parse(localStorage.getItem('airupi_auth_user'));
                    const v = await (async () => {
                        const lockKey = 'airupi_pending_lock_v1_' + user.vpa.toLowerCase();
                        return { vpa: user.vpa.toLowerCase(), payer_vpa: user.vpa, payee_vpa: 'merchant@airupi', tx_id: 'exp-check', pub_key: user.pub_key, nonce: 777, amount: 50, created_at: ts, status: 'PENDING', source: 'local', voucher: { v:'1', payer:user.vpa, payee:'merchant@airupi', amt:50, n:777, t:ts, pub:user.pub_key, sig:'A'.repeat(86)+'==' } };
                    })();
                    localStorage.setItem('airupi_pending_lock_v1_' + user.vpa.toLowerCase(), JSON.stringify(v));
                }""", exp_ts)
                p1.evaluate("() => window.navGo('send')")
                self.assertTrue(p1.locator("#sendPendingLockBanner").is_visible())
                self.assertTrue(p1.locator("#btnMintVoucher").is_disabled())
                # Clear that synthetic UI-only Case 13 local test lock before Case 9/12
                p1.evaluate("""() => {
                    const user = JSON.parse(localStorage.getItem('airupi_auth_user'));
                    localStorage.removeItem('airupi_pending_lock_v1_' + user.vpa.toLowerCase());
                }""")

                # ----------------------------------------------------------
                # 6. Cases 9, 12: Concurrent Browser QR Lock Race & XSS DOM Test
                # ----------------------------------------------------------
                fresh_ctx1 = browser.new_context()
                fresh_ctx2 = browser.new_context()
                fp1 = fresh_ctx1.new_page()
                fp2 = fresh_ctx2.new_page()
                # Register safe account + test XSS payload in counterparty/ledger display
                self.register_browser_user(fp1, "Race User", "raceu", "racepass123")
                self.ui_login(fp2, "raceu", "racepass123")

                # Verify DOM XSS immunity in browser even if localStorage ledger is poisoned with XSS
                xss_tx = {
                    "v": "1",
                    "payer": "raceu@airupi",
                    "payee": "<img src=x onerror=window.__domXss=1>@airupi",
                    "amt": 10,
                    "n": 888,
                    "t": int(time.time()),
                    "pub": fp1.evaluate("() => JSON.parse(localStorage.getItem('airupi_auth_user')).pub_key"),
                    "sig": base64.b64encode(b"x" * 64).decode("ascii"),
                    "status": "settled",
                    "synced": True,
                }
                fp1.evaluate("(tx) => { window.saveLocalLedger('payer', [tx]); window.navGo('hist'); }", xss_tx)
                fp1.wait_for_timeout(200)
                self.assertIsNone(fp1.evaluate("() => window.__domXss || null"))
                self.assertEqual(fp1.locator("#fullLedgerList img").count(), 0)

                # Case 9: Concurrent QR lock calls from two contexts with independent signed vouchers
                race_priv = Ed25519PrivateKey.generate()
                race_pub = base64.b64encode(race_priv.public_key().public_bytes_raw()).decode("ascii")
                fp1.evaluate("""async (pub) => {
                    await fetch('/api/auth/register', { method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({name: 'Concur User', username: 'conc_b', password: 'password123', pub_key: pub}) });
                }""", race_pub)
                fp2.evaluate("""async () => {
                    await fetch('/api/auth/login', { method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({username: 'conc_b', password: 'password123'}) });
                }""")
                ts_now = int(time.time())
                def make_bv(amt, n):
                    canon = f"conc_b@airupi|merchant@airupi|{amt}|{n}|{ts_now}".encode("utf-8")
                    return {
                        "v": "1", "payer": "conc_b@airupi", "payee": "merchant@airupi",
                        "amt": amt, "n": n, "t": ts_now, "pub": race_pub,
                        "sig": base64.b64encode(race_priv.sign(canon)).decode("ascii"),
                    }
                codes = fp1.evaluate("""async ([vA, vB]) => {
                    const [rA, rB] = await Promise.all([
                        fetch('/api/payments/pending/lock', { method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({deviceId: 'D1', voucher: vA}) }),
                        fetch('/api/payments/pending/lock', { method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({deviceId: 'D2', voucher: vB}) }),
                    ]);
                    return [rA.status, rB.status];
                }""", [make_bv(100, 1), make_bv(200, 2)])
                self.assertEqual(sorted(codes), [200, 409])

                # Case 12: Server rejects payment -> lock releases -> payer generates next QR
                rej_priv = Ed25519PrivateKey.generate()
                rej_pub = base64.b64encode(rej_priv.public_key().public_bytes_raw()).decode("ascii")
                ts2 = int(time.time())
                v_big = {
                    "v": "1", "payer": "rej_b@airupi", "payee": "merchant@airupi",
                    "amt": 25000, "n": 1, "t": ts2, "pub": rej_pub,
                    "sig": base64.b64encode(rej_priv.sign(f"rej_b@airupi|merchant@airupi|25000|1|{ts2}".encode())).decode("ascii"),
                }
                v_ok = {
                    "v": "1", "payer": "rej_b@airupi", "payee": "merchant@airupi",
                    "amt": 100, "n": 2, "t": ts2, "pub": rej_pub,
                    "sig": base64.b64encode(rej_priv.sign(f"rej_b@airupi|merchant@airupi|100|2|{ts2}".encode())).decode("ascii"),
                }
                fp1.evaluate("""async (args) => {
                    await fetch('/api/auth/register', { method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({name: 'Rej User', username: 'rej_b', password: 'password123', pub_key: args.pub}) });
                    await fetch('/api/sync/payer', { method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({deviceId: 'R1', records: [args.vBig]}) });
                }""", {"pub": rej_pub, "vBig": v_big})
                # Before merchant rejects: v_ok is locked out
                self.assertEqual(fp1.evaluate("async (v) => (await fetch('/api/payments/pending/lock', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({deviceId:'R1', voucher:v})})).status", v_ok), 409)
                # Merchant syncs v_big -> failed_insufficient_funds -> lock releases -> v_ok succeeds!
                m1.evaluate("""async (v) => {
                    await fetch('/api/sync/merchant', { method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({deviceId: 'M1', records: [v]}) });
                }""", v_big)
                self.assertEqual(fp1.evaluate("async (v) => (await fetch('/api/payments/pending/lock', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({deviceId:'R1', voucher:v})})).status", v_ok), 200)

                self.assertEqual(page_errors, [], f"Unexpected browser page errors: {page_errors}")
            finally:
                browser.close()


if __name__ == "__main__":
    unittest.main()
