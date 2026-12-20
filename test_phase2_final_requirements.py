"""
Air-UPI Phase-2 Final Requirements Tests (R2 risk-flagging, R3 20-voucher
reconciliation & 5-voucher/1-conflict demo, R4 403/429/secret hygiene,
and R5 TTS + 5-step onboarding + 360px i18n browser verification).

Always uses an isolated temporary SQLite database. Never touches live DBs.
"""
from contextlib import closing
import base64
import hashlib
import json
import os
import secrets
import tempfile
import threading
import time
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
from playwright.sync_api import sync_playwright
from werkzeug.serving import make_server

os.environ.setdefault("AIRUPI_SECRET_KEY", secrets.token_hex(32))
import server  # noqa: E402


def gen_keypair():
    priv = Ed25519PrivateKey.generate()
    pub_raw = priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return priv, base64.b64encode(pub_raw).decode("ascii")


def sign_v2_voucher(priv, payer, payee, amt, nonce, ts=None, exp=None):
    t = int(time.time()) if ts is None else int(ts)
    e = t + 300 if exp is None else int(exp)
    pub_raw = priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    pub_b64 = base64.b64encode(pub_raw).decode("ascii")
    msg = f"2|{payer}|{payee}|{amt}|{nonce}|{t}|{e}".encode("utf-8")
    sig_b64 = base64.b64encode(priv.sign(msg)).decode("ascii")
    tx_id = hashlib.sha256(f"2|{payer}|{payee}|{amt}|{nonce}|{t}|{e}|{pub_b64}|{sig_b64}".encode("utf-8")).hexdigest()
    return {"v": "2", "payer": payer, "payee": payee, "amt": amt, "n": nonce, "t": t, "exp": e, "pub": pub_b64, "sig": sig_b64, "tx_id": tx_id}


def sign_v2_receipt(m_priv, voucher, rt=None):
    t = int(time.time()) if rt is None else int(rt)
    m_pub_raw = m_priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    m_pub_b64 = base64.b64encode(m_pub_raw).decode("ascii")
    tx_id = voucher["tx_id"]
    msg = f"RECEIPT|2|{tx_id}|{voucher['payer']}|{voucher['payee']}|{voucher['amt']}|{voucher['n']}|{t}|{voucher['exp']}".encode("utf-8")
    sig_b64 = base64.b64encode(m_priv.sign(msg)).decode("ascii")
    return {
        "v": "2",
        "type": "receipt",
        "tx_id": tx_id,
        "payer": voucher["payer"],
        "payee": voucher["payee"],
        "amt": voucher["amt"],
        "n": voucher["n"],
        "t": t,
        "voucher_t": voucher["t"],
        "exp": voucher["exp"],
        "merchant_pub": m_pub_b64,
        "sig": sig_b64,
    }


def sign_pop(priv, vpa, pub_b64):
    return base64.b64encode(priv.sign(f"ENROLL:{vpa}:{pub_b64}".encode("utf-8"))).decode("ascii")


class Phase2FinalRequirementsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.db_path = os.path.join(cls.tmp.name, "phase2_final_reqs.db")
        cls.orig_db = os.environ.get("AIRUPI_SYNC_DB")
        os.environ["AIRUPI_SYNC_DB"] = cls.db_path
        os.environ.setdefault("AIRUPI_SECRET_KEY", secrets.token_hex(32))
        os.environ["AIRUPI_ENV"] = "development"
        os.environ["AIRUPI_DEMO_ACCOUNTS"] = "1"
        os.environ["AIRUPI_VOUCHER_EXPIRY_SECONDS"] = "300"
        os.environ["AIRUPI_PER_VOUCHER_CAP"] = "5000"
        os.environ["AIRUPI_OFFLINE_LIMIT"] = "10000"
        os.environ["AIRUPI_REG_RATE_LIMIT"] = "200"
        server.init_sync_db()

    @classmethod
    def tearDownClass(cls):
        if cls.orig_db is not None:
            os.environ["AIRUPI_SYNC_DB"] = cls.orig_db
        else:
            os.environ.pop("AIRUPI_SYNC_DB", None)
        try:
            cls.tmp.cleanup()
        except Exception:
            pass

    def setUp(self):
        os.environ["AIRUPI_SYNC_DB"] = self.db_path
        with server._RATE_LIMITER._lock:
            server._RATE_LIMITER._buckets.clear()
        with closing(server.get_db()) as db:
            for tbl in ("payer_transactions", "merchant_transactions", "settlements", "pending_payment_locks", "audit_logs", "merchant_requests"):
                db.execute(f"DELETE FROM {tbl}")
            db.execute("DELETE FROM users WHERE username NOT IN ('admin', 'bank', 'sender', 'receiver', 'merchant', 'rishi')")
            db.execute("UPDATE users SET balance = 25000, offline_limit = 10000, is_flagged = 0, flag_reason = NULL, flagged_at = NULL, pin_failed_attempts = 0, pin_locked_until = 0, account_status = 'active' WHERE username = 'sender'")
            db.execute("UPDATE users SET balance = 50000, is_flagged = 0, account_status = 'active' WHERE username = 'merchant'")
            db.commit()

    def register_and_bind(self, username, role="user", balance=20000, upi_pin="1234", offline_limit=10000):
        c = server.app.test_client()
        priv, pub = gen_keypair()
        r = c.post("/api/auth/register", json={"name": username.title(), "username": username, "password": "password123", "upi_pin": upi_pin})
        self.assertEqual(r.status_code, 201, r.get_data(as_text=True))
        vpa = f"{username}@airupi"
        with closing(server.get_db()) as db:
            db.execute("UPDATE users SET role = ?, balance = ?, offline_limit = ? WHERE username = ?", (role, balance, offline_limit, username))
            db.commit()
        r_en = c.post("/api/auth/enroll-key", json={"pub_key": pub, "password": "password123", "sig": sign_pop(priv, vpa, pub)})
        self.assertEqual(r_en.status_code, 200, r_en.get_data(as_text=True))
        return c, priv, pub, vpa

    def login_client(self, username, password):
        c = server.app.test_client()
        r = c.post("/api/auth/login", json={"username": username, "password": password})
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        return c

    def test_01_flagged_payer_blocks_new_reservations_and_logs_monitoring(self):
        p_c, p_priv, _, p_vpa = self.register_and_bind("flg_payer", balance=10000)
        m1_c, m1_priv, _, m1_vpa = self.register_and_bind("flg_m1", role="merchant", balance=0)
        m2_c, m2_priv, _, m2_vpa = self.register_and_bind("flg_m2", role="merchant", balance=0)
        admin_c = self.login_client("admin", "admin123")

        # Legit voucher #1 settles cleanly
        v1 = sign_v2_voucher(p_priv, p_vpa, m1_vpa, 200, 1)
        r1 = sign_v2_receipt(m1_priv, v1)
        self.assertEqual(m1_c.post("/api/settlement/submit", json={"voucher": v1, "receipt": r1}).status_code, 200)

        # Pre-existing legit voucher #2 issued BEFORE flagging (merchant accepted offline)
        v2_prior = sign_v2_voucher(p_priv, p_vpa, m1_vpa, 150, 2)
        r2_prior = sign_v2_receipt(m1_priv, v2_prior)

        # Double-spend reusing nonce #1 to m2 triggers flag
        v1_dup = sign_v2_voucher(p_priv, p_vpa, m2_vpa, 200, 1)
        r1_dup = sign_v2_receipt(m2_priv, v1_dup)
        ds = m2_c.post("/api/settlement/submit", json={"voucher": v1_dup, "receipt": r1_dup})
        self.assertEqual(ds.status_code, 409)
        self.assertEqual(ds.get_json()["status"], "DOUBLE_SPEND")

        # Flagged payer CANNOT create new QR reservation (403 ACCOUNT_FLAGGED)
        v3_new = sign_v2_voucher(p_priv, p_vpa, m1_vpa, 100, 3)
        res_blk = p_c.post("/api/payments/reserve", json={"voucher": v3_new, "upi_pin": "1234", "idempotency_key": "flg-blk-1"})
        self.assertEqual(res_blk.status_code, 403)
        self.assertEqual(res_blk.get_json()["code"], "ACCOUNT_FLAGGED")

        # Flagged payer CANNOT acquire new pending payment lock either (403 ACCOUNT_FLAGGED)
        lk_blk = p_c.post("/api/payments/pending/lock", json={"voucher": v3_new, "deviceId": "DEV-FLG"})
        self.assertEqual(lk_blk.status_code, 403)
        self.assertEqual(lk_blk.get_json()["code"], "ACCOUNT_FLAGGED")

        # Innocent merchant settling prior non-conflicting voucher #2 still succeeds & logs monitoring
        s2 = m1_c.post("/api/settlement/submit", json={"voucher": v2_prior, "receipt": r2_prior})
        self.assertEqual(s2.status_code, 200)
        self.assertEqual(s2.get_json()["status"], "SETTLED")

        with closing(server.get_db()) as db:
            actions = [r[0] for r in db.execute("SELECT action FROM audit_logs").fetchall()]
        self.assertIn("RESERVATION_BLOCKED_FLAGGED_PAYER", actions)
        self.assertIn("PENDING_LOCK_BLOCKED_FLAGGED_PAYER", actions)
        self.assertIn("SETTLEMENT_FLAGGED_PAYER_MONITORED", actions)

        # Admin inspects flagged payer & clears flag -> reservation works again
        ov = admin_c.get("/api/admin/overview").get_json()
        self.assertGreaterEqual(ov["metrics"]["flagged_users"], 1)
        users_list = admin_c.get("/api/admin/users").get_json()["users"]
        flg_user = next(u for u in users_list if u["username"] == "flg_payer")
        self.assertTrue(flg_user["is_flagged"])
        self.assertEqual(admin_c.post(f"/api/admin/users/{flg_user['id']}/flag", json={"is_flagged": False}).status_code, 200)
        res_ok = p_c.post("/api/payments/reserve", json={"voucher": v3_new, "upi_pin": "1234", "idempotency_key": "flg-ok-1"})
        self.assertEqual(res_ok.status_code, 200, res_ok.get_data(as_text=True))

    def test_02_twenty_voucher_reconciliation_100_percent_match(self):
        p_c, p_priv, _, p_vpa = self.register_and_bind("rec_payer", balance=30000, offline_limit=30000)
        m_c, m_priv, _, m_vpa = self.register_and_bind("rec_merch", role="merchant", balance=0)
        admin_c = self.login_client("admin", "admin123")
        bank_c = self.login_client("bank", "bank123")

        packages = []
        for n in range(1, 21):
            v = sign_v2_voucher(p_priv, p_vpa, m_vpa, 100, n)
            r = sign_v2_receipt(m_priv, v)
            packages.append((v, r))
            # Half payer-first, half merchant-first
            submitter = p_c if n % 2 == 1 else m_c
            res = submitter.post("/api/settlement/submit", json={"voucher": v, "receipt": r})
            self.assertEqual(res.status_code, 200, res.get_data(as_text=True))
            self.assertEqual(res.get_json()["status"], "SETTLED")

        # Exact duplicate replay of all 20 must be idempotent with zero second debit
        for v, r in packages:
            dup = m_c.post("/api/settlement/submit", json={"voucher": v, "receipt": r})
            self.assertEqual(dup.status_code, 200)
            self.assertTrue(dup.get_json().get("idempotent"))

        with closing(server.get_db()) as db:
            bals = {r[0]: r[1] for r in db.execute("SELECT username, balance FROM users WHERE username IN ('rec_payer', 'rec_merch')")}
        self.assertEqual(bals, {"rec_payer": 28000, "rec_merch": 2000})

        adm_rec = admin_c.get("/api/reconciliation").get_json()["results"]
        self.assertEqual(len(adm_rec), 20)
        self.assertTrue(all(x["status"] == "reconciled" for x in adm_rec))

        bnk_rec = bank_c.get("/api/bank/reconciliation").get_json()["results"]
        self.assertEqual(len(bnk_rec), 20)
        self.assertTrue(all(x["reconciliation_status"] == "reconciled" and x["settlement_status"] == "settled" for x in bnk_rec))

    def test_03_five_voucher_settlement_demo_with_one_conflict(self):
        p_c, p_priv, _, p_vpa = self.register_and_bind("demo5_p", balance=5000, offline_limit=5000)
        m1_c, m1_priv, _, m1_vpa = self.register_and_bind("demo5_m1", role="merchant", balance=0)
        m2_c, m2_priv, _, m2_vpa = self.register_and_bind("demo5_m2", role="merchant", balance=0)

        legit = [(sign_v2_voucher(p_priv, p_vpa, m1_vpa, 250, n), None) for n in range(1, 5)]
        statuses = []
        for v, _ in legit:
            r = sign_v2_receipt(m1_priv, v)
            res = m1_c.post("/api/settlement/submit", json={"voucher": v, "receipt": r})
            statuses.append((res.status_code, res.get_json()["status"]))

        conflict_v = sign_v2_voucher(p_priv, p_vpa, m2_vpa, 250, 1)
        conflict_r = sign_v2_receipt(m2_priv, conflict_v)
        c_res = m2_c.post("/api/settlement/submit", json={"voucher": conflict_v, "receipt": conflict_r})
        statuses.append((c_res.status_code, c_res.get_json()["status"]))

        self.assertEqual(statuses.count((200, "SETTLED")), 4)
        self.assertEqual(statuses.count((409, "DOUBLE_SPEND")), 1)
        with closing(server.get_db()) as db:
            bals = {r[0]: r[1] for r in db.execute("SELECT username, balance FROM users WHERE username IN ('demo5_p', 'demo5_m1', 'demo5_m2')")}
        self.assertEqual(bals, {"demo5_p": 4000, "demo5_m1": 1000, "demo5_m2": 0})
        self.assertEqual(sum(bals.values()), 5000)

    def test_04_rbac_403_ratelimit_429_and_no_secret_exposure(self):
        p_c, _, _, _ = self.register_and_bind("sec_user", balance=1000, upi_pin="4321")
        m_c, _, _, _ = self.register_and_bind("sec_merch", role="merchant", balance=0)
        b_c = self.login_client("bank", "bank123")

        # Wrong-role 403 checks
        for client, path in [
            (p_c, "/api/admin/users"),
            (m_c, "/api/admin/overview"),
            (b_c, "/api/admin/users"),
            (p_c, "/api/bank/overview"),
            (m_c, "/api/bank/settlements"),
            (p_c, "/api/reconciliation"),
            (p_c, "/api/ledger/full"),
        ]:
            self.assertEqual(client.get(path).status_code, 403, f"Expected 403 on {path}")

        # Controlled 400 on malformed JSON / invalid voucher payload
        bad = p_c.post("/api/settlement/submit", json={"voucher": "not-a-dict", "receipt": []})
        self.assertEqual(bad.status_code, 400)

        # PIN rate limiting -> 429
        codes = [p_c.post("/api/wallet/balance", json={"upi_pin": "0000"}).status_code for _ in range(6)]
        self.assertIn(429, codes)

        # Login rate limiting -> 429
        lc = server.app.test_client()
        login_codes = [lc.post("/api/auth/login", json={"username": "sec_user", "password": "wrong"}).status_code for _ in range(11)]
        self.assertIn(429, login_codes)

        # No sensitive secret fields leaked in API JSON
        admin_c = self.login_client("admin", "admin123")
        for payload in (p_c.get("/api/auth/me").get_data(as_text=True), admin_c.get("/api/admin/users").get_data(as_text=True), p_c.get("/api/user/transactions").get_data(as_text=True)):
            for forbidden in ("password_hash", "upi_pin_hash", "secret_key", "priv_key", "BEGIN PRIVATE KEY"):
                self.assertNotIn(forbidden, payload)


class R5AccessibilityAndOnboardingBrowserTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.db_path = os.path.join(cls.tmp.name, "r5_browser.db")
        cls.orig_db = os.environ.get("AIRUPI_SYNC_DB")
        os.environ["AIRUPI_SYNC_DB"] = cls.db_path
        os.environ.setdefault("AIRUPI_SECRET_KEY", secrets.token_hex(32))
        server.init_sync_db()
        cls.srv = make_server("127.0.0.1", 0, server.app, threaded=True)
        cls.base_url = f"http://127.0.0.1:{cls.srv.server_port}"
        cls.thread = threading.Thread(target=cls.srv.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        if cls.orig_db is not None:
            os.environ["AIRUPI_SYNC_DB"] = cls.orig_db
        else:
            os.environ.pop("AIRUPI_SYNC_DB", None)
        try:
            cls.tmp.cleanup()
        except Exception:
            pass

    def test_05_tts_onboarding_and_360px_i18n_browser(self):
        with sync_playwright() as pw:
            try:
                browser = pw.chromium.launch(channel="chrome", headless=True)
            except Exception:
                browser = pw.chromium.launch(headless=True)
            try:
                ctx = browser.new_context(viewport={"width": 360, "height": 780}, color_scheme="dark")
                page = ctx.new_page()
                page_errors = []
                page.on("pageerror", lambda e: page_errors.append(str(e)))

                page.goto(self.base_url + "/", wait_until="domcontentloaded")
                page.wait_for_function("() => window.__airupiReady === true", timeout=10000)

                # Stub speechSynthesis and verify en-IN, te-IN, hi-IN, toggle off, and graceful missing API
                tts_log = page.evaluate("""() => {
                    const spoken = [];
                    const origSSDesc = Object.getOwnPropertyDescriptor(window, 'speechSynthesis');
                    const origUtt = window.SpeechSynthesisUtterance;
                    window.SpeechSynthesisUtterance = function(t) { this.text = t; this.lang = ''; this.rate = 1; };
                    Object.defineProperty(window, 'speechSynthesis', {
                        configurable: true,
                        value: {
                            cancel: () => {},
                            getVoices: () => [{ lang: 'en-IN' }, { lang: 'te-IN' }, { lang: 'hi-IN' }],
                            speak: (u) => spoken.push({ text: u.text, lang: u.lang }),
                        },
                    });
                    window.setTtsEnabled(true);
                    window.applyLang('en');
                    window.speakAlert('Payment settled');
                    window.applyLang('te');
                    window.speakAlert('చెల్లింపు పూర్తయింది');
                    window.applyLang('hi');
                    window.speakAlert('भुगतान पूर्ण हुआ');
                    window.setTtsEnabled(false);
                    const offRes = window.speakAlert('Should not speak');
                    window.setTtsEnabled(true);
                    Object.defineProperty(window, 'speechSynthesis', { configurable: true, value: undefined });
                    const missingRes = window.speakAlert('No API');
                    if (origSSDesc) Object.defineProperty(window, 'speechSynthesis', origSSDesc);
                    window.SpeechSynthesisUtterance = origUtt;
                    window.applyLang('en');
                    return { spoken, offRes, missingRes };
                }""")
                self.assertEqual([x["lang"] for x in tts_log["spoken"]], ["en-IN", "te-IN", "hi-IN"])
                self.assertFalse(tts_log["offRes"])
                self.assertFalse(tts_log["missingRes"])

                # First-run onboarding (5 steps, translated, persistent, non-interrupting, replayable)
                page.click("#landingGuideBtn")
                self.assertTrue(page.locator("#onboardingModal").is_visible())
                self.assertIn("step 1 of 5", page.locator("#onbStepCounter").inner_text().lower())
                for expected_step in range(2, 6):
                    page.click("#onbNextBtn")
                    self.assertIn(f"step {expected_step} of 5", page.locator("#onbStepCounter").inner_text().lower())
                self.assertEqual(page.locator("#onbNextBtn").inner_text().strip(), "Get Started")
                page.click("#onbNextBtn")
                self.assertTrue(page.locator("#onboardingModal").is_hidden())
                self.assertEqual(page.evaluate("() => localStorage.getItem('airupi_onboarded_v1')"), "1")
                self.assertFalse(page.evaluate("() => window.openOnboarding(false)"))

                # Replay onboarding from Profile in Telugu & Hindi; check zero horizontal overflow at 360px
                for lang, expected_title in [("te", "Air-UPIకి స్వాగతం"), ("hi", "Air-UPI में आपका स्वागत है"), ("en", "Welcome to Air-UPI")]:
                    page.click("button[data-v='profile']")
                    page.click(f"#langSeg{lang.capitalize()}")
                    overflow = page.evaluate("() => document.documentElement.scrollWidth - document.documentElement.clientWidth")
                    self.assertLessEqual(overflow, 0, f"Overflow at 360px for lang={lang}: {overflow}")
                    page.click("#btnReplayOnboarding")
                    self.assertTrue(page.locator("#onboardingModal").is_visible())
                    self.assertEqual(page.locator("#onbTitle").inner_text().strip(), expected_title)
                    page.click("#onbSkipBtn")
                    self.assertTrue(page.locator("#onboardingModal").is_hidden())

                self.assertEqual(page_errors, [], f"Unexpected browser page errors: {page_errors}")
            finally:
                browser.close()


if __name__ == "__main__":
    unittest.main()
