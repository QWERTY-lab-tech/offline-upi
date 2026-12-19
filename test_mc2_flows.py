"""
MC-2 Comprehensive Security, Reservation, UPI PIN, One-Device-Online Settlement,
20-Voucher/5-Double-Spend Adversarial & Performance Test Suite.
Runs exclusively against isolated temporary SQLite databases.
"""
import base64
import hashlib
import os
import secrets
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from threading import Barrier

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def sign_v2_voucher(priv, payer, payee, amt, nonce, ts=None, exp=None, exp_offset=300):
    ts = int(time.time()) if ts is None else ts
    exp = ts + exp_offset if exp is None else exp
    pub_b64 = base64.b64encode(priv.public_key().public_bytes_raw()).decode("ascii")
    canonical = f"2|{payer}|{payee}|{amt}|{nonce}|{ts}|{exp}".encode("utf-8")
    sig_b64 = base64.b64encode(priv.sign(canonical)).decode("ascii")
    tx_id = hashlib.sha256(
        f"2|{payer}|{payee}|{amt}|{nonce}|{ts}|{exp}|{pub_b64}|{sig_b64}".encode("utf-8")
    ).hexdigest()
    return {
        "v": "2",
        "payer": payer,
        "payee": payee,
        "amt": amt,
        "n": nonce,
        "t": ts,
        "exp": exp,
        "pub": pub_b64,
        "sig": sig_b64,
        "tx_id": tx_id,
    }


def sign_v2_receipt(merchant_priv, voucher, ts=None):
    t = max(voucher["t"], min(voucher["exp"], int(time.time()) if ts is None else ts))
    pub_b64 = base64.b64encode(merchant_priv.public_key().public_bytes_raw()).decode("ascii")
    canonical = (
        f"RECEIPT|2|{voucher['tx_id']}|{voucher['payer']}|{voucher['payee']}|"
        f"{voucher['amt']}|{voucher['n']}|{t}|{voucher['exp']}"
    ).encode("utf-8")
    sig_b64 = base64.b64encode(merchant_priv.sign(canonical)).decode("ascii")
    return {
        "v": "2",
        "type": "receipt",
        "tx_id": voucher["tx_id"],
        "payer": voucher["payer"],
        "payee": voucher["payee"],
        "amt": voucher["amt"],
        "n": voucher["n"],
        "t": t,
        "voucher_t": voucher["t"],
        "exp": voucher["exp"],
        "merchant_pub": pub_b64,
        "sig": sig_b64,
    }


class Mc2FlowsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.db_path = os.path.join(cls.tmp.name, "mc2_isolated.db")
        os.environ["AIRUPI_SYNC_DB"] = cls.db_path
        os.environ["AIRUPI_SECRET_KEY"] = secrets.token_hex(32)
        import server

        cls.server = server
        cls.server.init_sync_db()
        cls.app = server.app
        cls.app.config["TESTING"] = True

    @classmethod
    def tearDownClass(cls):
        import gc

        gc.collect()
        try:
            cls.tmp.cleanup()
        except Exception:
            pass

    def setUp(self):
        self.server._RATE_LIMITER._buckets.clear()
        with closing(self.server.get_db()) as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("DELETE FROM pending_payment_locks")
            db.execute("DELETE FROM settlements")
            db.execute("DELETE FROM payer_transactions")
            db.execute("DELETE FROM merchant_transactions")
            db.execute("DELETE FROM audit_logs")
            db.execute("DELETE FROM users WHERE username NOT IN ('admin','sender','receiver','merchant','rishi')")
            db.execute(
                "UPDATE users SET balance = 15000, is_flagged = 0, flag_reason = NULL, flagged_at = NULL, pin_failed_attempts = 0, pin_locked_until = 0 WHERE username = 'sender'"
            )
            db.execute(
                "UPDATE users SET balance = 5000, is_flagged = 0, flag_reason = NULL, pin_failed_attempts = 0, pin_locked_until = 0 WHERE username = 'receiver'"
            )
            db.execute(
                "UPDATE users SET balance = 50000, is_flagged = 0, flag_reason = NULL, pin_failed_attempts = 0, pin_locked_until = 0 WHERE username = 'merchant'"
            )
            db.execute(
                "UPDATE users SET balance = 10000, is_flagged = 0, flag_reason = NULL, pin_failed_attempts = 0, pin_locked_until = 0 WHERE username = 'rishi'"
            )
            db.commit()

    def login(self, username, password):
        c = self.app.test_client()
        r = c.post("/api/auth/login", json={"username": username, "password": password})
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        return c, r.get_json()

    def register_user(self, username, password="password123", name=None, upi_pin="2468", role="user", balance=10000):
        priv = Ed25519PrivateKey.generate()
        pub_b64 = base64.b64encode(priv.public_key().public_bytes_raw()).decode("ascii")
        c = self.app.test_client()
        r = c.post(
            "/api/auth/register",
            json={
                "name": name or f"User {username}",
                "username": username,
                "password": password,
                "pub_key": pub_b64,
                "upi_pin": upi_pin,
            },
        )
        self.assertEqual(r.status_code, 201, r.get_data(as_text=True))
        if role != "user" or balance != 10000:
            with closing(self.server.get_db()) as db:
                db.execute("UPDATE users SET role = ?, balance = ? WHERE username = ?", (role, balance, username))
                db.commit()
        return c, priv, pub_b64

    def balances(self):
        with closing(self.server.get_db()) as db:
            return {r["username"]: r["balance"] for r in db.execute("SELECT username, balance FROM users")}

    def test_01_merchant_lookup_and_csrf_protection(self):
        anon = self.app.test_client()
        self.assertEqual(anon.get("/api/merchants/lookup?vpa=merchant@airupi").status_code, 401)
        payer, _ = self.login("sender", "sender123")
        ok = payer.get("/api/merchants/lookup?vpa=Merchant@AirUPI")
        self.assertEqual(ok.status_code, 200)
        m = ok.get_json()["merchant"]
        self.assertEqual(m["name"], "Kiran Supermarket")
        self.assertTrue(m["is_merchant"])
        self.assertEqual(m["vpa"], "merchant@airupi")
        self.assertEqual(len(m["pub_key"]), 44)
        self.assertEqual(payer.get("/api/merchants/lookup?vpa=missing@airupi").status_code, 404)
        self.assertEqual(payer.get("/api/merchants/lookup?vpa=sender@airupi").status_code, 400)
        self.assertEqual(payer.get("/api/merchants/lookup?vpa=admin@airupi").status_code, 404)

        # Cross-site Sec-Fetch-Site and mismatched Origin rejected
        cross = payer.post(
            "/api/wallet/balance",
            json={"upi_pin": "1234"},
            headers={"Sec-Fetch-Site": "cross-site"},
        )
        self.assertEqual(cross.status_code, 403)
        bad_origin = payer.post(
            "/api/wallet/balance",
            json={"upi_pin": "1234"},
            headers={"Origin": "https://evil.example"},
        )
        self.assertEqual(bad_origin.status_code, 403)

    def test_02_upi_pin_hash_balance_check_and_throttling(self):
        alice, alice_priv, _ = self.register_user("pin_alice", upi_pin="4321")
        with closing(self.server.get_db()) as db:
            raw_hash = db.execute("SELECT upi_pin_hash FROM users WHERE username = 'pin_alice'").fetchone()["upi_pin_hash"]
        self.assertIsNotNone(raw_hash)
        self.assertNotIn("4321", raw_hash)

        # Unauth / admin checks
        self.assertEqual(self.app.test_client().post("/api/wallet/balance", json={"upi_pin": "4321"}).status_code, 401)
        admin, _ = self.login("admin", "admin123")
        self.assertEqual(admin.post("/api/wallet/balance", json={"upi_pin": "1234"}).status_code, 403)

        # Correct PIN
        ok = alice.post("/api/wallet/balance", json={"upi_pin": "4321"})
        self.assertEqual(ok.status_code, 200)
        body = ok.get_json()
        self.assertEqual(body["settled_balance"], 10000)
        self.assertEqual(body["reserved_balance"], 0)
        self.assertEqual(body["available_balance"], 10000)

        # Set/change PIN requires account password
        self.assertEqual(alice.post("/api/auth/set-pin", json={"password": "wrong", "upi_pin": "9876"}).status_code, 403)
        self.assertEqual(alice.post("/api/auth/set-pin", json={"password": "password123", "upi_pin": "9876"}).status_code, 200)
        self.assertEqual(alice.post("/api/wallet/balance", json={"upi_pin": "4321"}).status_code, 403)

        # Remaining failures trigger 429 lockout
        for _ in range(3):
            self.assertEqual(alice.post("/api/wallet/balance", json={"upi_pin": "0000"}).status_code, 403)
        locked = alice.post("/api/wallet/balance", json={"upi_pin": "0000"})
        self.assertEqual(locked.status_code, 429)
        # Even right PIN rejected while temporarily locked
        self.assertEqual(alice.post("/api/wallet/balance", json={"upi_pin": "9876"}).status_code, 429)

    def test_03_qr_reservation_idempotency_reload_expiry_cancel_and_race(self):
        alice, alice_priv, _ = self.register_user("res_alice", upi_pin="1357", balance=10000)
        shop, shop_priv, _ = self.register_user("res_shop", role="merchant", balance=0)
        alice_dev2, _ = self.login("res_alice", "password123")

        v1 = sign_v2_voucher(alice_priv, "res_alice@airupi", "res_shop@airupi", 400, 1)
        r1 = alice.post("/api/payments/reserve", json={"voucher": v1, "upi_pin": "1357", "idempotency_key": "idem_key_0001"})
        self.assertEqual(r1.status_code, 200, r1.get_data(as_text=True))
        d1 = r1.get_json()
        self.assertEqual(d1["settled_balance"], 10000)
        self.assertEqual(d1["reserved_balance"], 400)
        self.assertEqual(d1["available_balance"], 9600)

        # Repeated request with same idempotency key is idempotent (zero duplicate reservation)
        r1_dup = alice.post("/api/payments/reserve", json={"voucher": v1, "upi_pin": "1357", "idempotency_key": "idem_key_0001"})
        self.assertEqual(r1_dup.status_code, 200)
        self.assertTrue(r1_dup.get_json()["idempotent"])
        self.assertEqual(r1_dup.get_json()["reserved_balance"], 400)

        # Reload/device 2 cannot generate a second QR while active
        v2 = sign_v2_voucher(alice_priv, "res_alice@airupi", "res_shop@airupi", 300, 2)
        self.assertEqual(
            alice_dev2.post("/api/payments/reserve", json={"voucher": v2, "upi_pin": "1357", "idempotency_key": "idem_key_0002"}).status_code,
            409,
        )
        # Per-voucher cap enforced (> 5000 rejected)
        v_cap = sign_v2_voucher(alice_priv, "res_alice@airupi", "res_shop@airupi", 6000, 99)
        alice.post("/api/payments/cancel", json={"tx_id": v1["tx_id"]})
        cap_res = alice.post("/api/payments/reserve", json={"voucher": v_cap, "upi_pin": "1357", "idempotency_key": "idem_key_cap1"})
        self.assertEqual(cap_res.status_code, 400)
        self.assertEqual(cap_res.get_json()["code"], "PER_VOUCHER_CAP_EXCEEDED")

        # Cancelled v1 cannot settle later even with a valid merchant receipt
        rec1 = sign_v2_receipt(shop_priv, v1)
        c_try = shop.post("/api/settlement/submit", json={"voucher": v1, "receipt": rec1})
        self.assertEqual(c_try.status_code, 409)
        self.assertEqual(c_try.get_json()["status"], "CANCELLED")
        self.assertEqual(self.balances()["res_alice"], 10000)

        # New reservation v2 succeeds and expires -> tombstone prevents settlement and releases lock
        r2 = alice.post("/api/payments/reserve", json={"voucher": v2, "upi_pin": "1357", "idempotency_key": "idem_key_0002"})
        self.assertEqual(r2.status_code, 200)
        with closing(self.server.get_db()) as db:
            db.execute("UPDATE pending_payment_locks SET expires_at = ? WHERE tx_id = ?", (int(time.time()) - 5, v2["tx_id"]))
            db.commit()
        pend = alice.get("/api/payments/pending").get_json()
        self.assertFalse(pend["locked"])
        self.assertEqual(pend["available_balance"], 10000)
        rec2 = sign_v2_receipt(shop_priv, v2)
        exp_try = shop.post("/api/settlement/submit", json={"voucher": v2, "receipt": rec2})
        self.assertEqual(exp_try.status_code, 409)
        self.assertEqual(exp_try.get_json()["status"], "EXPIRED")

        # Concurrent simultaneous reserve requests: strictly 1 succeeds, 4 blocked with 409
        race_sessions = [self.login("res_alice", "password123")[0] for _ in range(5)]
        barrier = Barrier(5)

        def worker(idx):
            vx = sign_v2_voucher(alice_priv, "res_alice@airupi", "res_shop@airupi", 100 + idx, 50 + idx)
            barrier.wait(timeout=10)
            return race_sessions[idx].post(
                "/api/payments/reserve",
                json={"voucher": vx, "upi_pin": "1357", "idempotency_key": f"idem_race_{idx:04d}"},
            ).status_code

        with ThreadPoolExecutor(max_workers=5) as pool:
            codes = list(pool.map(worker, range(5)))
        self.assertEqual(codes.count(200), 1, codes)
        self.assertEqual(codes.count(409), 4, codes)

    def test_04_all_seven_one_device_online_settlement_cases_and_security(self):
        p, p_priv, _ = self.register_user("od_payer", upi_pin="1111", balance=10000)
        m, m_priv, _ = self.register_user("od_merch", role="merchant", balance=0)
        eve, eve_priv, _ = self.register_user("od_eve", role="merchant", balance=0)

        # Case 1: Payer online, Merchant offline
        v1 = sign_v2_voucher(p_priv, "od_payer@airupi", "od_merch@airupi", 100, 1)
        r1 = sign_v2_receipt(m_priv, v1)
        s1 = p.post("/api/settlement/submit", json={"voucher": v1, "receipt": r1})
        self.assertEqual(s1.status_code, 200)
        self.assertEqual(s1.get_json()["status"], "SETTLED")
        self.assertEqual(s1.get_json()["settled_by"], "payer")

        # Case 2: Merchant online, Payer offline
        v2 = sign_v2_voucher(p_priv, "od_payer@airupi", "od_merch@airupi", 200, 2)
        r2 = sign_v2_receipt(m_priv, v2)
        s2 = m.post("/api/settlement/submit", json={"voucher": v2, "receipt": r2})
        self.assertEqual(s2.status_code, 200)
        self.assertEqual(s2.get_json()["status"], "SETTLED")
        self.assertEqual(s2.get_json()["settled_by"], "merchant")

        # Case 3 & 4: Both offline -> payer reconnects (v3) / merchant reconnects (v4)
        v3 = sign_v2_voucher(p_priv, "od_payer@airupi", "od_merch@airupi", 150, 3)
        r3 = sign_v2_receipt(m_priv, v3)
        self.assertEqual(p.post("/api/settlement/submit", json={"voucher": v3, "receipt": r3}).get_json()["status"], "SETTLED")

        v4 = sign_v2_voucher(p_priv, "od_payer@airupi", "od_merch@airupi", 250, 4)
        r4 = sign_v2_receipt(m_priv, v4)
        self.assertEqual(m.post("/api/settlement/submit", json={"voucher": v4, "receipt": r4}).get_json()["status"], "SETTLED")

        # Case 5 & 6: Interrupted retry & repeated duplicate upload (settles exactly once)
        dup_p = p.post("/api/settlement/submit", json={"voucher": v4, "receipt": r4}).get_json()
        dup_m = m.post("/api/settlement/submit", json={"voucher": v4, "receipt": r4}).get_json()
        self.assertTrue(dup_p["idempotent"])
        self.assertTrue(dup_m["idempotent"])

        # Case 7: Simultaneous payer + merchant upload (Barrier(2)) -> strictly 1 commit, 1 idempotent
        v7 = sign_v2_voucher(p_priv, "od_payer@airupi", "od_merch@airupi", 300, 7)
        r7 = sign_v2_receipt(m_priv, v7)
        p_sess, _ = self.login("od_payer", "password123")
        m_sess, _ = self.login("od_merch", "password123")
        barrier = Barrier(2)

        def submit_worker(client):
            barrier.wait(timeout=10)
            return client.post("/api/settlement/submit", json={"voucher": v7, "receipt": r7}).get_json()

        with ThreadPoolExecutor(max_workers=2) as pool:
            res_pair = list(pool.map(submit_worker, [p_sess, m_sess]))
        self.assertEqual([x["status"] for x in res_pair], ["SETTLED", "SETTLED"])
        self.assertEqual(sorted([bool(x["idempotent"]) for x in res_pair]), [False, True])
        self.assertEqual(self.balances()["od_payer"], 9000)
        self.assertEqual(self.balances()["od_merch"], 1000)

        # Negative security cases
        v_bad = sign_v2_voucher(p_priv, "od_payer@airupi", "od_merch@airupi", 50, 8)
        r_good = sign_v2_receipt(m_priv, v_bad)
        r_forged = sign_v2_receipt(eve_priv, v_bad)
        self.assertEqual(m.post("/api/settlement/submit", json={"voucher": v_bad, "receipt": r_forged}).status_code, 400)
        self.assertEqual(eve.post("/api/settlement/submit", json={"voucher": v_bad, "receipt": r_good}).status_code, 403)
        r_tampered = dict(r_good, amt=999)
        self.assertEqual(m.post("/api/settlement/submit", json={"voucher": v_bad, "receipt": r_tampered}).status_code, 400)

        v_exp = sign_v2_voucher(p_priv, "od_payer@airupi", "od_merch@airupi", 50, 9, ts=int(time.time()) - 400, exp_offset=60)
        r_exp = sign_v2_receipt(m_priv, v_exp)
        exp_res = m.post("/api/settlement/submit", json={"voucher": v_exp, "receipt": r_exp})
        self.assertEqual(exp_res.status_code, 409)
        self.assertEqual(exp_res.get_json()["status"], "EXPIRED")

        v_overcap = sign_v2_voucher(p_priv, "od_payer@airupi", "od_merch@airupi", 6000, 10)
        r_overcap = sign_v2_receipt(m_priv, v_overcap)
        cap_res = m.post("/api/settlement/submit", json={"voucher": v_overcap, "receipt": r_overcap})
        self.assertEqual(cap_res.status_code, 409)
        self.assertEqual(cap_res.get_json()["reason_code"], "PER_VOUCHER_CAP_EXCEEDED")

    def test_05_twenty_vouchers_five_double_spends_and_benchmarks(self):
        p, p_priv, _ = self.register_user("adv_payer", upi_pin="1234", balance=25000)
        m1, m1_priv, _ = self.register_user("adv_m1", role="merchant", balance=0)
        m2, m2_priv, _ = self.register_user("adv_m2", role="merchant", balance=0)

        # 20 legitimate vouchers (₹100 each) + 5 deliberate double-spends reusing nonces 1..5 to m2
        legit = [sign_v2_voucher(p_priv, "adv_payer@airupi", "adv_m1@airupi", 100, n) for n in range(1, 21)]
        legit_receipts = [sign_v2_receipt(m1_priv, v) for v in legit]
        doubles = [sign_v2_voucher(p_priv, "adv_payer@airupi", "adv_m2@airupi", 100, n) for n in range(1, 6)]
        double_receipts = [sign_v2_receipt(m2_priv, v) for v in doubles]

        for v, r in zip(legit, legit_receipts):
            res = m1.post("/api/settlement/submit", json={"voucher": v, "receipt": r})
            self.assertEqual(res.status_code, 200, res.get_data(as_text=True))
            self.assertEqual(res.get_json()["status"], "SETTLED")

        detected = 0
        for v, r in zip(doubles, double_receipts):
            res = m2.post("/api/settlement/submit", json={"voucher": v, "receipt": r})
            if res.status_code == 409 and res.get_json().get("status") == "DOUBLE_SPEND":
                detected += 1
        self.assertEqual(detected, 5, "Expected 100% (5/5) double-spend detection")

        bals = self.balances()
        self.assertEqual(bals["adv_payer"], 23000)
        self.assertEqual(bals["adv_m1"], 2000)
        self.assertEqual(bals["adv_m2"], 0)
        self.assertEqual(bals["adv_payer"] + bals["adv_m1"] + bals["adv_m2"], 25000)
        with closing(self.server.get_db()) as db:
            u = db.execute("SELECT is_flagged, flag_reason FROM users WHERE username = 'adv_payer'").fetchone()
        self.assertEqual(u["is_flagged"], 1)

        # 100-voucher settlement performance & signing latency benchmark
        bp, bp_priv, _ = self.register_user("bench_payer", upi_pin="1234", balance=20000)
        bm, bm_priv, _ = self.register_user("bench_merch", role="merchant", balance=0)
        with closing(self.server.get_db()) as db:
            db.execute("UPDATE users SET offline_limit = 20000 WHERE username = 'bench_payer'")
            db.commit()

        t_sign0 = time.perf_counter()
        v_batch = [sign_v2_voucher(bp_priv, "bench_payer@airupi", "bench_merch@airupi", 50, i) for i in range(1, 101)]
        r_batch = [sign_v2_receipt(bm_priv, v) for v in v_batch]
        sign_ms = (time.perf_counter() - t_sign0) * 1000.0

        t_settle0 = time.perf_counter()
        for v, r in zip(v_batch, r_batch):
            res = bm.post("/api/settlement/submit", json={"voucher": v, "receipt": r})
            self.assertEqual(res.status_code, 200)
        settle_ms = (time.perf_counter() - t_settle0) * 1000.0

        bals2 = self.balances()
        self.assertEqual(bals2["bench_payer"], 15000)
        self.assertEqual(bals2["bench_merch"], 5000)
        print(
            f"\n[MC-2 BENCHMARK] 20/5 double-spend detected={detected}/5 | "
            f"100x sign+receipt={sign_ms:.1f}ms ({sign_ms/100:.2f}ms/tx) | "
            f"100x HTTP+atomic settle={settle_ms:.1f}ms ({settle_ms/100:.2f}ms/tx)"
        )


if __name__ == "__main__":
    unittest.main()
