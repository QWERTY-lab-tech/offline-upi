import base64
import hashlib
import os
import sqlite3
import tempfile
import threading
import time
import unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

os.environ.setdefault("AIRUPI_SECRET_KEY", "audit-test-secret-key-0123456789abcdef0123456789")

import server


def make_v2_voucher(payer_priv, payer_vpa, payee_vpa, amt, nonce, ts=None, exp=None):
    now = int(time.time())
    t = ts if ts is not None else now
    e = exp if exp is not None else (t + 300)
    pub_b64 = base64.b64encode(payer_priv.public_key().public_bytes_raw()).decode("ascii")
    canonical = f"2|{payer_vpa}|{payee_vpa}|{amt}|{nonce}|{t}|{e}".encode("utf-8")
    sig_b64 = base64.b64encode(payer_priv.sign(canonical)).decode("ascii")
    v = {
        "v": "2",
        "payer": payer_vpa,
        "payee": payee_vpa,
        "amt": amt,
        "n": nonce,
        "t": t,
        "exp": e,
        "pub": pub_b64,
        "sig": sig_b64,
    }
    v["tx_id"] = server.compute_tx_id(v)
    return v


def make_v2_receipt(merchant_priv, voucher, ts=None):
    t = ts if ts is not None else int(time.time())
    mpub_b64 = base64.b64encode(merchant_priv.public_key().public_bytes_raw()).decode("ascii")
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
        "merchant_pub": mpub_b64,
        "sig": sig_b64,
    }


def demo_priv(username):
    seed = hashlib.sha256(f"airupi_seed_{username}".encode("utf-8")).digest()
    return Ed25519PrivateKey.from_private_bytes(seed)


class SecurityAuditTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmpdir.name, "audit_test.db")
        self.old_db = os.environ.get("AIRUPI_SYNC_DB")
        os.environ["AIRUPI_SYNC_DB"] = self.db_path
        server._RATE_LIMITER._buckets.clear()
        server.init_sync_db()
        conn = server.get_db()
        conn.execute("UPDATE users SET balance = 15000, key_bound = 1, is_flagged = 0 WHERE username = 'sender'")
        conn.execute("UPDATE users SET balance = 50000, key_bound = 1, is_flagged = 0 WHERE username = 'merchant'")
        conn.execute("UPDATE users SET balance = 5000, key_bound = 1, is_flagged = 0 WHERE username = 'receiver'")
        conn.execute("UPDATE users SET balance = 10000, key_bound = 1, is_flagged = 0 WHERE username = 'rishi'")
        conn.commit()
        conn.close()
        self.client = server.app.test_client()

    def tearDown(self):
        if self.old_db is None:
            os.environ.pop("AIRUPI_SYNC_DB", None)
        else:
            os.environ["AIRUPI_SYNC_DB"] = self.old_db
        self.tmpdir.cleanup()

    def login(self, client, username, password):
        r = client.post("/api/auth/login", json={"username": username, "password": password})
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        return r.get_json()

    def test_01_successful_v2_payment_and_balanced_double_entry_ledger(self):
        self.login(self.client, "sender", "sender123")
        s_priv = demo_priv("sender")
        m_priv = demo_priv("merchant")
        v = make_v2_voucher(s_priv, "sender@airupi", "merchant@airupi", 500, 101)
        res = self.client.post("/api/payments/reserve", json={
            "voucher": v, "upi_pin": "1234", "idempotency_key": "idem_audit_0001"
        })
        self.assertEqual(res.status_code, 200, res.get_data(as_text=True))

        receipt = make_v2_receipt(m_priv, v)
        sub = self.client.post("/api/settlement/submit", json={"voucher": v, "receipt": receipt})
        self.assertEqual(sub.status_code, 200, sub.get_data(as_text=True))
        self.assertEqual(sub.get_json()["status"], "SETTLED")
        self.assertEqual(sub.get_json()["balance"], 14500)

        # Verify balanced double-entry ledger via admin endpoint
        admin = server.app.test_client()
        self.login(admin, "admin", "admin123")
        led = admin.get("/api/admin/ledger")
        self.assertEqual(led.status_code, 200)
        body = led.get_json()
        self.assertTrue(body["balanced"])
        self.assertEqual(body["total_debits_paise"], 50000)
        self.assertEqual(body["total_credits_paise"], 50000)
        types = sorted(e["entry_type"] for e in body["entries"])
        self.assertEqual(types, ["CREDIT", "DEBIT"])

    def test_02_idempotency_same_key_and_conflict_on_different_payload(self):
        self.login(self.client, "sender", "sender123")
        s_priv = demo_priv("sender")
        v1 = make_v2_voucher(s_priv, "sender@airupi", "merchant@airupi", 200, 102)
        v2 = make_v2_voucher(s_priv, "sender@airupi", "merchant@airupi", 300, 103)

        r1 = self.client.post("/api/payments/reserve", json={
            "voucher": v1, "upi_pin": "1234", "idempotency_key": "idem_reuse_key_01"
        })
        self.assertEqual(r1.status_code, 200)
        # Exact retry returns idempotent=True
        r2 = self.client.post("/api/payments/reserve", json={
            "voucher": v1, "upi_pin": "1234", "idempotency_key": "idem_reuse_key_01"
        })
        self.assertEqual(r2.status_code, 200)
        self.assertTrue(r2.get_json()["idempotent"])
        # Reusing same idempotency_key for different payment MUST fail with 409
        r3 = self.client.post("/api/payments/reserve", json={
            "voucher": v2, "upi_pin": "1234", "idempotency_key": "idem_reuse_key_01"
        })
        self.assertEqual(r3.status_code, 409)
        self.assertEqual(r3.get_json()["code"], "IDEMPOTENCY_KEY_REUSED")

    def test_03_invalid_amounts_and_insufficient_balance(self):
        self.login(self.client, "sender", "sender123")
        s_priv = demo_priv("sender")
        for idx, bad_amt in enumerate((0, -100, 12.5, True, "100", 1000001)):
            v = make_v2_voucher(s_priv, "sender@airupi", "merchant@airupi", bad_amt, 200 + idx)
            r = self.client.post("/api/payments/reserve", json={
                "voucher": v, "upi_pin": "1234", "idempotency_key": f"idem_bad_amt_{idx:03d}"
            })
            self.assertEqual(r.status_code, 400, f"amt={bad_amt!r} got {r.status_code}")

        # Insufficient funds (balance = 15000, voucher > cap/bal)
        conn = server.get_db()
        conn.execute("UPDATE users SET balance = 100 WHERE username = 'sender'")
        conn.commit()
        conn.close()
        v_ins = make_v2_voucher(s_priv, "sender@airupi", "merchant@airupi", 500, 299)
        r_ins = self.client.post("/api/payments/reserve", json={
            "voucher": v_ins, "upi_pin": "1234", "idempotency_key": "idem_insuff_0001"
        })
        self.assertEqual(r_ins.status_code, 400)
        self.assertEqual(r_ins.get_json()["code"], "INSUFFICIENT_BALANCE")

    def test_04_simultaneous_payments_only_one_succeeds(self):
        s_priv = demo_priv("sender")
        v1 = make_v2_voucher(s_priv, "sender@airupi", "merchant@airupi", 400, 301)
        v2 = make_v2_voucher(s_priv, "sender@airupi", "receiver@airupi", 400, 302)
        c1 = server.app.test_client()
        c2 = server.app.test_client()
        self.login(c1, "sender", "sender123")
        self.login(c2, "sender", "sender123")

        results = []
        barrier = threading.Barrier(2)

        def worker(cl, voucher, ikey):
            barrier.wait()
            r = cl.post("/api/payments/reserve", json={
                "voucher": voucher, "upi_pin": "1234", "idempotency_key": ikey
            })
            results.append(r.status_code)

        t1 = threading.Thread(target=worker, args=(c1, v1, "idem_conc_0001"))
        t2 = threading.Thread(target=worker, args=(c2, v2, "idem_conc_0002"))
        t1.start()
        t2.start()
        t1.join()
        t2.join()
        self.assertEqual(sorted(results), [200, 409])

    def test_05_tampered_amount_recipient_sig_and_revoked_key(self):
        self.login(self.client, "sender", "sender123")
        s_priv = demo_priv("sender")
        m_priv = demo_priv("merchant")
        v = make_v2_voucher(s_priv, "sender@airupi", "merchant@airupi", 100, 401)

        # Modified amount
        tampered_amt = dict(v, amt=999)
        self.assertEqual(
            self.client.post("/api/payments/reserve", json={"voucher": tampered_amt, "upi_pin": "1234", "idempotency_key": "idem_tamp_0001"}).status_code,
            400,
        )
        # Modified recipient
        tampered_rec = dict(v, payee="receiver@airupi")
        self.assertEqual(
            self.client.post("/api/payments/reserve", json={"voucher": tampered_rec, "upi_pin": "1234", "idempotency_key": "idem_tamp_0002"}).status_code,
            400,
        )
        # Invalid signature
        bad_sig = dict(v, sig=base64.b64encode(b"\x01" * 64).decode("ascii"))
        self.assertEqual(
            self.client.post("/api/payments/reserve", json={"voucher": bad_sig, "upi_pin": "1234", "idempotency_key": "idem_tamp_0003"}).status_code,
            400,
        )
        # Revoked / unbound key (key_bound = 0) rejected even with valid signature!
        conn = server.get_db()
        conn.execute("UPDATE users SET key_bound = 0 WHERE username = 'sender'")
        conn.commit()
        conn.close()
        receipt = make_v2_receipt(m_priv, v)
        rev = self.client.post("/api/settlement/submit", json={"voucher": v, "receipt": receipt})
        self.assertEqual(rev.status_code, 400)
        self.assertIn("revoked", rev.get_json()["error"].lower())

    def test_06_unregistered_key_expired_and_replayed_voucher(self):
        self.login(self.client, "sender", "sender123")
        s_priv = demo_priv("sender")
        m_priv = demo_priv("merchant")
        fake_priv = Ed25519PrivateKey.generate()

        # Unregistered key
        v_fake = make_v2_voucher(fake_priv, "sender@airupi", "merchant@airupi", 100, 501)
        self.assertEqual(
            self.client.post("/api/settlement/submit", json={"voucher": v_fake, "receipt": make_v2_receipt(m_priv, v_fake)}).status_code,
            400,
        )

        # Expired voucher
        old_t = int(time.time()) - 600
        v_exp = make_v2_voucher(s_priv, "sender@airupi", "merchant@airupi", 100, 502, ts=old_t, exp=old_t + 60)
        self.assertEqual(
            self.client.post("/api/payments/reserve", json={"voucher": v_exp, "upi_pin": "1234", "idempotency_key": "idem_exp_0001"}).status_code,
            400,
        )
        r_exp = self.client.post("/api/settlement/submit", json={"voucher": v_exp, "receipt": make_v2_receipt(m_priv, v_exp, ts=old_t + 10)})
        self.assertEqual(r_exp.status_code, 409)
        self.assertEqual(r_exp.get_json()["status"], "EXPIRED")

        # Replayed valid voucher is idempotent (no double debit)
        v_ok = make_v2_voucher(s_priv, "sender@airupi", "merchant@airupi", 250, 503)
        rc_ok = make_v2_receipt(m_priv, v_ok)
        self.assertEqual(self.client.post("/api/settlement/submit", json={"voucher": v_ok, "receipt": rc_ok}).status_code, 200)
        replay = self.client.post("/api/settlement/submit", json={"voucher": v_ok, "receipt": rc_ok})
        self.assertEqual(replay.status_code, 200)
        self.assertTrue(replay.get_json()["idempotent"])
        self.assertEqual(replay.get_json()["balance"], 14750)

        # Conflicting replay on same nonce triggers DOUBLE_SPEND
        v_conf = make_v2_voucher(s_priv, "sender@airupi", "receiver@airupi", 300, 503)
        rc_conf = make_v2_receipt(demo_priv("receiver"), v_conf)
        conf = self.client.post("/api/settlement/submit", json={"voucher": v_conf, "receipt": rc_conf})
        self.assertEqual(conf.status_code, 409)
        self.assertEqual(conf.get_json()["status"], "DOUBLE_SPEND")

    def test_07_csrf_missing_header_and_malformed_json_and_headers(self):
        auth = self.login(self.client, "sender", "sender123")
        csrf_tok = auth["csrf_token"]

        # Browser Origin header WITHOUT X-CSRF-Token must be blocked with 403
        no_csrf = self.client.post(
            "/api/auth/logout",
            headers={"Origin": "http://localhost"},
        )
        self.assertEqual(no_csrf.status_code, 403)
        self.assertIn("csrf", no_csrf.get_json()["error"].lower())

        # Valid CSRF token succeeds
        ok_res = self.client.post(
            "/api/auth/set-pin",
            json={"password": "sender123", "upi_pin": "5678"},
            headers={"Origin": "http://localhost", "X-CSRF-Token": csrf_tok},
        )
        self.assertEqual(ok_res.status_code, 200)

        # Non-dict JSON bodies must return clean 400 (never 500)
        for bad_body in ("[]", '"hello"', "123", "{bad"):
            r = self.client.post("/api/auth/login", data=bad_body, content_type="application/json")
            self.assertEqual(r.status_code, 400, f"body={bad_body} got {r.status_code}")

        # Verify Permissions-Policy header present
        h = self.client.get("/api/auth/me")
        self.assertIn("camera=(self)", h.headers.get("Permissions-Policy", ""))

    def test_08_login_lockout_and_set_pin_rate_limit_and_isolation(self):
        # 10 invalid login attempts trigger 429 pre-hash lockout
        for _ in range(10):
            r = self.client.post("/api/auth/login", json={"username": "sender", "password": "wrongpassword"})
            self.assertEqual(r.status_code, 401)
        locked = self.client.post("/api/auth/login", json={"username": "sender", "password": "wrongpassword"})
        self.assertEqual(locked.status_code, 429)

        # Reset limiter for next check
        server._RATE_LIMITER._buckets.clear()
        self.login(self.client, "sender", "sender123")

        # Non-admin blocked from admin double-entry ledger
        self.assertEqual(self.client.get("/api/admin/ledger").status_code, 403)

        # set-pin brute force rate limit
        for i in range(10):
            self.client.post("/api/auth/set-pin", json={"password": "wrong", "upi_pin": "9999"})
        self.assertEqual(
            self.client.post("/api/auth/set-pin", json={"password": "wrong", "upi_pin": "9999"}).status_code,
            429,
        )

        # Transaction history isolation: receiver cannot see sender<->merchant tx
        s_priv = demo_priv("sender")
        m_priv = demo_priv("merchant")
        v = make_v2_voucher(s_priv, "sender@airupi", "merchant@airupi", 123, 801)
        self.assertEqual(
            self.client.post("/api/settlement/submit", json={"voucher": v, "receipt": make_v2_receipt(m_priv, v)}).status_code,
            200,
        )
        recv_client = server.app.test_client()
        self.login(recv_client, "receiver", "receiver123")
        txs = recv_client.get("/api/user/transactions").get_json()["transactions"]
        self.assertEqual(len(txs), 0)

    def test_09_db_fault_rolls_back_balances_and_double_entry_ledger(self):
        self.login(self.client, "sender", "sender123")
        s_priv = demo_priv("sender")
        m_priv = demo_priv("merchant")
        v = make_v2_voucher(s_priv, "sender@airupi", "merchant@airupi", 400, 901)
        rc = make_v2_receipt(m_priv, v)

        # Trigger a DB abort right after ledger insert to verify atomic rollback
        conn = server.get_db()
        conn.execute(
            """
            CREATE TRIGGER fail_settlement_insert
            BEFORE INSERT ON settlements
            BEGIN
                SELECT RAISE(ABORT, 'simulated fault');
            END
            """
        )
        conn.commit()
        conn.close()

        orig_prop = server.app.config.get("PROPAGATE_EXCEPTIONS")
        server.app.config["PROPAGATE_EXCEPTIONS"] = False
        try:
            r = self.client.post("/api/settlement/submit", json={"voucher": v, "receipt": rc})
            self.assertEqual(r.status_code, 500)
        finally:
            server.app.config["PROPAGATE_EXCEPTIONS"] = orig_prop

        conn = server.get_db()
        s_bal = conn.execute("SELECT balance FROM users WHERE username='sender'").fetchone()[0]
        m_bal = conn.execute("SELECT balance FROM users WHERE username='merchant'").fetchone()[0]
        led_cnt = conn.execute("SELECT COUNT(*) FROM ledger_entries").fetchone()[0]
        sett_cnt = conn.execute("SELECT COUNT(*) FROM settlements").fetchone()[0]
        conn.close()

        self.assertEqual(s_bal, 15000)
        self.assertEqual(m_bal, 50000)
        self.assertEqual(led_cnt, 0)
        self.assertEqual(sett_cnt, 0)


if __name__ == "__main__":
    unittest.main()
