"""R2.4 + R3.3 verification: 20 vouchers with 5 double-spends -> 5/5 (100%) detected,
15/15 legitimate vouchers settled, payer flagged, 100% payer/merchant reconciliation match,
and balanced double-entry ledger.
"""
import base64
import hashlib
import os
import tempfile
import time
import unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

os.environ.setdefault("AIRUPI_SECRET_KEY", "reconcile-20-test-secret-0123456789abcdef012345")

import server


def demo_priv(username: str) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(
        hashlib.sha256(f"airupi_seed_{username}".encode("utf-8")).digest()
    )


def make_voucher(priv, payer, payee, amt, nonce):
    now = int(time.time())
    exp = now + 300
    pub_b64 = base64.b64encode(priv.public_key().public_bytes_raw()).decode("ascii")
    canonical = f"2|{payer}|{payee}|{amt}|{nonce}|{now}|{exp}".encode("utf-8")
    sig_b64 = base64.b64encode(priv.sign(canonical)).decode("ascii")
    v = {
        "v": "2",
        "payer": payer,
        "payee": payee,
        "amt": amt,
        "n": nonce,
        "t": now,
        "exp": exp,
        "pub": pub_b64,
        "sig": sig_b64,
    }
    v["tx_id"] = server.compute_tx_id(v)
    return v


def make_receipt(m_priv, voucher):
    now = int(time.time())
    mpub_b64 = base64.b64encode(m_priv.public_key().public_bytes_raw()).decode("ascii")
    canonical = (
        f"RECEIPT|2|{voucher['tx_id']}|{voucher['payer']}|{voucher['payee']}|"
        f"{voucher['amt']}|{voucher['n']}|{now}|{voucher['exp']}"
    ).encode("utf-8")
    sig_b64 = base64.b64encode(m_priv.sign(canonical)).decode("ascii")
    return {
        "v": "2",
        "type": "receipt",
        "tx_id": voucher["tx_id"],
        "payer": voucher["payer"],
        "payee": voucher["payee"],
        "amt": voucher["amt"],
        "n": voucher["n"],
        "t": now,
        "voucher_t": voucher["t"],
        "exp": voucher["exp"],
        "merchant_pub": mpub_b64,
        "sig": sig_b64,
    }


class TwentyVoucherReconciliationTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.old_db = os.environ.get("AIRUPI_SYNC_DB")
        os.environ["AIRUPI_SYNC_DB"] = os.path.join(self.tmpdir.name, "recon20.db")
        server._RATE_LIMITER._buckets.clear()
        server.init_sync_db()
        conn = server.get_db()
        conn.execute("UPDATE users SET balance = 100000, offline_limit = 100000, key_bound = 1, is_flagged = 0 WHERE username = 'sender'")
        conn.execute("UPDATE users SET balance = 0, key_bound = 1 WHERE username = 'merchant'")
        conn.execute("UPDATE users SET balance = 0, key_bound = 1 WHERE username = 'receiver'")
        conn.commit()
        conn.close()

    def tearDown(self):
        if self.old_db is None:
            os.environ.pop("AIRUPI_SYNC_DB", None)
        else:
            os.environ["AIRUPI_SYNC_DB"] = self.old_db
        self.tmpdir.cleanup()

    def login(self, username, password):
        c = server.app.test_client()
        r = c.post("/api/auth/login", json={"username": username, "password": password})
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        return c

    def test_20_vouchers_with_5_double_spends_100pct_detected_and_reconciled(self):
        s_priv = demo_priv("sender")
        m_priv = demo_priv("merchant")
        r_priv = demo_priv("receiver")

        merchant_c = self.login("merchant", "merchant123")
        receiver_c = self.login("receiver", "receiver123")
        sender_c = self.login("sender", "sender123")
        admin_c = self.login("admin", "admin123")

        # 15 legitimate vouchers (nonces 1..15, ₹100 each = ₹1,500 total)
        legit = []
        for n in range(1, 16):
            v = make_voucher(s_priv, "sender@airupi", "merchant@airupi", 100, n)
            rc = make_receipt(m_priv, v)
            res = merchant_c.post("/api/settlement/submit", json={"voucher": v, "receipt": rc})
            self.assertEqual(res.status_code, 200, f"Legit voucher #{n} failed: {res.get_data(as_text=True)}")
            self.assertEqual(res.get_json()["status"], "SETTLED")
            legit.append(v)

        # 5 double-spend vouchers reusing nonces 1..5 with conflicting payee & amount
        ds_detected = 0
        for n in range(1, 6):
            v_dup = make_voucher(s_priv, "sender@airupi", "receiver@airupi", 250, n)
            rc_dup = make_receipt(r_priv, v_dup)
            res = receiver_c.post("/api/settlement/submit", json={"voucher": v_dup, "receipt": rc_dup})
            if res.status_code == 409 and res.get_json().get("status") == "DOUBLE_SPEND":
                ds_detected += 1

        self.assertEqual(ds_detected, 5, f"Expected 5/5 double-spends detected, got {ds_detected}/5")

        # Verify payer flagged after double-spend detection
        users = admin_c.get("/api/admin/users").get_json()["users"]
        sender_row = next(u for u in users if u["username"] == "sender")
        merchant_row = next(u for u in users if u["username"] == "merchant")
        receiver_row = next(u for u in users if u["username"] == "receiver")
        self.assertEqual(sender_row["is_flagged"], 1)
        self.assertEqual(sender_row["balance"], 100000 - 1500)
        self.assertEqual(merchant_row["balance"], 1500)
        self.assertEqual(receiver_row["balance"], 0)

        # Verify reconciliation report for admin matches all 15 unique nonces (20 vouchers processed: 15 settled + 5 double-spends blocked)
        recon = admin_c.get("/api/reconciliation").get_json()["results"]
        self.assertEqual(len(recon), 15)
        self.assertTrue(all(item["status"] == "reconciled" for item in recon))

        # Verify payer and merchant transaction reports match 100% (15/15 settled)
        payer_txs = sender_c.get("/api/user/transactions").get_json()["transactions"]
        merchant_txs = merchant_c.get("/api/user/transactions").get_json()["transactions"]
        self.assertEqual(len(payer_txs), 15)
        self.assertEqual(len(merchant_txs), 15)
        payer_ids = {t["tx_id"] for t in payer_txs if t["status"] == "settled"}
        merchant_ids = {t["tx_id"] for t in merchant_txs if t["status"] == "settled"}
        self.assertEqual(payer_ids, merchant_ids)
        self.assertEqual(len(payer_ids), 15)

        # Verify balanced double-entry ledger
        ledger = admin_c.get("/api/admin/ledger").get_json()
        self.assertTrue(ledger["balanced"])
        self.assertEqual(ledger["total_debits_paise"], 150000)
        self.assertEqual(ledger["total_credits_paise"], 150000)
        self.assertEqual(len(ledger["entries"]), 30)  # 15 DEBIT + 15 CREDIT

        # Verify audit trail logged all 5 DOUBLE_SPEND_DETECTED events
        audit_logs = admin_c.get("/api/admin/audit").get_json()["audit_logs"]
        ds_logs = [a for a in audit_logs if a["action"] == "DOUBLE_SPEND_DETECTED"]
        self.assertEqual(len(ds_logs), 5)


if __name__ == "__main__":
    unittest.main()
