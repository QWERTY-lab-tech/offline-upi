"""Run with python -m unittest test_secure_sync."""
import base64
import os
import secrets
import tempfile
import unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

class SyncTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        os.environ["AIRUPI_SYNC_DB"] = os.path.join(cls.tmp.name, "sync.db")
        os.environ.setdefault("AIRUPI_SECRET_KEY", secrets.token_hex(32))
        import server
        cls.server = server
        cls.server.init_sync_db()
        cls.admin = server.app.test_client()
        assert cls.admin.post("/api/auth/login", json={"username": "admin", "password": "admin123"}).status_code == 200
        cls.merchant = server.app.test_client()
        assert cls.merchant.post("/api/auth/login", json={"username": "merchant", "password": "merchant123"}).status_code == 200
        cls.rishi_priv = Ed25519PrivateKey.from_private_bytes(server.get_user_seed("rishi"))
        cls.rishi_client = server.app.test_client()
        assert cls.rishi_client.post("/api/auth/login", json={"username": "rishi", "password": "rishi123"}).status_code == 200

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def voucher(self, nonce, amount=150, priv=None, payer="rishi@airupi", payee="merchant@airupi"):
        priv = priv or self.priv
        rec = dict(v="1", payer=payer, payee=payee, amt=amount, n=nonce, t=1700000000)
        rec["pub"] = base64.b64encode(priv.public_key().public_bytes_raw()).decode()
        rec["sig"] = base64.b64encode(priv.sign(f"{rec['payer']}|{rec['payee']}|{amount}|{nonce}|{rec['t']}".encode())).decode()
        return rec

    def setUp(self):
        conn = self.server.get_db()
        conn.execute("DELETE FROM pending_payment_locks")
        conn.execute("DELETE FROM settlements")
        conn.execute("DELETE FROM payer_transactions")
        conn.execute("DELETE FROM merchant_transactions")
        conn.execute("UPDATE users SET balance = 15000 WHERE username = 'sender'")
        conn.execute("UPDATE users SET balance = 50000 WHERE username = 'merchant'")
        conn.execute("UPDATE users SET balance = 10000 WHERE username = 'rishi'")
        conn.commit()
        conn.close()
        self.priv = self.rishi_priv
        self.clients = {"payer": self.rishi_client, "merchant": self.merchant}

    def post(self, role, *records, client=None):
        c = client or self.clients[role]
        return c.post("/api/sync/" + role, json={"deviceId": "TEST", "records": records}).get_json()["results"]

    def test_signed_retry_and_reconciliation(self):
        rec = self.voucher(2001)
        self.assertEqual(self.post("payer", rec)[0]["status"], "received")
        self.assertEqual(self.post("payer", rec)[0]["status"], "already_received")
        self.assertEqual(self.admin.get("/api/reconciliation").status_code, 200)
        self.assertEqual(self.post("merchant", rec)[0]["status"], "received")
        rows = self.admin.get("/api/reconciliation").get_json()["results"]
        self.assertIn({"identity": f"{rec['pub']}:2001", "status": "reconciled"}, rows)

    def test_invalid_and_distinct_keys(self):
        rec = self.voucher(2002)
        tampered = dict(rec, amt=999)
        rogue = self.voucher(2002, priv=Ed25519PrivateKey.generate())

        # Distinct bound sender account sharing nonce 2002 must succeed independently
        sender_priv = Ed25519PrivateKey.from_private_bytes(self.server.get_user_seed("sender"))
        sender_client = self.server.app.test_client()
        self.assertEqual(sender_client.post("/api/auth/login", json={"username": "sender", "password": "sender123"}).status_code, 200)
        other_user_rec = self.voucher(2002, priv=sender_priv, payer="sender@airupi")

        self.assertEqual(self.post("payer", tampered)[0]["status"], "rejected")
        self.assertEqual([r["status"] for r in self.post("payer", rec, rogue)], ["received", "rejected"])
        self.assertEqual(self.post("payer", other_user_rec, client=sender_client)[0]["status"], "received")
        self.assertEqual(self.post("payer", dict(rec, v="2"))[0]["status"], "rejected")
        self.assertEqual(self.post("payer", dict(rec, pub="invalid"))[0]["status"], "rejected")
        self.assertEqual(self.post("payer", dict(rec, amt=-1))[0]["status"], "rejected")

    def test_batch_limit(self):
        self.assertEqual(self.rishi_client.post("/api/sync/payer", json={"records": [{}] * 101}).status_code, 400)

    def test_valid_conflict_same_key_nonce(self):
        first = self.voucher(2003, 150)
        changed = self.voucher(2003, 250)
        self.assertEqual(self.post("merchant", first)[0]["status"], "received")
        self.assertEqual(self.post("merchant", changed)[0]["status"], "conflict")
        self.assertEqual(self.post("payer", changed)[0]["status"], "received")
        rows = self.admin.get("/api/reconciliation").get_json()["results"]
        self.assertIn({"identity": f"{first['pub']}:2003", "status": "conflict"}, rows)

if __name__ == "__main__":
    unittest.main()
