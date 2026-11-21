"""Run with python -m unittest test_secure_sync."""
import base64
import os
import tempfile
import unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

class SyncTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        os.environ["AIRUPI_SYNC_DB"] = os.path.join(cls.tmp.name, "sync.db")
        import server
        cls.server = server
        cls.server.init_sync_db()
        cls.client = server.app.test_client()

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def voucher(self, nonce, amount=150, priv=None):
        priv = priv or self.priv
        rec = dict(v="1", payer="rishi@airupi", payee="merchant@airupi", amt=amount, n=nonce, t=1700000000)
        rec["pub"] = base64.b64encode(priv.public_key().public_bytes_raw()).decode()
        rec["sig"] = base64.b64encode(priv.sign(f"{rec['payer']}|{rec['payee']}|{amount}|{nonce}|{rec['t']}".encode())).decode()
        return rec

    def setUp(self):
        self.priv = Ed25519PrivateKey.generate()

    def post(self, role, *records):
        return self.client.post("/api/sync/" + role, json={"deviceId": "TEST", "records": records}).get_json()["results"]

    def test_signed_retry_and_reconciliation(self):
        rec = self.voucher(2001)
        self.assertEqual(self.post("payer", rec)[0]["status"], "received")
        self.assertEqual(self.post("payer", rec)[0]["status"], "already_received")
        self.assertEqual(self.client.get("/api/reconciliation").status_code, 200)
        self.assertEqual(self.post("merchant", rec)[0]["status"], "received")
        rows = self.client.get("/api/reconciliation").get_json()["results"]
        self.assertIn({"identity": f"{rec['pub']}:2001", "status": "reconciled"}, rows)

    def test_invalid_and_distinct_keys(self):
        rec = self.voucher(2002)
        tampered = dict(rec, amt=999)
        other = self.voucher(2002, priv=Ed25519PrivateKey.generate())
        self.assertEqual(self.post("payer", tampered)[0]["status"], "rejected")
        self.assertEqual([r["status"] for r in self.post("payer", rec, other)], ["received", "received"])
        self.assertEqual(self.post("payer", dict(rec, v="2"))[0]["status"], "rejected")
        self.assertEqual(self.post("payer", dict(rec, pub="invalid"))[0]["status"], "rejected")
        self.assertEqual(self.post("payer", dict(rec, amt=-1))[0]["status"], "rejected")

    def test_batch_limit(self):
        self.assertEqual(self.client.post("/api/sync/payer", json={"records": [{}] * 101}).status_code, 400)

    def test_valid_conflict_same_key_nonce(self):
        first = self.voucher(2003, 150)
        changed = self.voucher(2003, 250)
        self.assertEqual(self.post("merchant", first)[0]["status"], "received")
        self.assertEqual(self.post("merchant", changed)[0]["status"], "conflict")
        self.assertEqual(self.post("payer", changed)[0]["status"], "received")
        rows = self.client.get("/api/reconciliation").get_json()["results"]
        self.assertIn({"identity": f"{first['pub']}:2003", "status": "conflict"}, rows)

if __name__ == "__main__":
    unittest.main()
