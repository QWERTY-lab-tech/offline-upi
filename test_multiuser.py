"""
Comprehensive test suite for AirUPI Multi-User system:
- Seeded accounts (Sender, Receiver, Merchant, Admin)
- Password hashing & login/logout sessions
- Role-based access control
- User data isolation (user A cannot see user B's transactions)
- Key binding verification (attacker with wrong key cannot forge user's voucher)
- Admin dashboard endpoints (users list, audit logs, reconciliation)
- Regression coverage for existing sync and reconciliation
"""
import base64
import os
import tempfile
import unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

class MultiUserTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        os.environ["AIRUPI_SYNC_DB"] = os.path.join(cls.tmp.name, "multiuser_test.db")
        import server
        cls.server = server
        cls.server.init_sync_db()
        cls.app = server.app
        cls.app.config["TESTING"] = True

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def setUp(self):
        self.client = self.app.test_client()

    def login(self, username, password):
        return self.client.post("/api/auth/login", json={"username": username, "password": password})

    def logout(self):
        return self.client.post("/api/auth/logout")

    def test_seeded_accounts_login(self):
        # 1. Test Sender login
        res = self.login("sender", "sender123")
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data["user"]["role"], "sender")
        self.assertEqual(data["user"]["vpa"], "sender@airupi")
        self.assertEqual(data["user"]["balance"], 15000)

        # 2. Test Receiver login
        res = self.login("receiver", "receiver123")
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.get_json()["user"]["role"], "receiver")

        # 3. Test Merchant login
        res = self.login("merchant", "merchant123")
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.get_json()["user"]["role"], "merchant")

        # 4. Test Admin login
        res = self.login("admin", "admin123")
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.get_json()["user"]["role"], "admin")

        # 5. Invalid credentials rejected
        res = self.login("sender", "wrongpassword")
        self.assertEqual(res.status_code, 401)

    def test_session_me(self):
        self.login("sender", "sender123")
        res = self.client.get("/api/auth/me")
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.get_json()["user"]["username"], "sender")

        self.logout()
        res = self.client.get("/api/auth/me")
        self.assertEqual(res.status_code, 401)

    def test_admin_permissions(self):
        # Sender should not access admin endpoints
        self.login("sender", "sender123")
        self.assertEqual(self.client.get("/api/admin/users").status_code, 403)
        self.assertEqual(self.client.get("/api/admin/audit").status_code, 403)

        # Admin can access admin endpoints
        self.login("admin", "admin123")
        res_users = self.client.get("/api/admin/users")
        self.assertEqual(res_users.status_code, 200)
        usernames = [u["username"] for u in res_users.get_json()["users"]]
        self.assertIn("sender", usernames)
        self.assertIn("receiver", usernames)
        self.assertIn("merchant", usernames)
        self.assertIn("admin", usernames)

        res_audit = self.client.get("/api/admin/audit")
        self.assertEqual(res_audit.status_code, 200)
        self.assertGreater(len(res_audit.get_json()["audit_logs"]), 0)

    def test_key_binding_verification(self):
        # The 'sender' user has a bound public key.
        # If an attacker uses a different key for sender@airupi, it must be rejected!
        sender_seed = self.server.get_user_seed("sender")
        sender_priv = Ed25519PrivateKey.from_private_bytes(sender_seed)
        sender_pub_b64 = self.server.get_user_pubkey_b64("sender")

        # Valid voucher signed with sender's bound key
        amt, nonce, t = 100, 9001, 1700000000
        canonical = f"sender@airupi|merchant@airupi|{amt}|{nonce}|{t}".encode("utf-8")
        sig = base64.b64encode(sender_priv.sign(canonical)).decode("ascii")

        valid_rec = {
            "v": "1", "payer": "sender@airupi", "payee": "merchant@airupi",
            "amt": amt, "n": nonce, "t": t, "pub": sender_pub_b64, "sig": sig
        }
        res = self.client.post("/api/sync/payer", json={"deviceId": "DEV-SENDER", "records": [valid_rec]})
        self.assertEqual(res.get_json()["results"][0]["status"], "received")

        # Attacker with their own key tries to claim payer is sender@airupi
        evil_priv = Ed25519PrivateKey.generate()
        evil_pub_b64 = base64.b64encode(evil_priv.public_key().public_bytes_raw()).decode("ascii")
        evil_canonical = f"sender@airupi|merchant@airupi|{amt}|9002|{t}".encode("utf-8")
        evil_sig = base64.b64encode(evil_priv.sign(evil_canonical)).decode("ascii")

        evil_rec = {
            "v": "1", "payer": "sender@airupi", "payee": "merchant@airupi",
            "amt": amt, "n": 9002, "t": t, "pub": evil_pub_b64, "sig": evil_sig
        }
        res = self.client.post("/api/sync/payer", json={"deviceId": "DEV-EVIL", "records": [evil_rec]})
        self.assertEqual(res.get_json()["results"][0]["status"], "rejected")

    def test_user_transaction_isolation(self):
        # Login as receiver: should not see sender's transactions that don't involve receiver
        self.login("receiver", "receiver123")
        res = self.client.get("/api/user/transactions")
        self.assertEqual(res.status_code, 200)
        txs = res.get_json()["transactions"]
        for tx in txs:
            self.assertTrue(tx["payer"] == "receiver@airupi" or tx["payee"] == "receiver@airupi")

    def test_payer_to_receiver_and_merchant_workflows(self):
        sender_seed = self.server.get_user_seed("sender")
        sender_priv = Ed25519PrivateKey.from_private_bytes(sender_seed)
        sender_pub_b64 = self.server.get_user_pubkey_b64("sender")

        # 1. Payer to Receiver workflow
        t1 = 1700000100
        canonical_recv = f"sender@airupi|receiver@airupi|350|9101|{t1}".encode("utf-8")
        sig_recv = base64.b64encode(sender_priv.sign(canonical_recv)).decode("ascii")
        voucher_recv = {
            "v": "1", "payer": "sender@airupi", "payee": "receiver@airupi",
            "amt": 350, "n": 9101, "t": t1, "pub": sender_pub_b64, "sig": sig_recv
        }
        res1 = self.client.post("/api/sync/payer", json={"deviceId": "DEV-SENDER", "records": [voucher_recv]})
        self.assertEqual(res1.get_json()["results"][0]["status"], "received")

        res2 = self.client.post("/api/sync/merchant", json={"deviceId": "DEV-RECEIVER", "records": [voucher_recv]})
        self.assertEqual(res2.get_json()["results"][0]["status"], "received")

        recon_res = self.client.get("/api/reconciliation").get_json()["results"]
        self.assertIn({"identity": f"{sender_pub_b64}:9101", "status": "reconciled"}, recon_res)

        # 2. Payer to Merchant workflow
        t2 = 1700000200
        canonical_merch = f"sender@airupi|merchant@airupi|850|9102|{t2}".encode("utf-8")
        sig_merch = base64.b64encode(sender_priv.sign(canonical_merch)).decode("ascii")
        voucher_merch = {
            "v": "1", "payer": "sender@airupi", "payee": "merchant@airupi",
            "amt": 850, "n": 9102, "t": t2, "pub": sender_pub_b64, "sig": sig_merch
        }
        res3 = self.client.post("/api/sync/payer", json={"deviceId": "DEV-SENDER", "records": [voucher_merch]})
        self.assertEqual(res3.get_json()["results"][0]["status"], "received")

        res4 = self.client.post("/api/sync/merchant", json={"deviceId": "DEV-MERCHANT", "records": [voucher_merch]})
        self.assertEqual(res4.get_json()["results"][0]["status"], "received")

        recon_res2 = self.client.get("/api/reconciliation").get_json()["results"]
        self.assertIn({"identity": f"{sender_pub_b64}:9102", "status": "reconciled"}, recon_res2)

if __name__ == "__main__":
    unittest.main()
