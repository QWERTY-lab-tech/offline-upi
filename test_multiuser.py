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
import secrets
import tempfile
import unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

class MultiUserTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        os.environ["AIRUPI_SYNC_DB"] = os.path.join(cls.tmp.name, "multiuser_test.db")
        os.environ.setdefault("AIRUPI_SECRET_KEY", secrets.token_hex(32))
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
        self.client = self.app.test_client()
        conn = self.server.get_db()
        conn.execute("DELETE FROM pending_payment_locks")
        conn.execute("DELETE FROM settlements")
        conn.execute("DELETE FROM payer_transactions")
        conn.execute("DELETE FROM merchant_transactions")
        conn.execute("UPDATE users SET balance = 15000 WHERE username = 'sender'")
        conn.execute("UPDATE users SET balance = 5000 WHERE username = 'receiver'")
        conn.execute("UPDATE users SET balance = 50000 WHERE username = 'merchant'")
        conn.execute("UPDATE users SET balance = 0 WHERE username = 'admin'")
        conn.execute("UPDATE users SET balance = 10000 WHERE username = 'rishi'")
        conn.commit()
        conn.close()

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

    def login_client(self, username, password):
        c = self.app.test_client()
        res = c.post("/api/auth/login", json={"username": username, "password": password})
        self.assertEqual(res.status_code, 200)
        return c

    def test_key_binding_verification(self):
        # The 'sender' user has a bound public key.
        # If an attacker uses a different key for sender@airupi, it must be rejected!
        sender_seed = self.server.get_user_seed("sender")
        sender_priv = Ed25519PrivateKey.from_private_bytes(sender_seed)
        sender_pub_b64 = self.server.get_user_pubkey_b64("sender")
        sender_client = self.login_client("sender", "sender123")

        # Valid voucher signed with sender's bound key
        amt, nonce, t = 100, 9001, 1700000000
        canonical = f"sender@airupi|merchant@airupi|{amt}|{nonce}|{t}".encode("utf-8")
        sig = base64.b64encode(sender_priv.sign(canonical)).decode("ascii")

        valid_rec = {
            "v": "1", "payer": "sender@airupi", "payee": "merchant@airupi",
            "amt": amt, "n": nonce, "t": t, "pub": sender_pub_b64, "sig": sig
        }
        res = sender_client.post("/api/sync/payer", json={"deviceId": "DEV-SENDER", "records": [valid_rec]})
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
        res = sender_client.post("/api/sync/payer", json={"deviceId": "DEV-EVIL", "records": [evil_rec]})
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

        sender_client = self.login_client("sender", "sender123")
        receiver_client = self.login_client("receiver", "receiver123")
        merchant_client = self.login_client("merchant", "merchant123")
        admin_client = self.login_client("admin", "admin123")

        # 1. Payer to Receiver workflow
        t1 = 1700000100
        canonical_recv = f"sender@airupi|receiver@airupi|350|9101|{t1}".encode("utf-8")
        sig_recv = base64.b64encode(sender_priv.sign(canonical_recv)).decode("ascii")
        voucher_recv = {
            "v": "1", "payer": "sender@airupi", "payee": "receiver@airupi",
            "amt": 350, "n": 9101, "t": t1, "pub": sender_pub_b64, "sig": sig_recv
        }
        res1 = sender_client.post("/api/sync/payer", json={"deviceId": "DEV-SENDER", "records": [voucher_recv]})
        self.assertEqual(res1.get_json()["results"][0]["status"], "received")

        res2 = receiver_client.post("/api/sync/merchant", json={"deviceId": "DEV-RECEIVER", "records": [voucher_recv]})
        self.assertEqual(res2.get_json()["results"][0]["status"], "received")

        recon_res = admin_client.get("/api/reconciliation").get_json()["results"]
        self.assertIn({"identity": f"{sender_pub_b64}:9101", "status": "reconciled"}, recon_res)

        # 2. Payer to Merchant workflow
        t2 = 1700000200
        canonical_merch = f"sender@airupi|merchant@airupi|850|9102|{t2}".encode("utf-8")
        sig_merch = base64.b64encode(sender_priv.sign(canonical_merch)).decode("ascii")
        voucher_merch = {
            "v": "1", "payer": "sender@airupi", "payee": "merchant@airupi",
            "amt": 850, "n": 9102, "t": t2, "pub": sender_pub_b64, "sig": sig_merch
        }
        res3 = sender_client.post("/api/sync/payer", json={"deviceId": "DEV-SENDER", "records": [voucher_merch]})
        self.assertEqual(res3.get_json()["results"][0]["status"], "received")

        res4 = merchant_client.post("/api/sync/merchant", json={"deviceId": "DEV-MERCHANT", "records": [voucher_merch]})
        self.assertEqual(res4.get_json()["results"][0]["status"], "received")

        recon_res2 = admin_client.get("/api/reconciliation").get_json()["results"]
        self.assertIn({"identity": f"{sender_pub_b64}:9102", "status": "reconciled"}, recon_res2)

        # 3. Verify Atomic Settlement debited Sender and credited Receiver & Merchant!
        # Sender started with 15000, sent 350 to receiver and 850 to merchant -> expected balance: 15000 - 350 - 850 = 13800
        sender_db = self.server.get_db().execute("SELECT balance FROM users WHERE username = 'sender'").fetchone()
        self.assertEqual(sender_db["balance"], 13800)

        # Receiver started with 5000, received 350 -> expected balance: 5350
        receiver_db = self.server.get_db().execute("SELECT balance FROM users WHERE username = 'receiver'").fetchone()
        self.assertEqual(receiver_db["balance"], 5350)

        # Merchant started with 50000, received 850 -> expected balance: 50850
        merchant_db = self.server.get_db().execute("SELECT balance FROM users WHERE username = 'merchant'").fetchone()
        self.assertEqual(merchant_db["balance"], 50850)

    def test_registration_and_account_lifecycle(self):
        # 1. Successful user registration
        reg_payload = {
            "name": "Kavita Verma",
            "username": "kavita",
            "password": "kavitapassword123"
        }
        res = self.client.post("/api/auth/register", json=reg_payload)
        self.assertEqual(res.status_code, 201)
        data = res.get_json()
        self.assertEqual(data["status"], "ok")
        self.assertEqual(data["user"]["username"], "kavita")
        self.assertEqual(data["user"]["vpa"], "kavita@airupi")
        self.assertEqual(data["user"]["role"], "user") # Not admin!
        self.assertEqual(data["user"]["balance"], 10000) # Initial ₹10,000 demo balance
        self.assertTrue(len(data["user"]["pub_key"]) == 44) # 32-byte Ed25519 pubkey in b64

        # 2. Session should be established
        me_res = self.client.get("/api/auth/me")
        self.assertEqual(me_res.status_code, 200)
        self.assertEqual(me_res.get_json()["user"]["username"], "kavita")

        # 3. Duplicate registration rejected
        dup_res = self.client.post("/api/auth/register", json=reg_payload)
        self.assertEqual(dup_res.status_code, 409)

        # 4. Reserved username rejected
        res_admin = self.client.post("/api/auth/register", json={"name": "Bad Guy", "username": "admin", "password": "password123"})
        self.assertEqual(res_admin.status_code, 400)

        # 5. Short password rejected
        res_short = self.client.post("/api/auth/register", json={"name": "Short Pwd", "username": "shortpwd", "password": "123"})
        self.assertEqual(res_short.status_code, 400)

        # 6. Logout and log back in with new account
        self.logout()
        self.assertEqual(self.client.get("/api/auth/me").status_code, 401)
        login_res = self.login("kavita", "kavitapassword123")
        self.assertEqual(login_res.status_code, 200)
        self.assertEqual(login_res.get_json()["user"]["username"], "kavita")

    def test_settlement_idempotency_and_insufficient_funds(self):
        # Create a test sender and receiver with custom keys
        priv1 = Ed25519PrivateKey.generate()
        pub1_b64 = base64.b64encode(priv1.public_key().public_bytes_raw()).decode()
        u1_client = self.app.test_client()
        reg1 = u1_client.post("/api/auth/register", json={"name": "User One", "username": "user1", "password": "userone123", "pub_key": pub1_b64})
        self.assertEqual(reg1.status_code, 201)

        u2_client = self.app.test_client()
        reg2 = u2_client.post("/api/auth/register", json={"name": "User Two", "username": "user2", "password": "usertwo123"})
        self.assertEqual(reg2.status_code, 201)

        # User1 (balance 10000) sends 2000 to User2
        amt, nonce, t = 2000, 9901, 1700000300
        canon = f"user1@airupi|user2@airupi|{amt}|{nonce}|{t}".encode()
        sig = base64.b64encode(priv1.sign(canon)).decode()
        rec = {"v": "1", "payer": "user1@airupi", "payee": "user2@airupi", "amt": amt, "n": nonce, "t": t, "pub": pub1_b64, "sig": sig}

        # Sync payer and merchant using authenticated participant clients
        u1_client.post("/api/sync/payer", json={"deviceId": "DEV-U1", "records": [rec]})
        u2_client.post("/api/sync/merchant", json={"deviceId": "DEV-U2", "records": [rec]})

        # Check balances: User1 = 8000, User2 = 12000
        db = self.server.get_db()
        u1 = db.execute("SELECT balance FROM users WHERE username = 'user1'").fetchone()
        u2 = db.execute("SELECT balance FROM users WHERE username = 'user2'").fetchone()
        self.assertEqual(u1["balance"], 8000)
        self.assertEqual(u2["balance"], 12000)

        # Idempotency: re-syncing the same records must NOT debit/credit again!
        u1_client.post("/api/sync/payer", json={"deviceId": "DEV-U1", "records": [rec]})
        u2_client.post("/api/sync/merchant", json={"deviceId": "DEV-U2", "records": [rec]})
        self.server.process_settlements()
        u1_again = db.execute("SELECT balance FROM users WHERE username = 'user1'").fetchone()
        u2_again = db.execute("SELECT balance FROM users WHERE username = 'user2'").fetchone()
        self.assertEqual(u1_again["balance"], 8000) # Unchanged!
        self.assertEqual(u2_again["balance"], 12000) # Unchanged!

        # Insufficient funds test: User1 tries to send 50,000 (has only 8000)
        amt_huge = 50000
        nonce_huge = 9902
        canon_huge = f"user1@airupi|user2@airupi|{amt_huge}|{nonce_huge}|{t}".encode()
        sig_huge = base64.b64encode(priv1.sign(canon_huge)).decode()
        rec_huge = {"v": "1", "payer": "user1@airupi", "payee": "user2@airupi", "amt": amt_huge, "n": nonce_huge, "t": t, "pub": pub1_b64, "sig": sig_huge}

        u1_client.post("/api/sync/payer", json={"deviceId": "DEV-U1", "records": [rec_huge]})
        u2_client.post("/api/sync/merchant", json={"deviceId": "DEV-U2", "records": [rec_huge]})

        # Balances should NOT have changed!
        u1_final = db.execute("SELECT balance FROM users WHERE username = 'user1'").fetchone()
        u2_final = db.execute("SELECT balance FROM users WHERE username = 'user2'").fetchone()
        self.assertEqual(u1_final["balance"], 8000)
        self.assertEqual(u2_final["balance"], 12000)
        db.close()

if __name__ == "__main__":
    unittest.main()
