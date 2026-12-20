"""
Standalone Air-UPI Performance & Double-Spend Benchmark (isolated temporary DB).

Measures:
1. Offline v2 payment latency (voucher sign -> verify -> receipt sign -> receipt verify).
   Target: < 5,000 ms (5 seconds).
2. 20 legitimate vouchers + 5 conflicting double-spend attempts.
   Target: 100% (5/5) detection, 0 false positives, exact conservation of funds.
3. 100-voucher HTTP + atomic SQLite settlement throughput.
   Target: < 10,000 ms (10 seconds).
"""
from contextlib import closing
import base64
import hashlib
import os
import secrets
import tempfile
import time

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

_TMP = tempfile.TemporaryDirectory()
os.environ["AIRUPI_SYNC_DB"] = os.path.join(_TMP.name, "bench.db")
os.environ["AIRUPI_SECRET_KEY"] = secrets.token_hex(32)
os.environ["AIRUPI_ENV"] = "development"
os.environ["AIRUPI_DEMO_ACCOUNTS"] = "0"
os.environ["AIRUPI_VOUCHER_EXPIRY_SECONDS"] = "300"
os.environ["AIRUPI_PER_VOUCHER_CAP"] = "5000"
os.environ["AIRUPI_OFFLINE_LIMIT"] = "50000"
os.environ["AIRUPI_REG_RATE_LIMIT"] = "500"

import server  # noqa: E402


def gen_kp():
    priv = Ed25519PrivateKey.generate()
    pub = base64.b64encode(priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode("ascii")
    return priv, pub


def sign_pop(priv, vpa, pub):
    return base64.b64encode(priv.sign(f"ENROLL:{vpa}:{pub}".encode("utf-8"))).decode("ascii")


def sign_voucher(priv, pub, payer, payee, amt, nonce):
    t = int(time.time())
    exp = t + 300
    msg = f"2|{payer}|{payee}|{amt}|{nonce}|{t}|{exp}".encode("utf-8")
    sig = base64.b64encode(priv.sign(msg)).decode("ascii")
    tx_id = hashlib.sha256(f"2|{payer}|{payee}|{amt}|{nonce}|{t}|{exp}|{pub}|{sig}".encode("utf-8")).hexdigest()
    return {"v": "2", "payer": payer, "payee": payee, "amt": amt, "n": nonce, "t": t, "exp": exp, "pub": pub, "sig": sig, "tx_id": tx_id}


def sign_receipt(m_priv, m_pub, v):
    rt = int(time.time())
    msg = f"RECEIPT|2|{v['tx_id']}|{v['payer']}|{v['payee']}|{v['amt']}|{v['n']}|{rt}|{v['exp']}".encode("utf-8")
    sig = base64.b64encode(m_priv.sign(msg)).decode("ascii")
    return {"v": "2", "type": "receipt", "tx_id": v["tx_id"], "payer": v["payer"], "payee": v["payee"], "amt": v["amt"], "n": v["n"], "t": rt, "voucher_t": v["t"], "exp": v["exp"], "merchant_pub": m_pub, "sig": sig}


def setup_user(username, role, balance):
    c = server.app.test_client()
    priv, pub = gen_kp()
    r = c.post("/api/auth/register", json={"name": username, "username": username, "password": "password123", "upi_pin": "1234"})
    assert r.status_code == 201, r.get_data(as_text=True)
    vpa = f"{username}@airupi"
    with closing(server.get_db()) as db:
        db.execute("UPDATE users SET role = ?, balance = ?, offline_limit = 50000 WHERE username = ?", (role, balance, username))
        db.commit()
    assert c.post("/api/auth/enroll-key", json={"pub_key": pub, "password": "password123", "sig": sign_pop(priv, vpa, pub)}).status_code == 200
    return c, priv, pub, vpa


def main():
    server.init_sync_db()
    p_c, p_priv, p_pub, p_vpa = setup_user("bpayer", "user", 50000)
    m1_c, m1_priv, m1_pub, m1_vpa = setup_user("bmerch1", "merchant", 0)
    m2_c, m2_priv, m2_pub, m2_vpa = setup_user("bmerch2", "merchant", 0)

    # 1. Offline payment crypto cycle latency (target < 5,000 ms)
    t0 = time.perf_counter()
    sample_v = sign_voucher(p_priv, p_pub, p_vpa, m1_vpa, 150, 9001)
    p_msg = f"2|{sample_v['payer']}|{sample_v['payee']}|{sample_v['amt']}|{sample_v['n']}|{sample_v['t']}|{sample_v['exp']}".encode("utf-8")
    p_priv.public_key().verify(base64.b64decode(sample_v["sig"]), p_msg)
    sample_r = sign_receipt(m1_priv, m1_pub, sample_v)
    r_msg = f"RECEIPT|2|{sample_r['tx_id']}|{sample_r['payer']}|{sample_r['payee']}|{sample_r['amt']}|{sample_r['n']}|{sample_r['t']}|{sample_r['exp']}".encode("utf-8")
    m1_priv.public_key().verify(base64.b64decode(sample_r["sig"]), r_msg)
    offline_ms = (time.perf_counter() - t0) * 1000.0

    # 2. 20 legitimate vouchers + 5 double-spend attempts
    legit = [sign_voucher(p_priv, p_pub, p_vpa, m1_vpa, 100, n) for n in range(1, 21)]
    legit_settled = 0
    for v in legit:
        r = sign_receipt(m1_priv, m1_pub, v)
        res = m1_c.post("/api/settlement/submit", json={"voucher": v, "receipt": r})
        if res.status_code == 200 and res.get_json()["status"] == "SETTLED":
            legit_settled += 1
    ds_detected = 0
    for n in range(1, 6):
        dv = sign_voucher(p_priv, p_pub, p_vpa, m2_vpa, 100, n)
        dr = sign_receipt(m2_priv, m2_pub, dv)
        res = m2_c.post("/api/settlement/submit", json={"voucher": dv, "receipt": dr})
        if res.status_code == 409 and res.get_json()["status"] == "DOUBLE_SPEND":
            ds_detected += 1

    # 3. 100-voucher HTTP + atomic SQLite settlement (target < 10,000 ms)
    v100 = [sign_voucher(p_priv, p_pub, p_vpa, m1_vpa, 50, n) for n in range(101, 201)]
    r100 = [sign_receipt(m1_priv, m1_pub, v) for v in v100]
    ts0 = time.perf_counter()
    settled_100 = 0
    for v, r in zip(v100, r100):
        res = m1_c.post("/api/settlement/submit", json={"voucher": v, "receipt": r})
        if res.status_code == 200 and res.get_json()["status"] == "SETTLED":
            settled_100 += 1
    settle_100_ms = (time.perf_counter() - ts0) * 1000.0

    with closing(server.get_db()) as db:
        bals = {r[0]: r[1] for r in db.execute("SELECT username, balance FROM users WHERE username IN ('bpayer','bmerch1','bmerch2')")}

    print("=== Air-UPI Performance & Double-Spend Benchmark ===")
    print(f"Offline crypto exchange (sign+verify+receipt+verify): {offline_ms:.2f} ms (target < 5000 ms) -> {'PASS' if offline_ms < 5000 else 'FAIL'}")
    print(f"20 legitimate vouchers settled: {legit_settled}/20 (0 false positives -> {'PASS' if legit_settled == 20 else 'FAIL'})")
    print(f"5 double-spend attempts detected: {ds_detected}/5 (target 5/5 -> {'PASS' if ds_detected == 5 else 'FAIL'})")
    print(f"100-voucher atomic settlement: {settled_100}/100 in {settle_100_ms:.1f} ms ({settle_100_ms/100:.2f} ms/tx, target < 10000 ms) -> {'PASS' if settled_100 == 100 and settle_100_ms < 10000 else 'FAIL'}")
    print(f"Conservation check: payer={bals['bpayer']}, m1={bals['bmerch1']}, m2={bals['bmerch2']}, sum={sum(bals.values())} (expected 50000)")
    assert offline_ms < 5000 and legit_settled == 20 and ds_detected == 5 and settled_100 == 100 and settle_100_ms < 10000 and sum(bals.values()) == 50000


if __name__ == "__main__":
    main()
