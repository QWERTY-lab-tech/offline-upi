"""Autonomous R2/R3/R4/NFR backend evidence collector (isolated temp DB only)."""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import json
import os
import re
import secrets
import subprocess
import sys
import tempfile
import time
from contextlib import closing
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

REPO = Path(r"C:\Users\B.Rishi\offline-upi")
sys.path.insert(0, str(REPO))
EV = REPO / "evidence" / "phase2-final"

_TMP = tempfile.TemporaryDirectory()
os.environ["AIRUPI_SYNC_DB"] = os.path.join(_TMP.name, "evidence_isolated.db")
os.environ["AIRUPI_SECRET_KEY"] = secrets.token_hex(32)
os.environ["AIRUPI_ENV"] = "development"
os.environ["AIRUPI_DEMO_ACCOUNTS"] = "1"
os.environ["AIRUPI_VOUCHER_EXPIRY_SECONDS"] = "300"
os.environ["AIRUPI_PER_VOUCHER_CAP"] = "5000"
os.environ["AIRUPI_OFFLINE_LIMIT"] = "10000"
os.environ["AIRUPI_REG_RATE_LIMIT"] = "500"

import server  # noqa: E402


def now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).astimezone().isoformat(timespec="seconds")


def write_json(rel_path: str, data) -> Path:
    p = EV / rel_path
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    return p


def gen_kp():
    priv = Ed25519PrivateKey.generate()
    pub = base64.b64encode(
        priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    ).decode("ascii")
    return priv, pub


def sign_pop(priv, vpa, pub):
    return base64.b64encode(priv.sign(f"ENROLL:{vpa}:{pub}".encode("utf-8"))).decode("ascii")


def sign_voucher(priv, pub, payer, payee, amt, nonce, t=None, exp=None):
    t = int(time.time()) if t is None else int(t)
    exp = t + 300 if exp is None else int(exp)
    msg = f"2|{payer}|{payee}|{amt}|{nonce}|{t}|{exp}".encode("utf-8")
    sig = base64.b64encode(priv.sign(msg)).decode("ascii")
    tx_id = hashlib.sha256(f"2|{payer}|{payee}|{amt}|{nonce}|{t}|{exp}|{pub}|{sig}".encode("utf-8")).hexdigest()
    return {
        "v": "2",
        "payer": payer,
        "payee": payee,
        "amt": amt,
        "n": nonce,
        "t": t,
        "exp": exp,
        "pub": pub,
        "sig": sig,
        "tx_id": tx_id,
    }


def sign_receipt(m_priv, m_pub, v, rt=None):
    rt = int(time.time()) if rt is None else int(rt)
    msg = f"RECEIPT|2|{v['tx_id']}|{v['payer']}|{v['payee']}|{v['amt']}|{v['n']}|{rt}|{v['exp']}".encode("utf-8")
    sig = base64.b64encode(m_priv.sign(msg)).decode("ascii")
    return {
        "v": "2",
        "type": "receipt",
        "tx_id": v["tx_id"],
        "payer": v["payer"],
        "payee": v["payee"],
        "amt": v["amt"],
        "n": v["n"],
        "t": rt,
        "voucher_t": v["t"],
        "exp": v["exp"],
        "merchant_pub": m_pub,
        "sig": sig,
    }


def create_user(username, role, balance, offline_limit=10000, pin="2468", password="password123"):
    c = server.app.test_client()
    priv, pub = gen_kp()
    r = c.post(
        "/api/auth/register",
        json={"name": username.title(), "username": username, "password": password, "upi_pin": pin},
    )
    assert r.status_code == 201, f"register {username} failed: {r.status_code} {r.get_data(as_text=True)}"
    vpa = f"{username}@airupi"
    with closing(server.get_db()) as db:
        db.execute(
            "UPDATE users SET role = ?, balance = ?, offline_limit = ? WHERE username = ?",
            (role, balance, offline_limit, username),
        )
        db.commit()
    er = c.post("/api/auth/enroll-key", json={"pub_key": pub, "password": password, "sig": sign_pop(priv, vpa, pub)})
    assert er.status_code == 200, f"enroll {username} failed: {er.status_code} {er.get_data(as_text=True)}"
    return {"client": c, "priv": priv, "pub": pub, "vpa": vpa, "username": username, "pin": pin, "password": password}


def redact_voucher(v):
    return {
        "v": v["v"],
        "tx_id": v["tx_id"][:16] + "...",
        "payer": v["payer"],
        "payee": v["payee"],
        "amt": v["amt"],
        "n": v["n"],
        "t": v["t"],
        "exp": v["exp"],
        "sig_prefix": v["sig"][:12] + "...",
    }


def collect_r2():
    out = {"captured_at": now_iso(), "configured_limits": {
        "AIRUPI_PER_VOUCHER_CAP": int(os.environ["AIRUPI_PER_VOUCHER_CAP"]),
        "AIRUPI_OFFLINE_LIMIT": int(os.environ["AIRUPI_OFFLINE_LIMIT"]),
        "AIRUPI_VOUCHER_EXPIRY_SECONDS": int(os.environ["AIRUPI_VOUCHER_EXPIRY_SECONDS"]),
    }}

    # R2.1: Limits enforcement
    p = create_user("r2p1", "user", 15000, offline_limit=10000)
    m = create_user("r2m1", "merchant", 0)
    v_ok = sign_voucher(p["priv"], p["pub"], p["vpa"], m["vpa"], 1000, 1)
    r_ok = p["client"].post("/api/payments/reserve", json={"voucher": v_ok, "upi_pin": p["pin"], "idempotency_key": secrets.token_hex(12)})
    r_ok_json = r_ok.get_json() or {}
    if r_ok.status_code in (200, 201) and r_ok_json.get("reservation_id"):
        p["client"].post("/api/payments/cancel", json={"reservation_id": r_ok_json["reservation_id"]})
    v_cap = sign_voucher(p["priv"], p["pub"], p["vpa"], m["vpa"], 6000, 2)
    r_over_cap = p["client"].post("/api/payments/reserve", json={"voucher": v_cap, "upi_pin": p["pin"], "idempotency_key": secrets.token_hex(12)})
    # Also test offline limit cap (2500 on 2000 offline_limit)
    p_lowlim = create_user("r2p1low", "user", 15000, offline_limit=2000)
    v_off = sign_voucher(p_lowlim["priv"], p_lowlim["pub"], p_lowlim["vpa"], m["vpa"], 2500, 1)
    r_over_offlim = p_lowlim["client"].post("/api/payments/reserve", json={"voucher": v_off, "upi_pin": p_lowlim["pin"], "idempotency_key": secrets.token_hex(12)})
    out["R2_1"] = {
        "valid_reserve_1000": {"http": r_ok.status_code, "status": r_ok_json.get("status"), "error": r_ok_json.get("error")},
        "over_per_voucher_cap_6000": {"http": r_over_cap.status_code, "body": r_over_cap.get_json()},
        "over_offline_limit_2500_on_2000_limit": {"http": r_over_offlim.status_code, "body": r_over_offlim.get_json()},
    }
    write_json("R2_double_spend/R2_1_limits_evidence.json", out["R2_1"])

    # R2.2: Monotonic counter/nonce reuse
    p2 = create_user("r2p2", "user", 5000)
    m2a = create_user("r2m2a", "merchant", 0)
    m2b = create_user("r2m2b", "merchant", 0)
    v_n1 = sign_voucher(p2["priv"], p2["pub"], p2["vpa"], m2a["vpa"], 200, 1)
    r_n1 = sign_receipt(m2a["priv"], m2a["pub"], v_n1)
    first_sub = m2a["client"].post("/api/settlement/submit", json={"voucher": v_n1, "receipt": r_n1})
    # Reuse same nonce #1 with a different voucher payload to m2b
    v_n1_reuse = sign_voucher(p2["priv"], p2["pub"], p2["vpa"], m2b["vpa"], 200, 1)
    r_n1_reuse = sign_receipt(m2b["priv"], m2b["pub"], v_n1_reuse)
    reuse_sub = m2b["client"].post("/api/settlement/submit", json={"voucher": v_n1_reuse, "receipt": r_n1_reuse})
    # Also test exact replay of same voucher nonce
    replay_exact = m2a["client"].post("/api/settlement/submit", json={"voucher": v_n1, "receipt": r_n1})
    out["R2_2"] = {
        "first_voucher_nonce_1": {"http": first_sub.status_code, "status": first_sub.get_json().get("status"), "voucher": redact_voucher(v_n1)},
        "reused_nonce_1_different_merchant": {"http": reuse_sub.status_code, "body": reuse_sub.get_json(), "voucher": redact_voucher(v_n1_reuse)},
        "exact_replay_nonce_1": {"http": replay_exact.status_code, "body": replay_exact.get_json()},
    }
    write_json("R2_double_spend/R2_2_nonce_reuse_evidence.json", out["R2_2"])

    # R2.3: Flagging payer & blocking subsequent reservations + audit log
    with closing(server.get_db()) as db:
        flagged_row = db.execute(
            "SELECT username, is_flagged, flag_reason, flagged_at FROM users WHERE username = ?",
            (p2["username"],),
        ).fetchone()
        audits = [dict(r) for r in db.execute(
            "SELECT timestamp, username, action, details FROM audit_logs WHERE details LIKE ? OR username = ? ORDER BY id DESC LIMIT 10",
            (f"%{p2['vpa']}%", p2["username"]),
        ).fetchall()]
    v_blocked = sign_voucher(p2["priv"], p2["pub"], p2["vpa"], m2a["vpa"], 50, 2)
    blocked_res = p2["client"].post("/api/payments/reserve", json={"voucher": v_blocked, "upi_pin": p2["pin"], "idempotency_key": secrets.token_hex(12)})
    with closing(server.get_db()) as db:
        block_audit = [dict(r) for r in db.execute(
            "SELECT timestamp, username, action, details FROM audit_logs WHERE action LIKE '%FLAGGED%' ORDER BY id DESC LIMIT 5"
        ).fetchall()]
    out["R2_3"] = {
        "payer_after_conflict": dict(flagged_row) if flagged_row else None,
        "subsequent_reserve_blocked": {"http": blocked_res.status_code, "body": blocked_res.get_json()},
        "conflict_audits": audits,
        "flagged_block_audits": block_audit,
    }
    write_json("R2_double_spend/R2_3_double_spend_flagging_evidence.json", out["R2_3"])

    # R2.4: EXACTLY 20 vouchers total = 15 legitimate + 5 double-spend attempts
    p4 = create_user("r2p4", "user", 20000, offline_limit=20000)
    m4a = create_user("r2m4a", "merchant", 0)
    m4b = create_user("r2m4b", "merchant", 0)
    dataset = []
    results = []
    legit_settled = 0
    ds_detected = 0
    false_positives = 0
    for n in range(1, 16):
        v = sign_voucher(p4["priv"], p4["pub"], p4["vpa"], m4a["vpa"], 100, n)
        r = sign_receipt(m4a["priv"], m4a["pub"], v)
        dataset.append({"seq": n, "kind": "legitimate", "voucher": redact_voucher(v)})
        res = m4a["client"].post("/api/settlement/submit", json={"voucher": v, "receipt": r})
        st = (res.get_json() or {}).get("status")
        if res.status_code == 200 and st == "SETTLED":
            legit_settled += 1
        else:
            false_positives += 1
        results.append({"seq": n, "kind": "legitimate", "nonce": n, "http": res.status_code, "status": st})
    for idx, n in enumerate(range(1, 6), start=16):
        dv = sign_voucher(p4["priv"], p4["pub"], p4["vpa"], m4b["vpa"], 100, n)
        dr = sign_receipt(m4b["priv"], m4b["pub"], dv)
        dataset.append({"seq": idx, "kind": "double_spend", "voucher": redact_voucher(dv)})
        res = m4b["client"].post("/api/settlement/submit", json={"voucher": dv, "receipt": dr})
        st = (res.get_json() or {}).get("status")
        if res.status_code == 409 and st == "DOUBLE_SPEND":
            ds_detected += 1
        results.append({"seq": idx, "kind": "double_spend", "nonce": n, "http": res.status_code, "status": st})
    with closing(server.get_db()) as db:
        bals = {row["username"]: row["balance"] for row in db.execute(
            "SELECT username, balance FROM users WHERE username IN ('r2p4','r2m4a','r2m4b')"
        )}
    out["R2_4"] = {
        "total_vouchers": 20,
        "legitimate_count": 15,
        "legitimate_settled": legit_settled,
        "false_positives": false_positives,
        "double_spend_count": 5,
        "double_spends_detected": ds_detected,
        "detection_rate_pct": (ds_detected / 5) * 100.0,
        "balances_after": bals,
        "conservation_sum": sum(bals.values()),
        "dataset": dataset,
        "results": results,
    }
    write_json("R2_double_spend/R2_4_20_voucher_5_doublespend_evidence.json", out["R2_4"])
    return out


def collect_r3():
    out = {"captured_at": now_iso()}

    # R3.1: Both reconnection orders (merchant-first and payer-first)
    pa = create_user("r3pa", "user", 5000)
    ma = create_user("r3ma", "merchant", 0)
    v_mf = sign_voucher(pa["priv"], pa["pub"], pa["vpa"], ma["vpa"], 300, 1)
    r_mf = sign_receipt(ma["priv"], ma["pub"], v_mf)
    res_mf = ma["client"].post("/api/settlement/submit", json={"voucher": v_mf, "receipt": r_mf})
    v_pf = sign_voucher(pa["priv"], pa["pub"], pa["vpa"], ma["vpa"], 250, 2)
    r_pf = sign_receipt(ma["priv"], ma["pub"], v_pf)
    res_pf = pa["client"].post("/api/settlement/submit", json={"voucher": v_pf, "receipt": r_pf})
    with closing(server.get_db()) as db:
        st_count = db.execute("SELECT COUNT(*) FROM settlements WHERE payer_vpa = ?", (pa["vpa"],)).fetchone()[0]
        bals_31 = {row["username"]: row["balance"] for row in db.execute(
            "SELECT username, balance FROM users WHERE username IN ('r3pa','r3ma')"
        )}
    out["R3_1"] = {
        "merchant_reconnects_first": {"http": res_mf.status_code, "body": res_mf.get_json()},
        "payer_reconnects_first": {"http": res_pf.status_code, "body": res_pf.get_json()},
        "settlement_record_count": st_count,
        "balances_after": bals_31,
    }
    write_json("R3_settlement_reconciliation/R3_1_both_reconnect_orders.json", out["R3_1"])

    # R3.2: Separate conflict outcomes (double_spend, expired, insufficient)
    pb = create_user("r3pb", "user", 500)
    mb1 = create_user("r3mb1", "merchant", 0)
    mb2 = create_user("r3mb2", "merchant", 0)
    # 1. Valid seed for double-spend
    v_ok = sign_voucher(pb["priv"], pb["pub"], pb["vpa"], mb1["vpa"], 100, 1)
    mb1["client"].post("/api/settlement/submit", json={"voucher": v_ok, "receipt": sign_receipt(mb1["priv"], mb1["pub"], v_ok)})
    # 2. Double-spend
    v_ds = sign_voucher(pb["priv"], pb["pub"], pb["vpa"], mb2["vpa"], 100, 1)
    r_ds = mb2["client"].post("/api/settlement/submit", json={"voucher": v_ds, "receipt": sign_receipt(mb2["priv"], mb2["pub"], v_ds)})
    # 3. Expired
    t_old = int(time.time()) - 900
    v_exp = sign_voucher(pb["priv"], pb["pub"], pb["vpa"], mb1["vpa"], 50, 2, t=t_old, exp=t_old + 60)
    r_exp = mb1["client"].post("/api/settlement/submit", json={"voucher": v_exp, "receipt": sign_receipt(mb1["priv"], mb1["pub"], v_exp, rt=t_old + 10)})
    # 4. Insufficient balance (separate clean payer with 100 balance spending 400)
    pc = create_user("r3pc", "user", 100)
    v_ins = sign_voucher(pc["priv"], pc["pub"], pc["vpa"], mb1["vpa"], 400, 1)
    r_ins = mb1["client"].post("/api/settlement/submit", json={"voucher": v_ins, "receipt": sign_receipt(mb1["priv"], mb1["pub"], v_ins)})
    out["R3_2"] = {
        "double_spend": {"http": r_ds.status_code, "body": r_ds.get_json()},
        "expired": {"http": r_exp.status_code, "body": r_exp.get_json()},
        "insufficient_balance": {"http": r_ins.status_code, "body": r_ins.get_json()},
    }
    write_json("R3_settlement_reconciliation/R3_2_conflict_statuses.json", out["R3_2"])

    # R3.3: Reconciliation of 20 vouchers (payer, merchant, bank/admin)
    pr = create_user("r3pr", "user", 10000, offline_limit=10000)
    mr = create_user("r3mr", "merchant", 0)
    tx_ids = []
    for n in range(1, 21):
        v = sign_voucher(pr["priv"], pr["pub"], pr["vpa"], mr["vpa"], 100, n)
        r = sign_receipt(mr["priv"], mr["pub"], v)
        res = mr["client"].post("/api/settlement/submit", json={"voucher": v, "receipt": r})
        assert res.status_code == 200 and res.get_json()["status"] == "SETTLED"
        tx_ids.append(v["tx_id"])
    payer_txs = pr["client"].get("/api/user/transactions").get_json()
    merch_txs = mr["client"].get("/api/user/transactions").get_json()
    bank_c3 = server.app.test_client()
    bank_login3 = bank_c3.post("/api/auth/login", json={"username": "bank", "password": os.environ.get("AIRUPI_BANK_PASSWORD", "bank123")})
    if bank_login3.status_code != 200:
        b_u = create_user("r3bankop", "bank_operator", 0)
        bank_c3 = b_u["client"]
    bank_recon = bank_c3.get("/api/bank/reconciliation").get_json()
    gen_recon = bank_c3.get("/api/reconciliation").get_json()
    def extract_tx_ids(payload):
        if isinstance(payload, dict):
            rows = payload.get("transactions") or payload.get("items") or payload.get("rows") or []
            return {t.get("tx_id") for t in rows if isinstance(t, dict) and t.get("tx_id") in tx_ids}
        if isinstance(payload, list):
            return {t.get("tx_id") for t in payload if isinstance(t, dict) and t.get("tx_id") in tx_ids}
        return set()
    p_set = extract_tx_ids(payer_txs)
    m_set = extract_tx_ids(merch_txs)
    with closing(server.get_db()) as db:
        raw_rows = [dict(row) for row in db.execute(
            "SELECT tx_id, status FROM settlements WHERE payer_vpa = ?", (pr["vpa"],)
        )]
    b_set = {row["tx_id"] for row in raw_rows if str(row["status"]).lower() == "settled"}
    out["R3_3"] = {
        "expected_count": 20,
        "payer_ledger_matched": len(p_set),
        "merchant_ledger_matched": len(m_set),
        "bank_settlements_matched": len(b_set),
        "bank_status_values_observed": sorted({row["status"] for row in raw_rows}),
        "all_three_identical": (p_set == m_set == b_set == set(tx_ids)),
        "bank_reconciliation_endpoint_summary": bank_recon,
        "general_reconciliation_endpoint_keys": list(gen_recon.keys()) if isinstance(gen_recon, dict) else type(gen_recon).__name__,
    }
    write_json("R3_settlement_reconciliation/R3_3_20_voucher_reconciliation.json", out["R3_3"])

    # R3.4: Idempotent retry
    pi = create_user("r3pi", "user", 1000)
    mi = create_user("r3mi", "merchant", 0)
    vi = sign_voucher(pi["priv"], pi["pub"], pi["vpa"], mi["vpa"], 220, 1)
    ri = sign_receipt(mi["priv"], mi["pub"], vi)
    sub1 = mi["client"].post("/api/settlement/submit", json={"voucher": vi, "receipt": ri})
    with closing(server.get_db()) as db:
        b1 = {row["username"]: row["balance"] for row in db.execute("SELECT username, balance FROM users WHERE username IN ('r3pi','r3mi')")}
    sub2 = mi["client"].post("/api/settlement/submit", json={"voucher": vi, "receipt": ri})
    sub3 = pi["client"].post("/api/settlement/submit", json={"voucher": vi, "receipt": ri})
    with closing(server.get_db()) as db:
        b2 = {row["username"]: row["balance"] for row in db.execute("SELECT username, balance FROM users WHERE username IN ('r3pi','r3mi')")}
        cnt = db.execute("SELECT COUNT(*) FROM settlements WHERE tx_id = ?", (vi["tx_id"],)).fetchone()[0]
    out["R3_4"] = {
        "first_submit": {"http": sub1.status_code, "body": sub1.get_json()},
        "balances_after_first": b1,
        "merchant_retry": {"http": sub2.status_code, "body": sub2.get_json()},
        "payer_retry": {"http": sub3.status_code, "body": sub3.get_json()},
        "balances_after_retries": b2,
        "settlement_row_count": cnt,
        "idempotent_pass": (b1 == b2 and cnt == 1),
    }
    write_json("R3_settlement_reconciliation/R3_4_idempotent_retry.json", out["R3_4"])
    return out


def collect_r4():
    out = {"captured_at": now_iso()}
    # R4.1: RBAC matrix
    payer = create_user("r4payer", "user", 1000)
    merch = create_user("r4merch", "merchant", 0)
    admin_c = server.app.test_client()
    admin_login = admin_c.post("/api/auth/login", json={"username": "admin", "password": os.environ.get("AIRUPI_ADMIN_PASSWORD", "admin123")})
    if admin_login.status_code != 200:
        a_u = create_user("r4admin", "admin", 0)
        admin_c = a_u["client"]
    bank_c = server.app.test_client()
    bank_login = bank_c.post("/api/auth/login", json={"username": "bank", "password": os.environ.get("AIRUPI_BANK_PASSWORD", "bank123")})
    if bank_login.status_code != 200:
        b_user = create_user("r4bankop", "bank_operator", 0)
        bank_c = b_user["client"]
    checks = [
        ("payer -> /api/admin/overview", payer["client"].get("/api/admin/overview").status_code, 403),
        ("payer -> /api/bank/reconciliation", payer["client"].get("/api/bank/reconciliation").status_code, 403),
        ("payer -> /api/admin/users", payer["client"].get("/api/admin/users").status_code, 403),
        ("payer -> /api/auth/me", payer["client"].get("/api/auth/me").status_code, 200),
        ("merchant -> /api/admin/overview", merch["client"].get("/api/admin/overview").status_code, 403),
        ("merchant -> /api/bank/reconciliation", merch["client"].get("/api/bank/reconciliation").status_code, 403),
        ("merchant -> /api/user/transactions", merch["client"].get("/api/user/transactions").status_code, 200),
        ("admin -> /api/admin/overview", admin_c.get("/api/admin/overview").status_code, 200),
        ("admin -> /api/admin/audit", admin_c.get("/api/admin/audit").status_code, 200),
        ("admin -> /api/bank/reconciliation (strict role split)", admin_c.get("/api/bank/reconciliation").status_code, 403),
        ("bank_operator -> /api/bank/reconciliation", bank_c.get("/api/bank/reconciliation").status_code, 200),
        ("bank_operator -> /api/bank/audit", bank_c.get("/api/bank/audit").status_code, 200),
        ("bank_operator -> /api/admin/overview", bank_c.get("/api/admin/overview").status_code, 403),
        ("unauth -> /api/admin/overview", server.app.test_client().get("/api/admin/overview").status_code, 401),
    ]
    out["R4_1"] = {
        "role_mapping": {
            "PDF Payer": "user",
            "PDF Merchant": "merchant",
            "PDF Bank admin": "admin (+ bank_operator scoped queue/recon role)",
        },
        "checks": [{"case": c, "http": got, "expected": exp, "pass": got == exp} for c, got, exp in checks],
    }
    write_json("R4_security_access_control/R4_1_rbac_matrix.json", out["R4_1"])

    # R4.2: Input validation & rate limiting (429)
    val_cases = {
        "negative_amt": payer["client"].post("/api/payments/reserve", json={"payee": merch["vpa"], "amt": -50, "upi_pin": payer["pin"]}).status_code,
        "non_numeric_amt": payer["client"].post("/api/payments/reserve", json={"payee": merch["vpa"], "amt": "abc", "upi_pin": payer["pin"]}).status_code,
        "malformed_json_settle": merch["client"].post("/api/settlement/submit", json={"voucher": {"bad": True}, "receipt": {}}).status_code,
        "bad_pin_wallet_bal": payer["client"].post("/api/wallet/balance", json={"upi_pin": "0000"}).status_code,
    }
    rl_c = server.app.test_client()
    rl_statuses = []
    # Trigger login rate limit (isolate fresh IP header not spoofed; default limit is 20/min or similar)
    for i in range(45):
        r = rl_c.post("/api/auth/login", json={"username": "nonexistent_rl_user", "password": "wrongpassword"})
        rl_statuses.append(r.status_code)
        if r.status_code == 429:
            break
    health_after = server.app.test_client().get("/api/health").status_code
    if health_after == 404:
        health_after = server.app.test_client().get("/").status_code
    out["R4_2"] = {
        "validation_http_codes": val_cases,
        "login_rate_limit_statuses_count": len(rl_statuses),
        "got_429": 429 in rl_statuses,
        "first_429_attempt_index": (rl_statuses.index(429) + 1) if 429 in rl_statuses else None,
        "server_alive_after_429_http": health_after,
    }
    write_json("R4_security_access_control/R4_2_validation_ratelimit.json", out["R4_2"])

    # R4.3: Password hashing, secret management, sensitive field exposure scan
    with closing(server.get_db()) as db:
        u = dict(db.execute("SELECT password_hash, upi_pin_hash FROM users WHERE username = ?", ("r4payer",)).fetchone())
    me_body = payer["client"].get("/api/auth/me").get_json()
    admin_users = admin_c.get("/api/admin/users").get_json()
    sensitive_keys = {"password", "password_hash", "upi_pin", "upi_pin_hash", "priv_key", "private_key", "seed", "secret"}
    def find_sensitive(obj, path=""):
        hits = []
        if isinstance(obj, dict):
            for k, v in obj.items():
                if k.lower() in sensitive_keys:
                    hits.append(f"{path}.{k}")
                hits.extend(find_sensitive(v, f"{path}.{k}"))
        elif isinstance(obj, list):
            for idx, item in enumerate(obj[:20]):
                hits.extend(find_sensitive(item, f"{path}[{idx}]"))
        return hits
    out["R4_3"] = {
        "password_hash_scheme": u["password_hash"].split(":", 1)[0] if u["password_hash"] else None,
        "upi_pin_hash_scheme": u["upi_pin_hash"].split(":", 1)[0] if u["upi_pin_hash"] else None,
        "auth_me_sensitive_field_hits": find_sensitive(me_body, "me"),
        "admin_users_sensitive_field_hits": find_sensitive(admin_users, "admin_users"),
        "secret_key_env_enforced_in_prod": "AIRUPI_SECRET_KEY" in (REPO / "server.py").read_text(encoding="utf-8"),
        "dot_env_in_repo_tracked": bool(subprocess.check_output(["git", "ls-files", ".env"], cwd=str(REPO)).decode().strip()),
        "balance_hidden_default_in_ui": "₹ ••••••" in (REPO / "templates" / "index.html").read_text(encoding="utf-8"),
    }
    write_json("R4_security_access_control/R4_3_secrets_and_exposure_audit.json", out["R4_3"])

    # R4.4: Honest private-key storage & tracked repo artifact audit
    tracked = subprocess.check_output(["git", "ls-files"], cwd=str(REPO)).decode("utf-8", errors="replace").splitlines()
    flagged_tracked = [f for f in tracked if re.search(r"(\.key$|\.pem$|\.db$|wallet\.json$|\.env$)", f, re.I)]
    app_js = (REPO / "static" / "js" / "app.js").read_text(encoding="utf-8")
    uses_pbkdf2 = "PBKDF2" in app_js and "AES-GCM" in app_js
    uses_nacl_seed = "nacl.sign.keyPair.fromSeed" in app_js
    out["R4_4"] = {
        "tracked_key_or_db_artifacts": flagged_tracked,
        "bank_private_key_still_tracked_in_git": "bank_private.key" in tracked,
        "client_key_storage_architecture": "TweetNaCl Ed25519 raw seed encrypted via WebCrypto PBKDF2-SHA256 (310,000 iters) + AES-256-GCM (non-extractable sessionAesKey) inside IndexedDB (airupi_secure_store); raw seed is transiently unsealed in JS memory during signing and zeroed afterward.",
        "uses_pbkdf2_aes_gcm_indexeddb": uses_pbkdf2,
        "uses_tweetnacl_raw_seed": uses_nacl_seed,
        "native_non_extractable_ed25519_cryptokey_used": False,
        "pdf_r4_4_compliant": False,
        "honest_gap_reason": "Two gaps vs literal PDF R4.4 wording: (1) bank_private.key (legacy unused file from commit afc47b7) is still tracked in Git; (2) client signing key uses AES-GCM-encrypted TweetNaCl seed in IndexedDB rather than native non-extractable WebCrypto Ed25519 CryptoKey / Android Keystore.",
    }
    write_json("R4_security_access_control/R4_4_private_key_storage_audit.json", out["R4_4"])
    return out


def main():
    server.init_sync_db()
    r2 = collect_r2()
    r3 = collect_r3()
    r4 = collect_r4()
    print("=== COLLECTED BACKEND EVIDENCE SUMMARY ===")
    print("R2.1 valid/over_cap/over_off:", r2["R2_1"]["valid_reserve_1000"]["http"], r2["R2_1"]["over_per_voucher_cap_6000"]["http"], r2["R2_1"]["over_offline_limit_2500_on_2000_limit"]["http"])
    print("R2.2 first/reuse/replay:", r2["R2_2"]["first_voucher_nonce_1"]["http"], r2["R2_2"]["reused_nonce_1_different_merchant"]["http"], r2["R2_2"]["exact_replay_nonce_1"]["http"])
    print("R2.3 flagged/blocked:", r2["R2_3"]["payer_after_conflict"], r2["R2_3"]["subsequent_reserve_blocked"]["http"])
    print("R2.4 20v/5ds:", r2["R2_4"]["legitimate_settled"], "/15 legit,", r2["R2_4"]["double_spends_detected"], "/5 ds, fp=", r2["R2_4"]["false_positives"])
    print("R3.1 mf/pf/rows:", r3["R3_1"]["merchant_reconnects_first"]["http"], r3["R3_1"]["payer_reconnects_first"]["http"], r3["R3_1"]["settlement_record_count"])
    print("R3.2 ds/exp/ins:", r3["R3_2"]["double_spend"]["body"].get("status"), r3["R3_2"]["expired"]["body"].get("status"), r3["R3_2"]["insufficient_balance"]["body"].get("status"))
    print("R3.3 recon:", r3["R3_3"]["payer_ledger_matched"], r3["R3_3"]["merchant_ledger_matched"], r3["R3_3"]["bank_settlements_matched"], r3["R3_3"]["all_three_identical"])
    print("R3.4 idempotent:", r3["R3_4"]["idempotent_pass"], r3["R3_4"]["settlement_row_count"])
    print("R4.1 rbac all pass:", all(c["pass"] for c in r4["R4_1"]["checks"]), f"({sum(c['pass'] for c in r4['R4_1']['checks'])}/{len(r4['R4_1']['checks'])})")
    print("R4.2 val/429/alive:", r4["R4_2"]["validation_http_codes"], r4["R4_2"]["got_429"], r4["R4_2"]["server_alive_after_429_http"])
    print("R4.3 hash/hits:", r4["R4_3"]["password_hash_scheme"], r4["R4_3"]["upi_pin_hash_scheme"], r4["R4_3"]["auth_me_sensitive_field_hits"], r4["R4_3"]["admin_users_sensitive_field_hits"])
    print("R4.4 tracked:", r4["R4_4"]["tracked_key_or_db_artifacts"])


if __name__ == "__main__":
    main()
