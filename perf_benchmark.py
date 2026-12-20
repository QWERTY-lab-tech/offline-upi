#!/usr/bin/env python3
"""
Air-UPI NFR Performance Benchmark (Team PayPals)

Verifies both NFR-1 thresholds against real crypto + Flask/SQLite settlement:
  1. Offline payment cryptographic cycle (sign v2 voucher + offline verify +
     sign merchant receipt + offline verify receipt) completes in < 5.0 seconds.
  2. Settling 100 signed v2 vouchers via POST /api/settlement/submit on a fresh
     SQLite WAL database (with full double-signature verification, atomic debit/
     credit, and balanced double-entry ledger writes) completes in < 10.0 seconds.

Note: Benchmark 1 measures the pure cryptographic offline cycle, excluding human
QR aiming/camera latency on mobile hardware.

Usage:
  python perf_benchmark.py
  python perf_benchmark.py --vouchers 100 --crypto-runs 100 --json
"""
import argparse
import base64
import hashlib
import json
import os
import secrets
import sys
import tempfile
import time
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

OFFLINE_THRESHOLD_S = 5.0
SETTLEMENT_THRESHOLD_S = 10.0
DEFAULT_VOUCHERS = 100
DEFAULT_CRYPTO_RUNS = 100
VOUCHER_AMT = 10


def percentile(sorted_vals, pct):
    if not sorted_vals:
        return 0.0
    idx = int(round((pct / 100.0) * (len(sorted_vals) - 1)))
    idx = max(0, min(len(sorted_vals) - 1, idx))
    return sorted_vals[idx]


def demo_priv(username: str) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(
        hashlib.sha256(f"airupi_seed_{username}".encode("utf-8")).digest()
    )


def build_v2_voucher(priv: Ed25519PrivateKey, payer: str, payee: str, amt: int, nonce: int, now_ts: int):
    exp = now_ts + 300
    pub_b64 = base64.b64encode(priv.public_key().public_bytes_raw()).decode("ascii")
    canonical = f"2|{payer}|{payee}|{amt}|{nonce}|{now_ts}|{exp}".encode("utf-8")
    sig_b64 = base64.b64encode(priv.sign(canonical)).decode("ascii")
    payload = f"2|{payer}|{payee}|{amt}|{nonce}|{now_ts}|{exp}|{pub_b64}|{sig_b64}"
    tx_id = hashlib.sha256(payload.encode("utf-8")).hexdigest()
    return {
        "v": "2",
        "payer": payer,
        "payee": payee,
        "amt": amt,
        "n": nonce,
        "t": now_ts,
        "exp": exp,
        "pub": pub_b64,
        "sig": sig_b64,
        "tx_id": tx_id,
    }


def verify_v2_voucher_offline(voucher: dict) -> None:
    pub_raw = base64.b64decode(voucher["pub"], validate=True)
    sig_raw = base64.b64decode(voucher["sig"], validate=True)
    canonical = (
        f"2|{voucher['payer']}|{voucher['payee']}|{voucher['amt']}|"
        f"{voucher['n']}|{voucher['t']}|{voucher['exp']}"
    ).encode("utf-8")
    Ed25519PublicKey.from_public_bytes(pub_raw).verify(sig_raw, canonical)


def build_v2_receipt(m_priv: Ed25519PrivateKey, voucher: dict, now_ts: int):
    mpub_b64 = base64.b64encode(m_priv.public_key().public_bytes_raw()).decode("ascii")
    canonical = (
        f"RECEIPT|2|{voucher['tx_id']}|{voucher['payer']}|{voucher['payee']}|"
        f"{voucher['amt']}|{voucher['n']}|{now_ts}|{voucher['exp']}"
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
        "t": now_ts,
        "voucher_t": voucher["t"],
        "exp": voucher["exp"],
        "merchant_pub": mpub_b64,
        "sig": sig_b64,
    }


def verify_v2_receipt_offline(receipt: dict) -> None:
    pub_raw = base64.b64decode(receipt["merchant_pub"], validate=True)
    sig_raw = base64.b64decode(receipt["sig"], validate=True)
    canonical = (
        f"RECEIPT|2|{receipt['tx_id']}|{receipt['payer']}|{receipt['payee']}|"
        f"{receipt['amt']}|{receipt['n']}|{receipt['t']}|{receipt['exp']}"
    ).encode("utf-8")
    Ed25519PublicKey.from_public_bytes(pub_raw).verify(sig_raw, canonical)


def benchmark_offline_crypto(runs: int) -> dict:
    s_priv = demo_priv("sender")
    m_priv = demo_priv("merchant")
    now_ts = int(time.time())
    samples_ms = []
    for i in range(1, runs + 1):
        t0 = time.perf_counter()
        v = build_v2_voucher(s_priv, "sender@airupi", "merchant@airupi", VOUCHER_AMT, 900000 + i, now_ts)
        verify_v2_voucher_offline(v)
        rc = build_v2_receipt(m_priv, v, now_ts)
        verify_v2_receipt_offline(rc)
        samples_ms.append((time.perf_counter() - t0) * 1000.0)
    samples_sorted = sorted(samples_ms)
    avg_ms = sum(samples_ms) / len(samples_ms)
    p95_ms = percentile(samples_sorted, 95)
    max_ms = samples_sorted[-1]
    passed = (p95_ms / 1000.0) < OFFLINE_THRESHOLD_S and (max_ms / 1000.0) < OFFLINE_THRESHOLD_S
    return {
        "runs": runs,
        "avg_ms": round(avg_ms, 3),
        "p95_ms": round(p95_ms, 3),
        "max_ms": round(max_ms, 3),
        "threshold_s": OFFLINE_THRESHOLD_S,
        "passed": passed,
    }


def benchmark_settlement(voucher_count: int) -> dict:
    if not os.environ.get("AIRUPI_SECRET_KEY") or len(os.environ["AIRUPI_SECRET_KEY"]) < 32:
        os.environ["AIRUPI_SECRET_KEY"] = secrets.token_hex(32)
    os.environ["AIRUPI_ENV"] = "development"
    os.environ["AIRUPI_DEMO_ACCOUNTS"] = "1"

    old_db = os.environ.get("AIRUPI_SYNC_DB")
    tmpdir = tempfile.TemporaryDirectory()
    try:
        os.environ["AIRUPI_SYNC_DB"] = os.path.join(tmpdir.name, "perf_bench.db")
        import server

        server._RATE_LIMITER._buckets.clear()
        server.init_sync_db()

        needed_balance = voucher_count * VOUCHER_AMT + 10000
        conn = server.get_db()
        conn.execute(
            "UPDATE users SET balance = ?, offline_limit = ?, key_bound = 1, is_flagged = 0 WHERE username = 'sender'",
            (needed_balance, needed_balance),
        )
        conn.execute("UPDATE users SET balance = 0, key_bound = 1 WHERE username = 'merchant'")
        conn.commit()
        conn.close()

        s_priv = demo_priv("sender")
        m_priv = demo_priv("merchant")
        now_ts = int(time.time())
        packages = []
        for n in range(1, voucher_count + 1):
            v = build_v2_voucher(s_priv, "sender@airupi", "merchant@airupi", VOUCHER_AMT, n, now_ts)
            rc = build_v2_receipt(m_priv, v, now_ts)
            packages.append({"voucher": v, "receipt": rc, "deviceId": "PERF-BENCH"})

        merchant_c = server.app.test_client()
        login_res = merchant_c.post("/api/auth/login", json={"username": "merchant", "password": "merchant123"})
        if login_res.status_code != 200:
            raise RuntimeError(f"Merchant login failed: {login_res.status_code} {login_res.get_data(as_text=True)}")

        admin_c = server.app.test_client()
        admin_login = admin_c.post("/api/auth/login", json={"username": "admin", "password": "admin123"})
        if admin_login.status_code != 200:
            raise RuntimeError(f"Admin login failed: {admin_login.status_code} {admin_login.get_data(as_text=True)}")

        settled = 0
        latencies_ms = []
        t_start = time.perf_counter()
        for idx, pkg in enumerate(packages, start=1):
            req_t0 = time.perf_counter()
            res = merchant_c.post("/api/settlement/submit", json=pkg)
            latencies_ms.append((time.perf_counter() - req_t0) * 1000.0)
            body = res.get_json() or {}
            if res.status_code != 200 or body.get("status") != "SETTLED":
                raise RuntimeError(f"Voucher #{idx} failed: HTTP {res.status_code} {body}")
            settled += 1
        total_s = time.perf_counter() - t_start

        ledger = admin_c.get("/api/admin/ledger").get_json() or {}
        expected_paise = voucher_count * VOUCHER_AMT * 100
        ledger_ok = (
            bool(ledger.get("balanced"))
            and ledger.get("total_debits_paise") == expected_paise
            and ledger.get("total_credits_paise") == expected_paise
        )

        conn = server.get_db()
        sender_bal = conn.execute("SELECT balance FROM users WHERE username = 'sender'").fetchone()["balance"]
        merchant_bal = conn.execute("SELECT balance FROM users WHERE username = 'merchant'").fetchone()["balance"]
        conn.close()
        balances_ok = (
            sender_bal == needed_balance - (voucher_count * VOUCHER_AMT)
            and merchant_bal == voucher_count * VOUCHER_AMT
        )

        lat_sorted = sorted(latencies_ms)
        avg_ms = sum(latencies_ms) / len(latencies_ms)
        p95_ms = percentile(lat_sorted, 95)
        throughput = voucher_count / total_s if total_s > 0 else 0.0
        # Enforce the 10s NFR target strictly when benchmarking 100 vouchers (scales linearly otherwise for quick smoke runs).
        threshold_s = SETTLEMENT_THRESHOLD_S if voucher_count == 100 else (SETTLEMENT_THRESHOLD_S * voucher_count / 100.0)
        passed = settled == voucher_count and ledger_ok and balances_ok and total_s < threshold_s

        return {
            "vouchers": voucher_count,
            "settled": settled,
            "total_s": round(total_s, 3),
            "avg_ms": round(avg_ms, 2),
            "p95_ms": round(p95_ms, 2),
            "vouchers_per_sec": round(throughput, 1),
            "ledger_balanced": ledger_ok,
            "balances_ok": balances_ok,
            "threshold_s": round(threshold_s, 3),
            "passed": passed,
        }
    finally:
        if old_db is None:
            os.environ.pop("AIRUPI_SYNC_DB", None)
        else:
            os.environ["AIRUPI_SYNC_DB"] = old_db
        tmpdir.cleanup()


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Air-UPI NFR performance benchmark")
    parser.add_argument("--vouchers", type=int, default=DEFAULT_VOUCHERS, help="Number of vouchers to settle (default: 100)")
    parser.add_argument("--crypto-runs", type=int, default=DEFAULT_CRYPTO_RUNS, help="Offline crypto cycle iterations (default: 100)")
    parser.add_argument("--json", action="store_true", help="Output JSON summary")
    args = parser.parse_args(argv)

    if args.vouchers < 1 or args.crypto_runs < 1:
        print("Error: --vouchers and --crypto-runs must be positive integers.", file=sys.stderr)
        return 2

    crypto = benchmark_offline_crypto(args.crypto_runs)
    settlement = benchmark_settlement(args.vouchers)
    all_passed = crypto["passed"] and settlement["passed"]

    report = {
        "offline_crypto": crypto,
        "settlement": settlement,
        "all_passed": all_passed,
    }

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print("=" * 68)
        print("Air-UPI NFR Performance Benchmark")
        print("=" * 68)
        print(
            f"[{'PASS' if crypto['passed'] else 'FAIL'}] Offline crypto cycle ({crypto['runs']} runs): "
            f"avg {crypto['avg_ms']:.3f} ms | p95 {crypto['p95_ms']:.3f} ms | max {crypto['max_ms']:.3f} ms "
            f"(target < {crypto['threshold_s']:.1f} s)"
        )
        print(
            f"[{'PASS' if settlement['passed'] else 'FAIL'}] Settlement ({settlement['settled']}/{settlement['vouchers']} settled): "
            f"total {settlement['total_s']:.3f} s | avg {settlement['avg_ms']:.2f} ms/voucher | "
            f"p95 {settlement['p95_ms']:.2f} ms | {settlement['vouchers_per_sec']:.1f} tx/s "
            f"(target < {settlement['threshold_s']:.1f} s)"
        )
        print(
            f"       Integrity: ledger_balanced={settlement['ledger_balanced']}, "
            f"balances_ok={settlement['balances_ok']}"
        )
        print("-" * 68)
        print("Note: Offline benchmark measures pure Ed25519 sign + verify + receipt")
        print("      sign + verify (excluding human camera/QR aiming time).")
        print("=" * 68)
        print(f"RESULT: {'ALL BENCHMARKS PASSED' if all_passed else 'BENCHMARK FAILED'}")

    return 0 if all_passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
