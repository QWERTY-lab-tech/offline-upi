#!/usr/bin/env python3
"""
Air-UPI One-Command Automated Test & Coverage Runner (Team PayPals)

Runs all Phase-1/Phase-2 unit, security, reconciliation, crypto-compatibility,
and end-to-end PWA integration tests against isolated temporary SQLite DBs, and
enforces >= 60% executable statement coverage of server.py using Python's
standard-library `trace` module (no extra test packages required).

Usage:
  python run_tests.py
  python run_tests.py --with-perf
  python run_tests.py --min-coverage 60 --json
"""
import argparse
import ast
import json
import os
import runpy
import secrets
import sys
import tempfile
import time
import trace
import unittest

REPO_DIR = os.path.dirname(os.path.abspath(__file__))
SERVER_PATH = os.path.normcase(os.path.realpath(os.path.join(REPO_DIR, "server.py")))

UNITTEST_MODULES = [
    "test_phase1_security",
    "test_phase2_security",
    "test_secure_sync",
    "test_multiuser",
    "test_server",
    "test_security_audit",
    "test_20_vouchers_reconciliation",
]


def configure_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        reconf = getattr(stream, "reconfigure", None)
        if reconf is not None:
            try:
                reconf(encoding="utf-8", errors="replace")
            except Exception:
                pass


def collect_executable_lines(filepath: str) -> set[int]:
    """Return AST-derived executable statement lines for a Python module,
    excluding docstrings and the `if __name__ == '__main__':` entry block.
    """
    with open(filepath, "r", encoding="utf-8") as fh:
        source = fh.read()
    tree = ast.parse(source, filename=filepath)

    docstring_lines: set[int] = set()
    main_guard_lines: set[int] = set()

    def mark_docstring(node) -> None:
        body = getattr(node, "body", None)
        if body and isinstance(body[0], ast.Expr):
            val = body[0].value
            if isinstance(val, ast.Constant) and isinstance(val.value, str):
                end = getattr(val, "end_lineno", val.lineno)
                docstring_lines.update(range(val.lineno, end + 1))

    mark_docstring(tree)
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            mark_docstring(node)

    for stmt in tree.body:
        if isinstance(stmt, ast.If) and isinstance(stmt.test, ast.Compare):
            left = stmt.test.left
            comparators = stmt.test.comparators
            if (
                isinstance(left, ast.Name)
                and left.id == "__name__"
                and len(comparators) == 1
                and isinstance(comparators[0], ast.Constant)
                and comparators[0].value == "__main__"
            ):
                end = getattr(stmt, "end_lineno", stmt.lineno)
                main_guard_lines.update(range(stmt.lineno, end + 1))

    stmt_lines: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.stmt):
            ln = getattr(node, "lineno", None)
            if ln is not None and ln not in docstring_lines and ln not in main_guard_lines:
                stmt_lines.add(ln)
    return stmt_lines


def run_suite_under_trace(verbose: bool) -> tuple[dict, dict, dict]:
    """Execute unittest suites, crypto compatibility check, and E2E PWA flow
    under stdlib `trace` so server.py coverage reflects all automated tests.
    """
    os.environ["AIRUPI_SECRET_KEY"] = secrets.token_hex(32)
    os.environ["AIRUPI_ENV"] = "development"
    os.environ["AIRUPI_DEMO_ACCOUNTS"] = "1"
    if REPO_DIR not in sys.path:
        sys.path.insert(0, REPO_DIR)

    tracer = trace.Trace(count=True, trace=False)
    unit_result_holder = {}
    compat_holder = {"passed": False, "error": None}
    e2e_holder = {"passed": False, "error": None}

    def execute_all() -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            os.environ["AIRUPI_SYNC_DB"] = os.path.join(tmpdir, "unit_suite.db")
            # Import server first so module-level definitions and route registrations are traced.
            import server  # noqa: F401

            loader = unittest.defaultTestLoader
            suite = loader.loadTestsFromNames(UNITTEST_MODULES)
            runner = unittest.TextTestRunner(stream=sys.stdout, verbosity=2 if verbose else 1)
            res = runner.run(suite)
            unit_result_holder["result"] = res

            # Crypto compatibility check (pure Ed25519 canonical bytes check).
            print("\n--- Running test_crypto_compat.py ---")
            try:
                compat_ns = runpy.run_path(os.path.join(REPO_DIR, "test_crypto_compat.py"), run_name="__main__")
                del compat_ns
                compat_holder["passed"] = True
            except BaseException as exc:
                compat_holder["error"] = f"{type(exc).__name__}: {exc}"
                print(f"[FAIL] test_crypto_compat.py: {compat_holder['error']}")

            # End-to-end PWA & reconciliation integration flow on its own clean DB.
            print("\n--- Running test_e2e_pwa_flow.py ---")
            old_db = os.environ.get("AIRUPI_SYNC_DB")
            os.environ["AIRUPI_SYNC_DB"] = os.path.join(tmpdir, "e2e_pwa.db")
            try:
                import server as srv

                srv._RATE_LIMITER._buckets.clear()
                srv.init_sync_db()
                import test_e2e_pwa_flow

                test_e2e_pwa_flow.run_tests()
                e2e_holder["passed"] = True
            except BaseException as exc:
                e2e_holder["error"] = f"{type(exc).__name__}: {exc}"
                print(f"[FAIL] test_e2e_pwa_flow.py: {e2e_holder['error']}")
            finally:
                if old_db is None:
                    os.environ.pop("AIRUPI_SYNC_DB", None)
                else:
                    os.environ["AIRUPI_SYNC_DB"] = old_db

    tracer.runfunc(execute_all)
    counts = tracer.results().counts

    executed_server_lines: set[int] = set()
    for (filename, lineno), hit_count in counts.items():
        if hit_count > 0:
            norm = os.path.normcase(os.path.realpath(filename))
            if norm == SERVER_PATH:
                executed_server_lines.add(lineno)

    executable_lines = collect_executable_lines(SERVER_PATH)
    covered_lines = executable_lines & executed_server_lines
    total = len(executable_lines)
    covered = len(covered_lines)
    pct = (covered / total * 100.0) if total else 0.0

    unit_res = unit_result_holder["result"]
    unit_info = {
        "total": unit_res.testsRun,
        "passed": unit_res.testsRun - len(unit_res.failures) - len(unit_res.errors) - len(unit_res.skipped),
        "skipped": len(unit_res.skipped),
        "failures": len(unit_res.failures),
        "errors": len(unit_res.errors),
        "ok": unit_res.wasSuccessful(),
    }
    cov_info = {
        "file": "server.py",
        "covered": covered,
        "total": total,
        "percent": round(pct, 1),
    }
    extra = {
        "crypto_compat": compat_holder,
        "e2e_pwa_flow": e2e_holder,
    }
    return unit_info, extra, cov_info


def main() -> int:
    configure_stdio()
    parser = argparse.ArgumentParser(description="Air-UPI one-command test and coverage runner")
    parser.add_argument("--min-coverage", type=float, default=60.0, help="Minimum server.py coverage percent (default: 60)")
    parser.add_argument("--with-perf", action="store_true", help="Also run perf_benchmark.py after tests")
    parser.add_argument("--quiet", action="store_true", help="Use compact unittest output")
    parser.add_argument("--json", action="store_true", help="Print JSON summary at the end")
    args = parser.parse_args()

    t0 = time.perf_counter()
    unit_info, extra, cov_info = run_suite_under_trace(verbose=not args.quiet)
    elapsed_s = round(time.perf_counter() - t0, 2)

    cov_ok = cov_info["percent"] >= args.min_coverage
    perf_ok = True
    perf_report = None
    if args.with_perf:
        print("\n--- Running perf_benchmark.py ---")
        import perf_benchmark

        perf_rc = perf_benchmark.main([])
        perf_ok = perf_rc == 0
        perf_report = {"passed": perf_ok}

    all_ok = (
        unit_info["ok"]
        and extra["crypto_compat"]["passed"]
        and extra["e2e_pwa_flow"]["passed"]
        and cov_ok
        and perf_ok
    )

    summary = {
        "unittest": unit_info,
        "crypto_compat": extra["crypto_compat"],
        "e2e_pwa_flow": extra["e2e_pwa_flow"],
        "coverage": {**cov_info, "min_required": args.min_coverage, "passed": cov_ok},
        "perf": perf_report,
        "elapsed_s": elapsed_s,
        "all_passed": all_ok,
    }

    print("\n" + "=" * 68)
    print("Air-UPI Automated Test & Coverage Summary")
    print("=" * 68)
    print(
        f"[{'PASS' if unit_info['ok'] else 'FAIL'}] Unit & security suite: "
        f"{unit_info['passed']} passed, {unit_info['skipped']} skipped, "
        f"{unit_info['failures']} failed, {unit_info['errors']} errors "
        f"({unit_info['total']} total)"
    )
    print(f"[{'PASS' if extra['crypto_compat']['passed'] else 'FAIL'}] Crypto compatibility: test_crypto_compat.py")
    print(f"[{'PASS' if extra['e2e_pwa_flow']['passed'] else 'FAIL'}] End-to-end PWA flow:  test_e2e_pwa_flow.py")
    print(
        f"[{'PASS' if cov_ok else 'FAIL'}] Backend coverage:     "
        f"{cov_info['covered']}/{cov_info['total']} = {cov_info['percent']:.1f}% "
        f"(server.py, target >= {args.min_coverage:.0f}%)"
    )
    if args.with_perf:
        print(f"[{'PASS' if perf_ok else 'FAIL'}] Performance bench:    perf_benchmark.py")
    print(f"Elapsed: {elapsed_s:.2f} s")
    print("=" * 68)
    print(f"RESULT: {'ALL CHECKS PASSED' if all_ok else 'CHECKS FAILED'}")

    if args.json:
        print("\n" + json.dumps(summary, indent=2))

    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
