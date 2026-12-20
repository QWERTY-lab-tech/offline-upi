"""
Single-command Air-UPI test runner with optional Playwright browser suites and
stdlib `trace` line-coverage measurement for server.py (zero extra packages).

Usage:
  .\\.venv\\Scripts\\python.exe run_all_tests.py
  .\\.venv\\Scripts\\python.exe run_all_tests.py --browser
  .\\.venv\\Scripts\\python.exe run_all_tests.py --coverage
"""
import argparse
import ast
import os
import subprocess
import sys
import trace
import unittest

API_MODULES = [
    "test_rbac_and_ui.RbacAndSecurityApiTests",
    "test_phase1_security",
    "test_phase2_security",
    "test_phase2_final_requirements.Phase2FinalRequirementsTests",
    "test_secure_sync",
    "test_multiuser",
    "test_server",
    "test_mc2_flows",
    "test_key_enrollment.KeyEnrollmentApiTests",
    "test_targeted_fixes.ReceiverKeyValidationTests",
    "test_state_machine_matrix.StateMachineMatrixTests.test_01_clock_skew_alignment_and_concurrent_settlement_api",
]

BROWSER_MODULES = [
    "test_rbac_and_ui.MultiRoleUiAndThemeBrowserTests",
    "test_phase2_final_requirements.R5AccessibilityAndOnboardingBrowserTests",
    "test_targeted_fixes.BalancePrivacyBrowserTests",
    "test_key_enrollment.KeyEnrollmentBrowserTests",
    "test_receipt_qr_roundtrip.ReceiptQrRoundTripBrowserTests",
    "test_mc2_two_device_browser.Mc2TwoDeviceBrowserTests",
    "test_two_device_phase2_browser.TwoDeviceAndPhase2BrowserTests",
    "test_state_machine_matrix.StateMachineMatrixTests.test_02_full_a_to_t_browser_state_machine_matrix",
]


def executable_statement_lines(path):
    with open(path, "r", encoding="utf-8") as fh:
        tree = ast.parse(fh.read(), filename=path)
    lines = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.stmt) and not isinstance(node, (ast.Pass, ast.Expr)):
            if hasattr(node, "lineno"):
                lines.add(node.lineno)
        elif isinstance(node, ast.Expr):
            # Exclude docstrings/bare string constants
            if not (isinstance(node.value, ast.Constant) and isinstance(node.value.value, str)):
                lines.add(node.lineno)
    return lines


def run_unittest_targets(targets, with_coverage=False):
    loader = unittest.defaultTestLoader
    suite = loader.loadTestsFromNames(targets)
    runner = unittest.TextTestRunner(verbosity=2)
    if not with_coverage:
        return runner.run(suite).wasSuccessful(), None

    tracer = trace.Trace(count=1, trace=0)
    result_holder = []
    tracer.runfunc(lambda: result_holder.append(runner.run(suite)))
    res = result_holder[0]
    counts = tracer.results().counts
    server_path = os.path.abspath("server.py")
    hit_lines = {lineno for (fname, lineno), cnt in counts.items() if os.path.abspath(fname) == server_path and cnt > 0}
    exec_lines = executable_statement_lines(server_path)
    covered = len(hit_lines & exec_lines)
    total = len(exec_lines)
    pct = (covered / total * 100.0) if total else 0.0
    return res.wasSuccessful(), (covered, total, pct)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--browser", action="store_true", help="Include sequential Playwright browser suites")
    ap.add_argument("--coverage", action="store_true", help="Measure server.py statement coverage via stdlib trace")
    args = ap.parse_args()

    print("[1/3] Running isolated crypto & E2E PWA scripts...")
    for script in ("test_crypto_compat.py", "test_e2e_pwa_flow.py"):
        rc = subprocess.call([sys.executable, script])
        if rc != 0:
            sys.exit(rc)

    print("\n[2/3] Running API / security / RBAC / MC-2 suites...")
    ok_api, cov = run_unittest_targets(API_MODULES, with_coverage=args.coverage)
    if cov:
        covered, total, pct = cov
        print(f"\n[COVERAGE] server.py (stdlib trace): {covered}/{total} executable statements ({pct:.1f}%) [target >= 60.0%]")
    if not ok_api:
        sys.exit(1)

    if args.browser:
        print("\n[3/3] Running sequential Playwright browser suites...")
        ok_br, _ = run_unittest_targets(BROWSER_MODULES, with_coverage=False)
        if not ok_br:
            sys.exit(1)
    else:
        print("\n[3/3] Skipping Playwright browser suites (pass --browser to include).")

    print("\nALL REQUESTED SUITES PASSED.")


if __name__ == "__main__":
    main()
