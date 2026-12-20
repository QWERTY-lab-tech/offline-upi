"""Runs genuine Lighthouse Accessibility audit against an isolated temporary Air-UPI server."""

from __future__ import annotations

import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

from werkzeug.serving import make_server

REPO = Path(r"C:\Users\B.Rishi\offline-upi")
sys.path.insert(0, str(REPO))
OUT_DIR = REPO / "evidence" / "phase2-final" / "R5_accessibility_localization"
OUT_DIR.mkdir(parents=True, exist_ok=True)

_TMP = tempfile.TemporaryDirectory()
os.environ["AIRUPI_SYNC_DB"] = os.path.join(_TMP.name, "lh_isolated.db")
os.environ["AIRUPI_SECRET_KEY"] = secrets.token_hex(32)
os.environ["AIRUPI_ENV"] = "development"
os.environ["AIRUPI_DEMO_ACCOUNTS"] = "1"

import server  # noqa: E402


def main():
    server.init_sync_db()
    srv = make_server("127.0.0.1", 0, server.app, threaded=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{srv.server_port}/"
    json_out = OUT_DIR / "R5_3_lighthouse_accessibility.json"
    html_out = OUT_DIR / "R5_3_lighthouse_accessibility.html"
    npx_cmd = shutil.which("npx.cmd") or "npx.cmd"

    chrome_candidates = [
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
    ]
    env = os.environ.copy()
    for ch in chrome_candidates:
        if os.path.exists(ch):
            env["CHROME_PATH"] = ch
            break

    # Run Lighthouse mobile preset with 360px/mobile accessibility checks
    base_out = str(OUT_DIR / "R5_3_lighthouse_accessibility")
    cmd = [
        npx_cmd, "--yes", "lighthouse", url,
        "--only-categories=accessibility",
        "--form-factor=mobile",
        "--output=json", "--output=html",
        f"--output-path={base_out}",
        "--chrome-flags=--headless=new --no-sandbox --disable-gpu",
        "--quiet",
    ]
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=180, env=env, check=False)
        print("LIGHTHOUSE_EXIT=", res.returncode)
        if res.returncode != 0:
            print("STDERR:", res.stderr[-1500:])
            print("STDOUT:", res.stdout[-1000:])
        # Rename default .report.json / .report.html produced by --output-path base
        rj = Path(base_out + ".report.json")
        rh = Path(base_out + ".report.html")
        if rj.exists():
            rj.replace(json_out)
        if rh.exists():
            rh.replace(html_out)
        if json_out.exists():
            data = json.loads(json_out.read_text(encoding="utf-8"))
            score = round((data.get("categories", {}).get("accessibility", {}).get("score") or 0) * 100)
            failed = []
            for aid, a in (data.get("audits") or {}).items():
                if a.get("score") is not None and a.get("score") < 1:
                    failed.append({"id": aid, "title": a.get("title"), "score": a.get("score"), "items": len((a.get("details") or {}).get("items", []))})
            summary = {"url": url, "accessibility_score": score, "failed_audits": failed, "target": ">=90"}
            (OUT_DIR / "R5_3_lighthouse_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
            print(json.dumps(summary, indent=2))
    finally:
        srv.shutdown()
        _TMP.cleanup()


if __name__ == "__main__":
    main()
