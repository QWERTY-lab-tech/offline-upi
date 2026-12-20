"""Reusable ADB helper for Air-UPI Phase-2 physical-device acceptance testing."""

from __future__ import annotations

import csv
import datetime as dt
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path
from typing import Dict, List, Optional

EVIDENCE_ROOT = Path(r"C:\Users\B.Rishi\offline-upi\evidence\phase2-final")
SCREENSHOTS_INDEX = EVIDENCE_ROOT / "screenshots_index.csv"
INDEX_FIELDS = [
    "capture_order",
    "timestamp_iso",
    "filename",
    "relative_path",
    "requirement_id",
    "test_case_id",
    "device_id",
    "state",
    "notes",
]


def _run_adb(args: List[str], serial: Optional[str] = None, binary: bool = False, timeout: int = 30):
    cmd = ["adb"]
    if serial:
        cmd += ["-s", serial]
    cmd += args
    res = subprocess.run(cmd, capture_output=True, timeout=timeout, check=False)
    if binary:
        return res.returncode, res.stdout, res.stderr.decode("utf-8", errors="replace")
    return res.returncode, res.stdout.decode("utf-8", errors="replace").strip(), res.stderr.decode("utf-8", errors="replace").strip()


def discover_devices() -> List[Dict[str, str]]:
    rc, out, err = _run_adb(["devices", "-l"])
    if rc != 0:
        raise RuntimeError(f"adb devices failed: {err}")
    devices = []
    for line in out.splitlines()[1:]:
        line = line.strip()
        if not line:
            continue
        parts = line.split()
        serial = parts[0]
        state = parts[1] if len(parts) > 1 else "unknown"
        meta = {"serial": serial, "adb_state": state}
        for token in parts[2:]:
            if ":" in token:
                k, v = token.split(":", 1)
                meta[k] = v
        if state == "device":
            meta.update(collect_device_info(serial))
        devices.append(meta)
    return devices


def collect_device_info(serial: str) -> Dict[str, str]:
    def prop(name: str) -> str:
        _, out, _ = _run_adb(["shell", "getprop", name], serial=serial)
        return out

    _, wm_size, _ = _run_adb(["shell", "wm", "size"], serial=serial)
    _, wm_density, _ = _run_adb(["shell", "wm", "density"], serial=serial)
    _, df_out, _ = _run_adb(["shell", "df", "-h", "/data"], serial=serial)
    _, chrome_out, _ = _run_adb(["shell", "dumpsys", "package", "com.android.chrome"], serial=serial)
    _, air_mode, _ = _run_adb(["shell", "settings", "get", "global", "airplane_mode_on"], serial=serial)
    _, wifi_on, _ = _run_adb(["shell", "settings", "get", "global", "wifi_on"], serial=serial)
    _, battery_out, _ = _run_adb(["shell", "dumpsys", "battery"], serial=serial)
    _, power_out, _ = _run_adb(["shell", "dumpsys", "power"], serial=serial)

    chrome_ver = ""
    for ln in chrome_out.splitlines():
        if "versionName=" in ln:
            chrome_ver = ln.strip().split("versionName=", 1)[1].split()[0]
            break
    cam_granted = "unknown"
    for ln in chrome_out.splitlines():
        if "android.permission.CAMERA: granted=" in ln:
            cam_granted = "true" if "granted=true" in ln else "false"
            break
    battery_lvl = ""
    for ln in battery_out.splitlines():
        if ln.strip().startswith("level:"):
            battery_lvl = ln.split(":", 1)[1].strip() + "%"
            break
    wakefulness = ""
    for ln in power_out.splitlines():
        if "mWakefulness=" in ln:
            wakefulness = ln.strip().split("mWakefulness=", 1)[1].split()[0]
            break

    storage_line = df_out.splitlines()[-1].strip() if df_out.splitlines() else ""
    phys_match = re.search(r"Physical size:\s*(\d+)x(\d+)", wm_size)
    ov_dens = re.search(r"Override density:\s*(\d+)", wm_density)
    ph_dens = re.search(r"Physical density:\s*(\d+)", wm_density)
    eff_density = int(ov_dens.group(1)) if ov_dens else (int(ph_dens.group(1)) if ph_dens else 0)
    css_width = round(int(phys_match.group(1)) / (eff_density / 160.0)) if (phys_match and eff_density) else 0

    return {
        "manufacturer": prop("ro.product.manufacturer"),
        "brand": prop("ro.product.brand"),
        "model": prop("ro.product.model"),
        "android_version": prop("ro.build.version.release"),
        "sdk": prop("ro.build.version.sdk"),
        "wm_size": wm_size,
        "wm_density": wm_density,
        "effective_css_width_px": str(css_width),
        "storage_data": storage_line,
        "chrome_version": chrome_ver,
        "chrome_camera_permission_granted": cam_granted,
        "airplane_mode_on": air_mode,
        "wifi_on": wifi_on,
        "battery_level": battery_lvl,
        "wakefulness": wakefulness,
    }


def _next_capture_order() -> int:
    if not SCREENSHOTS_INDEX.exists():
        return 1
    with SCREENSHOTS_INDEX.open("r", newline="", encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    return max((int(r["capture_order"]) for r in rows if r.get("capture_order", "").isdigit()), default=0) + 1


def append_screenshot_index(
    filepath: Path,
    requirement_id: str,
    test_case_id: str,
    device_id: str,
    state: str,
    notes: str = "",
) -> int:
    EVIDENCE_ROOT.mkdir(parents=True, exist_ok=True)
    order = _next_capture_order()
    exists = SCREENSHOTS_INDEX.exists()
    rel = filepath.resolve().relative_to(EVIDENCE_ROOT.resolve()).as_posix()
    with SCREENSHOTS_INDEX.open("a", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=INDEX_FIELDS)
        if not exists:
            writer.writeheader()
        writer.writerow(
            {
                "capture_order": order,
                "timestamp_iso": dt.datetime.now(dt.timezone.utc).astimezone().isoformat(timespec="seconds"),
                "filename": filepath.name,
                "relative_path": rel,
                "requirement_id": requirement_id,
                "test_case_id": test_case_id,
                "device_id": device_id,
                "state": state,
                "notes": notes,
            }
        )
    return order


def _safe_slug(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9_-]+", "_", text).strip("_")


def capture_screencap(
    serial: str,
    subdir: str,
    requirement_id: str,
    test_case_id: str,
    device_label: str,
    state: str,
    notes: str = "",
) -> Path:
    target_dir = EVIDENCE_ROOT / subdir
    target_dir.mkdir(parents=True, exist_ok=True)
    order = _next_capture_order()
    ts = dt.datetime.now().strftime("%Y%m%d_%H%M%S")
    fname = f"{order:03d}_{_safe_slug(requirement_id)}_{_safe_slug(test_case_id)}_{_safe_slug(device_label)}_{_safe_slug(state)}_{ts}.png"
    out_path = target_dir / fname
    rc, raw, err = _run_adb(["exec-out", "screencap", "-p"], serial=serial, binary=True, timeout=20)
    if rc != 0 or not raw.startswith(b"\x89PNG"):
        raise RuntimeError(f"screencap failed on {serial} (rc={rc}): {err}")
    out_path.write_bytes(raw)
    append_screenshot_index(out_path, requirement_id, test_case_id, f"{device_label}({serial})", state, notes)
    return out_path


class ScreenRecorder:
    def __init__(self, serial: str, remote_path: str = "/sdcard/airupi_test.mp4", time_limit: int = 120):
        self.serial = serial
        self.remote_path = remote_path
        self.time_limit = time_limit
        self.proc: Optional[subprocess.Popen] = None

    def start(self) -> None:
        _run_adb(["shell", "rm", "-f", self.remote_path], serial=self.serial)
        self.proc = subprocess.Popen(
            ["adb", "-s", self.serial, "shell", "screenrecord", "--time-limit", str(self.time_limit), self.remote_path],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        time.sleep(0.6)

    def stop_and_pull(self, local_name: str) -> Path:
        if self.proc is not None:
            _run_adb(["shell", "pkill", "-2", "screenrecord"], serial=self.serial)
            try:
                self.proc.wait(timeout=8)
            except subprocess.TimeoutExpired:
                self.proc.kill()
            time.sleep(0.8)
        dest_dir = EVIDENCE_ROOT / "recordings"
        dest_dir.mkdir(parents=True, exist_ok=True)
        dest = dest_dir / local_name
        rc, out, err = _run_adb(["pull", self.remote_path, str(dest)], serial=self.serial, timeout=45)
        if rc != 0:
            raise RuntimeError(f"pull failed: {out} {err}")
        _run_adb(["shell", "rm", "-f", self.remote_path], serial=self.serial)
        return dest


def setup_reverse(serial: str, port: int) -> None:
    rc, out, err = _run_adb(["reverse", f"tcp:{port}", f"tcp:{port}"], serial=serial)
    if rc != 0:
        raise RuntimeError(f"adb reverse failed on {serial}: {out} {err}")


def remove_reverse(serial: str, port: Optional[int] = None) -> None:
    args = ["reverse", "--remove", f"tcp:{port}"] if port else ["reverse", "--remove-all"]
    _run_adb(args, serial=serial)


def open_url_in_chrome(serial: str, url: str) -> None:
    _run_adb(
        ["shell", "am", "start", "-a", "android.intent.action.VIEW", "-d", url, "com.android.chrome"],
        serial=serial,
    )


def save_device_report(devices: List[Dict[str, str]]) -> None:
    out_dir = EVIDENCE_ROOT / "00_device_information"
    out_dir.mkdir(parents=True, exist_ok=True)
    ts = dt.datetime.now(dt.timezone.utc).astimezone().isoformat(timespec="seconds")
    payload = {
        "captured_at": ts,
        "device_assignments": {
            "Device A (Payer)": "187f90af",
            "Device B (Merchant)": "75YTAYG6U4VKZ5OZ",
        },
        "devices": devices,
    }
    (out_dir / "devices.json").write_text(json.dumps(payload, indent=2), encoding="utf-8")
    lines = [
        "# Connected Physical Android Devices",
        "",
        f"Captured at: `{ts}`",
        "",
    ]
    for d in devices:
        role = "Device A (Payer)" if d["serial"] == "187f90af" else ("Device B (Merchant)" if d["serial"] == "75YTAYG6U4VKZ5OZ" else "Unassigned")
        lines.extend([
            f"## {role} — `{d['serial']}`",
            f"- Manufacturer / Brand / Model: `{d.get('manufacturer')}` / `{d.get('brand')}` / `{d.get('model')}`",
            f"- Android Version: `{d.get('android_version')}` (SDK `{d.get('sdk')}`)",
            f"- Screen Resolution / Density: `{d.get('wm_size')}` | `{d.get('wm_density')}` (~`{d.get('effective_css_width_px')}px` CSS width)",
            f"- Storage (`/data`): `{d.get('storage_data')}`",
            f"- Chrome Version: `{d.get('chrome_version')}` (Camera permission granted: `{d.get('chrome_camera_permission_granted')}`)",
            f"- Airplane Mode: `{d.get('airplane_mode_on')}` | Wi-Fi: `{d.get('wifi_on')}` | Battery: `{d.get('battery_level')}` | Wakefulness: `{d.get('wakefulness')}`",
            "",
        ])
    (out_dir / "devices.md").write_text("\n".join(lines), encoding="utf-8")


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "discover":
        devs = discover_devices()
        save_device_report(devs)
        print(json.dumps(devs, indent=2))
    else:
        print("Usage: python adb_helper.py discover")
