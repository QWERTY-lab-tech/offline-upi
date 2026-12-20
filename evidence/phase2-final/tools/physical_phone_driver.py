"""Drives physical Android Chrome tabs for http://127.0.0.1:5055 ONLY via adb+CDP."""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path

from playwright.sync_api import sync_playwright

EV = Path(r"C:\Users\B.Rishi\offline-upi\evidence\phase2-final")
sys.path.insert(0, str(EV / "tools"))
import adb_helper  # noqa: E402


def find_airupi_page(browser, target_prefix="http://127.0.0.1:5055"):
    for ctx in browser.contexts:
        for pg in ctx.pages:
            if pg.url.startswith(target_prefix):
                return pg
    raise RuntimeError(f"Tab starting with {target_prefix} not found")


def probe_and_login(cdp_port: int, serial: str, device_label: str, username: str, password: str, probe_filename: str, req_id: str, tc_id: str, state: str, notes: str):
    with sync_playwright() as pw:
        b = pw.chromium.connect_over_cdp(f"http://127.0.0.1:{cdp_port}")
        page = find_airupi_page(b)
        page.wait_for_function("() => window.__airupiReady === true", timeout=15000)
        page.wait_for_timeout(600)
        info = page.evaluate("""async () => {
            const keys = await caches.keys();
            let voices = [];
            try {
                voices = (window.speechSynthesis ? window.speechSynthesis.getVoices() : []);
                if (!voices.length && window.speechSynthesis) {
                    await new Promise(r => setTimeout(r, 400));
                    voices = window.speechSynthesis.getVoices();
                }
            } catch (_) {}
            return {
                cacheKeys: keys,
                innerWidth: window.innerWidth,
                overflow: document.documentElement.scrollWidth - document.documentElement.clientWidth,
                navigatorOnLine: navigator.onLine,
                isSecureContext: window.isSecureContext,
                voicesCount: voices.length,
                indicVoices: voices.filter(v => v.lang.startsWith('te') || v.lang.startsWith('hi') || v.lang.startsWith('en-IN')).map(v => ({lang: v.lang, name: v.name, local: v.localService})),
            };
        }""")
        (EV / "00_device_information" / probe_filename).write_text(json.dumps(info, indent=2), encoding="utf-8")
        print(f"[{device_label} PROBE]", json.dumps(info, indent=2))

        if page.locator("#landingSignInBtn").is_visible():
            page.click("#landingSignInBtn")
            page.wait_for_selector("#accountModal", state="visible")
            page.click("#authTabBtnLogin")
            page.fill("#loginUsername", username)
            page.fill("#loginPassword", password)
            page.click("#btnLoginSubmit")
            page.wait_for_function(
                "() => !document.getElementById('accountModal') || document.getElementById('accountModal').classList.contains('hidden')",
                timeout=15000,
            )
            page.wait_for_timeout(1200)
        # Ensure onboarding doesn't obscure login screenshot if already completed/skipped
        st = page.evaluate("""() => ({
            userPill: document.getElementById('topUserName')?.innerText,
            activeView: [...document.querySelectorAll('.v')].find(el => !el.classList.contains('hidden'))?.id,
            overflow: document.documentElement.scrollWidth - document.documentElement.clientWidth,
        })""")
        print(f"[{device_label} STATE]", st)
        shot_path = adb_helper.capture_screencap(serial, "R1_mobile_offline_wallet", req_id, tc_id, device_label, state, notes)
        print(f"[{device_label} SHOT]", shot_path)
        b.close()


def navigate_view(cdp_port: int, view_cmd: str, serial: str, device_label: str, subdir: str, req_id: str, tc_id: str, state: str, notes: str):
    with sync_playwright() as pw:
        b = pw.chromium.connect_over_cdp(f"http://127.0.0.1:{cdp_port}")
        page = find_airupi_page(b)
        if view_cmd == "receive":
            page.evaluate("() => window.navGo('receive')")
        elif view_cmd == "send":
            page.evaluate("() => window.navGo('send')")
        elif view_cmd == "hist":
            page.evaluate("() => window.navGo('hist')")
        elif view_cmd == "profile":
            page.evaluate("() => window.navGo('profile')")
        elif view_cmd == "merchant":
            page.evaluate("() => window.navGo('merchant')")
        elif view_cmd == "home":
            page.evaluate("() => window.navGo('home')")
        elif view_cmd == "reload":
            page.reload(wait_until="domcontentloaded", timeout=15000)
            page.wait_for_function("() => window.__airupiReady === true", timeout=15000)
        page.wait_for_timeout(800)
        st = page.evaluate("""() => ({
            activeView: [...document.querySelectorAll('.v')].find(el => !el.classList.contains('hidden'))?.id,
            overflow: document.documentElement.scrollWidth - document.documentElement.clientWidth,
            navigatorOnLine: navigator.onLine,
        })""")
        print(f"[{device_label} NAV {view_cmd}]", st)
        shot_path = adb_helper.capture_screencap(serial, subdir, req_id, tc_id, device_label, state, notes)
        print(f"[{device_label} SHOT]", shot_path)
        b.close()


if __name__ == "__main__":
    mode = sys.argv[1]
    if mode == "login_b":
        probe_and_login(
            9222, "75YTAYG6U4VKZ5OZ", "DeviceB_Merchant", "merchant", "merchant123",
            "device_b_browser_probe.json", "R1.1", "TC-R1.1-B-MERCH", "merchant_logged_in_airplane",
            "Merchant signed in on physical Device B (360dp, airplane mode, SW cached)",
        )
    elif mode == "login_a":
        probe_and_login(
            9223, "187f90af", "DeviceA_Payer", "sender", "sender123",
            "device_a_browser_probe.json", "R1.1", "TC-R1.1-A-PAYER", "payer_logged_in_online",
            "Payer signed in on physical Device A (384dp, SW cached)",
        )
    elif mode == "nav":
        # nav <port> <serial> <label> <view_cmd> <subdir> <req_id> <tc_id> <state> <notes>
        navigate_view(int(sys.argv[2]), sys.argv[5], sys.argv[3], sys.argv[4], sys.argv[6], sys.argv[7], sys.argv[8], sys.argv[9], sys.argv[10])
    elif mode == "speak_probe":
        # Trigger real speakAlert on Device B (checking actual Android speechSynthesis behavior)
        cdp_port = int(sys.argv[2])
        lang = sys.argv[3]
        with sync_playwright() as pw:
            b = pw.chromium.connect_over_cdp(f"http://127.0.0.1:{cdp_port}")
            page = find_airupi_page(b)
            res = page.evaluate("""(lg) => {
                window.setTtsEnabled(true);
                window.applyLang(lg);
                const msg = lg === 'te' ? 'చెల్లింపు పూర్తయింది' : (lg === 'hi' ? 'भुगतान पूर्ण हुआ' : 'Payment settled');
                const ok = window.speakAlert(msg);
                const voices = (window.speechSynthesis ? window.speechSynthesis.getVoices() : []).filter(v => v.lang.startsWith(lg));
                return { lang: lg, msg, speakAlertReturned: ok, matchingVoices: voices.map(v => v.lang + ':' + v.name) };
            }""", lang)
            print("SPEAK_PROBE:", json.dumps(res, ensure_ascii=False))
            b.close()
    elif mode == "prepare_offline_reload":
        cdp_port = int(sys.argv[2])
        serial = sys.argv[3]
        label = sys.argv[4]
        req_id = sys.argv[5]
        tc_id = sys.argv[6]
        with sync_playwright() as pw:
            b = pw.chromium.connect_over_cdp(f"http://127.0.0.1:{cdp_port}")
            page = find_airupi_page(b)
            page.reload(wait_until="domcontentloaded", timeout=15000)
            page.wait_for_function("() => window.__airupiReady === true", timeout=15000)
            page.wait_for_timeout(1200)
            st = page.evaluate("""async () => ({
                ready: window.__airupiReady,
                swCtrl: !!(navigator.serviceWorker && navigator.serviceWorker.controller),
                caches: await caches.keys(),
                user: document.getElementById('topUserName')?.innerText,
                onLine: navigator.onLine,
            })""")
            print(f"[{label} OFFLINE_RELOAD]", st)
            shot_path = adb_helper.capture_screencap(serial, "R1_mobile_offline_wallet", req_id, tc_id, label, "reloaded_offline_sw", f"Reloaded offline from SW cache on {label}")
            print("SHOT:", shot_path)
            b.close()
