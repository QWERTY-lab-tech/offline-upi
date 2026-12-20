"""Autonomous R5 (i18n, TTS, 360px, Onboarding) + R4.4 WebCrypto probe evidence collector."""

from __future__ import annotations

import datetime as dt
import json
import os
import re
import secrets
import sys
import tempfile
import threading
from pathlib import Path

from werkzeug.serving import make_server
from playwright.sync_api import sync_playwright

REPO = Path(r"C:\Users\B.Rishi\offline-upi")
sys.path.insert(0, str(REPO))
EV = REPO / "evidence" / "phase2-final"
sys.path.insert(0, str(EV / "tools"))
import adb_helper  # noqa: E402

_TMP = tempfile.TemporaryDirectory()
os.environ["AIRUPI_SYNC_DB"] = os.path.join(_TMP.name, "r5_isolated.db")
os.environ["AIRUPI_SECRET_KEY"] = secrets.token_hex(32)
os.environ["AIRUPI_ENV"] = "development"
os.environ["AIRUPI_DEMO_ACCOUNTS"] = "1"
os.environ["AIRUPI_REG_RATE_LIMIT"] = "500"

import server  # noqa: E402


def shot(page, subdir: str, req_id: str, tc_id: str, state: str, notes: str = "") -> Path:
    d = EV / subdir
    d.mkdir(parents=True, exist_ok=True)
    order = adb_helper._next_capture_order()
    ts = dt.datetime.now().strftime("%Y%m%d_%H%M%S")
    fname = f"{order:03d}_{adb_helper._safe_slug(req_id)}_{adb_helper._safe_slug(tc_id)}_chrome360_{adb_helper._safe_slug(state)}_{ts}.png"
    p = d / fname
    page.screenshot(path=str(p), full_page=False)
    adb_helper.append_screenshot_index(p, req_id, tc_id, "Playwright-Chrome(360x800)", state, notes)
    return p


def ui_login(page, username: str, password: str):
    # Ensure signed out cleanly first via Profile -> Sign Out if already logged in
    if page.locator("#userPill").is_visible() and page.locator("#userPill").inner_text().strip().lower() not in ("sign in", "సైన్ ఇన్", "साइन इन"):
        page.click("button[data-v='profile']")
        page.wait_for_timeout(150)
        if page.locator("#profileSignOutBtn").is_visible():
            page.click("#profileSignOutBtn")
            page.wait_for_timeout(250)
    if not page.locator("#accountModal").is_visible():
        if page.locator("#landingSignInBtn").is_visible():
            page.click("#landingSignInBtn")
        else:
            page.click("#userPill")
    page.wait_for_selector("#accountModal", state="visible")
    page.click("#authTabBtnLogin")
    page.fill("#loginUsername", username)
    page.fill("#loginPassword", password)
    page.click("#btnLoginSubmit")
    page.wait_for_function("() => !document.getElementById('accountModal') || document.getElementById('accountModal').classList.contains('hidden')", timeout=10000)
    page.wait_for_timeout(450)


def check_english_leaks(text: str):
    # Ignore brand names, VPAs, currency symbols, codes, numeric strings, and standard tech acronyms
    ignore = {
        "AirUPI", "Air-UPI", "Air", "UPI", "QR", "PIN", "OK", "OFF", "ON", "ID", "VPA",
        "En", "EN", "English", "SMS", "PWA", "Ed25519", "INR", "TTS", "PDF", "CSV",
        "₹", "airupi", "sender", "merchant", "admin", "bank",
    }
    words = re.findall(r"\b[A-Za-z]{4,}\b", text)
    leaks = []
    for w in words:
        if w in ignore or w.lower() in ignore:
            continue
        if w.endswith("airupi"):
            continue
        leaks.append(w)
    # Return unique sorted counts (top 25)
    freq = {}
    for w in leaks:
        freq[w] = freq.get(w, 0) + 1
    return sorted(freq.items(), key=lambda kv: (-kv[1], kv[0]))[:25]


def run_a11y_dom_audit(page, view_name: str):
    return page.evaluate("""(v) => {
        const doc = document;
        const overflow = doc.documentElement.scrollWidth - doc.documentElement.clientWidth;
        const imgsNoAlt = [...doc.querySelectorAll('img')].filter(el => el.offsetParent !== null && (!el.hasAttribute('alt') || el.alt.trim() === '')).length;
        const btnsNoName = [...doc.querySelectorAll('button')].filter(el => {
            if (el.offsetParent === null) return false;
            const txt = (el.innerText || el.getAttribute('aria-label') || el.getAttribute('title') || '').trim();
            return !txt;
        }).map(el => el.id || el.className);
        const inputsNoLabel = [...doc.querySelectorAll('input, select, textarea')].filter(el => {
            if (el.offsetParent === null || el.type === 'hidden') return false;
            const hasAria = !!(el.getAttribute('aria-label') || el.getAttribute('aria-labelledby'));
            const hasFor = el.id && !!doc.querySelector(`label[for="${el.id}"]`);
            const wrapped = !!el.closest('label');
            const hasPh = !!el.getAttribute('placeholder');
            return !hasAria && !hasFor && !wrapped && !hasPh;
        }).map(el => el.id || el.name || el.type);
        const htmlLang = doc.documentElement.lang;
        const viewportMeta = doc.querySelector('meta[name="viewport"]')?.content || '';
        const clippedBtns = [...doc.querySelectorAll('button')].filter(el => {
            if (el.offsetParent === null) return false;
            const r = el.getBoundingClientRect();
            return r.right > window.innerWidth + 1 || r.left < -1;
        }).map(el => el.id || el.innerText.trim());
        const smallTargets = [...doc.querySelectorAll('#bottomNav button')].filter(el => {
            if (el.offsetParent === null) return false;
            const r = el.getBoundingClientRect();
            return r.height < 40 || r.width < 40;
        }).length;
        return { view: v, overflow, imgsNoAlt, btnsNoName, inputsNoLabel, htmlLang, viewportMeta, clippedBtns, smallTargets };
    }""", view_name)


def main():
    server.init_sync_db()
    srv = make_server("127.0.0.1", 0, server.app, threaded=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{srv.server_port}"

    report = {"captured_at": dt.datetime.now(dt.timezone.utc).astimezone().isoformat(timespec="seconds"), "url": url}

    with sync_playwright() as pw:
        browser = pw.chromium.launch(channel="chrome", headless=True)

        # --- R4.4 WebCrypto Ed25519 secure-context probe ---
        ctx_p = browser.new_context(viewport={"width": 360, "height": 800})
        pp = ctx_p.new_page()
        pp.goto(url + "/", wait_until="networkidle")
        probe = pp.evaluate("""async () => {
            const out = { isSecureContext: window.isSecureContext, origin: location.origin, subtleAvailable: !!window.crypto?.subtle };
            if (!window.crypto?.subtle) return out;
            try {
                const kp = await crypto.subtle.generateKey({ name: 'Ed25519' }, false, ['sign', 'verify']);
                out.ed25519Supported = true;
                out.privateExtractable = kp.privateKey.extractable;
                try {
                    await crypto.subtle.exportKey('jwk', kp.privateKey);
                    out.exportBlocked = false;
                } catch (e) {
                    out.exportBlocked = true;
                    out.exportError = e.name;
                }
            } catch (e) {
                out.ed25519Supported = false;
                out.error = String(e);
            }
            return out;
        }""")
        ctx_p.close()
        (EV / "R4_security_access_control" / "R4_4_webcrypto_probe.json").write_text(json.dumps(probe, indent=2), encoding="utf-8")

        # --- R5.4 Onboarding (fresh first-run context, <=5 steps + replay) ---
        ctx_o = browser.new_context(viewport={"width": 360, "height": 800}, color_scheme="dark")
        po = ctx_o.new_page()
        po.goto(url + "/", wait_until="networkidle")
        po.wait_for_function("() => window.__airupiReady === true")
        po.wait_for_timeout(300)
        onb_auto_visible = po.locator("#onboardingModal").is_visible()
        if not onb_auto_visible and po.locator("#landingGuideBtn").is_visible():
            po.click("#landingGuideBtn")
            po.wait_for_timeout(200)
        steps_captured = []
        for step_num in range(1, 6):
            po.wait_for_timeout(150)
            txt = po.locator("#onboardingModal").inner_text() if po.locator("#onboardingModal").is_visible() else ""
            shot(po, "R5_accessibility_localization", "R5.4", "TC-R5.4", f"onboarding_step_{step_num}", f"Step {step_num} of onboarding")
            steps_captured.append({"step": step_num, "visible": bool(txt), "text_head": txt.splitlines()[:3]})
            nxt = po.locator("#onbNextBtn")
            if nxt.is_visible() and step_num < 5:
                nxt.click()
            elif nxt.is_visible() and step_num == 5:
                nxt.click()
                break
        po.wait_for_timeout(200)
        closed_after_5 = not po.locator("#onboardingModal").is_visible()
        # Reload and confirm stays dismissed
        po.reload(wait_until="networkidle")
        po.wait_for_function("() => window.__airupiReady === true")
        po.wait_for_timeout(250)
        dismissed_on_reload = not po.locator("#onboardingModal").is_visible()
        # Replay from Profile
        po.click("button[data-v='profile']")
        po.wait_for_timeout(250)
        shot(po, "R5_accessibility_localization", "R5.4", "TC-R5.4", "replay_entry_profile", "Replay onboarding button in Profile")
        po.click("#btnReplayOnboarding")
        po.wait_for_timeout(200)
        replayed_visible = po.locator("#onboardingModal").is_visible()
        shot(po, "R5_accessibility_localization", "R5.4", "TC-R5.4", "onboarding_replayed_step1", "Onboarding replayed successfully")
        report["R5_4"] = {
            "auto_opened_first_run": onb_auto_visible,
            "step_count": len(steps_captured),
            "max_allowed_steps": 5,
            "closed_after_final_step": closed_after_5,
            "stays_dismissed_after_reload": dismissed_on_reload,
            "replayed_from_profile": replayed_visible,
            "steps": steps_captured,
        }
        ctx_o.close()

        # --- R5.1 (en/te/hi), R5.2 (TTS), R5.3 (360px layout + DOM a11y) ---
        ctx = browser.new_context(viewport={"width": 360, "height": 800}, color_scheme="dark")
        ctx.add_init_script("""() => {
            window.__spokenLog = [];
            try {
                const fakeSynth = {
                    cancel: () => {},
                    getVoices: () => [
                        { lang: 'en-IN', name: 'Mock EN' },
                        { lang: 'te-IN', name: 'Mock TE' },
                        { lang: 'hi-IN', name: 'Mock HI' },
                    ],
                    speak: (u) => {
                        window.__spokenLog.push({ text: u.text, lang: u.lang, rate: u.rate });
                    }
                };
                Object.defineProperty(window, 'speechSynthesis', { value: fakeSynth, configurable: true });
            } catch (_) {}
        }""")
        p = ctx.new_page()
        page_errors = []
        p.on("pageerror", lambda e: page_errors.append(str(e)))
        p.goto(url + "/", wait_until="networkidle")
        p.wait_for_function("() => window.__airupiReady === true")
        p.evaluate("() => localStorage.setItem('airupi_onboarded_v1', '1')")
        p.reload(wait_until="networkidle")
        p.wait_for_function("() => window.__airupiReady === true")
        ui_login(p, "sender", "sender123")

        views = [
            ("home", lambda: p.click("button[data-v='home']")),
            ("send", lambda: (p.click("button[data-v='home']"), p.wait_for_timeout(120), p.click("#homeSendBtn"))),
            ("receive", lambda: (p.click("button[data-v='home']"), p.wait_for_timeout(120), p.click("#homeReceiveBtn"))),
            ("hist", lambda: p.click("button[data-v='hist']")),
            ("profile", lambda: p.click("button[data-v='profile']")),
        ]
        i18n_report = {}
        a11y_report = []
        for lang, btn_id in [("en", "#langSegEn"), ("te", "#langSegTe"), ("hi", "#langSegHi")]:
            p.click("button[data-v='profile']")
            p.wait_for_timeout(180)
            p.click(btn_id)
            p.wait_for_timeout(220)
            lang_data = {}
            for vname, go_fn in views:
                go_fn()
                p.wait_for_timeout(420)
                shot(p, "R5_accessibility_localization", "R5.1", f"TC-R5.1-{lang.upper()}-{vname}", f"{lang}_{vname}_360px", f"{lang} {vname} at 360px")
                txt = p.locator(f"#v-{vname}").inner_text()
                leaks = check_english_leaks(txt) if lang in ("te", "hi") else []
                lang_data[vname] = {"char_len": len(txt), "english_leaks_top": leaks}
                if lang == "en":
                    a11y_report.append(run_a11y_dom_audit(p, vname))
            i18n_report[lang] = lang_data

        # R5.2 TTS trigger in Telugu & Hindi
        p.click("button[data-v='profile']")
        p.wait_for_timeout(180)
        tts_toggle = p.locator("#ttsToggleBtn, #toggleTtsBtn, input[type='checkbox'][id*='tts' i]").first
        p.click("#langSegTe")
        p.wait_for_timeout(180)
        shot(p, "R5_accessibility_localization", "R5.2", "TC-R5.2-TE", "profile_tts_te", "Telugu language & TTS settings in Profile")
        # Trigger a real alert via invalid PIN balance check (causes banner + speakAlert!)
        p.evaluate("() => { window.__spokenLog = []; }")
        p.click("button[data-v='home']")
        p.wait_for_timeout(200)
        p.click("#btnToggleBalance")
        p.wait_for_timeout(150)
        p.fill("#pinBalInput", "0000")
        p.click("#btnCheckPinBalance")
        p.wait_for_timeout(450)
        te_spoken = p.evaluate("() => window.__spokenLog")
        shot(p, "R5_accessibility_localization", "R5.2", "TC-R5.2-TE-ALERT", "te_alert_triggered", "Telugu payment/balance alert with TTS hook")

        # Also test direct Hindi speakAlert via UI error path
        p.click("button[data-v='profile']")
        p.wait_for_timeout(150)
        p.click("#langSegHi")
        p.wait_for_timeout(180)
        p.evaluate("() => { window.__spokenLog = []; }")
        p.click("button[data-v='home']")
        p.wait_for_timeout(200)
        p.click("#btnToggleBalance")
        p.wait_for_timeout(150)
        p.fill("#pinBalInput", "0000")
        p.click("#btnCheckPinBalance")
        p.wait_for_timeout(450)
        hi_spoken = p.evaluate("() => window.__spokenLog")
        shot(p, "R5_accessibility_localization", "R5.2", "TC-R5.2-HI-ALERT", "hi_alert_triggered", "Hindi payment/balance alert with TTS hook")

        # Reset to English
        p.click("button[data-v='profile']")
        p.wait_for_timeout(120)
        p.click("#langSegEn")
        p.wait_for_timeout(150)

        # Also capture Merchant, Admin & Bank operator dashboards for R4.1 visual evidence
        ui_login(p, "merchant", "merchant123")
        p.wait_for_timeout(300)
        shot(p, "R4_security_access_control", "R4.1", "TC-R4.1-MERCHANT", "merchant_dashboard_360px", "Merchant role UI")
        ui_login(p, "admin", "admin123")
        p.wait_for_timeout(400)
        shot(p, "R4_security_access_control", "R4.1", "TC-R4.1-ADMIN", "admin_dashboard_360px", "Bank admin role UI")
        ui_login(p, "bank", "bank123")
        p.wait_for_timeout(400)
        shot(p, "R4_security_access_control", "R4.1", "TC-R4.1-BANK", "bank_operator_dashboard_360px", "Bank operator role UI")

        report["R5_1_i18n_audit"] = i18n_report
        report["R5_2_tts"] = {
            "te_spoken_events": te_spoken,
            "hi_spoken_events": hi_spoken,
            "note": "Captured via instrumented window.speechSynthesis.speak in headless Chrome; real physical audio output requires manual listening verification.",
        }
        report["R5_3_360px_dom_audit"] = a11y_report
        report["page_errors"] = page_errors
        ctx.close()
        browser.close()

    (EV / "R5_accessibility_localization" / "R5_1_i18n_audit.json").write_text(json.dumps(report["R5_1_i18n_audit"], indent=2, ensure_ascii=False), encoding="utf-8")
    (EV / "R5_accessibility_localization" / "R5_2_tts_evidence.json").write_text(json.dumps(report["R5_2_tts"], indent=2, ensure_ascii=False), encoding="utf-8")
    (EV / "R5_accessibility_localization" / "R5_3_dom_a11y_360px.json").write_text(json.dumps(report["R5_3_360px_dom_audit"], indent=2, ensure_ascii=False), encoding="utf-8")
    (EV / "R5_accessibility_localization" / "R5_4_onboarding_evidence.json").write_text(json.dumps(report["R5_4"], indent=2, ensure_ascii=False), encoding="utf-8")
    srv.shutdown()
    _TMP.cleanup()
    print("=== R5 + R4.4 PROBE COMPLETE ===")
    print("WebCrypto Ed25519 probe:", probe)
    print("R5.4 onboarding steps:", report["R5_4"]["step_count"], "replayed:", report["R5_4"]["replayed_from_profile"])
    print("R5.2 TTS TE events:", len(report["R5_2_tts"]["te_spoken_events"]), "HI events:", len(report["R5_2_tts"]["hi_spoken_events"]))
    print("R5.3 360px max overflow:", max(x["overflow"] for x in a11y_report), "imgsNoAlt:", sum(x["imgsNoAlt"] for x in a11y_report), "btnsNoName:", sum(len(x["btnsNoName"]) for x in a11y_report))
    print("page_errors:", page_errors)


if __name__ == "__main__":
    main()
