"""Drives the physical two-phone R1.1-R1.4 airplane-mode exchange cleanly via CDP + ADB."""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path

from playwright.sync_api import sync_playwright

EV = Path(r"C:\Users\B.Rishi\offline-upi\evidence\phase2-final")
sys.path.insert(0, str(EV / "tools"))
import adb_helper  # noqa: E402


def get_page(browser):
    for c in browser.contexts:
        for p in c.pages:
            if p.url.startswith("http://127.0.0.1:5055"):
                return p
    raise RuntimeError("Air-UPI tab (127.0.0.1:5055) not found")


def step1_generate_voucher_offline():
    with sync_playwright() as pw:
        ba = pw.chromium.connect_over_cdp("http://127.0.0.1:9223")
        pa = get_page(ba)
        pa.evaluate("() => window.navGo('send')")
        pa.wait_for_timeout(450)
        pa.fill("#sendRecipient", "merchant@airupi")
        pa.fill("#sendAmount", "150")
        pa.fill("#sendUpiPin", "1234")
        if pa.locator("#sendKeyPasswordWrap").is_visible():
            pa.fill("#sendKeyPassword", "sender123")
        # Also unlock via #retryEnrollWrap if needed
        if pa.locator("#retryEnrollWrap").is_visible():
            print("A_RETRY_ENROLL_VISIBLE")
        t0 = time.perf_counter()
        pa.click("#btnMintVoucher")
        pa.wait_for_timeout(1500)
        gen_ms = (time.perf_counter() - t0) * 1000.0
        st = pa.evaluate("""() => ({
            onLine: navigator.onLine,
            qrVisible: !document.getElementById('voucherQrContainer')?.classList.contains('hidden'),
            hasCanvasOrImg: !!document.querySelector('#qrcode-display canvas, #qrcode-display img'),
            sendResultMsg: document.getElementById('sendResultMsg')?.innerText || '',
            detailsPreview: document.getElementById('voucherDetailsPreview')?.innerText || '',
            keyBanner: document.getElementById('signingKeyStatusDetails')?.innerText || '',
            sendLockDetails: document.getElementById('sendPendingLockDetails')?.innerText || '',
        })""")
        print("A_MINT_STATE:", json.dumps(st, indent=2, ensure_ascii=False))
        print(f"A_MINT_ELAPSED_MS: {gen_ms:.1f}")
        if st["qrVisible"]:
            pa.locator("#voucherQrContainer").scroll_into_view_if_needed()
            pa.wait_for_timeout(300)
        shot = adb_helper.capture_screencap(
            "187f90af", "R1_mobile_offline_wallet", "R1.2", "TC-R1.2-A-VOUCHER-QR",
            "DeviceA_Payer", "offline_voucher_qr_generated",
            f"Signed offline ₹150 v2 voucher QR generated on Device A in airplane mode ({gen_ms:.0f} ms incl. wait)",
        )
        print("A_SHOT:", shot)
        (EV / "R1_mobile_offline_wallet" / "R1_2_device_a_voucher_state.json").write_text(
            json.dumps({"state": st, "elapsed_incl_wait_ms": round(gen_ms, 1)}, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
        ba.close()


def step2_open_merchant_scanner():
    with sync_playwright() as pw:
        bb = pw.chromium.connect_over_cdp("http://127.0.0.1:9222")
        pb = get_page(bb)
        # Ensure merchant dashboard is unlocked/ready & navigate to scan view
        pb.evaluate("() => window.navGo('merchant')")
        pb.wait_for_timeout(350)
        # Unlock merchant signing key if prompted or click Scan Payment QR button
        scan_btn = pb.locator("#btnMerchantScanQr, #btnOpenScanner, #v-merchant button:has-text('Scan Payment QR')").first
        scan_btn.click()
        pb.wait_for_timeout(1200)
        st = pb.evaluate("""() => ({
            onLine: navigator.onLine,
            activeView: [...document.querySelectorAll('.v')].find(el => !el.classList.contains('hidden'))?.id,
            videoReady: (document.querySelector('#scannerVideo')?.readyState || 0),
            scanMsg: document.getElementById('scanResultMsg')?.innerText || document.getElementById('scanStatus')?.innerText || '',
        })""")
        print("B_SCANNER_STATE:", json.dumps(st, indent=2, ensure_ascii=False))
        shot = adb_helper.capture_screencap(
            "75YTAYG6U4VKZ5OZ", "R1_mobile_offline_wallet", "R1.2", "TC-R1.2-B-SCANNER",
            "DeviceB_Merchant", "offline_scanner_ready",
            "Merchant camera scanner ready offline on Device B in airplane mode",
        )
        print("B_SHOT:", shot)
        bb.close()


def step3_capture_after_scan():
    with sync_playwright() as pw:
        ba = pw.chromium.connect_over_cdp("http://127.0.0.1:9223")
        bb = pw.chromium.connect_over_cdp("http://127.0.0.1:9222")
        pa = get_page(ba)
        pb = get_page(bb)
        a_info = pa.evaluate("""() => ({
            activeView: [...document.querySelectorAll('.v')].find(el => !el.classList.contains('hidden'))?.id,
            sendResultMsg: document.getElementById('sendResultMsg')?.innerText || '',
            lockDetails: document.getElementById('sendPendingLockDetails')?.innerText || '',
            payerTxCount: (() => { try { const ls = JSON.parse(localStorage.getItem('airupi_tx_sender') || '[]'); return ls.length; } catch { return -1; } })(),
            allAirupiKeys: Object.keys(localStorage).filter(k => k.includes('airupi') || k.includes('ledger') || k.includes('tx')),
        })""")
        b_info = pb.evaluate("""() => ({
            activeView: [...document.querySelectorAll('.v')].find(el => !el.classList.contains('hidden'))?.id,
            receiptVisible: !!(document.getElementById('merchantReceiptModal') && !document.getElementById('merchantReceiptModal').classList.contains('hidden')),
            receiptQrCanvas: !!document.querySelector('#merchantReceiptQr canvas, #merchantReceiptQr img'),
            scanResult: document.getElementById('scanResultMsg')?.innerText || document.getElementById('verdictBanner')?.innerText || '',
            allAirupiKeys: Object.keys(localStorage).filter(k => k.includes('airupi') || k.includes('ledger') || k.includes('tx')),
        })""")
        print("AFTER_SCAN_A:", json.dumps(a_info, indent=2, ensure_ascii=False))
        print("AFTER_SCAN_B:", json.dumps(b_info, indent=2, ensure_ascii=False))
        adb_helper.capture_screencap("75YTAYG6U4VKZ5OZ", "R1_mobile_offline_wallet", "R1.3", "TC-R1.3-B-RECEIPT-QR", "DeviceB_Merchant", "merchant_receipt_qr_or_post_scan", "Device B state after physical QR scan")
        adb_helper.capture_screencap("187f90af", "R1_mobile_offline_wallet", "R1.3", "TC-R1.3-A-POST-RECEIPT", "DeviceA_Payer", "payer_post_receipt_scan", "Device A state after physical receipt scan")
        ba.close()
        bb.close()


def step2b_sign_receipt_and_arm_payer():
    with sync_playwright() as pw:
        bb = pw.chromium.connect_over_cdp("http://127.0.0.1:9222")
        pb = get_page(bb)
        elems = pb.evaluate("""() => ({
            pwInputs: [...document.querySelectorAll('input[type="password"]')].filter(i => i.offsetParent !== null).map(i => ({id: i.id, ph: i.placeholder})),
            btns: [...document.querySelectorAll('button')].filter(b => b.offsetParent !== null && b.innerText.trim().includes('Sign')).map(b => ({id: b.id, txt: b.innerText.trim()})),
        })""")
        print("B_UNLOCK_ELEMS:", elems)
        if elems["pwInputs"]:
            inp_id = elems["pwInputs"][0]["id"]
            btn_id = elems["btns"][0]["id"]
            pb.fill("#" + inp_id, "merchant123")
            pb.click("#" + btn_id)
            pb.wait_for_timeout(1800)
        pb.evaluate("""() => {
            if (document.activeElement) document.activeElement.blur();
            const qr = document.querySelector('#merchantReceiptQr, #receiptQrContainer, [id*="receiptQr" i]');
            if (qr) qr.scrollIntoView({ behavior: 'instant', block: 'center' });
        }""")
        pb.wait_for_timeout(500)
        st = pb.evaluate("""() => ({
            hasReceiptQr: !!document.querySelector('#merchantReceiptQr canvas, #merchantReceiptQr img'),
            merchantLedger: JSON.parse(localStorage.getItem('airupi_ledger_v2_merchant_merchant@airupi') || '[]').map(t => ({tx_id: t.tx_id?.slice(0,12), amt: t.amt, n: t.n, status: t.status, state: t.state, hasReceipt: !!t.receipt})),
            bodyTail: document.body.innerText.slice(-360),
        })""")
        print("B_AFTER_SIGN:", json.dumps(st, indent=2, ensure_ascii=False))
        shot_b = adb_helper.capture_screencap(
            "75YTAYG6U4VKZ5OZ", "R1_mobile_offline_wallet", "R1.3", "TC-R1.3-B-RECEIPT-QR-DISPLAY",
            "DeviceB_Merchant", "signed_receipt_qr_displayed",
            "Signed Merchant Receipt QR displayed on physical Device B in airplane mode",
        )
        print("B_RECEIPT_SHOT:", shot_b)
        bb.close()

        ba = pw.chromium.connect_over_cdp("http://127.0.0.1:9223")
        pa = get_page(ba)
        pa.evaluate("() => window.navGo('send')")
        pa.wait_for_timeout(300)
        if pa.locator("#btnScanReceiptQr").is_visible():
            pa.click("#btnScanReceiptQr")
            pa.wait_for_timeout(1000)
        a_st = pa.evaluate("""() => ({
            activeView: [...document.querySelectorAll('.v')].find(el => !el.classList.contains('hidden'))?.id,
            onLine: navigator.onLine,
        })""")
        print("A_SCANNER_READY:", a_st)
        shot_a = adb_helper.capture_screencap(
            "187f90af", "R1_mobile_offline_wallet", "R1.3", "TC-R1.3-A-RECEIPT-SCANNER",
            "DeviceA_Payer", "payer_receipt_scanner_ready",
            "Payer camera scanner open on Device A waiting to scan merchant receipt QR",
        )
        print("A_SCANNER_SHOT:", shot_a)
        ba.close()


def step4_persistence_and_settle():
    with sync_playwright() as pw:
        # 1. History ledgers BEFORE offline reload (still airplane=1, adb reverse removed)
        ba = pw.chromium.connect_over_cdp("http://127.0.0.1:9223")
        pa = get_page(ba)
        pa.evaluate("() => window.navGo('hist')")
        pa.wait_for_timeout(700)
        adb_helper.capture_screencap(
            "187f90af", "R1_mobile_offline_wallet", "R1.4", "TC-R1.4-A-LEDGER-PRE",
            "DeviceA_Payer", "payer_pending_ledger_offline",
            "Payer offline pending ledger before reload on Device A (airplane mode)",
        )
        # Reload completely offline from SW cache
        pa.reload(wait_until="domcontentloaded", timeout=15000)
        pa.wait_for_function("() => window.__airupiReady === true", timeout=15000)
        pa.wait_for_timeout(900)
        pa.evaluate("() => window.navGo('hist')")
        pa.wait_for_timeout(700)
        a_after = pa.evaluate("""() => ({
            onLine: navigator.onLine,
            histText: document.getElementById('v-hist')?.innerText?.slice(0, 500),
            payerLedger: JSON.parse(localStorage.getItem('airupi_ledger_v2_payer_sender@airupi') || '[]').map(t => ({tx_id: t.tx_id?.slice(0,12), amt: t.amt, n: t.n, status: t.status, state: t.state, hasReceipt: !!t.receipt, receiptBy: t.receipt?.payee})),
            lockExists: !!localStorage.getItem('airupi_pending_lock_v1_sender@airupi'),
        })""")
        adb_helper.capture_screencap(
            "187f90af", "R1_mobile_offline_wallet", "R1.4", "TC-R1.4-A-LEDGER-POST",
            "DeviceA_Payer", "payer_ledger_after_offline_reload",
            "Payer pending voucher + receipt persisted after offline SW reload (Device A)",
        )
        ba.close()

        bb = pw.chromium.connect_over_cdp("http://127.0.0.1:9222")
        pb = get_page(bb)
        pb.evaluate("() => window.navGo('hist')")
        pb.wait_for_timeout(700)
        adb_helper.capture_screencap(
            "75YTAYG6U4VKZ5OZ", "R1_mobile_offline_wallet", "R1.4", "TC-R1.4-B-LEDGER-PRE",
            "DeviceB_Merchant", "merchant_pending_ledger_offline",
            "Merchant offline pending ledger before reload on Device B (airplane mode)",
        )
        pb.reload(wait_until="domcontentloaded", timeout=15000)
        pb.wait_for_function("() => window.__airupiReady === true", timeout=15000)
        pb.wait_for_timeout(900)
        pb.evaluate("() => window.navGo('hist')")
        pb.wait_for_timeout(700)
        b_after = pb.evaluate("""() => ({
            onLine: navigator.onLine,
            histText: document.getElementById('v-hist')?.innerText?.slice(0, 500),
            merchantLedger: JSON.parse(localStorage.getItem('airupi_ledger_v2_merchant_merchant@airupi') || '[]').map(t => ({tx_id: t.tx_id?.slice(0,12), amt: t.amt, n: t.n, status: t.status, state: t.state, hasReceipt: !!t.receipt})),
        })""")
        adb_helper.capture_screencap(
            "75YTAYG6U4VKZ5OZ", "R1_mobile_offline_wallet", "R1.4", "TC-R1.4-B-LEDGER-POST",
            "DeviceB_Merchant", "merchant_ledger_after_offline_reload",
            "Merchant pending voucher + receipt persisted after offline SW reload (Device B)",
        )
        bb.close()

        out = {"device_a_after_reload": a_after, "device_b_after_reload": b_after}
        print("R1_4_PERSISTENCE:", json.dumps(out, indent=2, ensure_ascii=False))
        (EV / "R1_mobile_offline_wallet" / "R1_4_persistence_after_reload.json").write_text(
            json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8"
        )


def step5_reconnect_and_settle_physical():
    # Submit the physically-exchanged voucher+receipt package from Device B once adb reverse is restored!
    import sqlite3
    with sync_playwright() as pw:
        bb = pw.chromium.connect_over_cdp("http://127.0.0.1:9222")
        pb = get_page(bb)
        res = pb.evaluate("""async () => {
            const led = JSON.parse(localStorage.getItem('airupi_ledger_v2_merchant_merchant@airupi') || '[]');
            const rec = led.find(t => t.tx_id && t.receipt);
            if (!rec) return { error: 'no receipt-bearing record found' };
            const voucher = {
                v: rec.v || '2', payer: rec.payer, payee: rec.payee, amt: rec.amt,
                n: rec.n, t: rec.t, exp: rec.exp, pub: rec.pub, sig: rec.sig, tx_id: rec.tx_id,
            };
            const r = await fetch('/api/settlement/submit', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ voucher, receipt: rec.receipt }),
                credentials: 'same-origin',
            });
            return { http: r.status, body: await r.json().catch(() => ({})) };
        }""")
        print("PHYSICAL_SETTLE_RESPONSE:", json.dumps(res, indent=2, ensure_ascii=False))
        pb.evaluate("() => window.navGo('hist')")
        pb.wait_for_timeout(1000)
        adb_helper.capture_screencap(
            "75YTAYG6U4VKZ5OZ", "R3_settlement_reconciliation", "R3.1", "TC-R3.1-B-PHYS-SETTLED",
            "DeviceB_Merchant", "merchant_after_physical_settlement",
            f"Device B after reconnecting and submitting physical offline package (HTTP {res.get('http')})",
        )
        bb.close()
    db_path = EV / "test_logs" / "physical_two_phone_isolated.db"
    con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    con.row_factory = sqlite3.Row
    rows = [dict(r) for r in con.execute("SELECT tx_id, payer_vpa, payee_vpa, amount_rupees, status, failure_reason FROM settlements")]
    bals = {r["username"]: r["balance"] for r in con.execute("SELECT username, balance FROM users WHERE username IN ('sender','merchant')")}
    con.close()
    summary = {"submit_response": res, "db_settlements": rows, "db_balances": bals}
    print("PHYSICAL_DB_SUMMARY:", json.dumps(summary, indent=2, ensure_ascii=False))
    (EV / "R3_settlement_reconciliation" / "R3_1_physical_two_phone_settlement.json").write_text(
        json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8"
    )


if __name__ == "__main__":
    cmd = sys.argv[1]
    if cmd == "step1":
        step1_generate_voucher_offline()
    elif cmd == "step2":
        step2_open_merchant_scanner()
    elif cmd == "step2b":
        step2b_sign_receipt_and_arm_payer()
    elif cmd == "step3":
        step3_capture_after_scan()
    elif cmd == "step4":
        step4_persistence_and_settle()
    elif cmd == "step5":
        step5_reconnect_and_settle_physical()
