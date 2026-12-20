'use strict';
(function (global) {
  var TRANSLATIONS = {
    en: {
      // Navigation
      nav_home: 'Home',
      nav_history: 'History',
      nav_profile: 'Profile',
      nav_dashboard: 'Dashboard',
      nav_receive: 'Receive',
      nav_scan: 'Scan',
      nav_admin: 'Admin',
      nav_bank: 'Bank',

      // Header & connectivity
      net_online: 'Online',
      net_offline: 'Offline',
      sign_in: 'Sign In',
      create_account: 'Create Account',
      sign_out: 'Sign Out',
      switch_account: 'Switch Account',

      // Welcome / signed-out
      welcome_title: 'Air-UPI',
      welcome_sub: 'Simple offline QR payments. Sign in to send or receive money securely.',
      signed_out_label: 'WALLET',
      signed_out_prompt: 'Sign in to access your wallet.',

      // Balance & Home
      hello_prefix: 'Hello',
      wallet_balance: 'WALLET BALANCE',
      merchant_balance: 'MERCHANT BALANCE',
      view_balance: 'View Balance',
      hide_balance: 'Hide Balance',
      unlock: 'Unlock',
      pin_prompt: 'Enter your 4–6 digit UPI PIN to view your balance.',
      pin_placeholder: 'Enter 4–6 digit UPI PIN',
      send_money: 'Send Money',
      receive_money: 'Receive Money',
      available: 'Available',
      reserved: 'Reserved',
      pending_in: 'Pending In',

      // Send Money
      send_title: 'Send Money',
      recipient_upi: 'Recipient UPI ID',
      verify: 'Verify',
      scan_qr: 'Scan QR',
      amount_inr: 'Amount (INR)',
      note_optional: 'Note (Optional)',
      upi_pin_label: 'UPI PIN (4–6 digits)',
      unlock_password_label: 'Account Password (to unlock payment security)',
      review_prefix: 'Review: Pay',
      reserve_generate_qr: 'Reserve & Generate Payment QR',
      active_reservation: 'Active Reservation',
      scan_receipt_qr: 'Scan Receipt QR',
      cancel: 'Cancel',

      // Account Security (friendly copy)
      sec_title_locked: 'Account security',
      sec_detail_locked: 'Your payment security is protected. Unlock it when you need to make a payment.',
      sec_label_locked: 'Protected',
      sec_title_ready: 'Account security ready',
      sec_detail_ready: 'Your device is ready to approve and sign payments.',
      sec_label_ready: 'Ready',
      sec_title_missing: 'Receive-only device',
      sec_detail_missing: 'Your payment security is linked to another device. You can still receive money here.',
      sec_label_missing: 'Receive-only',

      // Receive Money & Merchant Dynamic QR
      receive_title: 'Receive Money',
      receive_sub: 'Show your QR code or scan a payment voucher',
      static_qr_tab: 'Static QR',
      dynamic_qr_tab: 'Amount QR',
      generate_amount_qr: 'Generate Amount QR',
      open_camera_accept: 'Open Camera to Accept Voucher',
      receive_help: 'Validates the sender voucher offline and generates a signed receipt QR.',
      incoming_payments: 'Incoming Payments',
      no_incoming: 'No incoming payments yet.',
      show_receipt_qr: 'Show Receipt QR',
      sign_receipt_qr: 'Sign Receipt QR',
      scan_voucher_qr: 'Scan Voucher QR',
      order_ref: 'Ref',
      expires_in: 'Expires in',
      expired: 'Expired',

      // Scanner
      scan_title: 'Scan QR',
      cam_standby: 'STANDBY',
      cam_starting: 'STARTING…',
      cam_scanning: 'SCANNING…',
      cam_unavailable: 'UNAVAILABLE',
      start_camera: 'Start Camera Scanner',
      stop_camera: 'Stop Camera Scanner',
      manual_entry: 'Enter UPI ID Manually',
      scan_help: 'Point at a payment QR, voucher QR, or signed receipt QR.',
      scan_err_https: 'Camera requires HTTPS or localhost on mobile browsers.',
      scan_err_denied: 'Camera access was denied. Allow camera permission or enter the UPI ID manually.',

      // History
      history_title: 'History',
      search_placeholder: 'Search UPI ID, reference, or status',
      filter_all: 'All',
      filter_sent: 'Sent',
      filter_received: 'Received',
      filter_pending: 'Pending',
      filter_settled: 'Settled',
      filter_issues: 'Issues',
      details: 'Details',
      no_records: 'No transactions yet.',
      no_filter_matches: 'No records matching filter.',

      // Profile & Settings
      profile_title: 'Profile',
      account_section: 'Account',
      language_section: 'Language',
      theme_section: 'Theme',
      theme_dark: 'Dark',
      theme_light: 'Light',
      theme_system: 'System',
      upi_pin_section: 'UPI PIN Security',
      save_upi_pin: 'Save UPI PIN',
      change_password_section: 'Change Password',
      update_password: 'Update Password',
      merchant_access_section: 'Become a Merchant',
      merchant_access_note: 'Submit a request to accept merchant payments. Requires administrator approval.',
      request_merchant_btn: 'Become a Merchant',
      merchant_biz_placeholder: 'Business name',
      merchant_reason_placeholder: 'Short note (optional)',
      balance_label: 'Balance',
      device_label: 'Device',
      key_label: 'Security key',
      key_status_label: 'Security status',

      // Merchant Dashboard
      merch_receive_btn: 'Receive Payment',
      merch_scan_btn: 'Scan Payment QR',
      merch_history_btn: 'Transaction History',
      merch_recent: 'Recent Payments',
      merch_accepted: 'Accepted',
      merch_receipts: 'Receipts',
      merch_pending: 'Pending',
      merch_settled: 'Settled',

      // Status Pills
      st_settled: 'Bank Settled ✓',
      st_pending_offline: 'Offline — Pending ⏳',
      st_uploaded: 'Uploaded — Awaiting Bank ⏳',
      st_expired: 'Expired ⏱',
      st_cancelled: 'Cancelled ✕',
      st_rejected: 'Rejected ✕',
      st_insufficient: 'Insufficient Funds ✕',
      st_conflict: 'Conflict ⚠',

      // Auth Modal
      auth_title: 'Account',
      auth_username_label: 'Username or UPI ID',
      auth_password_label: 'Password',
      auth_fullname_label: 'Full Name',
      auth_confirm_pwd_label: 'Confirm Password',
      auth_show: 'Show',
      auth_hide: 'Hide',
      auth_create_btn: 'Create Customer Account',
      close: 'Close',

      // Secondary security states
      sec_detail_mismatch: 'This device does not match your account security key. Use your original device to send money.',
      sec_detail_upgrade: 'Sign out and sign in once while online to upgrade your device security.',
      sec_detail_pwd_mismatch: 'The password entered did not unlock your payment security. Please try again.',
      sec_detail_storage: 'Browser storage is unavailable. Turn off private-mode restrictions and try again.',
      sec_detail_enroll: 'Enter your account password below to finish enabling payment security on this device.',
      sec_enable_btn: 'Enable Security',

      // Additional UI copy
      signed_voucher_ready: 'Signed Voucher Ready — Show to Receiver',
      change_pwd_note: "Re-encrypts this device's payment security. Forgotten-password recovery is not implemented.",
      modal_verified_title: 'PAYMENT VERIFIED OFFLINE',
      modal_verified_sub: 'Offline — Pending: Payment verified offline — awaiting reconciliation & bank settlement.',
      modal_scan_next: 'Scan Next',
      tx_details_title: 'Transaction Details',

      // Voice Feedback (TTS)
      voice_section: 'Voice Alerts',
      voice_note: 'Reads important payment confirmations and alerts aloud in your selected language.',
      voice_on: 'On',
      voice_off: 'Off',
      tts_voucher_ready: 'Payment QR ready for',
      tts_accepted_offline: 'Payment verified offline for',
      tts_receipt_verified: 'Merchant receipt verified. Waiting for bank settlement.',
      tts_settled: 'Payment settled by bank.',
      tts_double_spend: 'Warning. Double-spend attempt blocked.',
      tts_expired: 'Voucher expired.',
      tts_insufficient: 'Insufficient balance.',
      tts_rejected: 'Payment rejected.',

      // First-run Onboarding (5 steps)
      onb_guide_btn: 'Quick Guide',
      onb_replay: 'Show Onboarding Guide',
      onb_skip: 'Skip',
      onb_back: 'Back',
      onb_next: 'Next',
      onb_done: 'Get Started',
      onb_step_of: 'Step {n} of {total}',
      onb_1_title: 'Welcome to Air-UPI',
      onb_1_body: 'Make offline QR payments signed with Ed25519 keys. This is a hackathon prototype with a simulated bank switch.',
      onb_2_title: 'Send Money (Payer)',
      onb_2_body: 'Enter or scan a UPI ID, add the amount and UPI PIN, and display the time-limited payment QR to the receiver.',
      onb_3_title: 'Receive Money (Merchant)',
      onb_3_body: 'Show a Static or Amount QR, or scan the sender voucher to verify offline and display your signed receipt QR.',
      onb_4_title: 'One Device Online Settles',
      onb_4_body: 'Either phone can reconnect first and submit both signatures. The simulated bank settles atomically with no double-debit.',
      onb_5_title: 'Privacy & Safety',
      onb_5_body: 'Your balance stays hidden until you enter your UPI PIN, and only one active payment reservation is allowed at a time.',
    },

    te: {
      // Navigation
      nav_home: 'హోమ్',
      nav_history: 'చరిత్ర',
      nav_profile: 'ప్రొఫైల్',
      nav_dashboard: 'డ్యాష్‌బోర్డ్',
      nav_receive: 'స్వీకరించండి',
      nav_scan: 'స్కాన్',
      nav_admin: 'అడ్మిన్',
      nav_bank: 'బ్యాంక్',

      // Header & connectivity
      net_online: 'ఆన్‌లైన్',
      net_offline: 'ఆఫ్‌లైన్',
      sign_in: 'సైన్ ఇన్',
      create_account: 'ఖాతా సృష్టించండి',
      sign_out: 'సైన్ అవుట్',
      switch_account: 'ఖాతా మార్చండి',

      // Welcome / signed-out
      welcome_title: 'Air-UPI',
      welcome_sub: 'సులభమైన ఆఫ్‌లైన్ QR చెల్లింపులు. సురక్షితంగా డబ్బు పంపడానికి లేదా స్వీకరించడానికి సైన్ ఇన్ చేయండి.',
      signed_out_label: 'వాలెట్',
      signed_out_prompt: 'మీ వాలెట్‌ను ఉపయోగించడానికి సైన్ ఇన్ చేయండి.',

      // Balance & Home
      hello_prefix: 'నమస్కారం',
      wallet_balance: 'వాలెట్ నిల్వ',
      merchant_balance: 'వ్యాపారి నిల్వ',
      view_balance: 'నిల్వ చూడండి',
      hide_balance: 'నిల్వ దాచండి',
      unlock: 'అన్‌లాక్',
      pin_prompt: 'నిల్వ చూడటానికి మీ 4–6 అంకెల UPI PIN నమోదు చేయండి.',
      pin_placeholder: '4–6 అంకెల UPI PIN',
      send_money: 'డబ్బు పంపండి',
      receive_money: 'డబ్బు స్వీకరించండి',
      available: 'అందుబాటులో',
      reserved: 'రిజర్వ్',
      pending_in: 'పెండింగ్ ఇన్',

      // Send Money
      send_title: 'డబ్బు పంపండి',
      recipient_upi: 'స్వీకర్త UPI ID',
      verify: 'తనిఖీ',
      scan_qr: 'QR స్కాన్',
      amount_inr: 'మొత్తం (INR)',
      note_optional: 'గమనిక (ఐచ్ఛికం)',
      upi_pin_label: 'UPI PIN (4–6 అంకెలు)',
      unlock_password_label: 'ఖాతా పాస్‌వర్డ్ (చెల్లింపు భద్రత అన్‌లాక్)',
      review_prefix: 'సమీక్ష: చెల్లింపు',
      reserve_generate_qr: 'రిజర్వ్ చేసి QR రూపొందించండి',
      active_reservation: 'యాక్టివ్ రిజర్వేషన్',
      scan_receipt_qr: 'రసీదు QR స్కాన్',
      cancel: 'రద్దు చేయండి',

      // Account Security
      sec_title_locked: 'ఖాతా భద్రత',
      sec_detail_locked: 'మీ చెల్లింపు భద్రత రక్షించబడింది. చెల్లింపు చేసేటప్పుడు అన్‌లాక్ చేయండి.',
      sec_label_locked: 'రక్షించబడింది',
      sec_title_ready: 'ఖాతా భద్రత సిద్ధంగా ఉంది',
      sec_detail_ready: 'చెల్లింపులను ఆమోదించడానికి మీ పరికరం సిద్ధంగా ఉంది.',
      sec_label_ready: 'సిద్ధం',
      sec_title_missing: 'స్వీకరణ మాత్రమే పరికరం',
      sec_detail_missing: 'మీ భద్రతా కీ మరొక పరికరానికి లింక్ చేయబడింది. ఇక్కడ డబ్బు స్వీకరించవచ్చు.',
      sec_label_missing: 'స్వీకరణ మాత్రమే',

      // Receive Money & Merchant Dynamic QR
      receive_title: 'డబ్బు స్వీకరించండి',
      receive_sub: 'QR చూపించండి లేదా వోచర్ స్కాన్ చేయండి',
      static_qr_tab: 'స్థిర QR',
      dynamic_qr_tab: 'మొత్తం QR',
      generate_amount_qr: 'మొత్తం QR రూపొందించండి',
      open_camera_accept: 'వోచర్ స్వీకరించడానికి కెమెరా తెరవండి',
      receive_help: 'వోచర్‌ను ఆఫ్‌లైన్‌లో తనిఖీ చేసి సంతకం చేసిన రసీదు QR చూపిస్తుంది.',
      incoming_payments: 'వచ్చే చెల్లింపులు',
      no_incoming: 'ఇంకా చెల్లింపులు లేవు.',
      show_receipt_qr: 'రసీదు QR చూపించండి',
      sign_receipt_qr: 'రసీదుపై సంతకం',
      scan_voucher_qr: 'వోచర్ QR స్కాన్',
      order_ref: 'రెఫరెన్స్',
      expires_in: 'గడువు',
      expired: 'గడువు ముగిసింది',

      // Scanner
      scan_title: 'QR స్కాన్',
      cam_standby: 'సిద్ధం',
      cam_starting: 'మొదలవుతోంది…',
      cam_scanning: 'స్కాన్ చేస్తోంది…',
      cam_unavailable: 'అందుబాటులో లేదు',
      start_camera: 'కెమెరా స్కానర్ ప్రారంభించండి',
      stop_camera: 'కెమెరా ఆపండి',
      manual_entry: 'UPI ID స్వయంగా నమోదు చేయండి',
      scan_help: 'చెల్లింపు QR, వోచర్ QR లేదా రసీదు QR వద్ద కెమెరా ఉంచండి.',
      scan_err_https: 'మొబైల్ బ్రౌజర్లలో కెమెరాకు HTTPS లేదా localhost అవసరం.',
      scan_err_denied: 'కెమెరా అనుమతి నిరాకరించబడింది. అనుమతి ఇవ్వండి లేదా UPI ID నమోదు చేయండి.',

      // History
      history_title: 'చరిత్ర',
      search_placeholder: 'UPI ID, రిఫరెన్స్ లేదా స్థితి వెతకండి',
      filter_all: 'అన్నీ',
      filter_sent: 'పంపినవి',
      filter_received: 'అందినవి',
      filter_pending: 'పెండింగ్',
      filter_settled: 'సెటిల్',
      filter_issues: 'సమస్యలు',
      details: 'వివరాలు',
      no_records: 'ఇంకా లావాదేవీలు లేవు.',
      no_filter_matches: 'ఫిల్టర్‌కు సరిపోయేవి లేవు.',

      // Profile & Settings
      profile_title: 'ప్రొఫైల్',
      account_section: 'ఖాతా',
      language_section: 'భాష',
      theme_section: 'థీమ్',
      theme_dark: 'డార్క్',
      theme_light: 'లైట్',
      theme_system: 'సిస్టమ్',
      upi_pin_section: 'UPI PIN భద్రత',
      save_upi_pin: 'UPI PIN సేవ్ చేయండి',
      change_password_section: 'పాస్‌వర్డ్ మార్చండి',
      update_password: 'పాస్‌వర్డ్ అప్‌డేట్ చేయండి',
      merchant_access_section: 'వ్యాపారి అవ్వండి',
      merchant_access_note: 'వ్యాపారి చెల్లింపుల కోసం అభ్యర్థన పంపండి. అడ్మిన్ ఆమోదం అవసరం.',
      request_merchant_btn: 'వ్యాపారి యాక్సెస్ అభ్యర్థించండి',
      merchant_biz_placeholder: 'వ్యాపారం పేరు',
      merchant_reason_placeholder: 'చిన్న వివరణ (ఐచ్ఛికం)',
      balance_label: 'నిల్వ',
      device_label: 'పరికరం',
      key_label: 'భద్రతా కీ',
      key_status_label: 'భద్రతా స్థితి',

      // Merchant Dashboard
      merch_receive_btn: 'చెల్లింపు స్వీకరించండి',
      merch_scan_btn: 'చెల్లింపు QR స్కాన్',
      merch_history_btn: 'లావాదేవీల చరిత్ర',
      merch_recent: 'ఇటీవలి చెల్లింపులు',
      merch_accepted: 'ఆమోదించినవి',
      merch_receipts: 'రసీదులు',
      merch_pending: 'పెండింగ్',
      merch_settled: 'సెటిల్',

      // Status Pills
      st_settled: 'బ్యాంక్ సెటిల్ ✓',
      st_pending_offline: 'ఆఫ్‌లైన్ — పెండింగ్ ⏳',
      st_uploaded: 'అప్‌లోడ్ — బ్యాంక్ కోసం వేచి ఉంది ⏳',
      st_expired: 'గడువు ముగిసింది ⏱',
      st_cancelled: 'రద్దు చేయబడింది ✕',
      st_rejected: 'తిరస్కరించబడింది ✕',
      st_insufficient: 'నిధులు సరిపోవు ✕',
      st_conflict: 'సంఘర్షణ ⚠',

      // Auth Modal
      auth_title: 'ఖాతా',
      auth_username_label: 'వినియోగదారు పేరు లేదా UPI ID',
      auth_password_label: 'పాస్‌వర్డ్',
      auth_fullname_label: 'పూర్తి పేరు',
      auth_confirm_pwd_label: 'పాస్‌వర్డ్ నిర్ధారించండి',
      auth_show: 'చూపించు',
      auth_hide: 'దాచు',
      auth_create_btn: 'కస్టమర్ ఖాతా సృష్టించండి',
      close: 'మూసివేయి',

      // Secondary security states
      sec_detail_mismatch: 'ఈ పరికరం మీ ఖాతా భద్రతా కీతో సరిపోలడం లేదు. డబ్బు పంపడానికి అసలు పరికరాన్ని ఉపయోగించండి.',
      sec_detail_upgrade: 'మీ పరికర భద్రతను అప్‌గ్రేడ్ చేయడానికి ఆన్‌లైన్‌లో సైన్ అవుట్ చేసి మళ్లీ సైన్ ఇన్ చేయండి.',
      sec_detail_pwd_mismatch: 'నమోదు చేసిన పాస్‌వర్డ్ మీ భద్రతను అన్‌లాక్ చేయలేదు. మళ్లీ ప్రయత్నించండి.',
      sec_detail_storage: 'బ్రౌజర్ స్టోరేజ్ అందుబాటులో లేదు. ప్రైవేట్ మోడ్ ఆపివేసి ప్రయత్నించండి.',
      sec_detail_enroll: 'ఈ పరికరంలో చెల్లింపు భద్రతను పూర్తి చేయడానికి క్రింద ఖాతా పాస్‌వర్డ్ నమోదు చేయండి.',
      sec_enable_btn: 'భద్రతను ప్రారంభించండి',

      // Additional UI copy
      signed_voucher_ready: 'సంతకం చేసిన వోచర్ సిద్ధం — స్వీకర్తకు చూపించండి',
      change_pwd_note: 'ఈ పరికరపు చెల్లింపు భద్రతను మళ్లీ ఎన్‌క్రిప్ట్ చేస్తుంది. మర్చిపోయిన పాస్‌వర్డ్ రికవరీ లేదు.',
      modal_verified_title: 'చెల్లింపు ఆఫ్‌లైన్‌లో నిర్ధారించబడింది',
      modal_verified_sub: 'ఆఫ్‌లైన్ — పెండింగ్: చెల్లింపు ఆఫ్‌లైన్‌లో తనిఖీ చేయబడింది — బ్యాంక్ సెటిల్‌మెంట్ కోసం వేచి ఉంది.',
      modal_scan_next: 'తదుపరి స్కాన్',
      tx_details_title: 'లావాదేవీ వివరాలు',

      // Voice Feedback (TTS)
      voice_section: 'వాయిస్ అలర్ట్‌లు',
      voice_note: 'ముఖ్యమైన చెల్లింపు ఫలితాలు మరియు హెచ్చరికలను ఎంచుకున్న భాషలో చదువుతుంది.',
      voice_on: 'ఆన్',
      voice_off: 'ఆఫ్',
      tts_voucher_ready: 'చెల్లింపు క్యూఆర్ సిద్ధంగా ఉంది',
      tts_accepted_offline: 'చెల్లింపు ఆఫ్‌లైన్‌లో నిర్ధారించబడింది',
      tts_receipt_verified: 'వ్యాపారి రసీదు నిర్ధారించబడింది. బ్యాంక్ సెటిల్‌మెంట్ కోసం వేచి ఉంది.',
      tts_settled: 'చెల్లింపు బ్యాంక్ ద్వారా పూర్తయింది.',
      tts_double_spend: 'హెచ్చరిక. డబుల్ స్పెండ్ ప్రయత్నం నిలిపివేయబడింది.',
      tts_expired: 'వోచర్ గడువు ముగిసింది.',
      tts_insufficient: 'నిల్వ సరిపోదు.',
      tts_rejected: 'చెల్లింపు తిరస్కరించబడింది.',

      // First-run Onboarding (5 steps)
      onb_guide_btn: 'త్వరిత గైడ్',
      onb_replay: 'ఆన్‌బోర్డింగ్ గైడ్ చూపించు',
      onb_skip: 'దాటవేయి',
      onb_back: 'వెనుకకు',
      onb_next: 'తదుపరి',
      onb_done: 'ప్రారంభించండి',
      onb_step_of: 'దశ {n} / {total}',
      onb_1_title: 'Air-UPIకి స్వాగతం',
      onb_1_body: 'Ed25519 సంతకాలతో ఆఫ్‌లైన్ QR చెల్లింపులు చేయండి. ఇది అనుకరణ బ్యాంక్ స్విచ్‌తో కూడిన హ్యాకథాన్ నమూనా.',
      onb_2_title: 'డబ్బు పంపండి (చెల్లింపుదారు)',
      onb_2_body: 'UPI ID నమోదు లేదా స్కాన్ చేసి, మొత్తం మరియు UPI PIN ఇచ్చి, QR కోడ్‌ను స్వీకర్తకు చూపించండి.',
      onb_3_title: 'డబ్బు స్వీకరించండి (వ్యాపారి)',
      onb_3_body: 'స్థిర లేదా మొత్తం QR చూపించండి, లేదా వోచర్ స్కాన్ చేసి సంతకం చేసిన రసీదు QR చూపించండి.',
      onb_4_title: 'ఒక ఫోన్ ఆన్‌లైన్ అయితే చాలు',
      onb_4_body: 'ఏ ఫోన్ ముందుగా ఆన్‌లైన్‌లోకి వచ్చినా రెండు సంతకాలను పంపి సెటిల్‌మెంట్ పూర్తి చేయగలదు.',
      onb_5_title: 'గోప్యత మరియు భద్రత',
      onb_5_body: 'మీ UPI PIN ఇచ్చే వరకు నిల్వ దాచి ఉంచబడుతుంది. ఒకేసారి ఒకే యాక్టివ్ రిజర్వేషన్ అనుమతించబడుతుంది.',
    },

    hi: {
      // Navigation
      nav_home: 'होम',
      nav_history: 'इतिहास',
      nav_profile: 'प्रोफ़ाइल',
      nav_dashboard: 'डैशबोर्ड',
      nav_receive: 'प्राप्त करें',
      nav_scan: 'स्कैन',
      nav_admin: 'एडमिन',
      nav_bank: 'बैंक',

      // Header & connectivity
      net_online: 'ऑनलाइन',
      net_offline: 'ऑफ़लाइन',
      sign_in: 'साइन इन',
      create_account: 'खाता बनाएं',
      sign_out: 'साइन आउट',
      switch_account: 'खाता बदलें',

      // Welcome / signed-out
      welcome_title: 'Air-UPI',
      welcome_sub: 'सरल ऑफ़लाइन QR भुगतान। सुरक्षित रूप से पैसे भेजने या प्राप्त करने के लिए साइन इन करें।',
      signed_out_label: 'वॉलेट',
      signed_out_prompt: 'अपना वॉलेट उपयोग करने के लिए साइन इन करें।',

      // Balance & Home
      hello_prefix: 'नमस्ते',
      wallet_balance: 'वॉलेट बैलेंस',
      merchant_balance: 'मर्चेंट बैलेंस',
      view_balance: 'बैलेंस देखें',
      hide_balance: 'बैलेंस छुपाएं',
      unlock: 'अनलॉक',
      pin_prompt: 'बैलेंस देखने के लिए अपना 4–6 अंकों का UPI PIN दर्ज करें।',
      pin_placeholder: '4–6 अंकों का UPI PIN',
      send_money: 'पैसे भेजें',
      receive_money: 'पैसे प्राप्त करें',
      available: 'उपलब्ध',
      reserved: 'आरक्षित',
      pending_in: 'आने वाला बाकी',

      // Send Money
      send_title: 'पैसे भेजें',
      recipient_upi: 'प्राप्तकर्ता UPI ID',
      verify: 'सत्यापित करें',
      scan_qr: 'QR स्कैन',
      amount_inr: 'राशि (INR)',
      note_optional: 'नोट (वैकल्पिक)',
      upi_pin_label: 'UPI PIN (4–6 अंक)',
      unlock_password_label: 'खाता पासवर्ड (भुगतान सुरक्षा अनलॉक करने हेतु)',
      review_prefix: 'समीक्षा: भुगतान',
      reserve_generate_qr: 'रिज़र्व करें और QR बनाएं',
      active_reservation: 'सक्रिय रिज़र्वेशन',
      scan_receipt_qr: 'रसीद QR स्कैन करें',
      cancel: 'रद्द करें',

      // Account Security
      sec_title_locked: 'खाता सुरक्षा',
      sec_detail_locked: 'आपकी भुगतान सुरक्षा सुरक्षित है। भुगतान करते समय इसे अनलॉक करें।',
      sec_label_locked: 'सुरक्षित',
      sec_title_ready: 'खाता सुरक्षा तैयार है',
      sec_detail_ready: 'आपका डिवाइस भुगतान अनुमोदित करने के लिए तैयार है।',
      sec_label_ready: 'तैयार',
      sec_title_missing: 'केवल प्राप्ति डिवाइस',
      sec_detail_missing: 'आपकी भुगतान सुरक्षा किसी अन्य डिवाइस से जुड़ी है। आप यहाँ पैसे प्राप्त कर सकते हैं।',
      sec_label_missing: 'केवल प्राप्ति',

      // Receive Money & Merchant Dynamic QR
      receive_title: 'पैसे प्राप्त करें',
      receive_sub: 'QR दिखाएं या वाउचर स्कैन करें',
      static_qr_tab: 'स्थिर QR',
      dynamic_qr_tab: 'राशि QR',
      generate_amount_qr: 'राशि QR बनाएं',
      open_camera_accept: 'वाउचर स्वीकारने के लिए कैमरा खोलें',
      receive_help: 'भेजने वाले के वाउचर की ऑफ़लाइन जांच कर हस्ताक्षरित रसीद QR दिखाता है।',
      incoming_payments: 'आने वाले भुगतान',
      no_incoming: 'अभी तक कोई भुगतान नहीं।',
      show_receipt_qr: 'रसीद QR दिखाएं',
      sign_receipt_qr: 'रसीद पर हस्ताक्षर करें',
      scan_voucher_qr: 'वाउचर QR स्कैन',
      order_ref: 'संदर्भ',
      expires_in: 'समय शेष',
      expired: 'समाप्त',

      // Scanner
      scan_title: 'QR स्कैन',
      cam_standby: 'तैयार',
      cam_starting: 'शुरू हो रहा है…',
      cam_scanning: 'स्कैन हो रहा है…',
      cam_unavailable: 'उपलब्ध नहीं',
      start_camera: 'कैमरा स्कैनर शुरू करें',
      stop_camera: 'कैमरा बंद करें',
      manual_entry: 'UPI ID स्वयं दर्ज करें',
      scan_help: 'भुगतान QR, वाउचर QR या रसीद QR पर कैमरा रखें।',
      scan_err_https: 'मोबाइल ब्राउज़र में कैमरे के लिए HTTPS या localhost आवश्यक है।',
      scan_err_denied: 'कैमरा अनुमति नहीं मिली। अनुमति दें या UPI ID स्वयं दर्ज करें।',

      // History
      history_title: 'इतिहास',
      search_placeholder: 'UPI ID, संदर्भ या स्थिति खोजें',
      filter_all: 'सभी',
      filter_sent: 'भेजे गए',
      filter_received: 'प्राप्त',
      filter_pending: 'लंबित',
      filter_settled: 'पूर्ण',
      filter_issues: 'समस्याएं',
      details: 'विवरण',
      no_records: 'अभी कोई लेनदेन नहीं।',
      no_filter_matches: 'फ़िल्टर से कोई रिकॉर्ड नहीं मिला।',

      // Profile & Settings
      profile_title: 'प्रोफ़ाइल',
      account_section: 'खाता',
      language_section: 'भाषा',
      theme_section: 'थीम',
      theme_dark: 'डार्क',
      theme_light: 'लाइट',
      theme_system: 'सिस्टम',
      upi_pin_section: 'UPI PIN सुरक्षा',
      save_upi_pin: 'UPI PIN सहेजें',
      change_password_section: 'पासवर्ड बदलें',
      update_password: 'पासवर्ड अपडेट करें',
      merchant_access_section: 'मर्चेंट बनें',
      merchant_access_note: 'मर्चेंट भुगतान स्वीकारने के लिए अनुरोध भेजें। एडमिन अनुमोदन आवश्यक है।',
      request_merchant_btn: 'मर्चेंट बनें',
      merchant_biz_placeholder: 'व्यवसाय का नाम',
      merchant_reason_placeholder: 'संक्षिप्त विवरण (वैकल्पिक)',
      balance_label: 'बैलेंस',
      device_label: 'डिवाइस',
      key_label: 'सुरक्षा कुंजी',
      key_status_label: 'सुरक्षा स्थिति',

      // Merchant Dashboard
      merch_receive_btn: 'भुगतान प्राप्त करें',
      merch_scan_btn: 'भुगतान QR स्कैन',
      merch_history_btn: 'लेनदेन इतिहास',
      merch_recent: 'हाल के भुगतान',
      merch_accepted: 'स्वीकृत',
      merch_receipts: 'रसीदें',
      merch_pending: 'लंबित',
      merch_settled: 'पूर्ण',

      // Status Pills
      st_settled: 'बैंक से पूर्ण ✓',
      st_pending_offline: 'ऑफ़लाइन — लंबित ⏳',
      st_uploaded: 'अपलोड — बैंक की प्रतीक्षा ⏳',
      st_expired: 'समाप्त ⏱',
      st_cancelled: 'रद्द ✕',
      st_rejected: 'अस्वीकृत ✕',
      st_insufficient: 'अपर्याप्त राशि ✕',
      st_conflict: 'टकराव ⚠',

      // Auth Modal
      auth_title: 'खाता',
      auth_username_label: 'यूज़रनेम या UPI ID',
      auth_password_label: 'पासवर्ड',
      auth_fullname_label: 'पूरा नाम',
      auth_confirm_pwd_label: 'पासवर्ड की पुष्टि करें',
      auth_show: 'दिखाएं',
      auth_hide: 'छुपाएं',
      auth_create_btn: 'ग्राहक खाता बनाएं',
      close: 'बंद करें',

      // Secondary security states
      sec_detail_mismatch: 'यह डिवाइस आपकी खाता सुरक्षा कुंजी से मेल नहीं खाता। भुगतान भेजने के लिए मूल डिवाइस उपयोग करें।',
      sec_detail_upgrade: 'अपनी डिवाइस सुरक्षा अपग्रेड करने के लिए ऑनलाइन रहते हुए साइन आउट करके पुनः साइन इन करें।',
      sec_detail_pwd_mismatch: 'दर्ज किया गया पासवर्ड आपकी भुगतान सुरक्षा को अनलॉक नहीं कर सका। पुनः प्रयास करें।',
      sec_detail_storage: 'ब्राउज़र स्टोरेज उपलब्ध नहीं है। प्राइवेट मोड बंद करके पुनः प्रयास करें।',
      sec_detail_enroll: 'इस डिवाइस पर भुगतान सुरक्षा सक्षम करने के लिए नीचे खाता पासवर्ड दर्ज करें।',
      sec_enable_btn: 'सुरक्षा सक्षम करें',

      // Additional UI copy
      signed_voucher_ready: 'हस्ताक्षरित वाउचर तैयार — प्राप्तकर्ता को दिखाएं',
      change_pwd_note: 'इस डिवाइस की भुगतान सुरक्षा को पुनः एन्क्रिप्ट करता है। भूले हुए पासवर्ड की रिकवरी उपलब्ध नहीं है।',
      modal_verified_title: 'भुगतान ऑफ़लाइन सत्यापित',
      modal_verified_sub: 'ऑफ़लाइन — लंबित: भुगतान ऑफ़लाइन सत्यापित हुआ — बैंक सेटलमेंट की प्रतीक्षा है।',
      modal_scan_next: 'अगला स्कैन',
      tx_details_title: 'लेनदेन विवरण',

      // Voice Feedback (TTS)
      voice_section: 'वॉइस अलर्ट',
      voice_note: 'महत्वपूर्ण भुगतान पुष्टि और चेतावनियां आपकी चुनी गई भाषा में बोलकर सुनाता है।',
      voice_on: 'चालू',
      voice_off: 'बंद',
      tts_voucher_ready: 'भुगतान क्यूआर तैयार है',
      tts_accepted_offline: 'भुगतान ऑफ़लाइन सत्यापित हुआ',
      tts_receipt_verified: 'मर्चेंट रसीद सत्यापित। बैंक सेटलमेंट की प्रतीक्षा है।',
      tts_settled: 'बैंक द्वारा भुगतान पूर्ण हुआ।',
      tts_double_spend: 'चेतावनी। डबल स्पेंड प्रयास रोका गया।',
      tts_expired: 'वाउचर समाप्त हो गया।',
      tts_insufficient: 'अपर्याप्त राशि।',
      tts_rejected: 'भुगतान अस्वीकृत।',

      // First-run Onboarding (5 steps)
      onb_guide_btn: 'त्वरित गाइड',
      onb_replay: 'ऑनबोर्डिंग गाइड दिखाएं',
      onb_skip: 'छोड़ें',
      onb_back: 'पीछे',
      onb_next: 'आगे',
      onb_done: 'शुरू करें',
      onb_step_of: 'चरण {n} / {total}',
      onb_1_title: 'Air-UPI में आपका स्वागत है',
      onb_1_body: 'Ed25519 हस्ताक्षर के साथ ऑफ़लाइन QR भुगतान करें। यह सिम्युलेटेड बैंक स्विच के साथ हैकाथॉन प्रोटोटाइप है।',
      onb_2_title: 'पैसे भेजें (भुगतानकर्ता)',
      onb_2_body: 'UPI ID दर्ज या स्कैन करें, राशि और UPI PIN डालें, और प्राप्तकर्ता को समय-सीमित भुगतान QR दिखाएं।',
      onb_3_title: 'पैसे प्राप्त करें (मर्चेंट)',
      onb_3_body: 'स्थिर या राशि QR दिखाएं, या वाउचर स्कैन कर हस्ताक्षरित रसीद QR दिखाएं।',
      onb_4_title: 'एक डिवाइस ऑनलाइन काफी है',
      onb_4_body: 'कोई भी फोन पहले ऑनलाइन आकर दोनों हस्ताक्षर भेजकर सुरक्षित सेटलमेंट पूरा कर सकता है।',
      onb_5_title: 'गोपनीयता और सुरक्षा',
      onb_5_body: 'UPI PIN दर्ज करने तक बैलेंस छुपा रहता है। एक समय में केवल एक सक्रिय रिज़र्वेशन की अनुमति है।',
    },
  };

  function getLang() {
    try {
      var saved = localStorage.getItem('airupi_lang');
      if (saved === 'en' || saved === 'te' || saved === 'hi') return saved;
    } catch (_) {}
    return 'en';
  }

  function t(key) {
    var lang = getLang();
    var dict = TRANSLATIONS[lang] || TRANSLATIONS.en;
    return dict[key] || TRANSLATIONS.en[key] || key;
  }

  function applyDom(langOpt) {
    var lang = (langOpt === 'en' || langOpt === 'te' || langOpt === 'hi') ? langOpt : getLang();
    try { localStorage.setItem('airupi_lang', lang); } catch (_) {}
    document.documentElement.lang = lang;
    var nodes = document.querySelectorAll('[data-i18n]');
    for (var i = 0; i < nodes.length; i++) {
      var k = nodes[i].getAttribute('data-i18n');
      if (k) nodes[i].textContent = t(k);
    }
    var pNodes = document.querySelectorAll('[data-i18n-placeholder]');
    for (var j = 0; j < pNodes.length; j++) {
      var pk = pNodes[j].getAttribute('data-i18n-placeholder');
      if (pk) pNodes[j].setAttribute('placeholder', t(pk));
    }
    var btnEn = document.getElementById('langSegEn');
    var btnTe = document.getElementById('langSegTe');
    var btnHi = document.getElementById('langSegHi');
    if (btnEn) btnEn.classList.toggle('on', lang === 'en');
    if (btnTe) btnTe.classList.toggle('on', lang === 'te');
    if (btnHi) btnHi.classList.toggle('on', lang === 'hi');
  }

  global.AirI18n = { getLang: getLang, t: t, applyDom: applyDom, TRANSLATIONS: TRANSLATIONS };
})(window);
