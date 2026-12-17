# Engagement Workflow, Build Strategy & Triage Rules

A checklist catches bugs; a clean workflow finishes **deep API, auth, IPC, and resilience coverage** inside a real 5-day mobile VAPT sprint.

---

## 1. Phase 0 — Scoping & Pre-Engagement Checklist

Before touching `adb` or Burp, confirm:

- [ ] **Environment & Blast Radius:** Exact UAT / staging / prod-mirror API hostnames, third-party payment/SMS gateways explicitly in or out of scope, and WAF/IPS allowlisting or rate-limit awareness.
- [ ] **Test Accounts:** Minimum **2 peer accounts (User A & User B)** at the same role, plus 1 higher/lower-privilege account if multi-role workflows exist (maker/checker, merchant/customer, agent/admin).
- [ ] **OTP / KYC Test Handling:** Fixed test OTPs? Mock KYC sandbox? Approval required before testing SMS/email bombing or high-value concurrency?
- [ ] **Build Variants (Two-Track Strategy):** Request **both**:
  - **Track A — Hardened Release Build:** Exact production-like binary (RASP, obfuscation, pinning, Play Integrity / App Attest enabled) for verifying resilience, signing, tamper resistance, and manifest/ATS hardening.
  - **Track B — Unhardened / Test-Proxy Build (when provided):** Pinning/RASP relaxed (pointing to same UAT backend) solely to accelerate deep API authorization, business logic, crypto envelope, and race-condition testing within timebox!
- [ ] **API Documentation / Specs:** OpenAPI/Swagger/Postman collection if available (compare documented endpoints vs hidden/legacy endpoints discovered inside the APK/IPA!).

---

## 2. Typical 5-Day Mobile VAPT Timebox (Per Platform)

| Day | Primary Focus | Deliverable Check |
| :--- | :--- | :--- |
| **Day 1** | Scoping, artifact pull, hashes, signing/Janus, Manifest/`Info.plist`, static triage, secret sweep, framework ID | Exported component map, endpoint inventory, live secret leads |
| **Day 2** | Interception setup (system CA / `iptables` / `reFlutter`), TLS/pinning/mTLS, `X-Signature`/HMAC reversing, auth/OTP/JWT/session flows | Reliable intercepted baseline + auth/session test notes |
| **Day 3** | API authorization (BOLA/BFLA/mass assignment), business logic, multi-step bypasses, concurrency/race conditions, OOB Collaborator | High-impact server-side findings reproduced cleanly |
| **Day 4** | IPC/intent redirection, ContentProviders, WebViews/JS bridges, local storage (`logcat`, caches, backup, Keychain), crypto & biometrics | Client-side + sandbox before/after logout evidence |
| **Day 5** | Resilience (root/jailbreak, Frida, Play Integrity/App Attest, `.so`/Mach-O), repackaging test, PoC redaction, report drafting & triage | Final sanitized report + peer QA review |

*(For single-week dual-platform Android + iOS engagements, avoid duplicating identical backend API tests — verify shared endpoints once and explicitly delta-test platform-specific headers, version paths, and client controls.)*

---

## 3. Evidence Hygiene Standards

Every confirmed finding needs clean, reproducible proof that survives developer pushback:

- [ ] **Exact environment header:** App version/build number, package/bundle ID, OS version, patch level, rooted/jailbroken vs stock state, date/time (UTC/IST).
- [ ] **Full raw HTTP request & response** (for network/API bugs), formatted cleanly as text — never screenshot-only!
- [ ] **Minimal working PoC command or Frida snippet** (`adb shell am start ...`, `content query ...`, curl) that an engineer can copy-paste in 60 seconds.
- [ ] **Before/after proof** for state changes (e.g., User B's account state changed by User A's request; storage file present after logout).
- [ ] **Redaction pass:** Mask bearer tokens, refresh tokens, passwords, OTPs, PANs, Aadhaar/national IDs, emails, and customer PII while keeping enough characters to prove uniqueness (`eyJ...<redacted>...xyz`).

---

## 4. Severity Calibration Matrix (Avoiding Noise)

| Scenario | Typical Rating | Reasoning |
| :--- | :--- | :--- |
| Server accepts tampered/unsigned financial request or bypasses BOLA/IDOR | **Critical / High** | Direct unauthorized data/funds impact over network |
| Exported WebView loads arbitrary URL + JS bridge leaks auth token | **High** | Remote/1-tap exploitation leading to account takeover |
| Intent redirection triggers private file read (`FLAG_GRANT_READ_URI_PERMISSION`) | **High** | Cross-app sandbox theft on unrooted devices |
| Broken TLS (`TrustManager` trusts any cert / `onReceivedSslError` proceeds) | **High** | Silent MITM on hostile Wi-Fi with zero device compromise |
| Cleartext HTTP carrying credentials/session tokens | **High** | Passive interception on network path |
| Sensitive tokens stored plaintext in `SharedPreferences` / `UserDefaults` | **Medium** | Requires physical/root/backup access (depends on threat model) |
| Event-bound `BiometricPrompt` bypassable locally via Frida | **Medium** | Local UI/lock bypass; higher if approving server transactions without step-up |
| `logcat` / `NSLog` dumps OTPs or active bearer tokens | **Medium** | Exposure via attached USB/MDM/bug-report logs |
| Missing root/jailbreak detection (no other flaws) | **Low / Info** | Defense-in-depth; attacker-controlled client caveat |
| Missing certificate pinning with valid standard TLS checks | **Low / Info** | Hardening control (raise only if compliance/threat model explicitly mandates) |
| Public Firebase/Maps config key with strict server rules verified | **Informational / Drop** | Expected client-side metadata, no exploit path |

---

## 5. Retest Verification Rules

Never mark a finding **Fixed** based solely on a developer comment or a release note:

- [ ] **Confirm exact build:** Verify `versionCode`/`buildNumber` and SHA-256 differs from the vulnerable build.
- [ ] **Re-run original PoC AND one adjacent bypass variant:**
  - *Example:* If an `X-Signature` header bypass was patched, verify both **stripping** the header AND **mutating each body parameter**.
  - *Example:* If WebView `.contains("trusted.com")` was fixed, test `https://trusted.com.evil.example`, `javascript:`, `file://`, and uppercase scheme variants.
- [ ] **Client-only fix on a server-side bug = `Partially Fixed / Reopen`:** Hiding a button or validating `amount > 0` in Kotlin/Swift does **not** close an API bug.
- [ ] **Close with fresh proof:** Attach redacted retest HTTP response / device screenshot showing rejection or sanitized state.
