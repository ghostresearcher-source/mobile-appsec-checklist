# mobile-appsec-checklist
Field-tested Android and iOS AppSec checklists mapped to OWASP MASVS v2

A field-tested mobile application security testing checklist and working reference for **Android** and **iOS** assessments, mapped to **OWASP MASVS v2** and informed by hands-on VAPT across 40+ production mobile apps in high-assurance domains such as banking, payments, and fintech (BFSI).

This repository focuses on **verifiable attack paths, server-side trust boundaries, and practical remediation** rather than raw scanner output or theoretical checklists. All examples, commands, and sample findings are sanitized and contain no client, employer, or production artifacts.

---

## Scope & Design Principles

- **What this is:** A repeatable manual-plus-tooling QA matrix for engineers running timeboxed mobile VAPT, pre-release security reviews, or retest validations.
- **What this is not:** A drop-in automated compliance sheet or a catalog of noisy low-signal findings.
- **Core rule:** Client-side controls (root detection, SSL pinning, obfuscation, UI gating) raise attacker effort; critical impact almost always lives at the **missing server-side control**, **exposed IPC/WebView boundary**, **broken crypto/storage handling**, or **replayed/forged auth state**.

---

## Repository Map

| Path | Focus Area | Primary MASVS v2 Domains | Status |
| :--- | :--- | :--- | :--- |
| [`android/01-recon-and-static-analysis.md`](./android/01-recon-and-static-analysis.md) | Signing schemes (v1–v4), Janus check, manifest audit, deep links, secret triage, SDK fingerprinting | `CODE`, `PLATFORM`, `STORAGE`, `NETWORK` | Ready |
| [`android/02-dynamic-network-and-auth.md`](./android/02-dynamic-network-and-auth.md) | System CA & proxy bypass routing, pinning/mTLS, `X-Signature`/HMAC reversing, JWT/session/API authz, biometrics | `NETWORK`, `AUTH`, `CRYPTO` | Ready |
| [`android/03-ipc-webview-storage-crypto.md`](./android/03-ipc-webview-storage-crypto.md) | Exported components, intent redirection, `PendingIntent`, ContentProviders, WebView/JS bridges, storage leaks, Keystore | `PLATFORM`, `STORAGE`, `CRYPTO`, `PRIVACY` | Ready |
| [`android/04-resilience-native-and-flutter.md`](./android/04-resilience-native-and-flutter.md) | Root/Frida/anti-debug checks, Play Integrity & attestation, `.so` reversing, repackaging, Flutter & React Native triage | `RESILIENCE`, `CODE`, `NETWORK` | Ready |
| [`ios/01-ios-testing-checklist.md`](./ios/01-ios-testing-checklist.md) | Mach-O protections, `Info.plist`/ATS, Keychain classes, URL schemes/Universal Links, `WKWebView`, `LAContext`, jailbreak checks | All domains | Ready |
| [`methodology/engagement-workflow-and-triage.md`](./methodology/engagement-workflow-and-triage.md) | Scoping, Two-Track build strategy, 5-day timeboxing, evidence hygiene, severity calibration, retest rules | Process & QA | Ready |
| [`templates/finding-report-template.md`](./templates/finding-report-template.md) | Worked, sanitized finding write-up with PoC structure, root cause, CVSS rationale, and remediation code | Reporting | Ready |
| `android/flutter-dart-reversing.md` | Deeper `blutter` / Dart AOT snapshot walkthrough & BoringSSL offset recovery notes | `RESILIENCE`, `NETWORK` | Planned |
| `ios/swift-runtime-hooking.md` | Practical Frida recipes for Swift mangled symbols & Alamofire/TrustKit setups | `RESILIENCE`, `NETWORK` | Planned |

---

## Core Toolchain Baseline

| Testing Phase | Android | iOS |
| :--- | :--- | :--- |
| **Static & Secret Triage** | `jadx`, `apktool`, `apkleaks`, `semgrep`, `mobsf`, `quark`, `androguard`, `ripgrep` | `ipsw`, `class-dump`, `otool`, `nm`, `strings`, `codesign`, `plutil`, `MobSF` |
| **Native & Hybrid Reversing** | `radare2` (`rabin2`, `r2`), Ghidra, `reFlutter`, `hermes-dec` / `hbctool` | `radare2`, Ghidra, `frida-trace`, `objection` |
| **Dynamic Instrumentation** | `frida`, `frida-ps`, `objection` | `frida`, `frida-ps`, `objection` |
| **Interception & API Testing** | Burp Suite Professional (+ Collaborator), `PCAPdroid` / `RethinkDNS` / `tun2socks`, `iptables` | Burp Suite Professional (+ Collaborator), Wi-Fi proxy + trusted root profile |
| **Environment & Signing** | `adb`, `apksigner`, `zipalign`, `uber-apk-signer`, `keytool`, `Magisk` + `Shamiko` / DenyList | Jailbroken test device (authorized builds), `scp` / `iproxy`, `openssl` |

---

## Quick-Start Engagement Flow

1. **Scope & Build Confirmation:** Confirm environment (UAT / prod-mirror), test accounts across privilege tiers, OTP/rate-limit rules, and request both a **hardened release build** (Track A) and, when available, an **instrumentable build** (Track B) so client-side protections do not consume the entire API/business-logic window.
2. **Artifact Verification:** Pull exact installed packages (including split APKs), record SHA-256 hashes, signing certs, OS versions, and `minSdk`/`targetSdk`.
3. **Static & Manifest Sweep:** Map exported entry points, deep links, WebViews, SDKs, native libs, and hardcoded material before launching the app.
4. **Network, Auth & API Boundary:** Intercept traffic reliably (including proxy-unaware runtimes), inspect request signing/mTLS/JWTs, and test server-side authorization and business logic.
5. **Runtime, IPC, Storage & Crypto:** Probe IPC surfaces, JS bridges, sandbox/external leakage, Keystore/Keychain configs, and biometric bindings.
6. **Resilience & Native Layer:** Validate Play Integrity / hardware attestation nonce binding, anti-tamper behavior, and native `.so` / Mach-O defenses.
7. **Triage & Retest:** Strip false positives, pair every finding with reproducible evidence and concrete remediation, and retest fixes on **both** client and server layers.

---

## Severity Calibration Snapshot

Not every checklist failure deserves a High/Critical rating:

- **Critical / High:** Direct account takeover, broken server-side authorization (BOLA/BFLA), intent redirection exposing private app files or privileged actions, arbitrary WebView URL load with exposed JS bridge/token leak, plaintext credentials/tokens sent over HTTP, predictable/bypassable auth or server-side missing signature verification.
- **Medium:** Sensitive tokens persisted in unprotected app storage (assuming physical/root/backup exposure path), weak crypto on sensitive local data, `allowBackup="true"` on legacy target configs with sensitive state, event-bound `BiometricPrompt` bypass (local UI unlock without server compromise), cleartext fallback in non-critical flows, sensitive values logged to `logcat`.
- **Low / Informational (Hardening):** Missing root/jailbreak detection alone, missing certificate pinning on public/non-sensitive traffic (when standard TLS validation is intact), missing `FLAG_SECURE` on low-risk screens, debug metadata/non-secret client config keys (e.g., standard public Firebase identifiers with proper security rules), verbose error messages without secret leakage.

---

## Authorized Use & Sanitization Notice

Use these checklists **only** against applications, APIs, and devices for which you hold explicit written authorization. Before committing PoCs, screenshots, or notes derived from this checklist to any issue tracker or public repo, redact:

- Production domains, internal IPs, staging URLs, and API keys
- JWTs, session cookies, refresh tokens, client certificates, and OTP values
- Account numbers, PANs, Aadhaar/national IDs, emails, phone numbers, and full user names

---

## Author & References

Maintained by **Rohan** (Application Security Engineer — Web, API, Mobile, Thick Client & AI/LLM Security).

Key standards and primary references:
- [OWASP MASVS v2](https://mas.owasp.org/MASVS/)
- [OWASP MASTG](https://mas.owasp.org/MASTG/)
- [Android App Security Best Practices](https://developer.android.com/privacy-and-security/security-best-practices)
- [Apple Platform Security](https://support.apple.com/guide/security/welcome/web)
