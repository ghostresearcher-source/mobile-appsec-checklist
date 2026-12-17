# iOS — 01: Complete Mobile AppSec Checklist

**MASVS v2 Mapping:** `STORAGE`, `CRYPTO`, `AUTH`, `NETWORK`, `PLATFORM`, `CODE`, `RESILIENCE`, `PRIVACY`

---

## 1. IPA Acquisition, Decryption & Binary Recon

- [ ] Confirm authorized test build (Ad-Hoc / Enterprise / TestFlight / decrypted IPA from authorized jailbroken test device).
- [ ] Unpack IPA and check Mach-O encryption flag (`cryptid`):
  ```bash
  unzip app.ipa -d ./work/ios_out
  APP=$(find ./work/ios_out/Payload -name "*.app" -maxdepth 1)
  BIN=$(plutil -extract CFBundleExecutable raw "$APP/Info.plist")
  otool -l "$APP/$BIN" | grep -A 4 LC_ENCRYPTION_INFO
  # cryptid 0 = decrypted / ready for static analysis; cryptid 1 = FairPlay encrypted
  ```
- [ ] Inspect provisioning profile & entitlements:
  ```bash
  codesign -d --entitlements :- "$APP"
  security cms -D -i "$APP/embedded.mobileprovision"
  ```
  Review `get-task-allow` (must be `false` on release/prod builds!), `keychain-access-groups`, `com.apple.developer.associated-domains`, `aps-environment`, and app group containers (`com.apple.security.application-groups`).
- [ ] Check embedded frameworks & runtimes inside `$APP/Frameworks/` (Flutter `App.framework`/`Flutter.framework`, React Native `main.jsbundle`, Alamofire, TrustKit, RASP SDKs).

---

## 2. Mach-O Binary Protections & Symbol Audit

- [ ] Check compiler/linker mitigations (note: standard Xcode release builds usually enable these; report gaps accurately):
  ```bash
  otool -hv "$APP/$BIN"                          # Confirm PIE flag is set
  otool -Iv "$APP/$BIN" | grep stack_chk_guard   # Stack canary present
  otool -Iv "$APP/$BIN" | grep objc_release      # ARC enabled (Obj-C apps)
  otool -L "$APP/$BIN"                           # Linked dynamic libraries
  ```
- [ ] Extract class/method metadata & strings:
  - Obj-C: `class-dump` / `ipsw` / `strings`
  - Swift: `ipsw` / `nm` / `strings` (look for readable demangled symbols revealing internal endpoints, debug flags, crypto helpers, jailbreak checks)
- [ ] Sweep `strings` and bundled `.plist` / `.json` / `.env` / `.cer` / `.p12` / `.sqlite` assets for hardcoded secrets, staging URLs, client certs, and internal keys.
- [ ] Flag banned/unsafe C API calls if reachable with untrusted inputs (`strcpy`, `strcat`, `sprintf`, `gets`, `memcpy` unchecked lengths).

---

## 3. `Info.plist` & App Transport Security (ATS)

- [ ] Inspect `Info.plist` via `plutil -p "$APP/Info.plist"`:
  - `NSAppTransportSecurity`:
    - `NSAllowsArbitraryLoads == true` (disables ATS globally — document justified domains if any, otherwise flag!).
    - `NSAllowsArbitraryLoadsInWebContent == true`
    - `NSExceptionDomains` allowing `NSExceptionAllowsInsecureHTTPLoads`, `NSIncludesSubdomains`, or lowering `NSExceptionMinimumTLSVersion` below `TLSv1.2`.
  - `CFBundleURLTypes` / `CFBundleURLSchemes` → custom URL schemes (hijackable by other apps; no trust boundary!).
  - `LSApplicationQueriesSchemes` → reveals probed apps (e.g., jailbreak tools, banking apps, wallets).
  - `UIFileSharingEnabled` / `LSSupportsOpeningDocumentsInPlace` → check if `Documents/` exposes sensitive files via Finder/Files app!
  - Privacy usage strings (`NSCameraUsageDescription`, `NSLocationAlwaysAndWhenInUseUsageDescription`, etc.) matching actual app functionality.
  - Check for embedded third-party keys (Firebase `GoogleService-Info.plist`, crash reporters — apply same false-positive filtering as Android!).

---

## 4. Local Data Storage, Keychain & Leakage Channels

Inspect the app container (`/var/mobile/Containers/Data/Application/<UUID>/`) and shared App Groups before & after sensitive flows **and after logout**:

### Keychain Review
- [ ] Dump app keychain entries via `objection` (on authorized test device):
  ```bash
  objection -g com.target.app explore --startup-command "ios keychain dump"
  ```
- [ ] Verify **`kSecAttrAccessible` protection classes** on sensitive tokens/keys/credentials:
  - Flag `kSecAttrAccessibleAlways` / `kSecAttrAccessibleAlwaysThisDeviceOnly` (deprecated, accessible even before first unlock after reboot!).
  - Assess `kSecAttrAccessibleAfterFirstUnlock*` vs stricter `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` / `kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly` (required for high-value auth keys/secrets!).
  - Verify `ThisDeviceOnly` suffix is set on device-bound secrets so they do not migrate via encrypted backups/new-device transfers.
- [ ] **Reinstall Persistence Test:** Uninstall and reinstall the app — verify whether Keychain tokens automatically re-authenticate the user unexpectedly (classic iOS oversight; often surprises BFSI teams!).

### Sandbox Files & Caches
- [ ] `Library/Preferences/<bundle-id>.plist` (`UserDefaults`) — must NOT hold tokens, passwords, MPINs, PANs, or trust flags (`isBiometricEnabled`, `isAdmin`).
- [ ] `Library/Caches/` & `Cache.db` (NSURLCache!) — check cached API responses carrying PII/financial data (disable or strip via `Cache-Control: no-store` + custom `URLCache` policy).
- [ ] `Library/Cookies/Cookies.binarycookies` — check `Secure`, `HttpOnly`, expiration, and logout cleanup.
- [ ] `Documents/` & SQLite/CoreData/Realm files — verify encryption & `isExcludedFromBackup` flag on sensitive cached files (prevent iCloud/iTunes backup exposure).
- [ ] Check shared App Group containers (`/private/var/mobile/Containers/Shared/AppGroup/<UUID>/`) for unencrypted IPC data shared with widgets/extensions.

### Indirect Leakage Channels
- [ ] **App Switcher Snapshot:** Background the app on sensitive screens and inspect `/Library/SplashBoard/Snapshots/` — confirm blur/privacy overlay covers balance, OTP, card, and PII screens.
- [ ] **Pasteboard (`UIPasteboard.general`):** Check if OTPs/account numbers/tokens copy globally (accessible across apps with paste prompt/shared clipboard) or remain uncleared after exit.
- [ ] **Keyboard Cache & Secure Input:** Confirm password/MPIN/CVV fields set `isSecureTextEntry = true` (disables predictive text caching & keystroke autocomplete).
- [ ] **System Logs (`os_log` / `NSLog` / `idevicesyslog`):** Capture live logs during login/transaction flows for leaked tokens, OTPs, full request/response bodies, or PII.
- [ ] **Backup Review:** Confirm sensitive files/DBs are excluded from encrypted/unencrypted device backups (`NSURLIsExcludedFromBackupKey`).

---

## 5. Network, TLS, Pinning & mTLS

- [ ] Test **broken TLS validation**: present untrusted self-signed cert (without trusting Burp root profile) — verify app rejects connection (`URLSessionDelegate`, Alamofire `ServerTrustManager`).
- [ ] Test **certificate pinning** with Burp root profile trusted in *Settings → General → About → Certificate Trust Settings*:
  - Check enforcement across **all** APIs, secondary CDNs, payment SDKs, and `WKWebView` traffic.
  - Test bypass via `objection` (`ios sslpinning disable`) or Frida hooks on `SecTrustEvaluateWithError` / `SSLSetSessionOption` / Alamofire / TrustKit / Flutter BoringSSL.
- [ ] Test **mTLS** if used (client cert alert, PKCS#12 extraction, per-device vs shared static cert).
- [ ] Apply the exact same **API authz, `X-Signature`/HMAC, JWT, session lifecycle, race condition, and OOB Collaborator** checklist from [`android/02-dynamic-network-and-auth.md`](../android/02-dynamic-network-and-auth.md) — never assume iOS and Android call identical API versions or headers!

---

## 6. Authentication & `LocalAuthentication` (Face ID / Touch ID)

- [ ] Check whether `LAContext.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, ...)` is used merely as a boolean gate (bypassable via Frida hook on `reply` block!) vs **Keychain-backed cryptographic unlock** using `SecAccessControlCreateWithFlags(..., .biometryCurrentSet)`.
- [ ] Prefer `.biometryCurrentSet` over `.biometryAny` for high-assurance apps so newly enrolled Face ID/Touch ID entries invalidate the stored key!
- [ ] Note risk of `.deviceOwnerAuthentication` allowing silent fallback to device passcode on transaction-signing prompts where an app-specific credential or server step-up is expected.
- [ ] Confirm **server-side proof**: biometric unlock must release a key/secret signing a server nonce — never a client boolean flag sent to the backend.

---

## 7. Platform IPC, Deep Links & `WKWebView`

- [ ] **Custom URL Schemes (`myapp://`):** Fuzz parameters, check auth/state-changing actions reachable without user confirmation, test open redirects and WebView URL injection.
- [ ] **Universal Links:** Fetch `https://<host>/.well-known/apple-app-site-association` (verify HTTP 200, JSON content type, no redirects, valid `applinks.details` `appIDs` = `<TeamID>.<BundleID>`, tight `paths` allowlist).
- [ ] **App Extensions & Share Sheets:** Check whether untrusted files/URLs passed into extensions bypass validation or access sensitive shared App Group containers.
- [ ] **`WKWebView` Audit** (also flag any remaining deprecated `UIWebView` references!):
  - Review `WKScriptMessageHandler` (`userContentController.add(...)`) bridges for strict origin checks (`webView.url?.scheme` & exact `host`) before exposing tokens or native actions.
  - Check `decidePolicyFor navigationAction` allowlisting against suffix/substring/`javascript:`/`file://` bypasses.
  - Check `didReceive challenge` for unsafe `URLCredential(trust:)` acceptance overriding TLS errors.
  - Verify `isInspectable` (iOS 16.4+) is disabled in release builds!

---

## 8. Jailbreak Detection, Anti-Debugging & Tamper Resistance

- [ ] Inventory checks triggered on authorized jailbroken test device:
  - File existence probes (`/Applications/Cydia.app`, `/bin/bash`, `/usr/sbin/sshd`, `/var/jb/`, rootless jailbreak paths), symlink checks, `fork()` / `stat()` / `open()` checks, write-outside-sandbox probe (`/private/test.txt`).
  - `canOpenURL` probes (`cydia://`, `sileo://`, `zbra://`).
  - `dyld` loaded image enumeration (`_dyld_get_image_name` looking for `FridaGadget`, `Substrate`, `libhooker`, `ElleKit`).
  - Anti-debug checks: `ptrace(PT_DENY_ATTACH, 0, 0, 0)` and `sysctl` checking `P_TRACED` flag.
- [ ] Check App Attest / DeviceCheck usage (if implemented): server-side verification, single-use challenge binding, assertion counter verification, fail-closed handling on error!
- [ ] Record whether Frida Objective-C (`ObjC.classes`) or native C hooks bypass checks cleanly, and document server-side compensating controls honestly.
