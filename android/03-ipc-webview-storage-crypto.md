# Android — 03: IPC, WebViews, Local Storage & Cryptography

**MASVS v2 Mapping:** `MASVS-PLATFORM`, `MASVS-STORAGE`, `MASVS-CRYPTO`, `MASVS-PRIVACY`

---

## 1. Android IPC & Exported Component Testing

Work directly from the component inventory collected in `01-recon-and-static-analysis.md`.

### Exported Activities & Intent Redirection
- [ ] Test direct launch of every exported Activity with empty, unexpected, and malformed extras:
  ```bash
  adb shell am start -n com.target.app/.ui.TargetActivity
  adb shell am start -n com.target.app/.ui.TargetActivity --es url "[https://example.org](https://example.org)"
  adb shell am start -a android.intent.action.VIEW -d "myapp://open?screen=admin&id=123" com.target.app
  ```
- [ ] Check for **Intent Redirection**: exported component extracts a nested `Intent` (`getParcelableExtra`, `getExtras().get(...)`, `Intent.parseUri(str, 0)`) and passes it into:
  - `startActivity()` / `startActivityForResult()` → launch **non-exported internal Activities** (e.g., hidden debug menu, webview, post-auth screen).
  - `startService()` / `sendBroadcast()` → trigger privileged internal actions.
  - `setResult()` combined with `FLAG_GRANT_READ_URI_PERMISSION` / `FLAG_GRANT_WRITE_URI_PERMISSION` → **steal arbitrary files** inside `/data/data/com.target.app/` (e.g., `shared_prefs`, SQLite DBs) via a malicious `content://` URI!
- [ ] Verify whether `Intent.parseUri` rejects dangerous schemes (`intent:`, `file:`, `content:`) and checks resolved component package name (`target.getPackage()` matches own package, or verified explicit allowlist).
- [ ] Check `PendingIntent` creation flags:
  - Avoid `FLAG_MUTABLE` combined with an **implicit** base `Intent` (allows a receiving app to redirect the Intent and inherit sender privileges/extras). Prefer `FLAG_IMMUTABLE` wherever mutation isn't explicitly required (Android 12+ enforces explicit mutability flag).

### Content Providers
- [ ] Test every exported ContentProvider (and check `grantUriPermissions="true"` providers!):
  ```bash
  adb shell content query --uri content://com.target.app.provider/users
  adb shell content query --uri content://com.target.app.provider/users --projection "*,sqlite_version()--"
  adb shell content query --uri content://com.target.app.provider/users --where "1=1) UNION SELECT 1,sql,3 FROM sqlite_master--"
  adb shell content read --uri content://com.target.app.provider/../../../../data/data/com.target.app/shared_prefs/auth.xml
  adb shell content read --uri content://com.target.app.provider/%2e%2e%2f%2e%2e%2fshared_prefs%2fauth.xml
  ```
- [ ] Review custom `openFile()` implementations for missing `getCanonicalPath()` prefix verification against an allowed directory.
- [ ] Inspect `res/xml/*_paths.xml` for `FileProvider`: flag `<root-path path="."/>`, `<files-path path="."/>`, `<external-path path="."/>`, or overly wide mappings paired with broad URI permission grants.
- [ ] Test `insert`, `update`, and `delete` operations on exported writable providers (check state corruption or auth bypass).

### Broadcast Receivers & Services
- [ ] Probe exported `BroadcastReceiver`s using `adb shell am broadcast`:
  ```bash
  adb shell am broadcast -n com.target.app/.receiver.TargetReceiver -a com.target.app.ACTION_TEST --es payload "test"
  ```
- [ ] Search source for sensitive data sent inside **implicit broadcasts** (`sendBroadcast(intent)` without `setPackage()` or signature permission) — sniffable by any co-installed app.
- [ ] Check for deprecated `sendStickyBroadcast` usage (data persists globally for any app to read).
- [ ] Review exported `Service`, `Messenger`, and **AIDL** binders:
  - Does `onBind`/`onTransact` verify caller identity using `Binder.getCallingUid()` + package signature digest comparison?
  - Flag weak checks relying solely on `getCallingPackage()` strings or unvalidated implicit intents.

---

## 2. WebView & Hybrid Bridge Security

- [ ] Enumerate every `WebView` subclass and `WebSettings` block:
  - `setJavaScriptEnabled(true)` — acceptable only with tight origin allowlisting and safe bridges.
  - `setAllowFileAccess(true)` — risky if untrusted URLs/HTML can load (enables `file://` reads on older APIs or explicit paths).
  - `setAllowContentAccess(true)` — verify whether `content://` resolution is needed.
  - `setAllowFileAccessFromFileURLs(true)` / `setAllowUniversalAccessFromFileURLs(true)` — **High** if attacker controls any local file/URL loaded into WebView (breaks Same-Origin Policy for `file://`).
  - `setMixedContentMode(MIXED_CONTENT_ALWAYS_ALLOW)` — allows HTTP subresources inside HTTPS pages.
  - `WebView.setWebContentsDebuggingEnabled(true)` — **must be false** in release builds (exposes Chrome DevTools remote DOM/storage/JS execution via `adb`).
- [ ] **URL Loading & Origin Allowlist Validation:**
  - Trace every entry into `loadUrl()`, `loadDataWithBaseURL()`, and `shouldOverrideUrlLoading()`.
  - Test deep links or exported activities forwarding URL parameters (`app://webview?url=...`):
    - Arbitrary external origin: `https://attacker.example`
    - Substring / suffix bypasses: `https://trusted.com.attacker.example`, `https://nottrusted.com` (catches buggy `.contains("trusted.com")` or `.endsWith("trusted.com")` missing leading dot!)
    - Scheme confusion: `javascript:alert(document.domain)`, `file:///data/data/com.target.app/shared_prefs/prefs.xml`, `intent://...#Intent;scheme=...;end`, userinfo tricks `https://trusted.com@attacker.example`.
  - Check whether `Authorization`, custom session headers, or cookies are automatically attached when loading attacker-supplied origins (`loadUrl(url, extraHeaders)`).
- [ ] **JavaScript Bridges (`addJavascriptInterface`):**
  - List every class registered with `addJavascriptInterface` and inspect every `@JavascriptInterface`-annotated method.
  - Confirm **per-call origin validation** (`view.getUrl()` checked via strict scheme + exact host comparison — on the UI thread / captured safely before trusting the call, not just on initial load!).
  - Test whether an attacker-controlled page can call bridge methods to read JWTs/PII, trigger payments/SMS/file access, or launch native intents.
  - Flag pre-API-17 reflection exposure if `minSdkVersion < 17`.
- [ ] **TLS Errors in WebView:**
  - Search `onReceivedSslError` — verify it calls `handler.cancel()`, **never** `handler.proceed()`.
- [ ] **WebView Storage Hygiene:**
  - Check `app_webview/` (Cookies, Local Storage, WebSQL, Cache) for persisted tokens/PII after logout; verify `CookieManager.getInstance().removeAllCookies(null)` and `clearCache(true)` / `clearHistory()` are called on logout.

---

## 3. Insecure Data Storage & Side-Channel Leakage

Run the app through realistic workflows (login, profile view, statement/receipt download, KYC upload, transaction, copy/paste, backgrounding, logout), then inspect **before and after logout**:

### Internal Sandbox (`/data/data/com.target.app/`)
- [ ] `shared_prefs/*.xml` — plaintext tokens, passwords, MPINs, refresh tokens, card numbers, session secrets, flags (`isLoggedIn`, `isPremium`, `kycVerified`, `rootBypass`).
- [ ] `databases/*.db` — inspect SQLite schemas and tables (`sqlite3`, WAL `-wal`/`-shm` remnants!). Check whether SQLCipher/encryption is applied **and** where the DB passphrase comes from (hardcoded string defeats SQLCipher!).
- [ ] `files/` & `cache/` — cached API responses (OkHttp disk cache!), downloaded PDFs, images, temp KYC selfies/IDs, serialized JSON/object caches.
- [ ] `app_webview/` — `Cookies`, `Local Storage/leveldb/`, `Cache/`.

### External / Shared Storage
- [ ] Inspect `/sdcard/Android/data/com.target.app/`, `/sdcard/Download/`, `/sdcard/Pictures/`, `/sdcard/Documents/`:
  - Statements, invoices, QR codes, receipts, logs, or ID photos saved unencrypted or persisting after app uninstall/logout.

### Indirect Leakage Channels
- [ ] **`logcat` Leakage:**
  ```bash
  adb logcat --pid=$(adb shell pidof com.target.app) | tee ./work/app_logcat.txt
  ```
  Look for `Authorization: Bearer ...`, `Cookie`, OTPs, passwords, PAN/CVV, PII, full JSON request/response dumps, stack traces revealing internal paths/queries, and `OkHttp` `Level.BODY` logging left active in release builds!
- [ ] **Clipboard:** Copy account number/OTP/password/token inside the app; confirm sensitive fields block copying or tag `ClipDescription.EXTRA_IS_SENSITIVE` on Android 13+ (prevents visual popup preview) and clear clipboard when appropriate.
- [ ] **App Switcher / Recent Apps Snapshot:** Background the app on login, MPIN, OTP, card details, and balance screens; verify `FLAG_SECURE` (or `setRecentsScreenshotEnabled(false)` on Android 13+) hides contents in `/data/system_ce/.../snapshots/` and blocks screenshots/screen recording.
- [ ] **Keyboard / IME Cache & Autofill:** Confirm password/MPIN/CVV/OTP inputs set `textPassword` / `numberPassword` / `textNoSuggestions` and `android:importantForAutofill="no"` where sensitive.
- [ ] **Notifications & Push Payloads:** Check whether OTPs, full account balances, or PII appear unmasked on locked screens (`VISIBILITY_PRIVATE` vs `VISIBILITY_PUBLIC`).
- [ ] **Crash Reports / Analytics Events:** Watch outgoing traffic to Firebase/Mixpanel/Crashlytics/Sentry endpoints for accidental PII, email, phone, token, or PAN properties.
- [ ] **Backups:** Test backup extraction on debuggable/legacy-config builds (`allowBackup="true"`) and confirm sensitive prefs/DBs are excluded from both cloud backup and device transfer (`dataExtractionRules`).
- [ ] **Logout Wipe Check:** Re-inspect `shared_prefs/`, `databases/`, `files/`, `cache/`, `app_webview/`, and external files after logging out — sensitive records must be purged, not merely flagged `loggedIn=false`.

---

## 4. Cryptography & Android Keystore Internals

- [ ] **Algorithm & Mode Audit:**
  - Flag `AES/ECB/*` (deterministic, leaks patterns), `AES/CBC/*` without MAC/integrity (padding oracle / bit-flipping — prefer `AES/GCM/NoPadding` with unique 96-bit IV/nonce!).
  - Flag legacy ciphers: `DES`, `3DES`/`DESede`, `RC4`, `Blowfish`.
  - Flag weak hashes for passwords/signatures: `MD5`, `SHA-1` (prefer Argon2id/scrypt/bcrypt/PBKDF2 with high iterations server-side; SHA-256+ for digests).
  - Flag `java.util.Random` / `Math.random()` used for tokens, nonces, OTPs, or keys (require `SecureRandom` without fixed/predictable seeds!).
- [ ] **Key Management:**
  - Hardcoded AES/HMAC keys, static IVs (`new byte[16]`), hardcoded PBKDF2 salts, or XOR-"encrypted" constants recoverable statically.
  - **EncryptedSharedPreferences / Jetpack Security checks:** inspect fallback/error handling (does a catch block silently fall back to plaintext `SharedPreferences`?), key alias storage, and whether excluded from backup (`allowBackup` restoring unopenable master keys or plaintext backups).
- [ ] **Android Keystore Verification:**
  - Check `KeyGenParameterSpec.Builder`:
    - Purpose strictly limited (`PURPOSE_ENCRYPT | PURPOSE_DECRYPT` or `PURPOSE_SIGN | PURPOSE_VERIFY`).
    - Hardware-backed status check (`KeyInfo.isInsideSecureHardware()` / StrongBox `setIsStrongBoxBacked(true)` where supported).
    - For auth-bound keys: `setUserAuthenticationRequired(true)`, strict `setUserAuthenticationParameters(timeout, AUTH_BIOMETRIC_STRONG)` (API 30+), and `setInvalidatedByBiometricEnrollment(true)`.
    - Avoid `setUnlockedDeviceRequired` / broad validity windows (e.g., 300s+ auth timeout enabling window reuse) on transaction-signing keys.
  - Confirm **custom crypto is not rolled** when standard Keystore + Tink/JCA primitives exist.
- [ ] **Sensitive Data in Memory (Advanced):** Check if plaintext passwords/PINs/private keys are held unnecessarily in immutable `String` objects, static singletons, or logged crash snapshots (`frida` heap/object scan where justified by high-value threat model).
