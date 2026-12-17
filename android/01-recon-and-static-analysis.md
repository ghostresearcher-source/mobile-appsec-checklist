# Android — 01: Recon, Signing & Static Analysis

**MASVS v2 Mapping:** `MASVS-CODE`, `MASVS-PLATFORM`, `MASVS-STORAGE`, `MASVS-NETWORK`

---

## 1. Artifact Acquisition, Hashes & Split APK Handling

- [ ] Pull the exact installed build from the test device (never assume a sideloaded file matches Play Store/MDM splits).
  ```bash
  adb shell pm path com.target.app
  # Pull base.apk and every split_config.*.apk reported above
  adb pull /data/app/.../base.apk ./artifacts/
  adb pull /data/app/.../split_config.arm64_v8a.apk ./artifacts/
  sha256sum ./artifacts/*.apk > ./artifacts/SHA256SUMS.txt
  ```
- [ ] Record build metadata for the report: `versionName`, `versionCode`, `minSdkVersion`, `targetSdkVersion`, `compileSdkVersion`, ABI splits present (`arm64-v8a`, `armeabi-v7a`, `x86_64`), and test device OS + patch level.
- [ ] Verify whether the app is a standard APK, AAB split delivery, or dynamically loaded feature module (`split_install`).
- [ ] Check APK packaging format indicators before opening tools:
  - `lib/*/libflutter.so` + `libapp.so` → **Flutter**
  - `assets/index.android.bundle` → **React Native** (inspect header bytes for Hermes bytecode `HBC` vs plain JS)
  - `assets/www/` → **Cordova / Capacitor / Ionic**
  - `assemblies/*.dll` or `libmonodroid.so` → **Xamarin / .NET MAUI**
  - `lib/*/libil2cpp.so` → **Unity**

---

## 2. APK Signature Schemes (v1–v4) & Janus Check

- [ ] Inspect active signing schemes and signer certificate fingerprints:
  ```bash
  apksigner verify --verbose --print-certs ./artifacts/base.apk
  ```
- [ ] Verify **Scheme v1 (JAR)**, **Scheme v2 (Full APK)**, **Scheme v3 (Key Rotation)**, and **Scheme v4 (Incremental)** flags.
- [ ] **Janus Vulnerability (`CVE-2017-13156`) triage:**
  - Flag exposure if `Verified using v1 scheme (JAR signing): true` AND `Verified using v2 scheme: false` **AND** `minSdkVersion < 24` (or deployed to unpatched Android 5.0–8.0 devices).
  - Note: Android 7.0+ rejects tampered v2+ signatures, and Android's December 2017 patch mitigates Janus even on older patched devices — validate `minSdkVersion` and v2/v3 status before raising.
- [ ] Confirm the signing certificate is a real release key — **not** `CN=Android Debug` (`~/.android/debug.keystore`) or a shared vendor test certificate.
- [ ] Record the release certificate SHA-256 digest (needed later for `assetlinks.json`, Play Integrity, and native anti-tamper validation).

---

## 3. Decompilation & Automated Triage (With Noise Filtering)

- [ ] Decompile to Java/Kotlin sources and unpack resources/smali cleanly:
  ```bash
  jadx -d ./work/jadx_out --deobf ./artifacts/base.apk
  apktool d -f ./artifacts/base.apk -o ./work/apktool_out
  ```
- [ ] Run baseline static scanners for quick indexing (treat findings as **leads**, not confirmed vulnerabilities):
  ```bash
  apkleaks -f ./artifacts/base.apk -o ./work/apkleaks.txt
  semgrep --config auto ./work/jadx_out/sources/
  # Also inspect via MobSF / Quark / Androguard for manifest & API call graphs
  ```
- [ ] Run targeted `ripgrep` sweeps across decompiled source, `res/values/`, and `assets/`:
  ```bash
  rg -n -i "(secret|apikey|api_key|private_key|BEGIN RSA|BEGIN PRIVATE|bearer |hmac|x-signature|aws_secret|client_secret|passwd|jdbc:)" ./work/jadx_out/ ./work/apktool_out/res/ ./work/apktool_out/assets/
  rg -n "(setAllowUniversalAccessFromFileURLs|setAllowFileAccessFromFileURLs|addJavascriptInterface|setWebContentsDebuggingEnabled|onReceivedSslError|X509TrustManager|ALLOW_ALL_HOSTNAME_VERIFIER)" ./work/jadx_out/
  rg -n "(MODE_WORLD_READABLE|MODE_WORLD_WRITEABLE|getExternalStorage|Log\.(d|v|i|e)|println|SecureRandom|AES/ECB|MD5|SHA-1|PBKDF2|DES/|RC4)" ./work/jadx_out/
  rg -n "(getParcelableExtra|parseUri|startActivity\(|sendBroadcast\(|openFile\(|rawQuery\(|execSQL\(|PendingIntent\.get)" ./work/jadx_out/
  ```
- [ ] Check `META-INF/`, `assets/`, `res/raw/`, and `res/xml/` for forgotten files: `.p12`, `.pfx`, `.bks`, `.jks`, `.pem`, `.key`, `.json`, `.env`, Swagger/OpenAPI specs, Postman collections, `.db`/`.sqlite` seed databases, or staging configs.
- [ ] Assess obfuscation posture (ProGuard / R8 / DexGuard): note whether class/method names, strings, and reflection targets are meaningfully stripped. (Informational/hardening note only unless paired with exposed secrets.)

---

## 4. `AndroidManifest.xml` Deep Audit

Review the decoded `./work/apktool_out/AndroidManifest.xml` line by line:

### Application-Level Flags
- [ ] `android:debuggable="true"` — **never** acceptable in release builds (enables `jdb`, `run-as`, memory dumping, easy Frida/attach).
- [ ] `android:allowBackup="true"` — verify `android:fullBackupContent` (Android ≤11) and `android:dataExtractionRules` (Android 12+). Note: on Android 12+, `allowBackup="false"` disables cloud backup but **device-to-device transfer** can still occur unless excluded via `<device-transfer>` rules in `dataExtractionRules`.
- [ ] `android:usesCleartextTraffic="true"` — cross-check whether cleartext is restricted strictly to `localhost` or exposed to remote domains (remember Android 9+ defaults to `false`).
- [ ] `android:networkSecurityConfig="@xml/..."` — open the referenced XML and verify:
  - No `<certificates src="user" />` inside `<base-config>` or production `<domain-config>` (note: `<debug-overrides>` only applies when `debuggable="true"`).
  - `cleartextTrafficPermitted="true"` scoped only if strictly justified (almost never justified for API/auth hosts).
  - `<pin-set expiration="...">` dates are not expired (expired pin-sets silently stop enforcing pinning!).
- [ ] `android:extractNativeLibs`, `android:requestLegacyExternalStorage`, `android:testOnly`, and custom `android:appComponentFactory` (often indicates RASP/packer).

### Exported Components & Permission Boundaries
- [ ] Enumerate every **Activity**, **Activity-Alias**, **Service**, **BroadcastReceiver**, and **ContentProvider**:
  - Explicit `android:exported="true"` (mandatory on Android 12+ when an `<intent-filter>` is declared).
  - **Implicit export** on apps targeting Android <12 (`targetSdkVersion < 31`): any component with an `<intent-filter>` defaults to exported unless `android:exported="false"` is set.
  - Check whether `android:permission` is applied **and** verify that custom permissions use `android:protectionLevel="signature"` (not `normal` or `dangerous`).
- [ ] Check Activities for `android:taskAffinity` & `launchMode` (`singleTask` / `singleInstance`) if StrandHogg-style task hijacking applies to target OS versions.
- [ ] Check `android:screenOrientation` / `filterTouchesWhenObscured` posture on sensitive confirmation screens (PIN/payment/consent) for tapjacking context.

### Deep Links & Android App Links
- [ ] List every `<data android:scheme=... android:host=... android:path.../>`.
- [ ] Distinguish custom URI schemes (`myapp://...` — hijackable by any co-installed app) from verified App Links (`https://` with `android:autoVerify="true"`).
- [ ] Fetch and inspect `https://<host>/.well-known/assetlinks.json`:
  - Returns HTTP 200, `Content-Type: application/json`, no redirects.
  - `package_name` matches exact application ID.
  - `sha256_cert_fingerprints` matches `apksigner` release fingerprint (check for leftover staging/debug fingerprints!).
- [ ] Trace every deep-link handler parameter (`url`, `redirect`, `token`, `screen`, `id`, `callback`) into `03-ipc-webview-storage-crypto.md`.

### Over-Privileged Permissions & Queries
- [ ] Review requested dangerous permissions (`READ_SMS`, `RECEIVE_SMS`, `READ_CALL_LOG`, `QUERY_ALL_PACKAGES`, `REQUEST_INSTALL_PACKAGES`, `ACCESS_FINE_LOCATION`, `MANAGE_EXTERNAL_STORAGE`, `SYSTEM_ALERT_WINDOW`, `BIND_ACCESSIBILITY_SERVICE`) against actual business functionality.
- [ ] Inspect `<queries>` block (Android 11+ package visibility) for hardcoded competitor, banking, root-tool, or wallet package names.

---

## 5. Third-Party SDK & Environment Exposure

- [ ] Inventory embedded SDKs (crash reporting, analytics, push messaging, payment gateways, KYC/OCR/liveness, chat/support widgets, ad networks, RASP libraries).
- [ ] Check for known outdated/vulnerable SDK versions (e.g., old OkHttp, Cordova, Jackson, Gson, OpenSSL inside `.so`, WebView wrappers) and verify reachability in app code.
- [ ] Inspect `BuildConfig.java` and resource strings for leaked **staging/UAT/dev URLs**, debug toggles (`ENABLE_SSL_PINNING = false`, `IS_MOCK_OTP`), internal hostnames, or test account credentials.

---

## 6. Common False Positives to Drop Before Reporting

- **Public Firebase API keys (`AIza...`) / Google Maps keys / Sentry DSNs:** Designed to be embedded in client apps. Only report if unauthenticated abuse works (e.g., open Realtime DB/Firestore rules, unrestricted Maps billing quota, or open Cloud Storage bucket).
- **Generic `android:exported="true"` on Launcher Activity:** Required by Android for app launch.
- **`debug-overrides` trusting user CAs:** Only active when `android:debuggable="true"`.
- **Hardcoded URLs to public documentation/CDN/status pages.**
- **Unused utility methods flagged by grep/Semgrep inside dead SDK code paths:** Always confirm reachability from an entry point or runtime path.
- **Static analysis flagging `AES` or `Cipher.getInstance` without inspecting the full mode/IV/key source.**

---

## Exit Criteria Before Moving to Dynamic Testing

- [ ] Signed release APK/splits archived with SHA-256 checksums and cert fingerprints.
- [ ] Complete list of exported components, ContentProvider authorities, deep links, and target API base URLs documented in scratch notes.
- [ ] Static secret hits triaged into *Confirmed Live / Needs Server Check / Benign Public Config*.
- [ ] Runtime framework identified (native Java/Kotlin, Flutter, React Native, WebView hybrid, native `.so` heavy).
