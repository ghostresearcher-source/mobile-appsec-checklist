# Android — 02: Dynamic Interception, Network & Auth Boundary

**MASVS v2 Mapping:** `MASVS-NETWORK`, `MASVS-AUTH`, `MASVS-CRYPTO`

---

## 1. Reliable Proxy Routing & Certificate Setup

### Standard HTTP/HTTPS Interception
- [ ] Install the Burp CA certificate into the **system trust store** (required on Android 7.0+ / API 24+ because apps ignore user CAs by default):
  - Convert DER cert to PEM and rename to `<subject_hash_old>.0`:
    ```bash
    openssl x509 -inform DER -in burp.der -out burp.pem
    HASH=$(openssl x509 -inform PEM -subject_hash_old -in burp.pem | head -n 1)
    mv burp.pem "${HASH}.0"
    ```
  - Android ≤13: install via Magisk systemless trust-store module or remount overlay into `/system/etc/security/cacerts/`.
  - Android 14+ (API 34+): account for the Conscrypt APEX store (`/apex/com.android.conscrypt/cacerts`) via bind-mount/tmpfs overlay alongside `/system/etc/security/cacerts/`.
- [ ] Verify traffic works in a standard browser first before blaming app pinning.

### Proxy-Unaware Apps (Flutter, Raw Sockets, gRPC, `NO_PROXY`)
- [ ] If Wi-Fi proxy yields zero traffic in Burp, switch to **transparent redirection** + Burp **Invisible Proxying**:
  - Device-side VPN forwarding: `PCAPdroid`, `RethinkDNS`, or `tun2socks` routing app traffic to proxy listener.
  - Or hotspot/gateway `iptables` DNAT/REDIRECT for TCP 80/443 (and non-standard API ports discovered via `tcpdump`/PCAPdroid).
  - Check for **UDP / QUIC / HTTP/3** traffic bypassing TCP proxy rules — block outbound UDP 443 in test router/`iptables` to force graceful fallback to TCP/TLS 443 where applicable.
  - Check for **WebSockets (`wss://`)**, **MQTT**, **GraphQL**, and **gRPC/Protobuf** channels (confirm binary/protobuf framing isn't skipped just because it doesn't look like JSON).

### Out-of-Band (OOB) Verification
- [ ] Test endpoints that fetch URLs, render PDFs/receipts, generate previews, process KYC documents, or send webhooks using **Burp Collaborator** payloads to detect blind SSRF, blind XXE, or delayed backend callbacks.

---

## 2. TLS Validation, Certificate Pinning & mTLS

- [ ] Confirm **zero cleartext HTTP** for APIs, auth, analytics containing identifiers, WebView loads, or asset downloads carrying tokens/configs.
- [ ] Test **improper certificate validation** (more severe than missing pinning!):
  - Present a plain untrusted self-signed cert (NOT installed on device) or mismatched hostname cert.
  - Does the app accept it anyway? (Indicates custom trust-all `X509TrustManager` or broken `HostnameVerifier` — **High** severity on sensitive APIs.)
- [ ] Test **certificate pinning** enforcement:
  - Present Burp CA (installed in system store). Record exact libraries/layers enforcing pinning (`network_security_config.xml`, OkHttp `CertificatePinner`, Conscrypt `TrustManagerImpl`, TrustKit, native BoringSSL/OpenSSL, Flutter).
  - Attempt bypass cleanly via Objection/Frida:
    ```bash
    objection -g com.target.app explore --startup-command "android sslpinning disable"
    ```
  - Record whether pinning fails open, only pins a subset of domains (e.g., auth host pinned, payment/WebView/secondary API unpinned), or uses expired pins.
  - Confirm **backup pin** presence if assessing resilience maturity (single leaf pin risks outage on rotation; informational/hardening note).
- [ ] **Mutual TLS (mTLS) Handling:**
  - Detect TLS alert `certificate_required` / `handshake_failure` when client cert isn't sent.
  - Locate client certificate material (`.p12`/`.pfx`/`.bks` in `assets/` or `res/raw/`, or dynamically downloaded/provisioned into Keystore).
  - Hook `java.security.KeyStore.load` (and `KeyManagerFactory.init`) with Frida if the PKCS#12/BKS passphrase is generated or obfuscated at runtime.
  - Import client certificate into Burp TLS Client Certificates settings scoped strictly to target host(s).
  - Verify whether the **same client cert is shared across all installs** (extractable static client cert = weak device binding; report impact clearly!).

---

## 3. Request Signing (`X-Signature` / HMAC) & Payload Encryption

Many BFSI apps wrap API payloads in AES/RSA/JWE envelopes or attach integrity headers (`X-Signature`, `X-Digest`, `X-HMAC`, `X-Timestamp`, `X-Nonce`). **Never treat encrypted bodies as out of scope.**

- [ ] Identify integrity/encryption headers and correlate which fields change across identical requests (timestamp, nonce, sequence counter, device fingerprint).
- [ ] Trace signing/encryption code statically (search `HmacSHA256`, `Mac.getInstance`, `Cipher.getInstance`, `Interceptor`) and verify at runtime with Frida:
  ```javascript
  Java.perform(() => {
    const Mac = Java.use("javax.crypto.Mac");
    Mac.init.overload("java.security.Key").implementation = function (key) {
      const alg = this.getAlgorithm();
      const bytes = key.getEncoded();
      console.log("[Mac.init] alg=" + alg + " key=" + (bytes ? JSON.stringify(bytes) : "Keystore/non-exportable"));
      return this.init(key);
    };
    Mac.doFinal.overload("[B").implementation = function (data) {
      const out = this.doFinal(data);
      const str = Java.use("java.lang.String").$new(data);
      console.log("[Mac.doFinal] input=" + str);
      return out;
    };
  });
  ```
- [ ] Test **server-side signature & replay enforcement** (don't stop at reversing the header!):
  - **Strip the header** — does the server still accept the request?
  - **Modify a critical body field** (`amount`, `toAccount`, `userId`, `role`) while leaving the original signature intact.
  - **Replay an exact signed request** after 30s / 5m / 1h — is `X-Nonce` enforced single-use and `X-Timestamp` bounded to a narrow window?
  - **Check parameter coverage** — are query params, HTTP method, path, and headers included in the HMAC canonical string, or only the body?
  - **Hardcoded shared secret vs per-session/per-device key** — if one static HMAC key exists inside the APK, any attacker can forge valid signatures for any payload.
- [ ] For **body-level JWE/AES encryption**: test whether tampering plaintext fields *before* encryption (e.g., via Frida hook on pre-encrypt buffer or Burp custom extension) reaches backend authorization flaws (BOLA/IDOR, negative amounts, type juggling, mass assignment).

---

## 4. Authentication, OTP, Tokens & Session Lifecycle

- [ ] **Login & OTP / 2FA Flows:**
  - Brute-force / rate-limit testing on OTP verification, MPIN, login password, and forgot-password endpoints (check IP rotation, header spoofing like `X-Forwarded-For`, account lockout vs soft delay).
  - OTP leakage in API responses, error messages, response headers, push payload debug fields, or `logcat`.
  - Cross-account OTP reuse (generate OTP for Account A, try redeeming on Account B's session/phone).
  - Client-side response manipulation (`{"verified": false}` → `{"verified": true}` or HTTP 401 → 200) — check whether a server-minted privileged token is required for subsequent calls!
  - Multi-step workflow skipping (e.g., jump directly from `/otp/send` or `/kyc/init` to `/transfer/confirm` or `/mpin/set`).
- [ ] **JWT / JWE Review:**
  - Decode header + payload; check sensitive PII/internal IDs exposed in plaintext payload.
  - Test signature validation: modified payload with unchanged signature, `alg: none`, key confusion (`RS256` → `HS256` using server public key when applicable), untrusted `jku`/`x5u`, path traversal in `kid`, weak HMAC secrets (offline audit only on authorized tokens).
  - Check claim validation: expired `exp`, future `nbf`, mismatched `aud`/`iss`, missing server-side revocation check (`jti`/session ID).
  - Check whether app caches decoded JWT claims locally to gate admin/premium screens without backend enforcement.
- [ ] **Session Lifecycle & Device Binding:**
  - On **logout**: replay both the **access token** and **refresh token** on the API — verify **server-side invalidation**, not just local token deletion!
  - On **password/MPIN reset** or **device de-registration**: verify all previous sessions/refresh tokens are revoked.
  - Check **concurrent session** handling (per threat model / BFSI requirements).
  - Verify **device binding** (if advertised): replay User A's token paired with a different `X-Device-Id` / install ID / client key.
  - Check idle timeout and absolute refresh-token lifetime.

---

## 5. Mobile API Authorization & Business Logic

Always test with **two separate accounts (User A and User B)** at the same privilege level, plus a lower-privilege account if roles exist:

- [ ] **BOLA / IDOR:** Swap `userId`, `accountId`, `orderId`, `cardRef`, `documentId`, `beneficiaryId`, or UUIDs across GET, POST, PUT, PATCH, DELETE, and file download endpoints (statements, invoices, KYC images).
- [ ] **BFLA:** Invoke admin/back-office/checker/maker endpoints discovered in APK strings or Swagger leftovers using a standard customer token.
- [ ] **Mass Assignment:** Inject unexpected JSON properties (`role`, `isVerified`, `kycStatus`, `balance`, `fee`, `tier`, `mfaEnabled`) on registration, profile update, and checkout/transfer calls.
- [ ] **Numeric & Logic Edge Cases:** Negative quantities/amounts, zero-value bypasses, decimal rounding/overflow (`0.001`, `99999999999`), currency mismatch, expired promo/coupon reuse.
- [ ] **Race Conditions:** Burst concurrent requests (Burp Repeater single-packet attack / Turbo Intruder) against **funds transfer, wallet redemption, OTP verify attempts, coupon claim, and refund** endpoints.
- [ ] **Rate Limiting & SMS/Email Bombing:** Check cost-inducing endpoints (`/otp/send`, `/invite`, `/email/resend`) for missing per-account + per-device + per-IP throttling.

---

## 6. Biometrics & Local Authentication (`BiometricPrompt`)

- [ ] Check statically whether `BiometricPrompt.authenticate(...)` is invoked:
  - **Weak (Event-Bound):** `authenticate(promptInfo)` with **no `CryptoObject`** → relies only on the callback `onAuthenticationSucceeded()`.
  - **Strong (Crypto-Bound):** `authenticate(promptInfo, cryptoObject)` where `cryptoObject` wraps an Android Keystore key created with `setUserAuthenticationRequired(true)` and `setInvalidatedByBiometricEnrollment(true)`.
- [ ] Attempt runtime bypass of event-bound biometric prompts using Frida (`onAuthenticationSucceeded(null)`) and verify whether the app grants access to unlocked session/secrets without a cryptographic operation.
- [ ] **Verify server-side posture:** Even with a `CryptoObject`, confirm the unlocked key signs a **fresh server nonce/challenge** (or decrypts a valid session key) rather than sending `{"biometricPassed": true}` to the API!
- [ ] Enroll a new fingerprint/face on the test device and check whether existing biometric unlock keys are **invalidated** (forces re-authentication with password/MPIN).
- [ ] Test biometric **fallback** (device PIN/pattern vs app MPIN), lockout behavior after repeated failures, and cancellation/back-button state leaks (does dismissing the prompt briefly flash protected UI or advance navigation?).

---

## High-Signal Notes for Reporting

- **Missing SSL pinning alone** is typically a *Hardening / Low* observation unless accompanied by broken cert validation, cleartext traffic, or a confirmed high-impact threat model requirement.
- **Frida biometric bypass** on an event-bound `BiometricPrompt` is *Medium* when it requires physical/compromised device access and local app lock only, or higher if biometric unlock authorizes financial transactions without server-side re-verification / step-up auth.
- Always attach raw paired HTTP requests/responses proving **User A accessing User B's object** or **server accepting stripped/replayed signatures**.
