# Remediation - Aegis Lab 05 · JWT `alg:none` Bypass

This document explains the root cause, shows the vulnerable-vs-fixed code, and lists the controls and regression tests that prevent the bug from returning.

---

## 1. Root cause

`src/Jwt.php` verifies tokens with a hand-rolled JWS implementation whose algorithm selection is driven by the token itself:

```php
$alg = strtolower((string) ($header['alg'] ?? ''));

// VULNERABLE (Aegis Lab 05):
if ($alg === 'none') {
    return $payload;
}

if ($alg !== 'hs256') {
    return null;
}
```

| Failure | Consequence |
|---|---|
| Algorithm read from the untrusted header | The attacker chooses which verification path runs |
| `alg: none` branch returns the payload | Unsigned tokens are accepted; the HMAC secret is never consulted |
| Early return precedes the signature check | Forged claims are trusted without any integrity check |
| Early return precedes the `exp` check | Tokens without `exp` (or already expired) are accepted under `alg: none` |
| Hand-rolled verifier instead of a maintained library | Easy to miss standard pitfalls (algorithm pinning, strict parsing, claim validation) |
| `public/admin.php` authorises from the `role` claim alone | One forged string (`role=admin`) unlocks the flag; there is no server-side role lookup |

The vulnerability is **not** that Cobalt Console uses HS256 or that the secret is weak. The secret is 32 random bytes and never exposed. The vulnerability is that the verifier lets the attacker skip signature verification entirely.

---

## 2. Vulnerable vs fixed code

### Vulnerable (`src/Jwt.php` - `Jwt::verify()`)

```php
public static function verify(string $token): ?array
{
    $parts = explode('.', $token);
    if (count($parts) !== 3) {
        return null;
    }

    [$encodedHeader, $encodedPayload, $signature] = $parts;

    $headerJson = self::b64urlDecode($encodedHeader);
    $payloadJson = self::b64urlDecode($encodedPayload);
    if ($headerJson === false || $payloadJson === false) {
        return null;
    }

    $header = json_decode($headerJson, true);
    $payload = json_decode($payloadJson, true);
    if (!is_array($header) || !is_array($payload)) {
        return null;
    }

    $alg = strtolower((string) ($header['alg'] ?? ''));

    // VULNERABLE: attacker-controlled algorithm + early return for "none".
    if ($alg === 'none') {
        return $payload;
    }

    if ($alg !== 'hs256') {
        return null;
    }

    $expected = self::b64urlEncode(
        hash_hmac('sha256', "$encodedHeader.$encodedPayload", self::secret(), true)
    );

    if (!hash_equals($expected, $signature)) {
        return null;
    }

    if (array_key_exists('exp', $payload)) {
        if (!is_numeric($payload['exp'])) {
            return null;
        }

        if (time() >= (int) $payload['exp']) {
            return null;
        }
    }

    return $payload;
}
```

### Unified diff (core verification path)

```diff
-        $header = json_decode($headerJson, true);
-        $payload = json_decode($payloadJson, true);
-        if (!is_array($header) || !is_array($payload)) {
+        try {
+            $header = json_decode($headerJson, true, 16, JSON_THROW_ON_ERROR);
+            $payload = json_decode($payloadJson, true, 16, JSON_THROW_ON_ERROR);
+        } catch (JsonException) {
+            return null;
+        }
+
+        if (!is_array($header) || !is_array($payload)) {
             return null;
         }

-        $alg = strtolower((string) ($header['alg'] ?? ''));
-
-        // VULNERABLE (Aegis Lab 05):
-        // The verifier lets the attacker-controlled header choose the
-        // verification algorithm. "none" is treated as a valid choice and the
-        // payload is returned immediately — no signature check, no expiry check.
-        if ($alg === 'none') {
-            return $payload;
-        }
-
-        if ($alg !== 'hs256') {
+        // FIX: an empty signature segment is never acceptable (rejects alg:none).
+        if ($signature === '') {
             return null;
         }

+        // FIX: the accepted algorithm is fixed in server code, never read from the token.
+        if (($header['alg'] ?? null) !== self::ALG) {
+            return null;
+        }
+
+        if (array_key_exists('typ', $header) && $header['typ'] !== self::TYP) {
+            return null;
+        }
+
+        // FIX: always verify the HMAC-SHA256 signature before trusting any claim.
         $expected = self::b64urlEncode(
             hash_hmac('sha256', "$encodedHeader.$encodedPayload", self::secret(), true)
         );

         if (!hash_equals($expected, $signature)) {
             return null;
         }

-        if (array_key_exists('exp', $payload)) {
-            if (!is_numeric($payload['exp'])) {
-                return null;
-            }
-
-            if (time() >= (int) $payload['exp']) {
-                return null;
-            }
+        // FIX: token lifetime is mandatory and validated for every accepted token.
+        if (!array_key_exists('exp', $payload) || !is_int($payload['exp'])) {
+            return null;
+        }
+
+        $now = time();
+        if ($now >= $payload['exp']) {
+            return null;
+        }
+
+        if (array_key_exists('nbf', $payload) && (!is_int($payload['nbf']) || $now < $payload['nbf'])) {
+            return null;
+        }
+
+        if (array_key_exists('iat', $payload) && !is_int($payload['iat'])) {
+            return null;
         }

         return $payload;
```

### Fixed - Option A: pinned algorithm and mandatory signature (recommended for this lab)

The key changes in `Jwt::verify()`:

```php
private const ALG = 'HS256';
private const TYP = 'JWT';

public static function verify(string $token): ?array
{
    $parts = explode('.', $token);
    if (count($parts) !== 3) {
        return null;
    }

    [$encodedHeader, $encodedPayload, $signature] = $parts;

    // FIX: an empty signature segment is never acceptable (this rejects alg:none).
    if ($signature === '') {
        return null;
    }

    $headerJson = self::b64urlDecode($encodedHeader);
    $payloadJson = self::b64urlDecode($encodedPayload);
    if ($headerJson === false || $payloadJson === false) {
        return null;
    }

    try {
        $header = json_decode($headerJson, true, 16, JSON_THROW_ON_ERROR);
        $payload = json_decode($payloadJson, true, 16, JSON_THROW_ON_ERROR);
    } catch (JsonException) {
        return null;
    }

    if (!is_array($header) || !is_array($payload)) {
        return null;
    }

    // FIX: the accepted algorithm is fixed in server code, never read from the token.
    if (($header['alg'] ?? null) !== self::ALG) {
        return null;
    }

    if (array_key_exists('typ', $header) && $header['typ'] !== self::TYP) {
        return null;
    }

    // FIX: always verify the HMAC-SHA256 signature before trusting any claim.
    $expected = self::b64urlEncode(
        hash_hmac('sha256', "$encodedHeader.$encodedPayload", self::secret(), true)
    );

    if (!hash_equals($expected, $signature)) {
        return null;
    }

    // FIX: token lifetime is mandatory and validated for every accepted token.
    if (!array_key_exists('exp', $payload) || !is_int($payload['exp'])) {
        return null;
    }

    $now = time();
    if ($now >= $payload['exp']) {
        return null;
    }

    if (array_key_exists('nbf', $payload) && (!is_int($payload['nbf']) || $now < $payload['nbf'])) {
        return null;
    }

    if (array_key_exists('iat', $payload) && !is_int($payload['iat'])) {
        return null;
    }

    return $payload;
}
```

A complete, drop-in replacement class is provided at [`docs/fixed/Jwt.php`](fixed/Jwt.php). To test it, replace `src/Jwt.php` with that file: `solution/exploit.py` then fails with `401`, while a freshly signed guest token still works. (Only the guest account exists, so no real token carries `role=admin` - the admin console becomes unreachable through forged claims, as intended.)

Why it works:

- **Algorithm pinning.** `$header['alg']` is only compared against the server constant `HS256`. `none`, `None`, `hs256`, `RS256` and any other value are rejected outright.
- **Mandatory signature.** An empty third segment is rejected before any decoding, and the HMAC is always recomputed and compared with the supplied signature using `hash_equals()` (constant-time) over the exact encoded `header.payload`.
- **Verify before trust.** No claim is returned until the signature has matched. `exp` is required, must be an integer, and is checked only after the signature is valid; `nbf` and `iat` are type-checked and `nbf` enforced.
- **Fail closed parsing.** Strict base64url decoding plus `JSON_THROW_ON_ERROR` guarantees malformed headers, payloads or JSON types return `null` instead of partial data.
- **Header allow-list.** Optional `typ` must be exactly `JWT`, matching what `issue()` emits.

### Fixed - Option B: use a maintained JWT library (production)

The lab is deliberately pure PHP so the bug is visible. Production code should not hand-roll JWT cryptography; use a maintained library and still pin the algorithm explicitly:

```php
// Production illustration only - this repository intentionally has no Composer
// dependencies. Example with firebase/php-jwt:
use Firebase\JWT\JWT;
use Firebase\JWT\Key;

$secret = getenv('JWT_SECRET');          // 32 random bytes, from a secret manager
$key = new Key($secret, 'HS256');        // algorithm pinned by the caller

try {
    $claims = (array) JWT::decode($token, $key);
} catch (Throwable $e) {
    return null;                         // invalid signature, alg:none, expiry, malformed
}

if (!isset($claims['exp']) || !is_int($claims['exp']) || $claims['exp'] <= time()) {
    return null;
}
```

Libraries differ in defaults and supported algorithms; pin the accepted algorithm yourself and keep them patched. Also read claim authorisation notes below: a valid signature proves issuance, not authorisation.

---

## 3. Defence in depth

Even with a correct verifier, apply layered controls:

1. **Do not authorise from JWT claims alone.** In `public/admin.php`, the role is taken directly from the token. A real service should load the subject from the database/session on each request and read the current role from server-side state. At minimum, keep access tokens short-lived and support revocation (token version, denylist or server-side sessions).
2. **Least privilege for issued tokens.** Only put the claims the application needs in the token; never put secrets or sensitive data in the payload (it is only encoded, not encrypted).
3. **Strong, isolated, rotatable keys.** Keep the HMAC secret outside the web root (as this lab does), with restrictive permissions (`0600`), sourced from an environment variable or secret manager in production. Rotate on a schedule or incident; `scripts/reset.php` shows the lab pattern. If you support `kid`, map it through a server-side allow-list - never fetch keys from a token-supplied URL.
4. **Cookie and transport hygiene.** `auth_token` is `HttpOnly` and `SameSite=Lax`; add `Secure` behind HTTPS. Prefer short-lived Bearer tokens for APIs; avoid storing tokens in `localStorage`. If cookie-authenticated state-changing endpoints exist, add CSRF protection.
5. **Claim and type validation.** Require `exp`; validate `nbf`/`iat`; restrict `role` to known values; validate `iss`/`aud` when tokens cross services; allow only a small clock skew.
6. **Runtime hardening (`php.ini`).** `display_errors=Off`, `display_startup_errors=Off`, `log_errors=On`, `expose_php=Off`. This lab disables opcache so key/flag rotation is visible immediately; production should manage cache invalidation or reload workers after rotation instead of turning opcache off globally.
7. **Rate-limit and monitor.** Rate-limit `/api/login.php` and `/login.php`; log verifier rejections with a reason (`bad_alg`, `bad_signature`, `expired`, `malformed`) and alert on `alg: none`, empty signatures, or `role=admin` tokens for non-admin subjects. Never log the signing secret or full tokens.
8. **Least privilege at runtime.** The container runs as `www-data` with only `storage/` writable; bind `127.0.0.1` on the host and enforce `open_basedir`/filesystem permissions where possible.
9. **A WAF or header filter is not a fix.** Signature matching on `alg:none` is bypassable with encoding/whitespace variants; fix the verifier.

---

## 4. Regression tests to keep

Add these cases to the test suite for the fixed verifier / application (the first rows are already covered by `tests/e2e.py` in the vulnerable lab):

| Test | Expected |
|---|---|
| `POST /api/login.php` with `guest` / `guest123` | `200`, three-part token, header `alg=HS256`, claims `role=guest` |
| `GET /api/me.php` with guest Bearer token | `200`, `sub=guest`, `role=guest` |
| `GET /admin.php` with guest cookie | `403`, no `FLAG{` in body |
| `GET /admin.php` with no token | `401` |
| Forged `alg:none` token (`{"alg":"none","typ":"JWT"}` + `role=admin` + empty signature) to `/api/me.php` or `/admin.php` | `401`, no flag (fixed); `200` + flag (vulnerable lab) |
| `alg:none` token with junk signature (`....AAAA`) | `401` |
| Mixed-case `alg` (`None`, `NONE`), or `alg=hs256` signed correctly | `401` - only exact pinned algorithm accepted |
| HS256 token re-signed with a wrong secret | `401` |
| Tampered HS256 payload (`role=admin`) keeping original signature | `401` |
| HS256 token with missing `exp`, non-integer `exp`, or `exp` in the past | `401` |
| HS256 token with `nbf` in the future | `401` |
| Malformed tokens: two segments, empty segment, invalid base64url, invalid JSON, `alg` missing | `401` |
| `php scripts/reset.php` | flag changes, old flag rejected, old HS256 token rejected (`401`), new login works |
| `solution/exploit.py` against the fixed verifier | fails (`401`), no flag recovered |
| Unit tests against `docs/fixed/Jwt.php` | valid HS256 accepted; `alg:none` with empty/junk signature, tampered payload, wrong-secret signature, expired/missing-`exp`, and case-variant `alg` all rejected |

`tests/e2e.py` asserts the vulnerable behaviour on purpose so CI proves the lab remains exploitable and the flag rotation works. When applying the fix, run the regression cases above (unit tests against the fixed class) and expect `solution/exploit.py` to fail.

---

## 5. Verification checklist

- [ ] No code path returns claims before a verified signature (no early `return $payload` for unsigned tokens).
- [ ] Accepted algorithm is pinned server-side (`HS256`); `none` and empty signatures are rejected, including case variants.
- [ ] `exp` is mandatory and checked after signature verification; `nbf`/`iat` are type-checked.
- [ ] Signing secret is at least 32 random bytes, stored outside the web root with restrictive permissions, and rotated by `scripts/reset.php`.
- [ ] Authorisation for admin scope is derived from server-side state, not solely from the token's `role` claim.
- [ ] `php -l` passes on every source file (including `docs/fixed/Jwt.php`).
- [ ] `python3 tests/e2e.py` passes against the vulnerable lab; fixed verifier regression tests pass against `docs/fixed/Jwt.php`.
- [ ] Container runs as non-root (`USER www-data`) and publishes the port on `127.0.0.1` only.
- [ ] Verifier rejections are logged with reasons and alerts fire on `alg: none` / unsigned tokens.

---

## 6. References

- RFC 7515 - JSON Web Signature (JWS), including `alg: none`
- RFC 7519 - JSON Web Token (JWT)
- OWASP - JSON Web Token (JWT) Cheat Sheet
- OWASP Top 10:2021 - A01 Broken Access Control, A02 Cryptographic Failures, A07 Identification and Authentication Failures
- CWE-347: Improper Verification of Cryptographic Signature
- CWE-345: Insufficient Verification of Data Authenticity
- CVE-2015-9235 - `jsonwebtoken` algorithm confusion / `alg:none`
- Auth0 - Critical vulnerabilities in JSON Web Token libraries
- PortSwigger Web Security Academy - JWT attacks
