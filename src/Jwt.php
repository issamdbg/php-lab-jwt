<?php
declare(strict_types=1);

/**
 * Minimal, dependency-free JSON Web Token (JWS) implementation.
 *
 * Supports HS256 signing and verification, plus base64url helpers used by the
 * token inspector. Deliberately contains an "alg":"none" acceptance bug for
 * Aegis Lab 05 — see Jwt::verify().
 *
 * Educational code: production applications should use a maintained JWT
 * library (for example firebase/php-jwt) rather than a hand-rolled verifier.
 */
final class Jwt
{
    /**
     * Path of the runtime HMAC secret (outside the public web root).
     */
    public static function secretPath(): string
    {
        return JWT_SECRET_PATH;
    }

    /**
     * Return the runtime HMAC secret, generating it on first use.
     *
     * The secret is 32 random bytes rendered as 64 hex characters. It is
     * stored in storage/jwt_secret.txt (git-ignored, mode 0600).
     */
    public static function secret(): string
    {
        if (is_file(JWT_SECRET_PATH)) {
            $value = trim((string) file_get_contents(JWT_SECRET_PATH));
            if ($value !== '') {
                return $value;
            }
        }

        $secret = bin2hex(random_bytes(32));
        self::persistSecret($secret);

        return $secret;
    }

    /**
     * Generate and persist a fresh HMAC secret (used by scripts/reset.php).
     *
     * Every previously issued HS256 token stops verifying immediately.
     */
    public static function rotateSecret(): string
    {
        $secret = bin2hex(random_bytes(32));
        self::persistSecret($secret);

        return $secret;
    }

    private static function persistSecret(string $secret): void
    {
        if (!is_dir(STORAGE_DIR)) {
            mkdir(STORAGE_DIR, 0775, true);
        }

        file_put_contents(JWT_SECRET_PATH, $secret . PHP_EOL, LOCK_EX);
        @chmod(JWT_SECRET_PATH, 0600);
    }

    /**
     * Base64url encode without padding (RFC 7515 §2).
     */
    public static function b64urlEncode(string $data): string
    {
        return rtrim(strtr(base64_encode($data), '+/', '-_'), '=');
    }

    /**
     * Strict base64url decode: URL-safe alphabet only, padding re-added for PHP.
     */
    public static function b64urlDecode(string $data): string|false
    {
        if ($data === '' || preg_match('/[^A-Za-z0-9_-]/', $data) === 1) {
            return false;
        }

        $remainder = strlen($data) % 4;
        if ($remainder === 1) {
            return false;
        }

        $padded = strtr($data, '-_', '+/') . str_repeat('=', (4 - $remainder) % 4);

        return base64_decode($padded, true);
    }

    /**
     * Issue a signed HS256 token for the given claims.
     */
    public static function issue(array $claims): string
    {
        $header = ['alg' => 'HS256', 'typ' => 'JWT'];

        $encodedHeader = self::b64urlEncode(self::jsonEncode($header));
        $encodedPayload = self::b64urlEncode(self::jsonEncode($claims));

        $signature = hash_hmac('sha256', "$encodedHeader.$encodedPayload", self::secret(), true);

        return "$encodedHeader.$encodedPayload." . self::b64urlEncode($signature);
    }

    /**
     * Verify a token and return its claims, or null when the token is invalid.
     *
     * @return array<string, mixed>|null
     */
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

        // VULNERABLE (Aegis Lab 05):
        // The verifier lets the attacker-controlled header choose the
        // verification algorithm. "none" is treated as a valid choice and the
        // payload is returned immediately — no signature check, no expiry check.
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

    /**
     * Decode the header and payload for display only — performs no verification.
     *
     * @return array{header: array<string, mixed>, payload: array<string, mixed>}
     */
    public static function decodeParts(string $token): array
    {
        $result = ['header' => [], 'payload' => []];

        $parts = explode('.', $token);
        if (count($parts) !== 3) {
            return $result;
        }

        foreach (['header' => $parts[0], 'payload' => $parts[1]] as $key => $segment) {
            $json = self::b64urlDecode($segment);
            if ($json === false) {
                continue;
            }

            $decoded = json_decode($json, true);
            if (is_array($decoded)) {
                $result[$key] = $decoded;
            }
        }

        return $result;
    }

    private static function jsonEncode(array $value): string
    {
        return json_encode(
            $value,
            JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR
        );
    }
}
