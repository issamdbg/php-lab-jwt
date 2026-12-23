<?php
declare(strict_types=1);

/**
 * Fixed dependency-free JSON Web Token (JWS) implementation for Aegis Lab 05.
 *
 * Drop-in replacement for src/Jwt.php. The vulnerable verifier trusted the
 * attacker-controlled "alg" header and returned claims early for "none" -
 * before any signature or expiry check. This version works as follows:
 *
 *   - the verification algorithm is pinned server-side to HS256;
 *   - unsigned tokens (empty signature / alg "none") are always rejected;
 *   - the HMAC-SHA256 signature is checked with hash_equals() before any
 *     claim is trusted;
 *   - exp is required and validated, and nbf / iat are type-checked;
 *   - JSON parsing fails closed on malformed input.
 *
 * Educational reference only: production services should use a maintained
 * JWT library (for example firebase/php-jwt) instead of hand-rolled crypto.
 */
final class Jwt
{
    private const ALG = 'HS256';
    private const TYP = 'JWT';

    /**
     * Path of the runtime HMAC secret (outside the public web root).
     */
    public static function secretPath(): string
    {
        return JWT_SECRET_PATH;
    }

    /**
     * Return the runtime HMAC secret, generating it on first use.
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
        $header = ['alg' => self::ALG, 'typ' => self::TYP];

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
