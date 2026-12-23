<?php
declare(strict_types=1);

/**
 * Authentication helpers and small JSON API helpers for Cobalt Console.
 *
 * A token can be presented either as the `auth_token` cookie (used by the
 * HTML pages) or as an `Authorization: Bearer <token>` header (used by the
 * JSON API). Both are verified through Jwt::verify().
 */

/**
 * Extract the raw token from the cookie or the Authorization header.
 */
function auth_token(): ?string
{
    $cookie = $_COOKIE['auth_token'] ?? null;
    if (is_string($cookie) && $cookie !== '') {
        return $cookie;
    }

    $header = $_SERVER['HTTP_AUTHORIZATION'] ?? $_SERVER['REDIRECT_HTTP_AUTHORIZATION'] ?? '';
    if (is_string($header) && preg_match('/^\s*Bearer\s+(\S+)\s*$/i', $header, $matches) === 1) {
        return $matches[1];
    }

    return null;
}

/**
 * Verify the presented token and return its claims, or null.
 *
 * @return array<string, mixed>|null
 */
function current_claims(): ?array
{
    $token = auth_token();
    if ($token === null) {
        return null;
    }

    return Jwt::verify($token);
}

/**
 * Require an authenticated visitor for an HTML page; otherwise redirect to login.
 *
 * @return array<string, mixed>
 */
function require_auth(): array
{
    $claims = current_claims();
    if ($claims === null) {
        header('Location: login.php', true, 302);
        exit;
    }

    return $claims;
}

/**
 * Check the demo guest account. Only the guest account is handed out.
 */
function valid_guest_credentials(string $username, string $password): bool
{
    return hash_equals('guest', $username) && hash_equals('guest123', $password);
}

/**
 * Claims issued to the guest developer: one hour of access, role=guest.
 *
 * @return array{sub: string, name: string, role: string, iat: int, exp: int}
 */
function guest_claims(): array
{
    $now = time();

    return [
        'sub' => 'guest',
        'name' => 'Guest Developer',
        'role' => 'guest',
        'iat' => $now,
        'exp' => $now + 3600,
    ];
}

/**
 * Emit a JSON response and stop.
 *
 * @param array<string, mixed> $payload
 */
function json_response(int $status, array $payload): never
{
    http_response_code($status);
    header('Content-Type: application/json; charset=utf-8');
    header('Cache-Control: no-store');

    echo json_encode(
        $payload,
        JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR
    );

    exit;
}
