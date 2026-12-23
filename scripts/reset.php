<?php
declare(strict_types=1);

/**
 * Rotate the per-instance flag and the JWT signing secret.
 *
 * Usage: php scripts/reset.php
 */

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit("CLI only\n");
}

require dirname(__DIR__) . '/src/bootstrap.php';

$flag = Flag::rotate();
$secret = Jwt::rotateSecret();

echo "Aegis Lab " . LAB_CODE . " (" . LAB_NAME . ") - flag and JWT secret rotated\n";
echo "New flag: {$flag}\n";
echo "JWT secret rotated (" . strlen($secret) . " hex chars, stored in storage/jwt_secret.txt)\n";
