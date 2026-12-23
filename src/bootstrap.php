<?php
declare(strict_types=1);

/**
 * Cobalt Console — Aegis Lab 05 (JWT alg:none Bypass)
 *
 * Shared bootstrap: constants, error handling and small libraries.
 * No external dependencies, no Composer required — the JWT implementation
 * in src/Jwt.php is pure PHP.
 */

error_reporting(E_ALL);
ini_set('display_errors', '0');
ini_set('log_errors', '1');

define('APP_ROOT', dirname(__DIR__));
define('STORAGE_DIR', APP_ROOT . '/storage');
define('FLAG_PATH', STORAGE_DIR . '/flag.txt');
define('JWT_SECRET_PATH', STORAGE_DIR . '/jwt_secret.txt');

define('LAB_SLUG', 'jwt');
define('LAB_CODE', '05');
define('LAB_NAME', 'JWT alg:none Bypass');
define('LAB_DIFFICULTY', 'Medium');
define('LAB_PORT', 8085);
define('LAB_REPO', 'https://github.com/issamdbg/php-lab-jwt');

if (!is_dir(STORAGE_DIR)) {
    mkdir(STORAGE_DIR, 0775, true);
}

require_once __DIR__ . '/Flag.php';
require_once __DIR__ . '/Jwt.php';
require_once __DIR__ . '/Auth.php';
require_once __DIR__ . '/layout.php';
