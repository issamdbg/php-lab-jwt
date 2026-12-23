<?php
declare(strict_types=1);

require __DIR__ . '/../../src/bootstrap.php';

if (($_SERVER['REQUEST_METHOD'] ?? 'GET') !== 'POST') {
    header('Allow: POST');
    json_response(405, ['error' => 'method not allowed']);
}

$contentType = strtolower(trim(explode(';', (string) ($_SERVER['CONTENT_TYPE'] ?? ''))[0]));
$username = '';
$password = '';

if ($contentType === 'application/json') {
    $raw = (string) file_get_contents('php://input');
    $body = json_decode($raw, true);

    if (!is_array($body)) {
        json_response(400, ['error' => 'invalid JSON body']);
    }

    $username = is_string($body['username'] ?? null) ? $body['username'] : '';
    $password = is_string($body['password'] ?? null) ? $body['password'] : '';
} else {
    $username = is_string($_POST['username'] ?? null) ? $_POST['username'] : '';
    $password = is_string($_POST['password'] ?? null) ? $_POST['password'] : '';
}

if (!valid_guest_credentials($username, $password)) {
    json_response(401, ['error' => 'invalid credentials']);
}

$claims = guest_claims();
$token = Jwt::issue($claims);

json_response(200, [
    'token' => $token,
    'token_type' => 'Bearer',
    'expires_in' => 3600,
    'claims' => $claims,
]);
