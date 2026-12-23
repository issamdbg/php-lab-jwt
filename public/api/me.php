<?php
declare(strict_types=1);

require __DIR__ . '/../../src/bootstrap.php';

$claims = current_claims();

if ($claims === null) {
    json_response(401, ['error' => 'invalid or missing token']);
}

json_response(200, $claims);
