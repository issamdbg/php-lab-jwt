<?php
declare(strict_types=1);

require __DIR__ . '/../src/bootstrap.php';

$claims = require_auth();
$token = auth_token() ?? '';
$parts = Jwt::decodeParts($token);

header('Cache-Control: no-store');

$name = claim_string($claims, 'name', 'Developer');
$role = claim_string($claims, 'role', 'unknown');
$sub = claim_string($claims, 'sub', '—');
$iat = format_epoch($claims['iat'] ?? null);
$exp = format_epoch($claims['exp'] ?? null);
$iatRaw = claim_string($claims, 'iat', '—');
$expRaw = claim_string($claims, 'exp', '—');

$encodeJson = static function (array $value): string {
    if ($value === []) {
        return '{}';
    }

    return (string) json_encode(
        $value,
        JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE
    );
};

$headerJson = $encodeJson($parts['header']);
$payloadJson = $encodeJson($parts['payload']);

$scheme = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') ? 'https' : 'http';
$host = (string) ($_SERVER['HTTP_HOST'] ?? ('127.0.0.1:' . LAB_PORT));
$baseUrl = $scheme . '://' . $host;

$nav = [
    'Home' => 'index.php',
    'Dashboard' => 'dashboard.php',
    'Admin console' => 'admin.php',
    'Sign out' => 'logout.php',
];

page_header('Dashboard', $nav, 'Dashboard');
?>
<section class="page-head">
    <div>
        <p class="eyebrow">Developer dashboard</p>
        <h1>Welcome back, <?= e($name) ?></h1>
        <p class="lead">Your session is verified. These are the claims Cobalt's verifier returned for your token.</p>
    </div>
    <div class="page-head__actions">
        <a class="btn btn--ghost" href="index.php">Console home</a>
        <a class="btn btn--primary" href="admin.php">Admin console</a>
    </div>
</section>

<section class="card">
    <div class="card__head">
        <div>
            <p class="eyebrow">Session</p>
            <h2 class="card__title">Verified claims</h2>
        </div>
        <span class="badge badge--accent">role=<?= e($role) ?></span>
    </div>
    <div class="card__body">
        <div class="claims-grid">
            <div class="claim-card">
                <span class="claim-card__label">name</span>
                <span class="claim-card__value"><?= e($name) ?></span>
            </div>
            <div class="claim-card">
                <span class="claim-card__label">role</span>
                <span class="claim-card__value"><?= e($role) ?></span>
            </div>
            <div class="claim-card">
                <span class="claim-card__label">sub</span>
                <span class="claim-card__value"><?= e($sub) ?></span>
            </div>
            <div class="claim-card">
                <span class="claim-card__label">iat</span>
                <span class="claim-card__value claim-card__value--time"><?= e($iat) ?></span>
                <span class="claim-card__sub">epoch <?= e($iatRaw) ?></span>
            </div>
            <div class="claim-card">
                <span class="claim-card__label">exp</span>
                <span class="claim-card__value claim-card__value--time"><?= e($exp) ?></span>
                <span class="claim-card__sub">epoch <?= e($expRaw) ?></span>
            </div>
        </div>
    </div>
</section>

<section class="card section-gap">
    <div class="card__head">
        <div>
            <p class="eyebrow">Token inspector</p>
            <h2 class="card__title">What is inside your JWT?</h2>
        </div>
        <span class="badge">1 hour TTL</span>
    </div>
    <div class="card__body">
        <p class="field-label">Raw token <span class="muted small">(cookie <code>auth_token</code> or <code>Authorization: Bearer</code>)</span></p>
        <pre class="token-raw"><code><?= e($token) ?></code></pre>

        <div class="inspector-grid">
            <div class="inspector-panel">
                <h3>Header <span class="badge">base64url decoded</span></h3>
                <pre><code><?= e($headerJson) ?></code></pre>
            </div>
            <div class="inspector-panel">
                <h3>Payload <span class="badge">base64url decoded</span></h3>
                <pre><code><?= e($payloadJson) ?></code></pre>
            </div>
        </div>

        <div class="callout">
            <strong>Encoding is not encryption</strong>
            <p>Anyone can decode the header and payload. The third segment — the signature — is what proves the server issued these claims.</p>
        </div>
    </div>
</section>

<div class="dash-cols section-gap">
    <section class="card">
        <div class="card__head">
            <div>
                <p class="eyebrow">API quick reference</p>
                <h2 class="card__title">Call Cobalt from your terminal</h2>
            </div>
        </div>
        <div class="card__body">
            <p class="field-label">Base URL</p>
            <pre><code><?= e($baseUrl) ?></code></pre>

            <div class="table-wrap">
                <table class="data">
                    <thead>
                        <tr><th>Endpoint</th><th>What it does</th></tr>
                    </thead>
                    <tbody>
                        <tr>
                            <td><span class="method method--post">POST</span> <code>/api/login.php</code></td>
                            <td>Accepts form-encoded or JSON credentials and returns a Bearer token.</td>
                        </tr>
                        <tr>
                            <td><span class="method method--get">GET</span> <code>/api/me.php</code></td>
                            <td>Returns the claims of a valid cookie or Bearer token.</td>
                        </tr>
                        <tr>
                            <td><span class="method method--get">GET</span> <code>/admin.php</code></td>
                            <td>Root admin console — requires <code>role=admin</code>.</td>
                        </tr>
                    </tbody>
                </table>
            </div>

            <pre><code>curl -s <?= e($baseUrl) ?>/api/me.php \
  -H "Authorization: Bearer &lt;token&gt;"</code></pre>
        </div>
    </section>

    <section class="card">
        <div class="card__head">
            <div>
                <p class="eyebrow">Admin console</p>
                <h2 class="card__title">Restricted area</h2>
            </div>
        </div>
        <div class="card__body">
            <p>The admin console requires <code>role=admin</code>. Your current token says <code>role=<?= e($role) ?></code>.</p>
            <div class="stack">
                <a class="btn btn--ghost" href="admin.php">Open admin console</a>
                <a class="btn btn--ghost" href="logout.php">Sign out</a>
            </div>
            <p class="muted small section-gap">The admin page returns <code>403</code> for guest tokens and <code>401</code> when no valid token is presented.</p>
        </div>
    </section>
</div>

<?php render_lab_panel(cobalt_mission()); ?>
<?php page_footer(); ?>
