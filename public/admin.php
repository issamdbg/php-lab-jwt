<?php
declare(strict_types=1);

require __DIR__ . '/../src/bootstrap.php';

header('Cache-Control: no-store');

$claims = current_claims();

if ($claims === null) {
    http_response_code(401);

    $nav = [
        'Home' => 'index.php',
        'Sign in' => 'login.php',
        'Submit flag' => 'submit.php',
    ];

    page_header('401 — Sign in required', $nav, '');
    ?>
    <section class="status-page card">
        <div class="status-page__body">
            <p class="eyebrow">Admin console</p>
            <p class="status-page__code" aria-hidden="true">401</p>
            <h1>Authentication required</h1>
            <p class="lead">The admin console needs a valid JWT. Present it as the <code>auth_token</code> cookie or an <code>Authorization: Bearer</code> header.</p>
            <div class="status-page__actions">
                <a class="btn btn--primary" href="login.php">Sign in as guest</a>
                <a class="btn btn--ghost" href="index.php">Back to console</a>
            </div>
        </div>
    </section>
    <?php
    render_lab_panel(cobalt_mission());
    page_footer();
    exit;
}

if (($claims['role'] ?? null) !== 'admin') {
    http_response_code(403);

    $role = claim_string($claims, 'role', 'unknown');
    $name = claim_string($claims, 'name', 'Developer');

    $nav = [
        'Home' => 'index.php',
        'Dashboard' => 'dashboard.php',
        'Admin console' => 'admin.php',
        'Sign out' => 'logout.php',
    ];

    page_header('403 — Admin role required', $nav, 'Admin console');
    ?>
    <section class="status-page card">
        <div class="status-page__body">
            <p class="eyebrow">Admin console</p>
            <p class="status-page__code" aria-hidden="true">403</p>
            <h1>403 — Admin role required</h1>
            <p class="lead">You are signed in as <strong><?= e($name) ?></strong>, but your verified token carries <code>role=<?= e($role) ?></code>.</p>
            <div class="alert alert--info">
                <strong>Hint.</strong> The console validates the token's <code>role</code> claim and unlocks the root flag only when it equals <code>admin</code>. Compare the token you were issued with what the verifier actually accepts.
            </div>
            <div class="status-page__actions">
                <a class="btn btn--primary" href="dashboard.php">Back to dashboard</a>
                <a class="btn btn--ghost" href="index.php">Console home</a>
            </div>
        </div>
    </section>
    <?php
    render_lab_panel(cobalt_mission());
    page_footer();
    exit;
}

$flag = Flag::get();
$name = claim_string($claims, 'name', 'Administrator');
$role = claim_string($claims, 'role', 'admin');
$sub = claim_string($claims, 'sub', '—');
$now = time();

$requests = [
    ['time' => gmdate('H:i:s', $now - 42), 'method' => 'GET', 'path' => '/v1/projects', 'status' => 200, 'latency' => '38 ms'],
    ['time' => gmdate('H:i:s', $now - 96), 'method' => 'POST', 'path' => '/v1/deployments', 'status' => 201, 'latency' => '142 ms'],
    ['time' => gmdate('H:i:s', $now - 154), 'method' => 'GET', 'path' => '/v1/keys', 'status' => 200, 'latency' => '21 ms'],
    ['time' => gmdate('H:i:s', $now - 231), 'method' => 'DELETE', 'path' => '/v1/keys/legacy', 'status' => 204, 'latency' => '64 ms'],
    ['time' => gmdate('H:i:s', $now - 317), 'method' => 'POST', 'path' => '/v1/tokens/rotate', 'status' => 200, 'latency' => '97 ms'],
];

$nav = [
    'Home' => 'index.php',
    'Dashboard' => 'dashboard.php',
    'Admin console' => 'admin.php',
    'Sign out' => 'logout.php',
];

page_header('Admin console', $nav, 'Admin console');
?>
<section class="page-head">
    <div>
        <p class="eyebrow">Admin console</p>
        <h1>Root access granted</h1>
        <p class="lead">Signed in as <strong><?= e($name) ?></strong> with <code>role=<?= e($role) ?></code>. This page renders only after the JWT verifier returns an admin token.</p>
    </div>
    <span class="badge badge--ok">verified admin</span>
</section>

<section class="flag-card">
    <p class="eyebrow">Restricted · admin scope</p>
    <h2>Root flag</h2>
    <p class="flag-card__value"><code id="root-flag"><?= e($flag) ?></code></p>
    <p class="muted small">This value is read from <code>storage/flag.txt</code> outside the web root. Submit it on the <a href="submit.php">flag verification page</a>.</p>
</section>

<div class="stat-grid section-gap">
    <div class="stat">
        <span class="stat__value">12</span>
        <span class="stat__label">Active API keys</span>
    </div>
    <div class="stat">
        <span class="stat__value">48,219</span>
        <span class="stat__label">Requests today</span>
    </div>
    <div class="stat">
        <span class="stat__value">0.42%</span>
        <span class="stat__label">Error rate · 24 h</span>
    </div>
</div>

<section class="card section-gap">
    <div class="card__head">
        <div>
            <p class="eyebrow">Mock data</p>
            <h2 class="card__title">Recent API gateway requests</h2>
        </div>
        <span class="badge">production</span>
    </div>
    <div class="card__body">
        <div class="table-wrap">
            <table class="data">
                <thead>
                    <tr><th>Time (UTC)</th><th>Method</th><th>Endpoint</th><th>Status</th><th>Latency</th></tr>
                </thead>
                <tbody>
                    <?php foreach ($requests as $row): ?>
                        <tr>
                            <td><code><?= e($row['time']) ?></code></td>
                            <td><span class="method method--<?= e(strtolower($row['method'])) ?>"><?= e($row['method']) ?></span></td>
                            <td><code><?= e($row['path']) ?></code></td>
                            <td><span class="badge badge--ok"><?= e((string) $row['status']) ?></span></td>
                            <td><?= e($row['latency']) ?></td>
                        </tr>
                    <?php endforeach; ?>
                </tbody>
            </table>
        </div>
        <p class="muted small section-gap">Admin session: <code>sub=<?= e($sub) ?></code> · <code>role=<?= e($role) ?></code>. Static demo data; this lab uses no database.</p>
    </div>
</section>

<?php render_lab_panel(cobalt_mission()); ?>
<?php page_footer(); ?>
