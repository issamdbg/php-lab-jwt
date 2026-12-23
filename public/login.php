<?php
declare(strict_types=1);

require __DIR__ . '/../src/bootstrap.php';

header('Cache-Control: no-store');

if (current_claims() !== null) {
    header('Location: dashboard.php', true, 302);
    exit;
}

$error = null;
$username = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $username = trim((string) ($_POST['username'] ?? ''));
    $password = (string) ($_POST['password'] ?? '');

    if (valid_guest_credentials($username, $password)) {
        $claims = guest_claims();
        $token = Jwt::issue($claims);

        setcookie('auth_token', $token, [
            'expires' => $claims['exp'],
            'path' => '/',
            'httponly' => true,
            'samesite' => 'Lax',
        ]);

        header('Location: dashboard.php', true, 302);
        exit;
    }

    $error = 'Invalid username or password. Use the demo developer account below.';
}

$nav = [
    'Home' => 'index.php',
    'Submit flag' => 'submit.php',
    'Sign in' => 'login.php',
];

page_header('Sign in', $nav, 'Sign in');
?>
<section class="auth-layout">
    <div class="card">
        <div class="card__head">
            <div>
                <p class="eyebrow">Developer access</p>
                <h1 class="card__title">Sign in to Cobalt Console</h1>
            </div>
            <span class="lab-chip">JWT · HS256</span>
        </div>
        <div class="card__body">
            <?php if ($error !== null): ?>
                <div class="alert alert--err" role="alert">
                    <strong>Sign-in failed.</strong> <?= e($error) ?>
                </div>
            <?php endif; ?>

            <form class="stack" method="post" action="login.php">
                <div class="field">
                    <label for="username">Username</label>
                    <input class="input" id="username" name="username" type="text" value="<?= e($username) ?>"
                           autocomplete="username" spellcheck="false" required autofocus>
                </div>
                <div class="field">
                    <label for="password">Password</label>
                    <input class="input" id="password" name="password" type="password"
                           autocomplete="current-password" required>
                </div>
                <div class="form-actions">
                    <button class="btn btn--primary" type="submit">Sign in</button>
                    <a class="btn btn--ghost" href="index.php">Back to console</a>
                </div>
            </form>

            <p class="muted small auth-foot">On success Cobalt signs a one-hour HS256 token and stores it in an <code>HttpOnly</code>, <code>SameSite=Lax</code> cookie named <code>auth_token</code>.</p>
        </div>
    </div>

    <aside class="auth-aside" aria-label="Demo account details">
        <div class="card cred-card">
            <div class="card__head">
                <div>
                    <p class="eyebrow">Demo developer</p>
                    <h2 class="card__title">Use these credentials</h2>
                </div>
            </div>
            <div class="card__body">
                <div class="cred-box">
                    <div class="cred-row"><span>Username</span><code>guest</code></div>
                    <div class="cred-row"><span>Password</span><code>guest123</code></div>
                </div>
                <p class="muted small cred-note">The guest token carries <code>role=guest</code>. It opens the dashboard and JSON API, not the admin console.</p>
            </div>
        </div>

        <div class="card section-gap">
            <div class="card__body">
                <p class="eyebrow">After sign-in</p>
                <ul class="check-list">
                    <li>Inspect the raw token and its decoded claims on the dashboard.</li>
                    <li>Call <code>GET /api/me.php</code> with your cookie or Bearer token.</li>
                    <li>Read <code>src/Jwt.php</code> to see how Cobalt verifies the token.</li>
                </ul>
            </div>
        </div>
    </aside>
</section>
<?php page_footer(); ?>
