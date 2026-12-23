<?php
declare(strict_types=1);

require __DIR__ . '/../src/bootstrap.php';

$claims = current_claims();
$signedIn = $claims !== null;
$hadToken = auth_token() !== null;

$displayName = '';
$role = '';
if ($claims !== null) {
    $displayName = claim_string($claims, 'name', 'Developer');
    $role = claim_string($claims, 'role', 'unknown');
}

if ($signedIn) {
    $nav = [
        'Home' => 'index.php',
        'Dashboard' => 'dashboard.php',
        'Admin console' => 'admin.php',
        'Sign out' => 'logout.php',
    ];
} else {
    $nav = [
        'Home' => 'index.php',
        'Sign in' => 'login.php',
        'Submit flag' => 'submit.php',
    ];
}

page_header('Developer API console', $nav, 'Home');
?>
<section class="hero">
    <div class="hero__copy">
        <p class="eyebrow">Aegis Lab <?= e(LAB_CODE) ?> · JWT from scratch</p>
        <h1 class="hero__title">The developer API console with a <span class="text-accent">hand-rolled JWT.</span></h1>
        <p class="lead hero__lead">Cobalt Console issues short-lived HS256 tokens, decodes every claim in the open, and gates its root admin console by role. Zero Composer packages, zero JWT libraries — just readable PHP.</p>

        <div class="hero__actions">
            <?php if ($signedIn): ?>
                <a class="btn btn--primary btn--lg" href="dashboard.php">Open dashboard</a>
                <a class="btn btn--ghost btn--lg" href="admin.php">Admin console</a>
            <?php else: ?>
                <a class="btn btn--primary btn--lg" href="login.php">Sign in as guest</a>
                <a class="btn btn--ghost btn--lg" href="#anatomy">How tokens work</a>
            <?php endif; ?>
        </div>

        <?php if ($signedIn): ?>
            <div class="alert alert--ok hero__session" role="status">
                <strong>Signed in as <?= e($displayName) ?></strong>
                <span class="badge badge--accent">role=<?= e($role) ?></span>
                <span class="muted small">Token verified by <code>Jwt::verify()</code>.</span>
            </div>
        <?php elseif ($hadToken): ?>
            <div class="alert alert--info hero__session" role="status">
                <strong>Session token not accepted.</strong>
                The token in your request is invalid or expired. <a href="login.php">Sign in again</a>.
            </div>
        <?php endif; ?>

        <p class="hero__meta muted small">Demo account <code>guest</code> / <code>guest123</code> · Per-instance flag <code>FLAG{jwt_&lt;32 hex&gt;}</code></p>
    </div>

    <div class="card hero__panel">
        <div class="window-bar">
            <span class="dot"></span>
            <span class="window-bar__title">cobalt-console · token preview</span>
            <span class="badge badge--accent">HS256</span>
        </div>
        <div class="hero__panel-body">
            <p class="eyebrow">header . payload . signature</p>
            <div class="token-ribbon" aria-label="A JWT is three base64url segments separated by dots">
                <span class="jwt-seg jwt-seg--header" title="Header (base64url)">eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9</span>
                <span class="jwt-dot" aria-hidden="true">.</span>
                <span class="jwt-seg jwt-seg--payload" title="Payload (base64url)">eyJzdWIiOiJndWVzdCIsInJvbGUiOiJndWVzdCIsImV4cCI6MTgwMDAwMDAwMH0</span>
                <span class="jwt-dot" aria-hidden="true">.</span>
                <span class="jwt-seg jwt-seg--signature" title="Signature">HMAC-SHA256…</span>
            </div>
            <pre class="hero__json"><code>{
  "sub": "guest",
  "role": "guest",
  "exp": 1800000000
}</code></pre>
            <div class="hero__legend" aria-hidden="true">
                <span><i class="swatch swatch--header"></i>Header</span>
                <span><i class="swatch swatch--payload"></i>Payload</span>
                <span><i class="swatch swatch--signature"></i>Signature</span>
            </div>
            <p class="muted small">Base64url is not encryption. Every claim above is readable by anyone holding the token — only the signature proves it came from the server.</p>
        </div>
    </div>
</section>

<section class="section-gap" id="anatomy" aria-labelledby="anatomy-heading">
    <div class="section-head">
        <div>
            <p class="eyebrow">JWT anatomy</p>
            <h2 id="anatomy-heading">Three segments, one dot-separated string</h2>
        </div>
        <p class="muted section-head__note">Cobalt implements the compact JWS format from RFC 7515 / RFC 7519 in a single pure-PHP class.</p>
    </div>

    <div class="anatomy-grid">
        <article class="card anatomy-card">
            <span class="anatomy-card__num">01</span>
            <h3>Header</h3>
            <pre><code>{"alg":"HS256","typ":"JWT"}</code></pre>
            <p class="muted small">Names the token type and signing algorithm, then gets base64url-encoded. Cobalt reads <code>alg</code> from here during verification.</p>
        </article>
        <article class="card anatomy-card">
            <span class="anatomy-card__num">02</span>
            <h3>Payload</h3>
            <pre><code>{"sub":"guest","role":"guest",
 "iat":1767225600,"exp":1767229200}</code></pre>
            <p class="muted small">Carries the claims — subject, display name, role and timestamps. Base64url-encoded JSON that anyone can decode.</p>
        </article>
        <article class="card anatomy-card">
            <span class="anatomy-card__num">03</span>
            <h3>Signature</h3>
            <pre><code>HMAC-SHA256(
  header.payload,
  jwt_secret
)</code></pre>
            <p class="muted small">An HMAC over the first two encoded segments using the per-instance secret, then base64url-encoded. It is not encrypted.</p>
        </article>
    </div>

    <div class="card anatomy-notes">
        <div class="anatomy-note">
            <span class="badge badge--accent">base64url</span>
            <p>URL-safe base64: <code>+</code> becomes <code>-</code>, <code>/</code> becomes <code>_</code>, and trailing <code>=</code> padding is removed. It is trivially reversible — encoding, not encryption.</p>
        </div>
        <div class="anatomy-note">
            <span class="badge">HS256</span>
            <p>HMAC-SHA256 with one shared secret. The server signs on login and recomputes the MAC on every request. Cobalt stores its 64-hex-character secret in <code>storage/jwt_secret.txt</code>.</p>
        </div>
        <div class="anatomy-note">
            <span class="badge">No library</span>
            <p><code>src/Jwt.php</code> implements base64url, signing, verification and a display decoder in plain PHP. Great for learning — production services should use a maintained library.</p>
        </div>
    </div>
</section>

<?php render_lab_panel(cobalt_mission()); ?>
<?php page_footer(); ?>
