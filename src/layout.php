<?php
declare(strict_types=1);

function e(?string $value): string
{
    return htmlspecialchars($value ?? '', ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

/**
 * @param array<string, string> $nav label => href
 */
function page_header(string $title, array $nav = [], string $active = ''): void
{
    ?><!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="color-scheme" content="dark">
    <title><?= e($title) ?> · Cobalt Console · Aegis Labs</title>
    <link rel="stylesheet" href="assets/lab.css">
</head>
<body>
<a class="skip-link" href="#main">Skip to content</a>
<header class="topbar">
    <div class="topbar__inner">
        <a class="brand" href="index.php">
            <span class="brand__mark" aria-hidden="true">C</span>
            <span class="brand__text">
                <strong>Cobalt Console</strong>
                <small>Developer API console</small>
            </span>
        </a>
        <nav class="topnav" aria-label="Primary">
            <?php foreach ($nav as $label => $href): ?>
                <a href="<?= e($href) ?>"<?= $label === $active ? ' class="is-active" aria-current="page"' : '' ?>><?= e($label) ?></a>
            <?php endforeach; ?>
        </nav>
        <div class="topbar__meta">
            <span class="lab-chip">AEGIS LAB · <?= e(LAB_CODE) ?> · JWT</span>
        </div>
    </div>
</header>
<main id="main" class="shell">
<?php
}

function page_footer(): void
{
    ?>
</main>
<footer class="site-footer">
    <div class="site-footer__inner">
        <p><strong>Cobalt Console</strong> is an intentionally vulnerable training target from the <strong>Aegis Labs</strong> series.</p>
        <p class="muted">Run it on <code>127.0.0.1</code> only. Never expose this application to the internet or untrusted networks.</p>
        <p class="muted small"><a href="<?= e(LAB_REPO) ?>">Repository</a> · <a href="<?= e(LAB_REPO) ?>/blob/main/docs/WRITEUP.md">Writeup</a> · <a href="<?= e(LAB_REPO) ?>/blob/main/docs/REMEDIATION.md">Remediation</a> · MIT License</p>
    </div>
</footer>
</body>
</html>
<?php
}

/**
 * Render an untrusted claim as text, even when the forged JSON uses a non-string type.
 *
 * @param array<string, mixed> $claims
 */
function claim_string(array $claims, string $key, string $fallback = '—'): string
{
    $value = $claims[$key] ?? null;

    if (is_string($value)) {
        return $value !== '' ? $value : $fallback;
    }

    if (is_int($value) || is_float($value)) {
        return (string) $value;
    }

    return $fallback;
}

/**
 * Format a numeric epoch claim for display.
 */
function format_epoch(mixed $value): string
{
    if (!is_numeric($value)) {
        return '—';
    }

    return gmdate('Y-m-d H:i:s', (int) $value) . ' UTC';
}

/**
 * Consistent "mission panel" rendered under every lab application.
 *
 * @param array{objective: string, hints: list<string>} $config
 */
function render_lab_panel(array $config): void
{
    ?>
    <section class="lab-panel" id="lab" aria-labelledby="lab-heading">
        <div class="lab-panel__head">
            <div>
                <p class="eyebrow">Aegis Lab <?= e(LAB_CODE) ?> · <?= e(LAB_NAME) ?></p>
                <h2 id="lab-heading">Your mission</h2>
            </div>
            <div class="lab-meta">
                <span class="badge"><?= e(LAB_DIFFICULTY) ?></span>
                <span class="badge badge--accent">Dynamic flag</span>
                <span class="badge">Local only</span>
            </div>
        </div>
        <div class="lab-grid">
            <div class="brief">
                <h3>Objective</h3>
                <p><?= $config['objective'] ?></p>

                <h3>Hints</h3>
                <div class="hints">
                    <?php foreach ($config['hints'] as $index => $hint): ?>
                        <details class="hint">
                            <summary>Hint <?= $index + 1 ?></summary>
                            <p><?= $hint ?></p>
                        </details>
                    <?php endforeach; ?>
                </div>

                <p class="muted small">
                    Rotate the flag and JWT signing secret at any time with <code>php scripts/reset.php</code>.
                    Full walkthrough: <a href="<?= e(LAB_REPO) ?>/blob/main/docs/WRITEUP.md">docs/WRITEUP.md</a> (spoilers).
                </p>
            </div>
            <div class="flag-box">
                <h3>Submit flag</h3>
                <p class="muted small">Flags look like <code>FLAG{jwt_&lt;32 hex&gt;}</code> and are generated per instance.</p>
                <form class="flag-form" method="post" action="submit.php">
                    <label class="sr-only" for="flag">Flag</label>
                    <input class="input" id="flag" name="flag" type="text" placeholder="FLAG{...}" autocomplete="off" spellcheck="false" required>
                    <button class="btn btn--primary" type="submit">Verify flag</button>
                </form>
            </div>
        </div>
    </section>
    <?php
}

/**
 * Mission brief shared by the landing page, dashboard, admin hints and submit page.
 *
 * @return array{objective: string, hints: list<string>}
 */
function cobalt_mission(): array
{
    return [
        'objective' => 'Cobalt Console issues and verifies JSON Web Tokens by hand. '
            . 'The runtime flag lives in <code>storage/flag.txt</code> (outside the web root) '
            . 'and is rendered only by <code>/admin.php</code> when the verified token carries '
            . '<code>role=admin</code>. Sign in as the guest developer, study how the token is '
            . 'built and checked, then forge a token that unlocks the admin console and recover '
            . 'a valid <code>FLAG{jwt_&lt;32 hex&gt;}</code> value.<br><br>'
            . '<em>Note: the guest account is intentionally not an admin. You do not need to crack '
            . 'the signing secret.</em>',
        'hints' => [
            'Sign in with <code>guest / guest123</code> and open the dashboard. The token inspector '
                . 'shows the raw JWT and its decoded header and payload. You can also call '
                . '<code>POST /api/login.php</code>.',
            'Read <code>src/Jwt.php</code>. <code>Jwt::verify()</code> takes <code>alg</code> from '
                . 'the token header and returns the payload early whenever it equals <code>none</code> '
                . '— before any signature or expiry check.',
            'Create an unsigned token: <code>base64url(header) + "." + base64url(payload with '
                . '"role":"admin") + "."</code>. The third segment is empty, so the token ends with a dot. '
                . 'Send it as the <code>auth_token</code> cookie or an <code>Authorization: Bearer</code> '
                . 'header to <code>/admin.php</code>.',
        ],
    ];
}
