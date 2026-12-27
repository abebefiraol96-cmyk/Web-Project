<?php
declare(strict_types=1);

namespace DocVerify\Core;

/**
 * Tiny view layer: renders the shared shell (top strip, navigation, footer)
 * so every public page keeps the same look and the role-aware navigation.
 */
final class View
{
    public static function open(string $title, string $active = ''): void
    {
        $role = Auth::role();
        ?>
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title><?= e($title) ?> · DocVerify</title>
<link rel="stylesheet" href="<?= e(url('assets/styles.css')) ?>">
<link rel="stylesheet" href="<?= e(url('assets/app.css')) ?>">
<link rel="stylesheet" href="<?= e(url('assets/theme.css')) ?>">
</head>
<body>
<div class="aurora" aria-hidden="true"><span></span><span></span><span></span></div>

<div class="topstrip">
  <div class="wrap">
    <?php if (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off'): ?>
    <span><span class="dot">●</span> <b>HTTPS</b> secured</span>
    <?php endif; ?>
    <span>Two-Factor Authentication (Email OTP)</span>
    <span>Audit-logged &amp; Role-based access</span>
  </div>
</div>

<header class="nav">
  <div class="wrap">
    <a href="<?= e(url('index.php')) ?>" class="logo">
      <span class="mark" aria-hidden="true">
        <svg viewBox="0 0 24 24" fill="none" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
          <path d="M12 2 4 5v6c0 5 3.4 8.5 8 11 4.6-2.5 8-6 8-11V5l-8-3Z"/><path d="m9 12 2 2 4-4"/>
        </svg>
      </span>
      <span>DocVerify<small>Document Authentication</small></span>
    </a>

    <input type="checkbox" id="navToggle">
    <label class="burger" for="navToggle" aria-label="Toggle navigation"><span></span></label>

    <nav class="menu" aria-label="Primary">
      <a href="<?= e(url('index.php')) ?>" class="<?= $active === 'home' ? 'is-active' : '' ?>">Home</a>
      <a href="<?= e(url('verify.php')) ?>" class="<?= $active === 'verify' ? 'is-active' : '' ?>">Verify</a>
      <a href="<?= e(url('dashboard.php')) ?>" class="<?= $active === 'dashboard' ? 'is-active' : '' ?>">Dashboard</a>
      <?php if (Auth::hasRole('Administrator')): ?>
        <a href="<?= e(url('admin_users.php')) ?>" class="<?= $active === 'admin' ? 'is-active' : '' ?>">Admin</a>
      <?php endif; ?>
    </nav>

    <div class="nav-cta">
      <?php if (Auth::check()): ?>
        <span class="signed-in">Signed in as <b><?= e(Auth::name()) ?></b> · <?= e($role) ?></span>
        <form class="u-display-inline" method="post" action="<?= e(url('logout.php')) ?>">
          <?= csrf_field() ?>
          <button type="submit" class="btn btn-ghost">Sign out</button>
        </form>
      <?php else: ?>
        <a href="<?= e(url('login.php')) ?>" class="btn btn-ghost">Sign in</a>
        <a href="<?= e(url('register.php')) ?>" class="btn btn-primary">Get started</a>
      <?php endif; ?>
    </div>
  </div>
</header>

<main>
<?php
        self::flashes();
    }

    public static function close(): void
    {
        ?>
</main>

<footer>
  <div class="wrap">
    <div class="foot-grid">
      <div class="foot-about">
        <a href="<?= e(url('index.php')) ?>" class="logo">
          <span class="mark" aria-hidden="true">
            <svg viewBox="0 0 24 24" fill="none" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
              <path d="M12 2 4 5v6c0 5 3.4 8.5 8 11 4.6-2.5 8-6 8-11V5l-8-3Z"/><path d="m9 12 2 2 4-4"/>
            </svg>
          </span>
          <span>DocVerify<small>Document Authentication</small></span>
        </a>
        <p>Online Document Verification and Authentication System — confirm that a document is genuine and its information is correct.</p>
      </div>
      <div>
        <h5>Domains</h5>
        <ul>
          <li><a href="<?= e(url('index.php#domains')) ?>">Educational</a></li>
          <li><a href="<?= e(url('index.php#domains')) ?>">Identity</a></li>
          <li><a href="<?= e(url('index.php#domains')) ?>">Employment</a></li>
          <li><a href="<?= e(url('index.php#domains')) ?>">Financial</a></li>
        </ul>
      </div>
      <div>
        <h5>Platform</h5>
        <ul>
          <li><a href="<?= e(url('verify.php')) ?>">Verify a document</a></li>
          <li><a href="<?= e(url('dashboard.php')) ?>">Dashboard</a></li>
          <li><a href="<?= e(url('login.php')) ?>">Sign in</a></li>
          <li><a href="<?= e(url('register.php')) ?>">Register</a></li>
        </ul>
      </div>
      <div>
        <h5>Resources</h5>
        <ul>
          <li><a href="<?= e(url('privacy.php')) ?>">Privacy notice</a></li>
        </ul>
      </div>
    </div>
    <div class="foot-bottom">
      <span>© <?= date('Y') ?> DocVerify · Online Document Verification and Authentication System · v<?= e((string) config('app.version')) ?></span>
    </div>
  </div>
</footer>
</body>
</html>
<?php
    }

    /** Render queued flash messages as a small notice list. */
    public static function flashes(): void
    {
        $flashes = take_flashes();
        if (!$flashes) {
            return;
        }
        echo '<div class="wrap u-padding-top-18px">';
        foreach ($flashes as $f) {
            $cls = ($f['type'] ?? 'info') === 'error' ? 'dv-error' : 'note';
            echo '<p class="' . e($cls) . '">' . e($f['message']) . '</p>';
        }
        echo '</div>';
    }

    /** Colour-coded status badge used on the dashboard and result page. */
    public static function statusBadge(?string $status): string
    {
        $map = [
            'VERIFIED'         => 'st-verified',
            'INVALID'          => 'st-invalid',
            'PENDING'          => 'st-pending',
            'UNABLE TO VERIFY' => 'st-unable',
            'REVOKED'          => 'st-revoked',
            'SUPERSEDED'       => 'st-superseded',
        ];
        $cls = $map[$status] ?? 'st-unable';
        return '<span class="badge-status ' . $cls . '">' . e((string) $status) . '</span>';
    }
}
