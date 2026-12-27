<?php
declare(strict_types=1);

/**
 * Application bootstrap — include this first from every entry point.
 *
 *   require __DIR__ . '/../app/bootstrap.php';   // from public/index.php
 *
 * It wires: autoloader, configuration, timezone, error handling, the secure
 * session (FR9) and idle-timeout enforcement.
 */

define('APP_ROOT', __DIR__);                       // .../app
define('PROJECT_ROOT', dirname(APP_ROOT));         // project root (public/ is here)

/* --- PSR-4 style autoloader for the DocVerify\ namespace ------------------ */
spl_autoload_register(static function (string $class): void {
    $prefix = 'DocVerify\\';
    if (strncmp($class, $prefix, strlen($prefix)) !== 0) {
        return;
    }
    $relative = substr($class, strlen($prefix));
    $file     = APP_ROOT . '/' . str_replace('\\', '/', $relative) . '.php';
    if (is_file($file)) {
        require $file;
    }
});

/* --- helpers + configuration --------------------------------------------- */
require APP_ROOT . '/helpers.php';
$GLOBALS['__config'] = require APP_ROOT . '/config/config.php';

date_default_timezone_set((string) config('app.timezone', 'UTC'));

/* --- error reporting (S6/a: generic errors in production) ---------------- */
if ((bool) config('app.debug', false)) {
    error_reporting(E_ALL);
    ini_set('display_errors', '1');
} else {
    error_reporting(E_ALL & ~E_DEPRECATED & ~E_NOTICE);
    ini_set('display_errors', '0');
}

/* --- response hardening (web requests only) ------------------------------ */
if (PHP_SAPI !== 'cli' && !headers_sent()) {
    header('X-Content-Type-Options: nosniff');
    header('X-Frame-Options: DENY');
    header('Referrer-Policy: no-referrer');
    header('Permissions-Policy: camera=(), microphone=(), geolocation=()');
    header("Content-Security-Policy: default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'; object-src 'none'");
    if (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') {
        header('Strict-Transport-Security: max-age=15552000');
    }
}

/* --- secure session (S2, S4, S7) ----------------------------------------- */
if (PHP_SAPI !== 'cli' && session_status() !== PHP_SESSION_ACTIVE) {
    session_set_cookie_params([
        'lifetime' => 0,
        'path'     => '/',
        'httponly' => true,                                  // S7
        'samesite' => 'Lax',
        'secure'   => (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off'),
    ]);
    session_name('docverify_sid');
    session_start();
}

/* --- FR9: automatic sign-out after a period of inactivity ---------------- */
(function (): void {
    if (PHP_SAPI === 'cli') {
        return; // no session outside the web request lifecycle
    }
    $timeout = (int) config('app.session_idle_timeout', 900);
    if (!empty($_SESSION['user']['id'])) {
        $last = (int) ($_SESSION['_last_activity'] ?? time());
        if (time() - $last > $timeout) {
            \DocVerify\Core\Auth::logout('Session expired after inactivity');
            flash('info', 'You were signed out automatically after a period of inactivity.');
        }
    }
    $_SESSION['_last_activity'] = time();

    // Apply deactivation and role changes to sessions that are already open.
    \DocVerify\Core\Auth::refresh();
})();

/* --- make sure uploaded-document storage exists (FR13) ------------------- */
(function (): void {
    $dir = (string) config('uploads.dir');
    if ($dir !== '' && !is_dir($dir)) {
        @mkdir($dir, 0770, true);
    }
})();
