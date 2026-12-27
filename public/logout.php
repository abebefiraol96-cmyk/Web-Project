<?php
declare(strict_types=1);

/**
 * Sign-out (UC02 / FR9).
 * Accepts only POST with a valid CSRF token to prevent forced logout via a
 * simple link; a bare GET only redirects to the home page.
 */

require __DIR__ . '/../app/bootstrap.php';

use DocVerify\Core\Auth;
use DocVerify\Core\Security;

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    Security::requireCsrf($_POST['_token'] ?? null);
    Auth::logout('User requested');
    flash('info', 'You have been signed out.');
}
// A plain link (GET) does not sign anyone out.

redirect('index.php');
