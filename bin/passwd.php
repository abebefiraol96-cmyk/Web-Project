<?php
declare(strict_types=1);

/**
 * CLI helper — set or reset a user's password.
 *
 * The sample data in database/01_schema.sql ships with PLACEHOLDER bcrypt hashes, so
 * you must set real passwords before you can sign in. Passwords are hashed
 * with the same bcrypt cost the application uses (FR4 / S2).
 *
 * Usage:
 *   php bin/passwd.php --demo                 # give seeded users with no password "Password1"
 *   php bin/passwd.php <username> <password>  # set one account
 */

require dirname(__DIR__) . '/app/bootstrap.php';

use DocVerify\Core\Audit;
use DocVerify\Core\Database;
use DocVerify\Core\Security;

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit('This script can only be run from the command line.');
}

$args = array_slice($argv, 1);

/* --demo : give the sample accounts a known password; others are untouched. */
if (($args[0] ?? '') === '--demo') {
    $demo = 'Password1';
    $hash = Security::hashPassword($demo);
    $count = Database::exec(
        'UPDATE users SET password_hash = :h WHERE password_hash LIKE :placeholder',
        [':h' => $hash, ':placeholder' => '%REPLACE_WITH_BCRYPT_HASH%']
    );
    echo "Set the password for {$count} account(s) to: {$demo}\n";
    exit(0);
}

$username = (string) ($args[0] ?? '');
$password = (string) ($args[1] ?? '');

if ($username === '' || $password === '') {
    fwrite(STDERR, "Usage:\n  php bin/passwd.php <username> <password>\n  php bin/passwd.php --demo\n");
    exit(1);
}

if ($problem = Security::passwordProblem($password)) {
    fwrite(STDERR, $problem . "\n");
    exit(1);
}

$user = Database::one(
    'SELECT user_id FROM users WHERE username = :u OR email = :e LIMIT 1',
    [':u' => $username, ':e' => $username]
);
if ($user === null) {
    fwrite(STDERR, "No user matches '{$username}'.\n");
    exit(1);
}

Database::exec(
    'UPDATE users SET password_hash = :h WHERE user_id = :id',
    [':h' => Security::hashPassword($password), ':id' => (int) $user['user_id']]
);
Audit::log((int) $user['user_id'], 'Password set via CLI', 'user', (string) $user['user_id']);

echo "Password updated for '{$username}'.\n";
