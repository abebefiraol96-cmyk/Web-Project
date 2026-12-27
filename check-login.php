<?php
// Run from the project folder: php check-login.php
if (PHP_SAPI !== 'cli') {
    exit;
}
echo 'PHP ', PHP_VERSION, PHP_EOL;
try {
    require __DIR__ . '/app/bootstrap.php';
    foreach (['users', 'login_attempts', 'otp_codes'] as $table) {
        try {
            $count = DocVerify\Core\Database::value("SELECT COUNT(*) FROM {$table}");
            echo "OK     {$table}: {$count} row(s)", PHP_EOL;
        } catch (Throwable $e) {
            echo "ERROR  {$table}: ", $e->getMessage(), PHP_EOL;
        }
    }
} catch (Throwable $e) {
    echo 'ERROR  ', $e->getMessage(), PHP_EOL;
}
