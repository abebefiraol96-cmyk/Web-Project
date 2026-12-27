<?php
declare(strict_types=1);

/**
 * Liveness and readiness probe. Reports whether PHP, the database and the
 * trust anchor are present. It does not return secrets, record data or paths.
 */

require __DIR__ . '/../app/bootstrap.php';

use DocVerify\Core\Database;
use DocVerify\Verification\Pki;

$checks = [
    'php'      => PHP_VERSION_ID >= 80100,
    'database' => false,
    'trust_anchor' => Pki::caFile() !== null,
];

try {
    $checks['database'] = (string) Database::value('SELECT 1') === '1';
} catch (Throwable $e) {
    $checks['database'] = false;
}

$checks['domains'] = [];
foreach ((array) config('sources', []) as $name => $source) {
    if (!is_array($source)) {
        continue;
    }
    $url = rtrim((string) ($source['base_url'] ?? ''), '/') . '/health';
    $checks['domains'][$name] = false;
    if ($url === '/health') {
        continue;
    }
    $options = ['http' => ['method' => 'GET', 'timeout' => 2, 'ignore_errors' => true]];
    if (getenv('LAB_CA_FILE')) {
        $options['ssl'] = ['cafile' => (string) getenv('LAB_CA_FILE')];
    }
    $context = stream_context_create($options);
    $body = @file_get_contents($url, false, $context);
    $decoded = is_string($body) ? json_decode($body, true) : null;
    $checks['domains'][$name] = is_array($decoded) && !empty($decoded['ok']) && ($decoded['domain'] ?? '') === $name;
}

$ok = $checks['php'] && $checks['database'];

header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store');
http_response_code($ok ? 200 : 503);

echo json_encode([
    'status'  => $ok ? 'ok' : 'degraded',
    'version' => (string) config('app.version', ''),
    'env'     => (string) config('app.env', ''),
    'checks'  => $checks,
], JSON_UNESCAPED_SLASHES);
