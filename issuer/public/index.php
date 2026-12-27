<?php
declare(strict_types=1);

/**
 * Domain record server.
 *
 * Copy the issuer/ folder onto each lab machine and set issuer/domain.txt
 * to exactly one of: EDUCATIONAL, IDENTITY, EMPLOYMENT, FINANCIAL.
 * The process serves only that domain's authorised records.
 *
 *   GET /health
 *   GET /records?domain=EDUCATIONAL&reference=AU-2026-00417
 */

require_once dirname(__DIR__) . '/lib/IssuerRecords.php';

header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store');

$domainFile = dirname(__DIR__) . '/domain.txt';
$configured = '';
if (is_file($domainFile)) {
    $configured = strtoupper(trim((string) file_get_contents($domainFile)));
}
if ($configured === '' && getenv('ISSUER_DOMAIN')) {
    $configured = strtoupper(trim((string) getenv('ISSUER_DOMAIN')));
}

$allowed = ['EDUCATIONAL', 'IDENTITY', 'EMPLOYMENT', 'FINANCIAL'];
$path = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH) ?: '/';
$path = rtrim($path, '/') ?: '/';

if (!in_array($configured, $allowed, true)) {
    http_response_code(500);
    echo json_encode(['ok' => false, 'error' => 'issuer/domain.txt must name one domain']);
    exit;
}

if ($path === '/health') {
    try {
        (new IssuerRecords($configured))->find('__health_check__');
        echo json_encode(['ok' => true, 'domain' => $configured]);
    } catch (Throwable $e) {
        error_log('Issuer database unavailable: ' . $e->getMessage());
        http_response_code(503);
        echo json_encode(['ok' => false, 'domain' => $configured, 'error' => 'Issuer database unavailable']);
    }
    exit;
}

if ($path !== '/records') {
    http_response_code(404);
    echo json_encode(['found' => false, 'error' => 'unknown path']);
    exit;
}

$key = (string) getenv('ISSUER_API_KEY');
$auth = (string) ($_SERVER['HTTP_AUTHORIZATION'] ?? $_SERVER['REDIRECT_HTTP_AUTHORIZATION']
    ?? (function_exists('apache_request_headers') ? (apache_request_headers()['Authorization'] ?? '') : ''));
if (strlen($key) < 32 || !hash_equals('Bearer ' . $key, $auth)) {
    http_response_code(401);
    echo json_encode(['found' => false, 'error' => 'unauthorized']);
    exit;
}

$asked = strtoupper(trim((string) ($_GET['domain'] ?? '')));
$reference = trim((string) ($_GET['reference'] ?? ''));
if ($asked !== '' && $asked !== $configured) {
    http_response_code(404);
    echo json_encode(['found' => false, 'error' => 'this server does not hold that domain']);
    exit;
}
if ($reference === '') {
    echo json_encode(['found' => false]);
    exit;
}

try {
    $row = (new IssuerRecords($configured))->find($reference);
} catch (Throwable $e) {
    error_log('Issuer database lookup failed: ' . $e->getMessage());
    http_response_code(503);
    echo json_encode(['found' => false, 'error' => 'Issuer database unavailable']);
    exit;
}
if ($row === null) {
    echo json_encode(['found' => false]);
    exit;
}
$row['found'] = true;
echo json_encode($row, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
