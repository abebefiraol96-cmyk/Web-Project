<?php
declare(strict_types=1);

// Run only from the command line on the authorized issuer machine.
if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit;
}
require_once __DIR__ . '/lib/Assertion.php';
require_once __DIR__ . '/lib/IssuerRecords.php';

use DocVerify\Verification\Assertion;

function fail(string $message): void
{
    fwrite(STDERR, $message . PHP_EOL);
    exit(1);
}

function newFile(string $path, string $contents, int $mode): void
{
    $handle = @fopen($path, 'xb');
    if ($handle === false) {
        fail('Cannot create file (it may already exist): ' . $path);
    }
    $written = fwrite($handle, $contents);
    fclose($handle);
    if ($written !== strlen($contents)) {
        fail('Incomplete write: ' . $path);
    }
    @chmod($path, $mode);
}

$command = $argv[1] ?? '';
if ($command === 'init-key') {
    if (count($argv) !== 4) {
        fail('Usage: php manage.php init-key <private-key-path> <public-key-path>');
    }
    // Private keys must be kept outside the issuer folder and web root.
    $parent = realpath(dirname($argv[2]));
    $issuerRoot = realpath(__DIR__);
    if ($parent === false || $issuerRoot === false ||
        str_starts_with(strtolower(str_replace('\\', '/', $parent)) . '/', strtolower(str_replace('\\', '/', $issuerRoot)) . '/')) {
        fail('Choose an existing private directory outside the issuer folder.');
    }
    if (file_exists($argv[2]) || file_exists($argv[3]) || $argv[2] === $argv[3]) {
        fail('Key files must not already exist.');
    }
    $options = ['private_key_bits' => 3072, 'private_key_type' => OPENSSL_KEYTYPE_RSA];
    // XAMPP on Windows may need the OpenSSL configuration path explicitly.
    foreach ([getenv('OPENSSL_CONF') ?: '', dirname(PHP_BINARY) . '/extras/openssl/openssl.cnf',
        dirname(PHP_BINARY) . '/extras/ssl/openssl.cnf'] as $conf) {
        if ($conf !== '' && is_file($conf)) {
            $options['config'] = $conf;
            break;
        }
    }
    $key = openssl_pkey_new($options);
    if ($key === false || !openssl_pkey_export($key, $private, null, $options)) {
        fail('Could not generate the key.');
    }
    $details = openssl_pkey_get_details($key);
    if (!is_array($details) || empty($details['key'])) {
        fail('Could not export the public key.');
    }
    newFile($argv[2], $private, 0600);
    newFile($argv[3], $details['key'], 0644);
    echo "Key pair created. Keep the private key on the issuer.\n";
    exit;
}
if ($command !== 'sign' || count($argv) !== 6) {
    fail('Usage: php manage.php sign <DOMAIN> <reference> <original-file> <private-key-path>');
}
[, , $domain, $reference, $original, $keyPath] = $argv;
if (!in_array($domain, ['EDUCATIONAL', 'IDENTITY', 'EMPLOYMENT', 'FINANCIAL'], true)) {
    fail('Unknown domain.');
}
// Same rule as the web server: domain.txt first, then ISSUER_DOMAIN.
$configured = trim((string) @file_get_contents(__DIR__ . '/domain.txt')) ?: trim((string) getenv('ISSUER_DOMAIN'));
if (strtoupper($configured) !== $domain) {
    fail('Domain does not match this issuer machine.');
}
if (!is_file($original) || !is_file($keyPath)) {
    fail('Original file or private key is not readable.');
}
$key = openssl_pkey_get_private((string) file_get_contents($keyPath));
if ($key === false) {
    fail('Cannot read private key.');
}
try {
    $store = new IssuerRecords($domain);
    $row = $store->find($reference);
} catch (Throwable $e) {
    fail('Could not read the issuer database: ' . $e->getMessage());
}
if ($row === null) {
    fail('An existing record must match the reference.');
}
$issuer = (string) ($row['issuer_code'] ?? '');
$fields = $row['fields'] ?? null;
$status = (string) ($row['status'] ?? '');
if (!preg_match('/\A[A-Z0-9_-]{1,40}\z/D', $issuer) || !is_array($fields)
    || !in_array($status, ['valid', 'revoked', 'superseded'], true)) {
    fail('Record must have an issuer code, fields and a valid status.');
}
foreach ($fields as $value) {
    if (!is_scalar($value)) {
        fail('Record fields must contain scalar values.');
    }
}
$hash = hash_file('sha256', $original);
if ($hash === false) {
    fail('Could not hash the original file.');
}
// Sign the reference exactly as stored, because that is what the server sends.
$reference = (string) $row['reference'];
$payload = Assertion::payload($issuer, $reference, $status, $fields, $hash);
$assertion = Assertion::sign($payload, (string) file_get_contents($keyPath));
try {
    $store->saveMetadata($reference, $hash, $assertion);
} catch (Throwable $e) {
    fail('Could not update the issuer database: ' . $e->getMessage());
}
echo "Signed {$domain} {$reference}\nSHA-256: {$hash}\n";
