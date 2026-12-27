<?php
declare(strict_types=1);

/**
 * CLI helper — the DocVerify public-key infrastructure (FR62/FR63).
 *
 * Creates a CA and issuer certificates, and can revoke them. NOT CONNECTED: the
 * verifier does not read the .sig files made by `sign`; records are signed with
 * issuer/manage.php.
 *
 * Usage:
 *   php bin/pki.php init-ca                       # create the root CA (once)
 *   php bin/pki.php issue "Assosa University"     # issue an institution cert
 *   php bin/pki.php sign <file> "Assosa University" 
 *   php bin/pki.php revoke "Assosa University"    # revoke an institution cert
 *   php bin/pki.php status                        # show the current PKI setup
 *
 * Files are written under config('pki.dir') OUTSIDE the web root.
 */

require dirname(__DIR__) . '/app/bootstrap.php';

use DocVerify\Core\Database;

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit('This script can only be run from the command line.');
}

final class PkiCli
{
    private const KEY_BITS = 2048;
    private const CA_DAYS  = 3650; // 10 years
    private const LEAF_DAYS = 825; // ~27 months (industry maximum)

    private string $dir;
    private string $caKeyPath;
    private string $caCertPath;
    private string $revokedPath;

    public function __construct()
    {
        $this->dir          = rtrim((string) config('pki.dir'), '/\\');
        $this->caKeyPath    = $this->dir . '/ca.key.pem';
        $this->caCertPath   = $this->dir . '/ca.crt.pem';
        // Same file the verifier reads.
        $this->revokedPath  = (string) config('pki.revoked_file');
        if (!is_dir($this->dir)) {
            @mkdir($this->dir, 0770, true);
        }
    }

    private function slug(string $name): string
    {
        return trim((string) preg_replace('/[^a-z0-9]+/i', '-', strtolower($name)), '-');
    }

    private function newKey()
    {
        return openssl_pkey_new([
            'digest_alg'       => 'sha256',
            'private_key_bits' => self::KEY_BITS,
            'private_key_type' => OPENSSL_KEYTYPE_RSA,
        ]);
    }

    public function initCa(string $cn = 'DocVerify Institutional Root CA'): void
    {
        if (is_file($this->caCertPath) && is_file($this->caKeyPath)) {
            echo "CA already exists at {$this->caCertPath} (nothing to do).\n";
            return;
        }

        $key  = $this->newKey();
        $csr  = openssl_csr_new(['organizationName' => 'DocVerify', 'commonName' => $cn], $key, ['digest_alg' => 'sha256']);
        $cert = openssl_csr_sign($csr, null, $key, self::CA_DAYS, ['digest_alg' => 'sha256'], random_int(1, 0x7FFFFFFF));
        if ($key === false || $csr === false || $cert === false) {
            fwrite(STDERR, "Could not create the CA: " . openssl_error_string() . "\n");
            exit(1);
        }

        openssl_pkey_export($key, $keyPem);
        openssl_x509_export($cert, $certPem);
        $this->write($this->caKeyPath, (string) $keyPem, 0600);
        $this->write($this->caCertPath, (string) $certPem, 0644);
        if (!is_file($this->revokedPath)) {
            $this->write($this->revokedPath, '', 0644);
        }

        echo "Created root CA:\n  key  : {$this->caKeyPath}\n  cert : {$this->caCertPath}\n";
        echo "Keep the key private. The certificate is the trust anchor (config pki.ca_file).\n";
    }

    public function issue(string $institution): void
    {
        $this->requireCa();
        $slug      = $this->slug($institution);
        $keyPath   = $this->dir . "/{$slug}.key.pem";
        $certPath  = $this->dir . "/{$slug}.crt.pem";

        if (is_file($keyPath) || is_file($certPath)) {
            fwrite(STDERR, "A key or certificate for this name already exists. Move it away first.\n");
            exit(1);
        }

        $caKeyPem  = (string) file_get_contents($this->caKeyPath);
        $caCertPem = (string) file_get_contents($this->caCertPath);

        $key  = $this->newKey();
        $csr  = openssl_csr_new(['organizationName' => $institution, 'commonName' => $institution], $key, ['digest_alg' => 'sha256']);
        $cert = openssl_csr_sign($csr, $caCertPem, $caKeyPem, self::LEAF_DAYS, ['digest_alg' => 'sha256'], random_int(1, 0x7FFFFFFF));
        if ($key === false || $csr === false || $cert === false) {
            fwrite(STDERR, "Could not issue the certificate: " . openssl_error_string() . "\n");
            exit(1);
        }

        openssl_pkey_export($key, $keyPem);
        openssl_x509_export($cert, $certPem);
        $this->write($keyPath, (string) $keyPem, 0600);
        $this->write($certPath, (string) $certPem, 0644);

        $parsed = openssl_x509_parse((string) $certPem);
        $serial = (string) ($parsed['serialNumberHex'] ?? '');

        echo "Issued certificate for \"{$institution}\":\n  key  : {$keyPath}\n  cert : {$certPath}\n  serial: {$serial}\n";

        // Register the certificate as the institution's public key (FR62).
        $updated = Database::exec(
            'UPDATE institutions SET public_key = :k WHERE name = :n',
            [':k' => (string) $certPem, ':n' => $institution]
        );
        echo $updated > 0
            ? "Registered the certificate on the \"{$institution}\" institution row.\n"
            : "No institution named \"{$institution}\" was found — store the certificate manually.\n";
    }

    public function sign(string $file, string $institution): void
    {
        $this->requireCa();
        if (!is_file($file)) {
            fwrite(STDERR, "File not found: {$file}\n");
            exit(1);
        }
        $keyPath = $this->dir . '/' . $this->slug($institution) . '.key.pem';
        if (!is_file($keyPath)) {
            fwrite(STDERR, "No private key for \"{$institution}\". Run: php bin/pki.php issue \"{$institution}\"\n");
            exit(1);
        }

        $privateKey = openssl_pkey_get_private((string) file_get_contents($keyPath));
        if ($privateKey === false) {
            fwrite(STDERR, "Could not load the private key: " . openssl_error_string() . "\n");
            exit(1);
        }

        $data = (string) file_get_contents($file);
        $ok   = openssl_sign($data, $signature, $privateKey, OPENSSL_ALGO_SHA256);
        if (!$ok) {
            fwrite(STDERR, "Signing failed: " . openssl_error_string() . "\n");
            exit(1);
        }
        $this->write($file . '.sig', (string) $signature, 0644);

        $hash = hash('sha256', $data);
        echo "Signed {$file}\n  signature : {$file}.sig\n  sha-256   : {$hash}\n";
    }

    public function revoke(string $institution): void
    {
        $this->requireCa();
        $certPath = $this->dir . '/' . $this->slug($institution) . '.crt.pem';
        if (!is_file($certPath)) {
            fwrite(STDERR, "No certificate for \"{$institution}\" at {$certPath}\n");
            exit(1);
        }
        $parsed = openssl_x509_parse((string) file_get_contents($certPath));
        $serial = (string) ($parsed['serialNumberHex'] ?? '');
        if ($serial === '') {
            fwrite(STDERR, "Could not read the certificate serial.\n");
            exit(1);
        }

        $existing = is_file($this->revokedPath) ? (string) file_get_contents($this->revokedPath) : '';
        if (stripos($existing, $serial) !== false) {
            echo "Serial {$serial} is already revoked.\n";
            return;
        }
        $this->write($this->revokedPath, rtrim($existing, "\n") . ($existing !== '' ? "\n" : '') . $serial . "\n", 0644);
        echo "Revoked \"{$institution}\" (serial {$serial}) — the verifier rejects this certificate if it is used in trusted-issuers.\n";
    }

    public function status(): void
    {
        echo "PKI directory : {$this->dir}\n";
        echo "CA certificate: " . (is_file($this->caCertPath) ? $this->caCertPath : '(missing — run init-ca)') . "\n";
        echo "Revoked list  : " . (is_file($this->revokedPath) ? $this->revokedPath : '(none)') . "\n";
        $certs = glob($this->dir . '/*.crt.pem') ?: [];
        echo "Issued certs  : " . max(0, count($certs) - 1) . "\n";
    }

    private function requireCa(): void
    {
        if (!is_file($this->caCertPath) || !is_file($this->caKeyPath)) {
            fwrite(STDERR, "No CA found. Run: php bin/pki.php init-ca\n");
            exit(1);
        }
    }

    private function write(string $path, string $contents, int $mode): void
    {
        if (file_put_contents($path, $contents) === false) {
            fwrite(STDERR, "Could not write {$path}\n");
            exit(1);
        }
        @chmod($path, $mode);
    }
}

$args    = array_slice($argv, 1);
$command = (string) ($args[0] ?? 'help');
$pki     = new PkiCli();

switch ($command) {
    case 'init-ca':
        $pki->initCa((string) ($args[1] ?? 'DocVerify Institutional Root CA'));
        break;

    case 'issue':
        if (empty($args[1])) {
            fwrite(STDERR, "Usage: php bin/pki.php issue \"<Institution Name>\"\n");
            exit(1);
        }
        $pki->issue((string) $args[1]);
        break;

    case 'sign':
        if (empty($args[1]) || empty($args[2])) {
            fwrite(STDERR, "Usage: php bin/pki.php sign <file> \"<Institution Name>\"\n");
            exit(1);
        }
        $pki->sign((string) $args[1], (string) $args[2]);
        break;

    case 'revoke':
        if (empty($args[1])) {
            fwrite(STDERR, "Usage: php bin/pki.php revoke \"<Institution Name>\"\n");
            exit(1);
        }
        $pki->revoke((string) $args[1]);
        break;

    case 'status':
        $pki->status();
        break;

    default:
        echo <<<TXT
        DocVerify PKI helper
          php bin/pki.php init-ca                       create the root CA
          php bin/pki.php issue "<Institution Name>"    issue an institution certificate
          php bin/pki.php sign <file> "<Institution>"   sign a document
          php bin/pki.php revoke "<Institution Name>"   revoke an institution certificate
          php bin/pki.php status                        show the current PKI setup

        TXT;
}
