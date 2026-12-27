<?php
declare(strict_types=1);

namespace DocVerify\Tests;

use DocVerify\Verification\SignatureVerifier;
use PHPUnit\Framework\TestCase;

/**
 * FR26–FR29 / FR62–FR64 — signature, certificate-chain and integrity checks,
 * exercised against a real, freshly generated certificate hierarchy so the
 * tests prove the verifier actually rejects untrusted, tampered and revoked
 * material (they do not mock OpenSSL).
 */
final class SignatureVerifierTest extends TestCase
{
    private string $dir;
    private string $cnf;
    private string $caCertPem;
    private string $caKeyPem;
    private string $leafCertPem;
    private string $leafKeyPem;

    protected function setUp(): void
    {
        $this->dir = sys_get_temp_dir() . '/dvsv_' . bin2hex(random_bytes(6));
        self::assertTrue(mkdir($this->dir, 0777, true));

        $this->cnf = $this->dir . '/openssl.cnf';
        file_put_contents(
            $this->cnf,
            "[ req ]\ndistinguished_name = dn\n[ dn ]\n"
            . "[ v3_ca ]\nbasicConstraints = critical,CA:TRUE\nkeyUsage = critical,keyCertSign,cRLSign\n"
            . "[ v3_leaf ]\nbasicConstraints = CA:FALSE\nkeyUsage = digitalSignature\n"
        );

        [$this->caCertPem, $this->caKeyPem] = $this->makeCa('DocVerify Test Root CA');
        [$this->leafCertPem, $this->leafKeyPem] = $this->issueLeaf('Assosa University', 2, $this->caCertPem, $this->caKeyPem);
        file_put_contents($this->dir . '/ca.crt.pem', $this->caCertPem);

        $GLOBALS['__config']['pki'] = [
            'dir'          => $this->dir,
            'ca_file'      => $this->dir . '/ca.crt.pem',
            'revoked_file' => $this->dir . '/revoked.serials',
        ];
    }

    protected function tearDown(): void
    {
        foreach (glob($this->dir . '/*') ?: [] as $file) {
            @unlink($file);
        }
        @rmdir($this->dir);
    }

    /** @return array{0:string,1:string} cert PEM, key PEM */
    private function makeCa(string $cn): array
    {
        $common = ['digest_alg' => 'sha256', 'config' => $this->cnf];
        $key  = openssl_pkey_new($common + ['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
        $csr  = openssl_csr_new(['organizationName' => $cn, 'commonName' => $cn], $key, $common);
        $cert = openssl_csr_sign($csr, null, $key, 3650, $common + ['x509_extensions' => 'v3_ca'], 1);
        self::assertNotFalse($key);
        self::assertNotFalse($cert);
        openssl_x509_export($cert, $certPem);
        openssl_pkey_export($key, $keyPem);
        return [(string) $certPem, (string) $keyPem];
    }

    /** @return array{0:string,1:string} leaf cert PEM, leaf key PEM */
    private function issueLeaf(string $cn, int $serial, string $caCert, string $caKey): array
    {
        $common = ['digest_alg' => 'sha256', 'config' => $this->cnf];
        $key  = openssl_pkey_new($common + ['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
        $csr  = openssl_csr_new(['organizationName' => $cn, 'commonName' => $cn], $key, $common);
        $cert = openssl_csr_sign($csr, $caCert, $caKey, 825, $common + ['x509_extensions' => 'v3_leaf'], $serial);
        self::assertNotFalse($key);
        self::assertNotFalse($cert);
        openssl_x509_export($cert, $certPem);
        openssl_pkey_export($key, $keyPem);
        return [(string) $certPem, (string) $keyPem];
    }

    /** Write a document and its detached signature. @return array{0:string,1:string} path, sha256 */
    private function signedDocument(string $keyPem, string $content = 'A genuine ESSLCE certificate.'): array
    {
        $file = $this->dir . '/document.bin';
        file_put_contents($file, $content);
        $key = openssl_pkey_get_private($keyPem);
        self::assertNotFalse($key);
        openssl_sign($content, $signature, $key, OPENSSL_ALGO_SHA256);
        file_put_contents($file . '.sig', $signature);
        return [$file, hash('sha256', $content)];
    }

    private static function check(array $checks, string $label): array
    {
        foreach ($checks as $c) {
            if ($c['label'] === $label) {
                return $c;
            }
        }
        self::fail("No check labelled '{$label}' was produced.");
    }

    /* ------------------------------------------------------------------ */

    public function testTrustedSignaturePassesEverything(): void
    {
        file_put_contents($this->dir . '/revoked.serials', '');
        [$file, $hash] = $this->signedDocument($this->leafKeyPem);
        $checks = SignatureVerifier::checks($file, $this->leafCertPem, $hash);

        $this->assertTrue(self::check($checks, 'Signature valid')['ok']);
        $this->assertTrue(self::check($checks, 'Trust chain valid')['ok']);
        $this->assertTrue(self::check($checks, 'Integrity hash matches the issued file')['ok']);
        $this->assertTrue(self::check($checks, 'Certificate not revoked')['ok']);
        $this->assertTrue(SignatureVerifier::allOk($checks));
    }

    public function testTamperedFileFailsSignature(): void
    {
        [$file, $hash] = $this->signedDocument($this->leafKeyPem);
        file_put_contents($file, 'Tampered after signing.'); // change the bytes
        $checks = SignatureVerifier::checks($file, $this->leafCertPem, $hash);

        $this->assertFalse(self::check($checks, 'Signature valid')['ok']);
        $this->assertFalse(self::check($checks, 'Integrity hash matches the issued file')['ok']);
        $this->assertFalse(SignatureVerifier::allOk($checks));
    }

    public function testRecordedHashMismatchIsDetected(): void
    {
        [$file] = $this->signedDocument($this->leafKeyPem);
        // Signature still verifies, but the file is not the issued file.
        $checks = SignatureVerifier::checks($file, $this->leafCertPem, str_repeat('0', 64));
        $this->assertFalse(self::check($checks, 'Integrity hash matches the issued file')['ok']);
    }

    public function testUntrustedIssuerFailsTrustChain(): void
    {
        [$rogueCaCert, $rogueCaKey] = $this->makeCa('Rogue Root CA');
        [$rogueCert, $rogueKey]     = $this->issueLeaf('Forger Ltd', 9, $rogueCaCert, $rogueCaKey);
        [$file, $hash]              = $this->signedDocument($rogueKey);

        $checks = SignatureVerifier::checks($file, $rogueCert, $hash);
        $this->assertFalse(self::check($checks, 'Trust chain valid')['ok']);
        $this->assertFalse(SignatureVerifier::allOk($checks));
    }

    public function testRevokedCertificateFails(): void
    {
        [$file, $hash] = $this->signedDocument($this->leafKeyPem);
        $parsed = openssl_x509_parse($this->leafCertPem);
        file_put_contents($this->dir . '/revoked.serials', strtoupper((string) $parsed['serialNumberHex']) . "\n");

        $checks = SignatureVerifier::checks($file, $this->leafCertPem, $hash);
        $this->assertFalse(self::check($checks, 'Certificate not revoked')['ok']);
        $this->assertFalse(SignatureVerifier::allOk($checks));
    }

    public function testMissingCaIsReportedAsSkipped(): void
    {
        $GLOBALS['__config']['pki']['ca_file'] = '';
        [$file, $hash] = $this->signedDocument($this->leafKeyPem);

        $chain = self::check(SignatureVerifier::checks($file, $this->leafCertPem, $hash), 'Trust chain');
        $this->assertTrue($chain['skipped']);
        $this->assertFalse($chain['ok']);
    }

    public function testNoSignatureMaterialIsNotChecked(): void
    {
        $file = $this->dir . '/unsigned.bin';
        file_put_contents($file, 'no signature here');
        $checks = SignatureVerifier::checks($file, $this->leafCertPem, hash('sha256', 'no signature here'));

        $this->assertTrue(self::check($checks, 'Digital signature')['skipped']);
    }
}
