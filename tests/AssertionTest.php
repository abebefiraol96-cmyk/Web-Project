<?php
declare(strict_types=1);

namespace DocVerify\Tests;

use DocVerify\Verification\Assertion;
use PHPUnit\Framework\TestCase;

final class AssertionTest extends TestCase
{
    public function testSignatureCoversTheExactPayload(): void
    {
        $key = openssl_pkey_new([
            'digest_alg'       => 'sha256',
            'private_key_bits' => 2048,
            'private_key_type' => OPENSSL_KEYTYPE_RSA,
        ]);
        $this->assertNotFalse($key);
        openssl_pkey_export($key, $private);
        $details = openssl_pkey_get_details($key);
        $public  = (string) $details['key'];

        $payload = Assertion::payload('AU', 'AU-2026-00417', 'valid', [
            'holder_name' => 'Abebe Kebede',
            'result'      => 'COMPLETED',
        ], 'abc123');

        $signature = Assertion::sign($payload, (string) $private);
        $this->assertTrue(Assertion::verify($payload, $signature, $public));

        $altered = Assertion::payload('AU', 'AU-2026-00417', 'valid', [
            'holder_name' => 'Someone Else',
            'result'      => 'COMPLETED',
        ], 'abc123');
        $this->assertFalse(Assertion::verify($altered, $signature, $public));
    }
}
