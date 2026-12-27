<?php
declare(strict_types=1);

namespace DocVerify\Verification;

use RuntimeException;

/**
 * Issuer-signed record assertion.
 *
 * The verifier trusts a record only when the issuing institution signed this
 * exact payload with a key that is registered for that institution. Editing
 * the database row without the issuer key makes verification fail.
 *
 * The payload is canonical JSON (sorted field names, no extra whitespace) so
 * the signer and the verifier hash the same bytes.
 */
final class Assertion
{
    public static function payload(
        string $issuerCode,
        string $reference,
        string $status,
        array $fields,
        string $fileHash = ''
    ): string {
        $normalised = [];
        foreach ($fields as $key => $value) {
            $normalised[(string) $key] = trim((string) $value);
        }
        ksort($normalised);

        $json = json_encode([
            'v'         => 1,
            'issuer'    => $issuerCode,
            'reference' => $reference,
            'status'    => $status,
            'file_hash' => strtolower($fileHash),
            'fields'    => $normalised,
        ], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);

        if (!is_string($json)) {
            throw new RuntimeException('Could not encode the issuer assertion.');
        }

        return $json;
    }

    public static function sign(string $payload, string $privateKeyPem): string
    {
        $key = openssl_pkey_get_private($privateKeyPem);
        if ($key === false) {
            throw new RuntimeException('Issuer private key could not be read.');
        }

        $signature = '';
        if (!openssl_sign($payload, $signature, $key, OPENSSL_ALGO_SHA256)) {
            throw new RuntimeException('Issuer assertion could not be signed.');
        }

        return base64_encode($signature);
    }

    public static function verify(string $payload, string $signatureB64, string $publicKeyPem): bool
    {
        $signature = base64_decode($signatureB64, true);
        if ($signature === false || $signature === '' || $publicKeyPem === '') {
            return false;
        }

        $result = openssl_verify($payload, $signature, $publicKeyPem, OPENSSL_ALGO_SHA256);
        return $result === 1;
    }
}

