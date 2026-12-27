<?php
declare(strict_types=1);

namespace DocVerify\Verification;

/**
 * Public-Key Infrastructure helpers.
 *
 * Gives the verifier a real trusted anchor instead of a self-asserted key:
 *
 *   FR62 : the signer certificate must chain to the trusted institutional CA
 *          and be within its validity period
 *   FR63 : revocation handling — a signed-but-revoked certificate is rejected
 *
 * The trust anchor is a root/institutional CA certificate configured through
 * `config('pki.ca_file')`. Its revocation list is a plain, newline-separated
 * list of hexadecimal certificate serial numbers (`config('pki.revoked_file')`),
 * which is the minimal, verifiable equivalent of a CRL and needs no network
 * round-trip. When neither is configured the check is reported as *skipped*
 * rather than silently passing.
 */
final class Pki
{
    /** Path of the trusted CA certificate, or null when PKI is not configured. */
    public static function caFile(): ?string
    {
        $ca = config('pki.ca_file');
        return is_string($ca) && $ca !== '' && is_file($ca) ? $ca : null;
    }

    /** Path of the revocation list, or null when none is configured. */
    public static function revokedFile(): ?string
    {
        $file = config('pki.revoked_file');
        return is_string($file) && $file !== '' ? $file : null;
    }

    /**
     * Does the certificate chain to the trusted CA?
     *
     * @return bool|null  null when no CA is configured (check cannot be performed)
     */
    public static function trustChainOk(string $certPem): ?bool
    {
        $ca = self::caFile();
        if ($ca === null) {
            return null;
        }
        $result = @openssl_x509_checkpurpose($certPem, X509_PURPOSE_ANY, [$ca]);
        return $result === true;
    }

    /** Handle of the root CA, or null when not configured. */
    public static function caName(): ?string
    {
        $ca = self::caFile();
        if ($ca === null) {
            return null;
        }
        $parsed = @openssl_x509_parse((string) file_get_contents($ca));
        return is_array($parsed) ? (string) ($parsed['name'] ?? basename($ca)) : basename($ca);
    }

    /**
     * Is the given certificate serial on the revocation list?
     *
     * @return bool|null  null when no revocation list is configured
     */
    public static function isRevoked(?string $serialHex): ?bool
    {
        $file = self::revokedFile();
        if ($file === null || !is_file($file) || $serialHex === null || $serialHex === '') {
            return null;
        }
        $needle = strtolower(ltrim($serialHex, '0'));
        if ($needle === '') {
            return null;
        }
        $list = preg_split('/\s+/', (string) file_get_contents($file)) ?: [];
        foreach ($list as $serial) {
            $serial = preg_replace('/[^0-9a-fA-F]/', '', $serial) ?? '';
            if ($serial !== '' && strtolower(ltrim($serial, '0')) === $needle) {
                return true;
            }
        }
        return false;
    }
}
