<?php
declare(strict_types=1);

namespace DocVerify\Verification;

/**
 * Keys are provisioned by an administrator through a trusted channel.
 *
 * A .pem file may hold a certificate or a bare public key. A certificate is also
 * checked for its dates, revocation and (if a CA is configured) trust chain.
 * A bare key has none of these: delete its file to revoke it.
 */
final class TrustedIssuer
{
    public static function key(string $domain, string $issuer): ?string
    {
        if (!in_array($domain, ['EDUCATIONAL', 'IDENTITY', 'EMPLOYMENT', 'FINANCIAL'], true)
            || !preg_match('/\A[A-Z0-9_-]{1,40}\z/D', $issuer)) {
            return null;
        }
        $dir = rtrim((string) config('pki.trusted_issuers_dir'), '/\\');
        if ($dir === '') {
            return null;
        }
        $path = $dir . '/' . $domain . '/' . $issuer . '.pem';
        if (!is_file($path)) {
            return null;
        }
        $pem = file_get_contents($path);
        if (!is_string($pem) || openssl_pkey_get_public($pem) === false) {
            return null;
        }
        return str_contains($pem, 'BEGIN CERTIFICATE') && !self::certificateUsable($pem) ? null : $pem;
    }

    /** Display name set by the administrator; the issuer code if there is none. */
    public static function name(string $domain, string $issuer): string
    {
        if (self::key($domain, $issuer) === null) {
            return $issuer;
        }
        $path = rtrim((string) config('pki.trusted_issuers_dir'), '/\\') . '/' . $domain . '/' . $issuer . '.name';
        $name = is_file($path) ? trim((string) file_get_contents($path)) : '';
        return $name !== '' ? $name : $issuer;
    }

    private static function certificateUsable(string $pem): bool
    {
        $cert = openssl_x509_parse($pem);
        if (!is_array($cert)) {
            return false;
        }
        $now = time();
        if ($now < (int) ($cert['validFrom_time_t'] ?? PHP_INT_MAX) || $now >= (int) ($cert['validTo_time_t'] ?? 0)) {
            return false;
        }
        // null means "not configured"; only a definite failure rejects the certificate.
        $serial = (string) ($cert['serialNumberHex'] ?? '');
        return Pki::isRevoked($serial) !== true && Pki::trustChainOk($pem) !== false;
    }
}
