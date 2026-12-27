<?php
declare(strict_types=1);

namespace DocVerify\Integration;

use DocVerify\Core\Database;

/**
 * Chooses the correct adapter for an organization, honouring the access mode
 * configured for it (FR19, FR66).
 *
 * In use:
 *   - a domain with a configured server   -> ApiAdapter (read-only REST)
 *   - everything else                     -> UnavailableAdapter (no record)
 *
 * NOT CONNECTED: forInstitution(), forCode() and forQr() have no callers, so
 * enabling the EAES integration has no effect on verification.
 */
final class AdapterFactory
{
    /** The default adapter when no specific organization is involved. */
    public static function default(): InstitutionAdapter
    {
        return new UnavailableAdapter();
    }

    /**
     * Authoritative lookup for a verification. Educational, identity,
     * employment and financial records are read from the matching lab server.
     */
    public static function forDomain(string $domain): InstitutionAdapter
    {
        $source = config('sources.' . $domain);
        if (!is_array($source)) {
            return self::default();
        }
        $base = trim((string) ($source['base_url'] ?? ''));
        if ($base === '') {
            return self::default();
        }
        // Plain HTTP exposes records and the API key.
        if (!str_starts_with(strtolower($base), 'https://') && getenv('ALLOW_HTTP') !== 'true') {
            return self::default();
        }
        return new ApiAdapter(
            rtrim($base, '/'),
            (string) getenv($domain . '_API_KEY'),
            (string) ($source['name'] ?? $domain),
            $domain,
            '',
            4
        );
    }

    /** Adapter for a known institution row. */
    public static function forInstitution(array $institution): InstitutionAdapter
    {
        if (($institution['status'] ?? 'active') !== 'active') {
            return self::default();
        }
        $base = trim((string) ($institution['api_base_url'] ?? ''));
        if (self::isLiveApi($base)) {
            return ApiAdapter::fromInstitution($institution);
        }
        return self::default();
    }

    /** Adapter resolved by institution code (used when a submission names one). */
    public static function forCode(?string $code): InstitutionAdapter
    {
        if ($code === null || trim($code) === '') {
            return self::default();
        }
        $institution = Database::one(
            'SELECT * FROM institutions WHERE code = :code LIMIT 1',
            [':code' => $code]
        );
        return $institution ? self::forInstitution($institution) : self::default();
    }

    /**
     * Adapter for a document QR / reference code issued by the Ethiopian
     * education authorities. Returns the default adapter unless the unofficial
     * EAES integration is explicitly enabled (see config `integration.eaes`).
     */
    public static function forQr(?string $code): InstitutionAdapter
    {
        if ($code === null || trim($code) === '' || !(bool) config('integration.eaes.enabled', false)) {
            return self::default();
        }
        return EaesQrAdapter::fromConfig();
    }

    /**
     * Placeholder hosts (RFC 2606 *.example) are seed data, not an issuer endpoint.
     * A real base URL is required before the remote adapter is used.
     */
    private static function isLiveApi(string $base): bool
    {
        if ($base === '') {
            return false;
        }
        $host = parse_url($base, PHP_URL_HOST);
        if (!is_string($host) || $host === '') {
            return false;
        }
        $host = strtolower($host);
        return $host !== 'example' && $host !== 'example.com' && !str_ends_with($host, '.example');
    }
}
