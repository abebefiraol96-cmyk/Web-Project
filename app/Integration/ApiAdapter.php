<?php
declare(strict_types=1);

namespace DocVerify\Integration;

use DocVerify\Verification\Assertion;
use DocVerify\Verification\TrustedIssuer;

/**
 * Read-only REST integration with an organization's own system (FR66, second
 * access mode; FR19 "respect the organization's access mode").
 *
 * The organization exposes an endpoint that returns a record as JSON using the
 * same canonical shape as every other adapter. Verification takes the base URL
 * from config `sources` and the API key from <DOMAIN>_API_KEY (FR65).
 *
 * If the remote system is unreachable the adapter returns null, which the
 * verification service reports as "UNABLE TO VERIFY" rather than a false MATCH.
 */
final class ApiAdapter implements InstitutionAdapter
{
    public function __construct(
        private readonly string $baseUrl,
        private readonly ?string $apiKey = null,
        private readonly string $institutionName = 'organization',
        private readonly string $issuerCode = '',
        private readonly string $publicKey = '',
        private readonly int $timeout = 10
    ) {
    }

    /** Build an adapter from a row of the `institutions` table. */
    public static function fromInstitution(array $institution): self
    {
        return new self(
            rtrim((string) ($institution['api_base_url'] ?? ''), '/'),
            null, // api_key_hash is a hash, so it must not be sent as the key
            (string) ($institution['name'] ?? 'organization'),
            (string) ($institution['code'] ?? ''),
            (string) ($institution['public_key'] ?? '')
        );
    }

    public function describe(): string
    {
        return 'Record retrieved from the ' . $this->institutionName . ' read-only API.';
    }

    public function findRecord(string $domain, string $reference): ?array
    {
        if ($this->baseUrl === '' || trim($reference) === '') {
            return null;
        }

        $url = $this->baseUrl . '/records?' . http_build_query([
            'domain'    => $domain,
            'reference' => $reference,
        ]);

        $json = $this->httpGet($url);
        if ($json === null) {
            return null;
        }

        $data = json_decode($json, true);
        if (!is_array($data) || empty($data['found'])) {
            return null;
        }

        $status = (string) ($data['status'] ?? 'valid');
        $fields = is_array($data['fields'] ?? null) ? array_map('strval', $data['fields']) : [];
        $ref    = (string) ($data['reference'] ?? $reference);
        $hash   = (string) ($data['file_hash'] ?? '');
        $assertion = (string) ($data['assertion'] ?? '');
        // Never accept a verification key from the response itself.
        $issuer = (string) ($data['issuer_code'] ?? '');
        $publicKey = TrustedIssuer::key($domain, $issuer) ?? '';
        if ($ref !== $reference || !in_array($status, ['valid', 'revoked', 'superseded'], true)) {
            return null;
        }
        $trust = 'unsigned';
        if ($assertion !== '' && $publicKey !== '' && $issuer !== '') {
            $payload = Assertion::payload($issuer, $ref, $status, $fields, $hash);
            $trust = Assertion::verify($payload, $assertion, $publicKey) ? 'signed' : 'tampered';
        }
        // The holder shown for a signed record must come from the signed fields.
        $holder = (string) ($fields['holder_name'] ?? '');

        // "institution" in the response is not signed. For a signed record, use our own name for the signer.
        $institution = $trust === 'signed'
            ? TrustedIssuer::name($domain, $issuer)
            : (string) ($data['institution'] ?? $this->institutionName);

        return [
            'reference'   => $ref,
            'holder_name' => $holder,
            'institution' => $institution,
            'issuer_code' => $issuer,
            'status'      => $status,
            'file_hash'   => $hash,
            'public_key'  => $publicKey,
            'fields'      => $fields,
            'trust'       => $trust,
            'source_host' => (string) (parse_url($this->baseUrl, PHP_URL_HOST) ?: $this->baseUrl),
        ];
    }

    private function httpGet(string $url): ?string
    {
        $headers = ['Accept: application/json'];
        if ($this->apiKey !== null && $this->apiKey !== '') {
            $headers[] = 'Authorization: Bearer ' . $this->apiKey;
        }

        if (function_exists('curl_init')) {
            $ch = curl_init($url);
            curl_setopt_array($ch, [
                CURLOPT_RETURNTRANSFER => true,
                CURLOPT_TIMEOUT        => $this->timeout,
                CURLOPT_CONNECTTIMEOUT => min(3, $this->timeout),
                CURLOPT_HTTPHEADER     => $headers,
                CURLOPT_SSL_VERIFYPEER => true,
            ]);
            if (getenv('LAB_CA_FILE')) {
                curl_setopt($ch, CURLOPT_CAINFO, (string) getenv('LAB_CA_FILE'));
            }
            $response = curl_exec($ch);
            $ok       = $response !== false && curl_getinfo($ch, CURLINFO_HTTP_CODE) === 200;
            curl_close($ch);
            return $ok ? (string) $response : null;
        }

        // Fallback without cURL.
        $context = stream_context_create([
            'http' => [
                'method'  => 'GET',
                'header'  => implode("\r\n", $headers),
                'timeout' => $this->timeout,
                // Same rules as cURL: no redirects, and only HTTP 200 counts.
                'follow_location' => 0,
            ],
            'ssl' => getenv('LAB_CA_FILE') ? ['cafile' => (string) getenv('LAB_CA_FILE')] : [],
        ]);
        $response = @file_get_contents($url, false, $context);
        $status = $http_response_header[0] ?? '';
        $ok = $response !== false && preg_match('#\AHTTP/\S+ 200\b#', $status) === 1;
        return $ok ? $response : null;
    }
}

