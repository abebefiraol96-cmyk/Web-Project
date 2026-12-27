<?php
declare(strict_types=1);

namespace DocVerify\Integration;

/**
 * Resolves a document reference / QR code against the official EAES (Ethiopian
 * Educational Assessment and Examinations Service) QR verification service
 * (FR19, FR66 — a third access mode alongside ApiAdapter).
 *
 * IMPORTANT / CAVEAT
 * ------------------
 *  - EAES does not publish a documented, machine-readable API. This adapter
 *    therefore reads the public verification *web page* behind the QR code
 *    (default https://verify.eaes.et/<code>) and extracts the outcome from its
 *    HTML. It is UNOFFICIAL and must only be enabled once the issuing authority
 *    has authorised such access.
 *  - Scraping personal data is restricted by Ethiopia's Personal Data
 *    Protection Proclamation No. 1321/2024. Keep this adapter DISABLED unless
 *    you have a lawful basis; it is off by default (see config `integration.eaes`).
 *  - The page markup is not under our control: the label patterns in LABELS are
 *    best-effort and should be re-checked against the live page before relying
 *    on the extracted fields.
 *
 * When the service is unreachable, disabled, or returns a negative result the
 * adapter returns null (FR24 -> UNABLE TO VERIFY) unless a fallback adapter
 * is supplied, never a false MATCH.
 */
final class EaesQrAdapter implements InstitutionAdapter
{
    /**
     * Best-effort label -> field map. Each value is a regular expression with a
     * single capture group holding the field value; matched against the page's
     * flattened text. Adjust these to the live EAES page markup.
     */
    private const LABELS = [
        'holder_name'    => '/\b(?:student\s*name|full\s*name|name\s*of\s*(?:student|candidate)|holder\s*name)\b\s*[:\-]?\s*([A-Za-z][A-Za-z .\'\-]{2,80})/i',
        'programme'      => '/\b(?:program(?:me)?|field\s*of\s*study|department|stream)\b\s*[:\-]?\s*([^|]{2,80})/i',
        'issue_date'     => '/\b(?:issue\s*date|date\s*of\s*issue|exam(?:ination)?\s*(?:year|date))\b\s*[:\-]?\s*([0-9A-Za-z ,\-\/]{4,40})/i',
        'result'         => '/\b(?:result|grade|classification|status)\b\s*[:\-]?\s*([A-Za-z0-9 .,\-\/]{1,40})/i',
    ];

    public function __construct(
        private readonly string $baseUrl,
        private readonly int $timeout = 10,
        private readonly ?InstitutionAdapter $fallback = null
    ) {
    }

    /** Build the adapter from configuration, with no fallback source. */
    public static function fromConfig(): self
    {
        return new self(
            rtrim((string) config('integration.eaes.base_url', 'https://verify.eaes.et'), '/'),
            (int) config('integration.eaes.timeout', 10)
        );
    }

    public function describe(): string
    {
        return 'Record retrieved from the official EAES / MoE QR verification service.';
    }

    public function findRecord(string $domain, string $reference): ?array
    {
        $reference = trim($reference);
        if ($reference === '' || $this->baseUrl === '') {
            return $this->fallback?->findRecord($domain, $reference);
        }

        $html   = $this->httpGet($this->urlFor($reference));
        $record = $html !== null ? $this->parse($reference, $html) : null;

        if ($record !== null) {
            return $record;
        }

        // Not found / unreachable: use the fallback, if one was supplied.
        return $this->fallback?->findRecord($domain, $reference);
    }

    /** The public verification URL for a given reference / QR code. */
    private function urlFor(string $code): string
    {
        return $this->baseUrl . '/' . rawurlencode($code);
    }

    /**
     * Turn the verification page into the canonical adapter record, or null
     * when the page does not positively confirm the document.
     */
    private function parse(string $reference, string $html): ?array
    {
        $text = $this->plainText($html);

        // Negative signals -> treat as "no record" (FR24).
        if ($text === '' || preg_match('/\b(not\s+found|no\s+(?:record|match)|invalid|not\s+verified|unable\s+to\s+verify|could\s+not\s+be\s+(?:found|verified)|forg(?:ed|ery))\b/i', $text)) {
            return null;
        }

        // A positive confirmation is required before we accept the record.
        if (!preg_match('/\b(valid|verified|authentic|genuine|confirmed|passed)\b/i', $text)) {
            return null;
        }

        $fields = [];
        foreach (self::LABELS as $key => $pattern) {
            if (preg_match($pattern, $text, $m) === 1 && isset($m[1])) {
                $fields[$key] = trim($m[1]);
            }
        }

        return [
            'reference'   => $reference,
            'holder_name' => $fields['holder_name'] ?? '',
            'institution' => 'Ethiopian Educational Assessment and Examinations Service (EAES)',
            'status'      => 'valid',
            'fields'      => array_filter($fields, static fn ($v) => $v !== ''),
        ];
    }

    /** Flatten an HTML document to normalised plain text. */
    private function plainText(string $html): string
    {
        $html = (string) preg_replace('#<script\b[^>]*>.*?</script>#is', ' ', $html);
        $html = (string) preg_replace('#<style\b[^>]*>.*?</style>#is', ' ', $html);
        $text = strip_tags($html);
        $text = html_entity_decode($text, ENT_QUOTES | ENT_HTML5);
        return trim((string) preg_replace('/\s+/', ' ', $text));
    }

    /** GET the page as a string, or null on any failure. */
    private function httpGet(string $url): ?string
    {
        if (function_exists('curl_init')) {
            $ch = curl_init($url);
            curl_setopt_array($ch, [
                CURLOPT_RETURNTRANSFER => true,
                CURLOPT_FOLLOWLOCATION => true,
                CURLOPT_TIMEOUT        => $this->timeout,
                CURLOPT_HTTPHEADER     => ['Accept: text/html,application/xhtml+xml'],
                CURLOPT_SSL_VERIFYPEER => true,
                CURLOPT_USERAGENT      => 'DocVerify/1.0 (+document verification)',
            ]);
            $response = curl_exec($ch);
            $ok       = $response !== false && (int) curl_getinfo($ch, CURLINFO_HTTP_CODE) === 200;
            curl_close($ch);
            return $ok ? (string) $response : null;
        }

        // Fallback without cURL.
        $context = stream_context_create([
            'http' => [
                'method'        => 'GET',
                'header'        => "Accept: text/html,application/xhtml+xml\r\n",
                'timeout'       => $this->timeout,
            ],
        ]);
        $response = @file_get_contents($url, false, $context);
        return $response === false ? null : $response;
    }
}
