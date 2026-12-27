<?php
declare(strict_types=1);

namespace DocVerify\Verification;

/**
 * Automated rejection rules for uploaded files.
 * It can only make a verdict stricter; it never turns anything into VERIFIED.
 */
final class AuthenticityGate
{
    // Clear markings only, so an ordinary word such as "sample" in a sentence does not reject a document.
    private const SPECIMEN = '/^\s*(sample|specimen)\s*$|\b(sample|specimen)\s+(certificate|document|copy|only)\b|for\s+testing\s+(only|purposes)|not\s+a\s+(valid|real)\s+(certificate|document)|no\s+legal\s+validity/im';

    /**
     * @param string|null $text OCR text, or null when the file could not be read
     * @return array{status:string,checks:array<int,array{label:string,detail:string,ok:bool,skipped?:bool}>}
     */
    public static function apply(string $status, ?string $text, string $authResult): array
    {
        $checks = [];

        if ($text === null) {
            $checks[] = ['label' => 'Specimen marker scan', 'detail' => 'The file text could not be read.',
                'ok' => false, 'skipped' => true];
        } elseif (preg_match(self::SPECIMEN, $text, $m) === 1) {
            $checks[] = ['label' => 'Specimen marker scan',
                'detail' => 'Rejected: the document is marked "' . $m[0] . '".', 'ok' => false];
            $status = 'INVALID';
        } else {
            $checks[] = ['label' => 'Specimen marker scan', 'detail' => 'No sample or test marking was read.', 'ok' => true];
        }

        // An uploaded file is approved only when its bytes match the signed issued copy.
        if ($status === 'VERIFIED' && $authResult !== 'valid') {
            $status = 'PENDING';
        }

        return ['status' => $status, 'checks' => $checks];
    }
}
