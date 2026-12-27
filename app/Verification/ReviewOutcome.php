<?php
declare(strict_types=1);

namespace DocVerify\Verification;

use DocVerify\Core\Database;

/** The officer's decision, reported beside the system verdict and never merged into it. */
final class ReviewOutcome
{
    public static function forRequest(int $id, string $systemStatus): ?string
    {
        $row = Database::one('SELECT decision, reviewed_at FROM document_reviews WHERE request_id = :id', [':id' => $id]);
        if (!$row || empty($row['reviewed_at'])) {
            return null;
        }
        if ($systemStatus !== 'PENDING') {
            return 'Officer review saved. The system verdict stands.';
        }
        $text = match ($row['decision']) {
            'MATCHES'     => 'Accepted by officer after manual review',
            'DIFFERENCES' => 'Rejected by officer after manual review',
            'PENDING'     => 'Officer review still pending',
            default       => 'Officer needs more information',
        };
        return $text . ' (' . $row['reviewed_at'] . '). This is not cryptographic verification.';
    }
}
