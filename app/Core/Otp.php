<?php
declare(strict_types=1);

namespace DocVerify\Core;

/**
 * One-Time-Password service (FR7, FR8).
 *
 *  - a 6-digit code is generated with a cryptographically secure RNG,
 *  - only its bcrypt hash is stored (never the plain code),
 *  - it expires after `security.otp_ttl` seconds (FR8: 5 minutes),
 *  - it is single-use and limited to `security.otp_max_attempts` verifications (FR8),
 *  - a resend is throttled by `security.otp_resend_cooldown`.
 *
 * Requires the auxiliary table `otp_codes` (see database/02_auth.sql).
 */
final class Otp
{
    /** Create a new code, store its hash and return the PLAIN code (to email). */
    public static function issue(int $userId, string $purpose = 'login'): string
    {
        $length = (int) config('security.otp_length', 6);
        $code   = self::randomCode($length);

        // A new request invalidates any previous outstanding code for this purpose.
        Database::exec(
            'UPDATE otp_codes SET consumed = 1
              WHERE user_id = :uid AND purpose = :purpose AND consumed = 0',
            [':uid' => $userId, ':purpose' => $purpose]
        );

        Database::insert(
            'INSERT INTO otp_codes (user_id, purpose, code_hash, expires_at, attempts, consumed)
             VALUES (:uid, :purpose, :hash,
                     DATE_ADD(NOW(), INTERVAL :ttl SECOND), 0, 0)',
            [
                ':uid'     => $userId,
                ':purpose' => $purpose,
                ':hash'    => Security::hashPassword($code),
                ':ttl'     => (int) config('security.otp_ttl', 300),
            ]
        );

        return $code;
    }

    /** Verify a submitted code against the latest active record. */
    public static function verify(int $userId, string $code, string $purpose = 'login'): bool
    {
        $row = Database::one(
            'SELECT otp_id, code_hash, attempts, (expires_at < NOW()) AS expired
               FROM otp_codes
              WHERE user_id = :uid AND purpose = :purpose AND consumed = 0
              ORDER BY otp_id DESC LIMIT 1',
            [':uid' => $userId, ':purpose' => $purpose]
        );

        if ($row === null || (int) $row['expired'] === 1) {
            return false;
        }

        $maxAttempts = (int) config('security.otp_max_attempts', 3);
        if ((int) $row['attempts'] >= $maxAttempts) {
            Database::exec('UPDATE otp_codes SET consumed = 1 WHERE otp_id = :id', [':id' => $row['otp_id']]);
            return false;
        }

        if (!Security::verifyPassword($code, (string) $row['code_hash'])) {
            Database::exec('UPDATE otp_codes SET attempts = attempts + 1 WHERE otp_id = :id', [':id' => $row['otp_id']]);
            return false;
        }

        // Success: burn the code so it cannot be reused.
        Database::exec('UPDATE otp_codes SET consumed = 1 WHERE otp_id = :id', [':id' => $row['otp_id']]);
        return true;
    }

    /**
     * Overall guess limit: wrong tries are added up across all recent codes,
     * so asking for a new code does not reset the count.
     */
    public static function isLocked(int $userId, string $purpose = 'login'): bool
    {
        $wrong = (int) Database::value(
            'SELECT COALESCE(SUM(attempts), 0) FROM otp_codes
              WHERE user_id = :uid AND purpose = :purpose
                AND created_at > DATE_SUB(NOW(), INTERVAL :w SECOND)',
            [':uid' => $userId, ':purpose' => $purpose, ':w' => (int) config('security.otp_lock_window', 900)]
        );
        return $wrong >= (int) config('security.otp_max_total', 10);
    }

    private static function randomCode(int $length): string
    {
        $code = '';
        for ($i = 0; $i < $length; $i++) {
            $code .= (string) random_int(0, 9);
        }
        return $code;
    }
}
