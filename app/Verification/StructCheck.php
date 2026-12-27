<?php
declare(strict_types=1);

namespace DocVerify\Verification;

/**
 * Structural / integrity checks used by the verification engine.
 *
 *   FR43 / FR47 : machine-readable-zone (MRZ) and document-number check digits
 *   FR64        : SHA-256 integrity hashing
 */
final class StructCheck
{
    /** SHA-256 hash of a stored file (FR64). */
    public static function fileHash(string $path): string
    {
        return is_file($path) ? (string) hash_file('sha256', $path) : '';
    }

    /**
     * Validate the check digits of a TD3 passport MRZ (two 44-char lines).
     * Returns null when no MRZ is supplied, so callers can skip the check.
     */
    public static function mrzValid(?string $mrz): ?bool
    {
        if ($mrz === null || $mrz === '') {
            return null;
        }
        $clean = strtoupper(preg_replace('/[^A-Z0-9<\n]/', '', $mrz) ?? '');
        $lines = preg_split('/\n+/', trim($clean)) ?: [];
        if (count($lines) < 2) {
            return false;
        }
        $line2 = $lines[1];
        if (strlen($line2) < 10) {
            return false;
        }

        // TD3 line 2: passport number (0-8) + check (9) + nationality (10-12) +
        // DOB (13-18) + check (19) + sex (20) + expiry (21-26) + check (27).
        $pairs = [
            [substr($line2, 0, 9),  substr($line2, 9, 1)],
            [substr($line2, 13, 6), substr($line2, 19, 1)],
            [substr($line2, 21, 6), substr($line2, 27, 1)],
        ];
        foreach ($pairs as [$value, $digit]) {
            if ($digit === '') {
                return false;
            }
            if ((string) self::mrzCheckDigit($value) !== $digit) {
                return false;
            }
        }
        return true;
    }

    /** Compute the ICAO 9303 check digit for a string field. */
    public static function mrzCheckDigit(string $value): int
    {
        $weights = [7, 3, 1];
        $sum = 0;
        $chars = str_split($value);
        foreach ($chars as $i => $ch) {
            $value10 = self::charValue($ch);
            $sum += $value10 * $weights[$i % 3];
        }
        return $sum % 10;
    }

    private static function charValue(string $ch): int
    {
        if ($ch >= '0' && $ch <= '9') {
            return (int) $ch;
        }
        if ($ch >= 'A' && $ch <= 'Z') {
            return ord($ch) - 55; // A=10 .. Z=35
        }
        return 0; // '<' and anything else
    }

    /** Basic structural plausibility of a document number (FR47 helper). */
    public static function documentNumberWellFormed(string $number): bool
    {
        $number = trim($number);
        return (bool) preg_match('/^[A-Za-z0-9][A-Za-z0-9\-\/]{3,39}$/', $number);
    }
}
