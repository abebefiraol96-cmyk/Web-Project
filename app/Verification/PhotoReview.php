<?php
declare(strict_types=1);

namespace DocVerify\Verification;

/**
 * A photo can never match the issued bytes. If its QR points to our issuer's
 * address for this reference, queue it for a person. It is never VERIFIED here,
 * because a QR code can be copied onto a forgery.
 */
final class PhotoReview
{
    public static function qualifies(string $path, string $reference): bool
    {
        $base = rtrim((string) getenv('QR_BASE_URL'), '/');
        if ($base === '' || $reference === '') {
            return false;
        }
        $out = [];
        exec('timeout 15 zbarimg --quiet --raw ' . escapeshellarg($path) . ' 2>/dev/null', $out, $code);
        // Exact comparison; the address read from the image is never fetched.
        return $code === 0 && in_array($base . '/' . rawurlencode($reference), array_map('trim', $out), true);
    }
}
