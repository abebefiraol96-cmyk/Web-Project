<?php
declare(strict_types=1);

namespace DocVerify\Verification;

final class PdfText
{
    public static function extract(string $path): ?string
    {
        $out = [];
        exec('timeout 20 pdftotext -l 10 ' . escapeshellarg($path) . ' - 2>/dev/null', $out, $code);
        $text = trim(implode("\n", $out));
        return $code === 0 && $text !== '' ? $text : null;
    }
}
