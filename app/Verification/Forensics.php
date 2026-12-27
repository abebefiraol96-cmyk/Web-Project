<?php
declare(strict_types=1);

namespace DocVerify\Verification;

/**
 * Server-side forgery-signal engine.
 *
 * Produces a 0-100 risk score plus a list of human-readable signals instead of
 * a binary "real / fake" oracle — the same way commercial KYC providers
 * (Onfido, Jumio, Persona) return a risk level with reasons rather than a
 * magic boolean. The signals considered are:
 *
 *   - reference format / placeholder markers
 *   - embedded document metadata (EXIF for JPEG, PNG text chunks) and editor software
 *   - error-level analysis (ELA) for localised image edits (requires the GD extension)
 *   - the issuer host that a QR code resolves to
 *
 * The engine is best-effort and honest about its limits: a phone photo or a
 * flatbed scan carries no EXIF and is reported as "skipped" rather than failed,
 * so a genuine paper document is never rejected merely for being photographed.
 *
 *   FR64 : the file-hash comparison is done in VerificationService, not here
 *   FR68 : reported separately from the data-match result
 */
final class Forensics
{
    /** Markers that identify a specimen / test certificate rather than a real one. */
    private const PLACEHOLDER = '/(?<![a-z])(sample|specimen|dummy|placeholder|not\s+a\s+valid|for\s+testing|void|fake|forged)(?![a-z])/i';

    /** Software names that indicate the file was produced by an image editor. */
    private const EDITORS = '/photoshop|gimp|canva|pixlr|paint|affinity|illustrator|inkscape|lightroom|snapseed|picsart|imagemagick/i';

    /**
     * Analyse an uploaded file and its reference.
     *
     * @return array{score:int,signals:array<int,array{label:string,detail:string,ok:bool,skipped?:bool}>}
     */
    public static function analyze(string $path, string $reference = '', ?string $qrHost = null): array
    {
        $signals = [];
        $score   = 0;

        // 1) Reference format / placeholder markers.
        if ($reference !== '') {
            $fmt = self::referenceFormat($reference);
            if (!empty($fmt['placeholder'])) {
                $score += 45;
                $signals[] = self::row('Reference is a placeholder, not an issued identifier', $fmt['detail'], false);
            } elseif (!empty($fmt['ok'])) {
                $signals[] = self::row('Reference format recognised', $fmt['detail'], true);
            } else {
                $score += 15;
                $signals[] = self::row('Reference format not recognised', $fmt['detail'], false);
            }
        }

        // 2) Embedded document metadata.
        $meta = is_file($path) ? self::metadata($path) : ['hasExif' => false, 'software' => '', 'editor' => false];
        if (!$meta['hasExif']) {
            $signals[] = self::row(
                'No embedded document metadata (EXIF)',
                'No EXIF/metadata was found — typical of screenshots or re-exported images.',
                false,
                true
            );
        } elseif ($meta['editor']) {
            $score += 20;
            $signals[] = self::row(
                'Editing software found in metadata',
                'The Software tag reports "' . $meta['software'] . '" — the file was produced by an image editor.',
                false
            );
        } else {
            $signals[] = self::row('Document metadata present', 'Embedded metadata is present and shows no editor software.', true);
        }

        // 3) Error-level analysis (localised edits).
        $ela = is_file($path) ? self::ela($path) : null;
        if ($ela === null) {
            $signals[] = self::row(
                'Image tamper analysis (ELA)',
                'Not a JPG/PNG, or too large to analyse — the image tamper check was skipped.',
                false,
                true
            );
        } elseif ($ela['hotRatio'] > 0.015) {
            $score += 30;
            $signals[] = self::row(
                'Localised editing detected (ELA)',
                'About ' . number_format($ela['hotRatio'] * 100, 1) . '% of pixels differ sharply from a re-compressed copy — a sign of a pasted-in edit.',
                false
            );
        } else {
            $signals[] = self::row('No localised editing detected (ELA)', 'Pixel error levels are uniform; no localised edit was detected.', true);
        }

        // 4) Active content inside a PDF (scripts, launch actions, embedded files).
        $active = is_file($path) ? self::pdfActiveContent($path) : null;
        if ($active === null) {
            $signals[] = self::row(
                'PDF active-content scan',
                'Not a PDF — the embedded-script check was skipped.',
                false,
                true
            );
        } elseif ($active === []) {
            $signals[] = self::row('No PDF active content', 'No JavaScript, launch action or embedded file was found in the PDF.', true);
        } else {
            $score += 25;
            $signals[] = self::row(
                'PDF contains active content',
                'Found ' . implode(', ', $active) . '. Issued certificates do not need embedded scripts or launch actions.',
                false
            );
        }

        // 5) Issuer host that the QR code resolves to.
        if ($qrHost !== null && $qrHost !== '') {
            $signals[] = self::row('QR resolves to an issuer verification page', $qrHost, true);
        }

        return ['score' => min(100, $score), 'signals' => $signals];
    }

    /** Human-readable label for a risk score. */
    public static function riskLabel(int $score): string
    {
        if ($score >= 45) {
            return 'likely tampered';
        }
        if ($score >= 20) {
            return 'needs review';
        }
        return 'low';
    }

    /* -------------------------------------------------------------------- */

    /**
     * @return array{ok:bool,placeholder:bool,skipped?:bool,detail:string}
     */
    private static function referenceFormat(string $reference): array
    {
        $r = trim($reference);
        if ($r === '') {
            return ['ok' => true, 'placeholder' => false, 'skipped' => true, 'detail' => 'No reference supplied — format check skipped.'];
        }
        if (preg_match(self::PLACEHOLDER, $r)) {
            return ['ok' => false, 'placeholder' => true, 'detail' => 'Reference "' . $r . '" contains a placeholder / test marker, not an issued identifier.'];
        }
        if (preg_match('/^AU-\d{4}-\d{5}$/', $r)) {
            return ['ok' => true, 'placeholder' => false, 'detail' => 'Matches the university document-reference format.'];
        }
        if (preg_match('/^[A-Z]{2}\d{8,}[A-Z]{0,4}$/', $r)) {
            return ['ok' => true, 'placeholder' => false, 'detail' => 'Matches the EAES examination reference format.'];
        }
        if (preg_match('/^[A-Za-z0-9][A-Za-z0-9\-\/]{5,24}$/', $r)) {
            return ['ok' => true, 'placeholder' => false, 'detail' => 'Well-formed reference identifier.'];
        }
        return ['ok' => false, 'placeholder' => false, 'detail' => 'Reference "' . $r . '" does not match any known issuer format.'];
    }

    /**
     * Read embedded metadata (EXIF for JPEG/TIFF, PNG text chunks).
     *
     * @return array{hasExif:bool,software:string,editor:bool}
     */
    private static function metadata(string $path): array
    {
        $out = ['hasExif' => false, 'software' => '', 'editor' => false];

        if (function_exists('exif_read_data')) {
            $exif = @exif_read_data($path);
            if (is_array($exif)) {
                $tags = [];
                foreach (['Software', 'Make', 'Model', 'CreatorTool'] as $key) {
                    if (!empty($exif[$key]) && is_string($exif[$key])) {
                        $tags[] = $exif[$key];
                    }
                }
                if ($tags !== []) {
                    $out['hasExif']  = true;
                    $out['software'] = implode(', ', array_unique($tags));
                    $out['editor']   = (bool) preg_match(self::EDITORS, $out['software']);
                }
            }
        }

        if (!$out['hasExif'] && strtolower((string) pathinfo($path, PATHINFO_EXTENSION)) === 'png') {
            $text = self::pngText($path);
            if ($text !== '') {
                $out['hasExif']  = true;
                $out['software'] = $text;
                $out['editor']   = (bool) preg_match(self::EDITORS, $text);
            }
        }

        return $out;
    }

    /** Extract textual metadata from PNG tEXt / iTXt chunks (first 64 KiB). */
    private static function pngText(string $path): string
    {
        $bytes = @file_get_contents($path, false, null, 0, 65536);
        if ($bytes === false || strncmp($bytes, "\x89PNG", 4) !== 0) {
            return '';
        }

        $found  = [];
        $length = strlen($bytes);
        $offset = 8; // skip the 8-byte PNG signature
        while ($offset + 8 <= $length) {
            $unpacked = @unpack('N', substr($bytes, $offset, 4));
            if ($unpacked === false) {
                break;
            }
            $chunkLen = (int) $unpacked[1];
            $type     = substr($bytes, $offset + 4, 4);

            if ($type === 'tEXt' || $type === 'iTXt') {
                $data = (string) substr($bytes, $offset + 8, $chunkLen);
                $null = strpos($data, "\0");
                if ($null !== false) {
                    $data = substr($data, $null + 1);
                }
                $clean = trim((string) preg_replace('/[^\x20-\x7E]+/', ' ', $data));
                if ($clean !== '') {
                    $found[] = $clean;
                }
            }
            if ($type === 'IDAT' || $type === 'IEND') {
                break;
            }
            $offset += 12 + $chunkLen; // 4 len + 4 type + data + 4 crc
        }

        return trim(implode(' | ', $found));
    }

    /**
     * Error-level analysis: re-encode the image at JPEG quality 90 and measure
     * how sharply pixels differ from the original. Pasted-in edits stand out as
     * a cluster of high-error pixels.
     *
     * @return array{mean:float,hotRatio:float}|null  null when GD is unavailable
     */
    private static function ela(string $path): ?array
    {
        if (!function_exists('imagecreatefromjpeg') || !function_exists('imagejpeg')) {
            return null;
        }

        $ext = strtolower((string) pathinfo($path, PATHINFO_EXTENSION));
        // Skip very large images: decoding two copies could exhaust PHP's memory.
        $size = @getimagesize($path);
        if ($size === false || $size[0] * $size[1] * 12 > self::freeMemory()) {
            return null;
        }
        $im  = match ($ext) {
            'jpg', 'jpeg' => @imagecreatefromjpeg($path),
            'png'         => @imagecreatefrompng($path),
            default       => null,
        };
        if (!$im instanceof \GdImage) {
            return null;
        }

        $w = imagesx($im);
        $h = imagesy($im);
        if ($w < 8 || $h < 8) {
            imagedestroy($im);
            return null;
        }

        ob_start();
        imagejpeg($im, null, 90);
        $buffer = (string) ob_get_clean();
        $re     = @imagecreatefromstring($buffer);
        if (!$re instanceof \GdImage) {
            imagedestroy($im);
            return null;
        }

        // Bound the cost on large images by sampling a grid.
        $step   = max(1, (int) floor(max($w, $h) / 512));
        $sum    = 0.0;
        $hot    = 0;
        $total  = 0;
        for ($y = 0; $y < $h; $y += $step) {
            for ($x = 0; $x < $w; $x += $step) {
                $a = imagecolorat($im, $x, $y);
                $b = imagecolorat($re, $x, $y);
                $dr = abs((($a >> 16) & 0xFF) - (($b >> 16) & 0xFF));
                $dg = abs((($a >> 8) & 0xFF) - (($b >> 8) & 0xFF));
                $db = abs(($a & 0xFF) - ($b & 0xFF));
                $d  = max($dr, $dg, $db);
                $sum += $d;
                $total++;
                if ($d > 90) {
                    $hot++;
                }
            }
        }
        imagedestroy($im);
        imagedestroy($re);

        if ($total === 0) {
            return null;
        }
        return ['mean' => $sum / $total, 'hotRatio' => $hot / $total];
    }

    /** Bytes PHP may still allocate before reaching memory_limit. */
    private static function freeMemory(): int
    {
        $limit = trim((string) ini_get('memory_limit'));
        if ($limit === '' || $limit === '-1') {
            return PHP_INT_MAX;
        }
        $units = ['k' => 1024, 'm' => 1048576, 'g' => 1073741824];
        return (int) $limit * ($units[strtolower(substr($limit, -1))] ?? 1) - memory_get_usage(true);
    }

    /** @return list<string>|null  null when the file is not a PDF */
    private static function pdfActiveContent(string $path): ?array
    {
        if (strtolower((string) pathinfo($path, PATHINFO_EXTENSION)) !== 'pdf') {
            return null;
        }
        $bytes = @file_get_contents($path); // the whole file; uploads are size-limited
        if ($bytes === false || !str_starts_with($bytes, '%PDF')) {
            return null;
        }
        $hits = [];
        foreach (['JavaScript', 'JS', 'Launch', 'EmbeddedFiles?'] as $name) {
            // The name must end here, so that e.g. "/JSx" in binary data does not count.
            if (preg_match('~/' . $name . '(?![A-Za-z0-9])~', $bytes, $m) === 1) {
                $hits[] = $m[0];
            }
        }
        return $hits;
    }

    private static function row(string $label, string $detail, bool $ok, bool $skipped = false): array
    {
        return ['label' => $label, 'detail' => $detail, 'ok' => $ok, 'skipped' => $skipped];
    }
}
