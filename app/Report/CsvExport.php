<?php
declare(strict_types=1);

namespace DocVerify\Report;

/**
 * CSV export of verification history (reporting / FR30-FR31 convenience).
 */
final class CsvExport
{
    /** @param array<int,array<string,mixed>> $rows */
    public static function download(string $filename, array $headers, array $rows): void
    {
        header('Content-Type: text/csv; charset=utf-8');
        header('Content-Disposition: attachment; filename="' . $filename . '"');
        header('Cache-Control: private, max-age=0, must-revalidate');

        $out = fopen('php://output', 'w');
        if ($out === false) {
            return;
        }
        fputcsv($out, $headers);
        foreach ($rows as $row) {
            fputcsv($out, array_map(static fn ($v) => preg_match('/\A[=+\-@\t\r]/', (string) $v) ? "'" . $v : (string) $v, $row));
        }
        fclose($out);
    }
}
