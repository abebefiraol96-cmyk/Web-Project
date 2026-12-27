<?php
declare(strict_types=1);

namespace DocVerify\Ocr;

use RuntimeException;

final class Tesseract
{
    public static function extract(string $path, bool $wordBoxes = false): string
    {
        if (!function_exists('proc_open')) {
            throw new RuntimeException('Local OCR is unavailable on this PHP installation.');
        }
        $args = [(string) config('ocr.binary', 'tesseract'), $path, 'stdout', '-l', (string) config('ocr.language', 'eng')];
        if ($wordBoxes) {
            $args[] = '--psm';
            $args[] = '11';
            $args[] = 'tsv';
        }
        $out = tmpfile();
        $err = tmpfile();
        if ($out === false || $err === false) {
            if (is_resource($out)) fclose($out);
            if (is_resource($err)) fclose($err);
            throw new RuntimeException('Could not prepare OCR output.');
        }
        $process = @proc_open($args, [0 => ['pipe', 'r'], 1 => $out, 2 => $err], $pipes, null,
            // XAMPP's own libraries can stop the system Tesseract from starting.
            array_diff_key(getenv(), ['LD_LIBRARY_PATH' => '']));
        if (!is_resource($process)) {
            fclose($out);
            fclose($err);
            throw new RuntimeException('Tesseract could not be started.');
        }
        fclose($pipes[0]);
        $deadline = microtime(true) + 25;
        do {
            $state = proc_get_status($process);
            if (!$state['running']) break;
            if (microtime(true) > $deadline) {
                proc_terminate($process);
                proc_close($process);
                fclose($out);
                fclose($err);
                throw new RuntimeException('Text extraction took too long. Try a smaller image.');
            }
            usleep(100000);
        } while (true);
        $exit = $state['exitcode'];
        proc_close($process);
        rewind($out);
        $text = stream_get_contents($out, $wordBoxes ? 5000000 : 100000);
        fclose($out);
        fclose($err);
        if ($exit !== 0 || $text === false) {
            throw new RuntimeException('OCR failed. Check the Tesseract installation and language setting.');
        }
        return trim($text);
    }
}
