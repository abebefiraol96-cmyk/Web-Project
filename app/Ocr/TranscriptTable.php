<?php
declare(strict_types=1);

namespace DocVerify\Ocr;

/** Candidate cells from a photographed transcript. Every cell remains editable. */
final class TranscriptTable
{
    private const SUBJECTS = [
        'amharic' => 'Amharic', 'amharic language' => 'Amharic',
        'a oromo' => 'A/Oromo', 'afaan oromo' => 'A/Oromo', 'oromo' => 'A/Oromo',
        'english' => 'English', 'maths' => 'Maths', 'mathematics' => 'Maths',
        'physics' => 'Physics', 'chemistry' => 'Chemistry', 'biology' => 'Biology',
        'geography' => 'Geography', 'history' => 'History', 'civic' => 'Civic',
        'civics' => 'Civic', 'it' => 'IT', 'ict' => 'IT', 'hpe' => 'HPE',
        'physical education' => 'HPE',
    ];

    private static function label(string $text): string
    {
        return trim((string) preg_replace('/[^a-z0-9]+/i', ' ', strtolower($text)));
    }

    public static function extract(string $tsv): array
    {
        $words = [];
        $heights = [];
        foreach (explode("\n", $tsv) as $line) {
            $p = explode("\t", rtrim($line, "\r"), 12);
            if (count($p) < 12 || $p[0] !== '5' || (int) $p[10] < 0 || trim($p[11]) === '') continue;
            $x = (int) $p[6]; $y = (int) $p[7]; $w = (int) $p[8]; $h = (int) $p[9];
            if ($w <= 0 || $h <= 0) continue;
            $words[] = ['text' => trim($p[11]), 'x' => $x + $w / 2, 'left' => $x, 'right' => $x + $w, 'y' => $y + $h / 2];
            $heights[] = $h;
        }
        if (!$words) return [];
        sort($heights);
        $tolerance = max(4, $heights[(int) floor(count($heights) / 2)] * 0.6);
        usort($words, static fn ($a, $b) => $a['y'] <=> $b['y']);
        $rows = [];
        foreach ($words as $word) {
            $i = count($rows) - 1;
            if ($i < 0 || abs($word['y'] - $rows[$i]['y']) > $tolerance) {
                $rows[] = ['y' => $word['y'], 'words' => [$word]];
            } else {
                $rows[$i]['words'][] = $word;
            }
        }
        foreach ($rows as &$row) {
            usort($row['words'], static fn ($a, $b) => $a['x'] <=> $b['x']);
        }
        unset($row);

        $years = []; $grades = []; $columns = [];
        foreach ($rows as $row) {
            $line = self::label(implode(' ', array_column($row['words'], 'text')));
            if (str_contains($line, 'year')) {
                $calendar = preg_match('/\b(?:e c|ec)\b/', $line) ? ' E.C.' : '';
                foreach ($row['words'] as $word) {
                    if (preg_match('/^(20\d{2}|19\d{2})$/', $word['text'])) {
                        $years[] = ['x' => $word['x'], 'value' => $word['text'] . $calendar];
                    }
                }
            }
            if (str_contains($line, 'grade')) {
                foreach ($row['words'] as $word) {
                    if (preg_match('/^(?:[1-9]|1[0-2])[A-Z]?$/i', $word['text'])) {
                        $grades[] = ['x' => $word['x'], 'value' => strtoupper($word['text'])];
                    }
                }
            }
            if (str_contains($line, 'semester') || preg_match_all('/\b(?:ave|avg|average)\b/', $line) >= 2) {
                foreach ($row['words'] as $word) {
                    $t = strtoupper(trim($word['text'], ' .,:;'));
                    $semester = match ($t) {
                        'I', '1' => 'I', 'II', '11', '2' => 'II',
                        'AVE', 'AVG', 'AVERAGE' => 'Average', default => '',
                    };
                    if ($semester !== '') $columns[] = ['x' => $word['x'], 'value' => $semester];
                }
            }
        }
        if (!$columns) return [];
        $nearest = static function (array $items, float $x): string {
            $value = ''; $distance = INF;
            foreach ($items as $item) {
                if (abs($item['x'] - $x) < $distance) {
                    $distance = abs($item['x'] - $x); $value = $item['value'];
                }
            }
            return $value;
        };
        usort($columns, static fn ($a, $b) => $a['x'] <=> $b['x']);
        $result = [];
        foreach ($rows as $row) {
            $words = $row['words']; $subject = ''; $subjectRight = 0;
            for ($i = 0; $i < count($words); $i++) {
                if ($words[$i]['x'] >= $columns[0]['x']) break;
                foreach ([2, 1] as $length) {
                    if (!isset($words[$i + $length - 1])) continue;
                    $label = self::label(implode(' ', array_column(array_slice($words, $i, $length), 'text')));
                    if (isset(self::SUBJECTS[$label])) {
                        $subject = self::SUBJECTS[$label];
                        $subjectRight = $words[$i + $length - 1]['right'];
                        break 2;
                    }
                }
            }
            if ($subject === '') continue;
            $cells = []; $conflict = [];
            foreach ($words as $word) {
                if ($word['left'] <= $subjectRight || $word['x'] < $columns[0]['x'] - 15) continue;
                $score = str_replace(',', '.', trim($word['text']));
                if (!preg_match('/^\d{1,3}(?:\.\d{1,2})?$/', $score) || (float) $score > 100) continue;
                $best = null; $distance = INF;
                foreach ($columns as $i => $column) {
                    if (abs($column['x'] - $word['x']) < $distance) {
                        $best = $i; $distance = abs($column['x'] - $word['x']);
                    }
                }
                if ($best === null) continue;
                if (isset($cells[$best])) { $conflict[$best] = true; continue; }
                $cells[$best] = $score;
            }
            foreach ($cells as $i => $score) {
                if (isset($conflict[$i])) continue;
                $x = $columns[$i]['x'];
                $result[] = [
                    'subject' => $subject, 'year' => $nearest($years, $x),
                    'grade' => $nearest($grades, $x), 'semester' => $columns[$i]['value'], 'score' => $score,
                ];
            }
        }
        return $result;
    }
}
