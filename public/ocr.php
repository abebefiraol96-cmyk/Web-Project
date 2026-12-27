<?php
declare(strict_types=1);

require __DIR__ . '/../app/bootstrap.php';

use DocVerify\Core\Auth;
use DocVerify\Core\Security;
use DocVerify\Core\Uploads;
use DocVerify\Ocr\Tesseract;
use DocVerify\Ocr\TranscriptTable;

header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store');

function ocrReply(int $status, array $body): void
{
    http_response_code($status);
    echo json_encode($body, JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE);
    exit;
}

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    ocrReply(405, ['error' => 'Use POST to extract text.']);
}
if (!Auth::check()) {
    ocrReply(401, ['error' => 'Sign in again to extract text.']);
}
$token = $_POST['_token'] ?? null;
if (!is_string($token) || !Security::verifyCsrf($token)) {
    ocrReply(403, ['error' => 'Your page session expired. Reload the page.']);
}
$file = $_FILES['file'] ?? null;
if (!is_array($file)) {
    ocrReply(400, ['error' => 'Choose a PNG or JPG image.']);
}
$check = Uploads::validate($file);
if (!$check['ok']) {
    ocrReply(400, ['error' => $check['error'] ?? 'Invalid image.']);
}
$path = (string) ($file['tmp_name'] ?? '');
$image = @getimagesize($path);
if ($image === false || !in_array($image[2], [IMAGETYPE_PNG, IMAGETYPE_JPEG], true)) {
    ocrReply(400, ['error' => 'OCR supports PNG and JPG images.']);
}
if ($image[0] > 12000 || $image[1] > 12000 || $image[0] * $image[1] > 40000000) {
    ocrReply(400, ['error' => 'This image is too large to process.']);
}
try {
    $text = Tesseract::extract($path);
} catch (RuntimeException $e) {
    ocrReply(503, ['error' => $e->getMessage()]);
}
$rows = [];
$tableWarning = '';
if (($_POST['transcript'] ?? '') === '1') {
    try {
        $rows = TranscriptTable::extract(Tesseract::extract($path, true));
        if (!$rows) $tableWarning = 'No matching grade table was found. Add rows manually.';
    } catch (RuntimeException $e) {
        $tableWarning = 'Grade table extraction failed. Add rows manually.';
    }
}
ocrReply(200, ['text' => $text, 'transcript_rows' => $rows, 'table_warning' => $tableWarning]);
