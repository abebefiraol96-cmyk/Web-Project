<?php
declare(strict_types=1);

/**
 * Downloadable PDF verification report (UC07 / FR32).
 *
 * Serves the last result held in the session, or a stored request when ?id=
 * is supplied. Access is limited to the requester (or an officer/administrator)
 * and every download is written to the audit trail (FR36).
 */

require __DIR__ . '/../app/bootstrap.php';

use DocVerify\Core\Audit;
use DocVerify\Core\Auth;
use DocVerify\Core\Database;
use DocVerify\Report\PdfReport;
use DocVerify\Verification\VerificationService;

Auth::requireLogin('login.php');

$id     = isset($_GET['id']) ? (int) $_GET['id'] : 0;
$result = null;

if ($id > 0) {
    $row = Database::one('SELECT * FROM verification_requests WHERE request_id = :id LIMIT 1', [':id' => $id]);
    if ($row === null) {
        flash('error', 'That verification report does not exist.');
        redirect('dashboard.php');
    }
    if (Auth::id() !== (int) $row['requester_user_id'] && !Auth::hasRole(['Officer', 'Administrator'])) {
        http_response_code(403);
        exit('403 — You do not have permission to download this report.');
    }
    $result = VerificationService::fromRow($row);
    $result['review'] = \DocVerify\Verification\ReviewOutcome::forRequest((int) $row['request_id'], (string) $result['status']);
} else {
    $result = $_SESSION['last_result'] ?? null;
}

if ($result === null) {
    flash('error', 'There is no verification report to download yet.');
    redirect('verify.php');
}

Audit::log(Auth::id(), 'Downloaded report ' . ($result['reference'] ?: 'file-only'), 'request', (string) ($result['request_id'] ?? ''));

PdfReport::download(VerificationService::forViewer($result, Auth::hasRole(['Officer', 'Administrator'])));
