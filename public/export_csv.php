<?php
declare(strict_types=1);

/**
 * CSV export of the verification history (reporting — FR30/FR31).
 *
 * Officers and administrators export every request; other roles export only
 * their own requests. The export itself is recorded in the audit trail.
 */

require __DIR__ . '/../app/bootstrap.php';

use DocVerify\Core\Audit;
use DocVerify\Core\Auth;
use DocVerify\Core\Database;
use DocVerify\Report\CsvExport;

Auth::requireLogin('login.php');

$seeAll = Auth::hasRole(['Officer', 'Administrator']);

$sql = 'SELECT vr.request_id, vr.request_date, vr.document_reference,
               vr.document_type, vr.domain, vr.issuer_name AS issuing_organization,
               vr.source_host, vr.match_result, vr.auth_result, vr.overall_status, vr.purpose
          FROM verification_requests vr';

$params = [];
if (!$seeAll) {
    $sql .= ' WHERE vr.requester_user_id = :uid';
    $params[':uid'] = Auth::id();
}
$sql .= ' ORDER BY vr.request_date DESC';

$rows = Database::all($sql, $params);

Audit::log(Auth::id(), 'Exported verification history (CSV)', 'report', null);

CsvExport::download(
    'docverify-history-' . date('Ymd-His') . '.csv',
    ['Request ID', 'Date', 'Reference', 'Document type', 'Domain', 'Issuing organization', 'Source host', 'Record match', 'Signature', 'Overall status', 'Purpose'],
    $rows
);
