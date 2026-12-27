<?php
declare(strict_types=1);

/**
 * Verification report (UC05/UC07, FR22-FR32).
 *
 * Shows the result of the most recent submission, or — when ?id= is given —
 * a stored request from the dashboard. The field-by-field comparison (data
 * match) and the digital-signature/integrity result are presented separately,
 * followed by a single overall verdict (FR68).
 */

require __DIR__ . '/../app/bootstrap.php';

use DocVerify\Core\Auth;
use DocVerify\Core\Database;
use DocVerify\Core\View;
use DocVerify\Verification\VerificationService;

Auth::requireLogin('login.php');

$result = null;
$id     = isset($_GET['id']) ? (int) $_GET['id'] : 0;

if ($id > 0) {
    $row = Database::one(
        'SELECT * FROM verification_requests WHERE request_id = :id LIMIT 1',
        [':id' => $id]
    );
    if ($row === null) {
        flash('error', 'That verification report does not exist.');
        redirect('dashboard.php');
    }
    // Only the requester (or an officer / administrator) may view a report.
    if (Auth::id() !== (int) $row['requester_user_id'] && !Auth::hasRole(['Officer', 'Administrator'])) {
        http_response_code(403);
        exit('403 — You do not have permission to view this report.');
    }

    $result = VerificationService::fromRow($row);
    $result['review'] = \DocVerify\Verification\ReviewOutcome::forRequest((int) $row['request_id'], (string) $result['status']);
} else {
    $result = $_SESSION['last_result'] ?? null;
}

if ($result !== null) {
    $result = VerificationService::forViewer($result, Auth::hasRole(['Officer', 'Administrator']));
}

$statusText = [
    'VERIFIED'         => 'Document verified',
    'INVALID'          => 'Verification failed — document invalid',
    'UNABLE TO VERIFY' => 'Unable to verify',
    'REVOKED'          => 'Document revoked',
    'SUPERSEDED'       => 'Document superseded',
    'PENDING'          => 'Verification pending',
];
$statusVariant = static function (string $status): string {
    return match ($status) {
        'VERIFIED'                  => 'ok',
        'UNABLE TO VERIFY', 'PENDING' => 'warn',
        default                     => 'bad',
    };
};

$domainLabels = ['EDUCATIONAL' => 'Educational', 'IDENTITY' => 'Identity', 'EMPLOYMENT' => 'Employment', 'FINANCIAL' => 'Financial'];

View::open('Verification report', 'verify');
?>
<div class="wrap page-head">
  <div class="crumbs"><a href="<?= e(url('index.php')) ?>">Home</a><span>/</span><a href="<?= e(url('dashboard.php')) ?>">Dashboard</a><span>/</span>Report</div>
  <h1>Verification <span class="grad-text">report</span></h1>
  <p class="sub">Result of the comparison against trusted records, together with document authentication.</p>
</div>

<section class="section u-padding-top-44px">
  <div class="wrap">
    <?php if ($result === null): ?>
      <div class="result-hero warn">
        <svg class="seal" viewBox="0 0 48 48" aria-hidden="true"><circle cx="24" cy="24" r="20"/><path d="M15 24.5 21.5 31 33 18.5"/></svg>
        <div>
          <h2>No report loaded</h2>
          <p>Start a verification to generate a report.</p>
        </div>
        <div class="actions"><a href="<?= e(url('verify.php')) ?>" class="btn btn-primary">Verify a document</a></div>
      </div>
    <?php else: ?>
      <?php
      $variant = $statusVariant((string) $result['status']);
      $domainKey = (string) $result['domain'];
      $domainLabel = $domainLabels[$domainKey] ?? ($domainKey !== '' ? $domainKey : '—');
      ?>
      <?php if (!empty($result['review'])): ?>
        <p class="note" role="status"><b><?= e($result['review']) ?></b></p>
      <?php endif; ?>
      <div class="result-hero <?= e($variant) ?>">
        <svg class="seal" viewBox="0 0 48 48" aria-hidden="true">
          <circle cx="24" cy="24" r="20"/>
          <?php if ($variant === 'ok'): ?>
            <path d="M15 24.5 21.5 31 33 18.5"/>
          <?php else: ?>
            <path d="M17 17l14 14M31 17 17 31"/>
          <?php endif; ?>
        </svg>
        <div>
          <h2><?= e($statusText[(string) $result['status']] ?? (string) $result['status']) ?></h2>
          <p>
            Record comparison: <b><?= e(str_replace('_', ' ', (string) $result['match_result'])) ?></b>
            · Signature: <b><?= e(str_replace('_', ' ', (string) $result['auth_result'])) ?></b>
          </p>
          <div class="meta-row">
            <span class="pill">Reference: <?= e($result['reference'] ?: '(file only)') ?></span>
            <span class="pill"><?= e($domainLabel) ?></span>
            <span class="pill"><?= e($result['document_type'] ?: '—') ?></span>
            <span class="pill"><?= e($result['purpose'] ?: '—') ?></span>
            <span class="pill"><?= e(date('d M Y H:i', (int) $result['request_date'])) ?></span>
            <?php if (!empty($result['source_host'])): ?>
              <span class="pill">Server: <?= e((string) $result['source_host']) ?></span>
            <?php endif; ?>
          </div>
        </div>
        <div class="actions">
          <a href="<?= e(url('download_report.php' . ($result['request_id'] ? '?id=' . (int) $result['request_id'] : ''))) ?>" class="btn btn-primary">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><path d="M7 10l5 5 5-5M12 15V3"/></svg>
            Download PDF
          </a>
          <?php if (!empty($result['request_id']) && Auth::hasRole(['Officer', 'Administrator'])): ?>
            <a href="<?= e(url('review.php?id=' . (int) $result['request_id'])) ?>" class="btn btn-ghost">Manual review</a>
          <?php endif; ?>
          <a href="<?= e(url('verify.php')) ?>" class="btn btn-ghost">Re-verify</a>
        </div>
      </div>

      <?php
      $assurance = (string) ($result['assurance'] ?? 'unsigned');
      // Older saved reports have no record_found value.
      $found = (bool) ($result['record_found'] ?? ($result['match_result'] !== 'not_found'));
      ?>
      <?php if ($assurance === 'signed'): ?>
        <p class="note u-margin-top-18px">The registry record carries a valid issuer signature. A third party can rely on this result only for institutions that registered that key here.</p>
      <?php elseif ($assurance === 'tampered'): ?>
        <p class="note u-margin-top-18px">The issuer signature does not match this record. Do not rely on it.</p>
      <?php elseif ($found): ?>
        <p class="note u-margin-top-18px">A record was found, but no trusted issuer signature could be established. A matching record is not proof on its own.</p>
      <?php else: ?>
        <p class="note u-margin-top-18px">No record was retrieved. The server may be unreachable or not configured, or it may not hold this reference.</p>
      <?php endif; ?>

      <div class="detail-grid">
        <div class="box">
          <h3>Field-by-field comparison</h3>
          <div class="table-wrap">
            <table class="data-table">
              <thead><tr><th>Field</th><th>Submitted</th><th>Trusted record</th><th class="r">Result</th></tr></thead>
              <tbody>
                <?php if (!$result['fields']): ?>
                  <tr><td colspan="4" class="empty">No comparable fields were found.</td></tr>
                <?php else: ?>
                  <?php foreach ($result['fields'] as $f): ?>
                    <tr>
                      <td><?= e($f['name']) ?></td>
                      <td><?= e($f['submitted']) ?></td>
                      <td><?= e($f['trusted']) ?></td>
                      <td class="r">
                        <span class="badge-status <?= !empty($f['pass']) ? 'st-verified' : 'st-invalid' ?>">
                          <?= !empty($f['pass']) ? 'MATCH' : 'FAIL' ?>
                        </span>
                      </td>
                    </tr>
                  <?php endforeach; ?>
                <?php endif; ?>
              </tbody>
            </table>
          </div>
        </div>

        <div class="box">
          <h3>Digital signature &amp; integrity</h3>
          <ul class="sig-list">
            <?php foreach ($result['signature'] as $s):
                $state = !empty($s['ok']) ? '' : (!empty($s['skipped']) ? 'skip' : 'fail'); ?>
              <li class="<?= e($state) ?>">
                <svg viewBox="0 0 24 24" fill="none" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                  <?php if (!empty($s['ok'])): ?>
                    <path d="M20 6 9 17l-5-5"/>
                  <?php elseif (!empty($s['skipped'])): ?>
                    <circle cx="12" cy="12" r="9"/><path d="M12 8v4M12 16h.01"/>
                  <?php else: ?>
                    <path d="M18 6 6 18M6 6l12 12"/>
                  <?php endif; ?>
                </svg>
                <div><b><?= e($s['label']) ?></b><span><?= e($s['detail']) ?></span></div>
              </li>
            <?php endforeach; ?>
          </ul>
          <?php if (!empty($result['file_hash'])): ?>
            <p class="hint u-margin-top-14px">File SHA-256: <code><?= e($result['file_hash']) ?></code></p>
          <?php endif; ?>
          <div class="note u-margin-top-18px">
            <svg viewBox="0 0 24 24" fill="none" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><path d="M12 8v5M12 16h.01"/></svg>
            <span>A matching record alone does not prove the submitted file itself is genuine — the signature and integrity result is reported separately.</span>
          </div>
        </div>
      </div>

      <?php $forensics = $result['forensics'] ?? ['score' => 0, 'signals' => []]; $risk = (int) ($forensics['score'] ?? 0); ?>
      <div class="box u-margin-top-22px">
        <h3>Forgery &amp; tamper signals</h3>
        <p class="hint">Risk score: <b><?= e((string) $risk) ?>/100</b> —
          <?= e(\DocVerify\Verification\Forensics::riskLabel($risk)) ?>.
          This is a risk assessment with reasons, not a binary real/fake judgement.</p>
        <ul class="sig-list">
          <?php foreach (($forensics['signals'] ?? []) as $s):
              $state = !empty($s['ok']) ? '' : (!empty($s['skipped']) ? 'skip' : 'fail'); ?>
            <li class="<?= e($state) ?>">
              <svg viewBox="0 0 24 24" fill="none" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                <?php if (!empty($s['ok'])): ?>
                  <path d="M20 6 9 17l-5-5"/>
                <?php elseif (!empty($s['skipped'])): ?>
                  <circle cx="12" cy="12" r="9"/><path d="M12 8v4M12 16h.01"/>
                <?php else: ?>
                  <path d="M18 6 6 18M6 6l12 12"/>
                <?php endif; ?>
              </svg>
              <div><b><?= e($s['label']) ?></b><span><?= e($s['detail']) ?></span></div>
            </li>
          <?php endforeach; ?>
        </ul>
      </div>
    <?php endif; ?>
  </div>
</section>
<?php
View::close();
