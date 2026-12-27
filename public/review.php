<?php
declare(strict_types=1);

require __DIR__ . '/../app/bootstrap.php';

use DocVerify\Core\Audit;
use DocVerify\Core\Auth;
use DocVerify\Core\Database;
use DocVerify\Core\Security;
use DocVerify\Core\View;

Auth::requireLogin('login.php');
if (!Auth::hasRole(['Officer', 'Administrator'])) {
    http_response_code(403);
    exit('You do not have permission to review this request.');
}

$id = (int) ($_GET['id'] ?? 0);
$request = $id > 0 ? Database::one(
    'SELECT * FROM verification_requests WHERE request_id = :id',
    [':id' => $id]
) : null;
if (!$request) {
    http_response_code(404);
    exit('Request not found.');
}

if ((int) $request['requester_user_id'] === Auth::id()) {
    http_response_code(403);
    exit('Another officer must review your own submission.');
}

$decisions = [
    'PENDING' => 'Pending review',
    'MATCHES' => 'Reviewed values match',
    'DIFFERENCES' => 'Differences found',
    'NEEDS_INFORMATION' => 'Needs more information',
];

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    Security::requireCsrf($_POST['_token'] ?? null);
    $decision = $_POST['decision'] ?? '';
    $notes = $_POST['notes'] ?? '';
    if (!is_string($decision) || !isset($decisions[$decision]) ||
        !is_string($notes) || mb_strlen($notes) > 10000) {
        flash('error', 'Choose a valid decision and keep notes under 10,000 characters.');
        redirect('review.php?id=' . $id);
    }
    Database::run(
        'INSERT INTO document_reviews (request_id, decision, notes, reviewer_id, reviewed_at)
         VALUES (:id, :decision, :notes, :reviewer, NOW())
         ON DUPLICATE KEY UPDATE decision = VALUES(decision), notes = VALUES(notes),
             reviewer_id = VALUES(reviewer_id), reviewed_at = VALUES(reviewed_at)',
        [':id' => $id, ':decision' => $decision, ':notes' => trim($notes), ':reviewer' => Auth::id()]
    );
    Audit::log(Auth::id(), 'Review decision: ' . $decision, 'request', (string) $id);
    flash('success', 'Manual review saved.');
    redirect('review.php?id=' . $id);
}

$review = Database::one(
    'SELECT r.*, u.full_name AS reviewer_name FROM document_reviews r
     LEFT JOIN users u ON u.user_id = r.reviewer_id WHERE r.request_id = :id',
    [':id' => $id]
);
$snapshot = json_decode((string) ($request['result_snapshot'] ?? ''), true);
$fields = is_array($snapshot) && is_array($snapshot['fields'] ?? null) ? $snapshot['fields'] : [];
$display = static function ($value): string {
    if ($value === null || $value === '') {
        return 'Not recorded';
    }
    return is_scalar($value) ? (string) $value : (string) json_encode($value, JSON_UNESCAPED_UNICODE);
};
$normalise = static fn(string $value): string => mb_strtolower(
    trim((string) preg_replace('/\s+/u', ' ', $value)), 'UTF-8'
);
View::open('Manual review', 'verify');
?>
<div class="wrap page-head">
  <div class="crumbs"><a href="<?= e(url('dashboard.php')) ?>">Dashboard</a><span>/</span>Manual review</div>
  <h1>Manual <span class="grad-text">review</span></h1>
  <p class="sub">Compare the saved values and record your observations.</p>
</div>
<section class="section u-padding-top-32px">
  <div class="wrap review-page">
    <div class="box">
      <h3>Request #<?= $id ?></h3>
      <div class="meta-row">
        <span class="pill"><?= e((string) $request['domain']) ?></span>
        <span class="pill"><?= e((string) $request['document_type']) ?></span>
        <span class="pill">Reference: <?= e((string) ($request['document_reference'] ?? '')) ?></span>
      </div>
      <p class="hint">This review uses the saved issuer values from the request. A text match alone does not establish authenticity.</p>
      <a class="btn btn-ghost" href="<?= e(url('result.php?id=' . $id)) ?>">Back to report</a>
    </div>
    <div class="box">
      <h3>Submitted and issuer values</h3>
      <div class="table-wrap">
        <table class="data-table review-table">
          <thead><tr><th>Field</th><th>Submitted</th><th>Issuer record</th><th>Text comparison</th></tr></thead>
          <tbody>
          <?php if (!$fields): ?>
            <tr><td colspan="4">No field-by-field comparison was saved for this request.</td></tr>
          <?php endif; ?>
          <?php foreach ($fields as $field):
              if (!is_array($field)) { continue; }
              $a = $field['submitted'] ?? null;
              $b = $field['trusted'] ?? null;
              $missing = in_array($a, [null, '', '—'], true) || in_array($b, [null, '', '—'], true);
              $same = !$missing && $normalise($display($a)) === $normalise($display($b));
              $state = $missing ? 'missing' : ($same ? 'same' : 'different');
          ?>
            <tr class="review-<?= e($state) ?>">
              <th scope="row"><?= e($display($field['name'] ?? null)) ?></th>
              <td><?= e($display($a)) ?></td>
              <td><?= e($display($b)) ?></td>
              <td><strong><?= $missing ? 'Not available' : ($same ? 'Same text' : 'Different') ?></strong></td>
            </tr>
          <?php endforeach; ?>
          </tbody>
        </table>
      </div>
    </div>
    <div class="box">
      <h3>OCR text</h3>
      <p class="hint">Text supplied by the OCR form may contain recognition errors.</p>
      <?php if (!empty($review['ocr_text'])): ?>
        <pre class="review-ocr"><?= e((string) $review['ocr_text']) ?></pre>
      <?php else: ?>
        <p>No OCR text was saved for this request.</p>
      <?php endif; ?>
    </div>
    <div class="box">
      <h3>Reviewer decision</h3>
      <form method="post" action="<?= e(url('review.php?id=' . $id)) ?>">
        <?= csrf_field() ?>
        <div class="field">
          <label for="decision">Decision</label>
          <select id="decision" name="decision" required>
            <?php foreach ($decisions as $key => $label): ?>
              <option value="<?= e($key) ?>"<?= ($review['decision'] ?? 'PENDING') === $key ? ' selected' : '' ?>><?= e($label) ?></option>
            <?php endforeach; ?>
          </select>
        </div>
        <div class="field">
          <label for="notes">Review notes</label>
          <textarea id="notes" name="notes" rows="5" maxlength="10000"><?= e((string) ($review['notes'] ?? '')) ?></textarea>
        </div>
        <?php if (!empty($review['reviewed_at'])): ?>
          <p class="hint">Last saved by <?= e((string) ($review['reviewer_name'] ?? 'Reviewer')) ?> · <?= e((string) $review['reviewed_at']) ?></p>
        <?php endif; ?>
        <button class="btn btn-primary" type="submit">Save review</button>
      </form>
      <p class="hint">The report shows your decision beside the system result, which stays unchanged.</p>
    </div>
  </div>
</section>
<?php View::close(); ?>
