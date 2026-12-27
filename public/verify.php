<?php
declare(strict_types=1);

/**
 * Document submission (UC03, FR11-FR18).
 *
 *  - authenticated users upload a PDF/JPG/PNG or give a reference (FR12),
 *  - the required fields for the chosen domain/type are presented (FR16),
 *  - the file is validated, stored outside the web root and hashed (FR13),
 *  - VerificationService runs the comparison + authentication pipeline and
 *    the colour-coded result is shown on result.php (FR22-FR29).
 */

require __DIR__ . '/../app/bootstrap.php';

use DocVerify\Core\Auth;
use DocVerify\Core\Database;
use DocVerify\Core\Security;
use DocVerify\Core\Validator;
use DocVerify\Core\View;
use DocVerify\Verification\VerificationService;

Auth::requireLogin('login.php');

/* ---- every field the catalogue may ask for (FR16) ---------------------- */
$fieldDefs = [
    'holder_name'        => ['Holder name',          'text',  'Name as printed on the document'],
    'document_reference' => ['Document reference',    'text',  'e.g. AU-2026-00417'],
    'document_number'    => ['Document number',       'text',  'e.g. ET-P1234567'],
    'institution'        => ['Issuing institution',   'text',  'e.g. Assosa University'],
    'programme'          => ['Programme / department','text',  'e.g. Computer Science'],
    'issue_date'         => ['Issue date',            'date',  ''],
    'expiry_date'        => ['Expiry date',           'date',  ''],
    'result'             => ['Result / status',       'text',  'e.g. A, COMPLETED'],
    'courses'            => ['Course results',        'textarea', 'One course per line: code, title, grade'],
    'nationality'        => ['Nationality',           'text',  'e.g. Ethiopian'],
    'date_of_birth'      => ['Date of birth',         'date',  ''],
    'sex'                => ['Sex',                   'select',''],
    'mrz'                => ['Machine-readable zone',  'textarea', 'The two MRZ lines at the bottom of the ID page'],
    'issuing_authority'  => ['Issuing authority',     'text',  ''],
    'employer'           => ['Employer',              'text',  ''],
    'job_title'          => ['Job title',             'text',  ''],
    'department'         => ['Department',            'text',  ''],
    'start_date'         => ['Start date',            'date',  ''],
    'reference_number'   => ['Reference number',      'text',  'e.g. EMP-2026-00311'],
    'bank_name'          => ['Bank / institution',    'text',  ''],
    'account_number'     => ['Account number',        'text',  'Masked is fine, e.g. ****3210'],
    'period_start'       => ['Period start',          'date',  ''],
    'period_end'         => ['Period end',            'date',  ''],
    'amount'             => ['Amount',                'text',  'e.g. 24500.00'],
    'currency'           => ['Currency',              'text',  'e.g. ETB'],
    'gross_income'       => ['Gross income',          'text',  ''],
    'net_income'         => ['Net income',            'text',  ''],
];

/* ---- catalogue of document types -> domain + required fields (DB, FR40) - */
$catalogue = [];
foreach (Database::all('SELECT domain, type_name, required_fields FROM document_types ORDER BY type_name') as $row) {
    $catalogue[(string) $row['type_name']] = [
        'domain' => (string) $row['domain'],
        'fields' => array_values((array) json_decode((string) ($row['required_fields'] ?? '[]'), true)),
    ];
}

$domainLabels = [
    'EDUCATIONAL' => 'Educational',
    'IDENTITY'    => 'Identity',
    'EMPLOYMENT'  => 'Employment',
    'FINANCIAL'   => 'Financial',
];

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    Security::requireCsrf($_POST['_token'] ?? null);

    $errors = Validator::submission($_POST);

    $reference = trim((string) ($_POST['reference'] ?? ''));
    $hasFile   = isset($_FILES['file']) && ($_FILES['file']['error'] ?? UPLOAD_ERR_NO_FILE) !== UPLOAD_ERR_NO_FILE;
    // The database column holds 50 characters.
    if (mb_strlen($reference) > 50) {
        $errors['reference'] = 'The document reference must be 50 characters or fewer.';
    }
    if ($reference === '' && !$hasFile) {
        $errors['reference'] = 'Provide a document reference/QR or upload the document file.';
    }

    // With a reference, the record is compared field by field, so no required field may be blank.
    if (!$errors && $reference !== '') {
        $fields = array_map(static fn ($v) => is_string($v) ? trim($v) : '', (array) ($_POST['fields'] ?? []));
        if (($fields['document_reference'] ?? '') === '') {
            $fields['document_reference'] = $_POST['fields']['document_reference'] = $reference;
        }
        $required = Validator::requiredFields((string) $_POST['domain'], (string) $_POST['document_type']);
        $missing  = Validator::missingFields($required, $fields);
        if ($missing) {
            $names = array_map(static fn ($f) => ucfirst(str_replace('_', ' ', $f)), $missing);
            $errors['fields'] = 'Please fill in: ' . implode(', ', $names) . '.';
        }
    }

    if ($errors) {
        $_SESSION['_old_fields'] = array_filter((array) ($_POST['fields'] ?? []), 'is_string');
        foreach ($errors as $message) {
            flash('error', $message);
        }
        keep_old([
            'domain'        => (string) ($_POST['domain'] ?? ''),
            'document_type' => (string) ($_POST['document_type'] ?? ''),
            'purpose'       => (string) ($_POST['purpose'] ?? ''),
            'reference'     => $reference,
        ]);
        redirect('verify.php');
    }

    $input = [
        'domain'        => (string) $_POST['domain'],
        'document_type' => (string) $_POST['document_type'],
        'purpose'       => (string) $_POST['purpose'],
        'reference'     => $reference,
        'institution_code' => (string) ($_POST['institution_code'] ?? ''),
        'mrz'           => (string) ($_POST['fields']['mrz'] ?? ''),
        'fields'        => (array) ($_POST['fields'] ?? []),
    ];

    try {
        $result = VerificationService::process($input, $_FILES['file'] ?? null, Auth::id(), true);
    } catch (\InvalidArgumentException $e) {
        flash('error', $e->getMessage());
        keep_old(['domain' => $input['domain'], 'document_type' => $input['document_type'],
            'purpose' => $input['purpose'], 'reference' => $reference]);
        redirect('verify.php');
    }

    // Save the user-reviewed OCR text alongside the request for manual review.
    $ocrText = $_POST['ocr_text'] ?? '';
    if (is_string($ocrText) && trim($ocrText) !== '' && !empty($result['request_id'])) {
        try {
            Database::run(
                'INSERT INTO document_reviews (request_id, ocr_text) VALUES (:id, :text)',
                [':id' => (int) $result['request_id'], ':text' => mb_substr($ocrText, 0, 100000)]
            );
        } catch (\PDOException $e) {
            error_log('Could not save OCR review text: ' . $e->getMessage());
            flash('error', 'OCR text: ' . $e->getMessage());
        }
    }

    // Keep the full result for the result page and the PDF endpoint.
    $_SESSION['last_result'] = $result;

    redirect('result.php');
}

$old = ['domain' => (string) old('domain', 'EDUCATIONAL'), 'document_type' => (string) old('document_type'), 'purpose' => (string) old('purpose', 'Job application'), 'reference' => (string) old('reference')];
$oldFields = (array) ($_SESSION['_old_fields'] ?? []);
unset($_SESSION['_old_fields']);
clear_old();

View::open('Verify a document', 'verify');
?>
<div class="wrap page-head">
  <div class="crumbs"><a href="<?= e(url('index.php')) ?>">Home</a><span>/</span>Verify</div>
  <h1>Submit a document for <span class="grad-text">verification</span></h1>
  <p class="sub">Enter the document reference and fill in the fields. The system compares them with the trusted record. Upload the file to check it too.</p>
</div>

<section class="section u-padding-top-44px">
  <div class="wrap">
    <div class="panel">
      <div class="left">
        <form id="verifyForm" data-catalogue="<?= e(json_encode($catalogue, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE)) ?>"
              data-domain="<?= e($old['domain']) ?>" data-type="<?= e($old['document_type']) ?>"
              data-ocr-url="<?= e(url('ocr.php')) ?>" method="post" action="<?= e(url('verify.php')) ?>" enctype="multipart/form-data" novalidate>
          <?= csrf_field() ?>

          <div class="grid-2">
            <div class="field">
              <label for="domain">Document domain</label>
              <select id="domain" name="domain">
                <?php foreach ((array) config('domains', []) as $key => $_types): ?>
                  <option value="<?= e($key) ?>"<?= $old['domain'] === $key ? ' selected' : '' ?>>
                    <?= e($domainLabels[$key] ?? $key) ?>
                  </option>
                <?php endforeach; ?>
              </select>
            </div>
            <div class="field">
              <label for="doctype">Document type</label>
              <select id="doctype" name="document_type"></select>
            </div>
          </div>

          <div class="field">
            <label for="purpose">Verification purpose</label>
            <select id="purpose" name="purpose">
              <?php foreach ((array) config('purposes', []) as $purpose): ?>
                <option<?= $old['purpose'] === $purpose ? ' selected' : '' ?>><?= e($purpose) ?></option>
              <?php endforeach; ?>
            </select>
          </div>

          <div class="field">
            <label>Document upload</label>
            <label class="upload" for="file">
              <svg viewBox="0 0 24 24" stroke-linecap="round" stroke-linejoin="round"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><path d="M12 3v12M7 8l5-5 5 5"/></svg>
              <b>Drop a file or click to browse</b>
              <span>PDF, JPG or PNG · max 10 MB</span>
            </label>
            <input id="file" name="file" type="file" accept=".pdf,.jpg,.jpeg,.png" hidden>
            <span class="file-name" id="fileName"></span>
          </div>

          <div class="field" id="ocrPanel" hidden>
            <label for="ocrText">Text extracted from image</label>
            <textarea id="ocrText" name="ocr_text" rows="8" placeholder="Extracted text appears here"></textarea>
            <div class="hint" id="ocrStatus" role="status" aria-live="polite"></div>
            <div class="hint">Recognised labels fill matching fields automatically. Review all values before submitting.</div>
          </div>

          <div class="field">
            <label for="reference">Document reference / QR code</label>
            <input id="reference" name="reference" type="text" maxlength="50" placeholder="e.g. AU-2026-00417" value="<?= e($old['reference']) ?>">
            <div class="hint">A reference alone retrieves the official record and compares the fields you enter below.</div>
          </div>

          <!-- fields required for the chosen document type (FR16) -->
          <h3 class="u-font-size-1rem-margin-22px-0-14px">Document fields</h3>
          <div class="grid-2" id="docFields">
            <?php foreach ($fieldDefs as $name => [$label, $type, $placeholder]): ?>
              <div class="field" data-field="<?= e($name) ?>">
                <label for="f-<?= e($name) ?>"><?= e($label) ?></label>
                <?php if ($type === 'select'): ?>
                  <select id="f-<?= e($name) ?>" name="fields[<?= e($name) ?>]">
                    <option value="">—</option><?php foreach (['M', 'F'] as $option): ?><option value="<?= $option ?>"<?= ($oldFields[$name] ?? '') === $option ? ' selected' : '' ?>><?= $option ?></option><?php endforeach; ?>
                  </select>
                <?php elseif ($type === 'textarea'): ?>
                  <textarea id="f-<?= e($name) ?>" name="fields[<?= e($name) ?>]" rows="2" placeholder="<?= e($placeholder) ?>"><?= e($oldFields[$name] ?? '') ?></textarea>
                <?php else: ?>
                  <input id="f-<?= e($name) ?>" name="fields[<?= e($name) ?>]" type="<?= e($type) ?>" placeholder="<?= e($placeholder) ?>" value="<?= e($oldFields[$name] ?? '') ?>">
                <?php endif; ?>
              </div>
            <?php endforeach; ?>
          </div>

          <div class="field" id="transcriptPanel" hidden>
            <h3>Transcript grade review</h3>
            <p class="hint">Review the year, grade, semester and score for each subject. Keep Ethiopian dates as printed.</p>
            <div class="grid-2">
              <div class="field">
                <label for="admission-original">Admission date as printed</label>
                <input id="admission-original" data-meta="admission_date_original" name="fields[admission_date_original]" type="text" disabled>
              </div>
              <div class="field">
                <label for="leaving-original">Leaving date as printed</label>
                <input id="leaving-original" data-meta="leaving_date_original" name="fields[leaving_date_original]" type="text" disabled>
              </div>
            </div>
            <div class="u-overflow-x-auto">
              <table class="data-table u-min-width-600px">
                <thead><tr><th>Subject</th><th>Year</th><th>Grade</th><th>Semester</th><th>Score</th><th></th></tr></thead>
                <tbody></tbody>
              </table>
            </div>
            <p class="hint" data-table-status role="status" aria-live="polite"></p>
            <button type="button" data-add-row>Add grade row</button>
            <button type="button" data-use-rows>Replace course results with these rows</button>
          </div>

          <button type="submit" class="btn btn-primary btn-block u-margin-top-16px">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="11" cy="11" r="7"/><path d="m21 21-4.3-4.3"/></svg>
            Run verification
          </button>
        </form>
      </div>

      <div class="right">
        <h3 class="u-font-size-1-05rem-margin-bottom-20px">What happens next</h3>
        <div class="tips">
          <div class="tip"><div><b>1 · Validate &amp; store</b><p>The file type, size and readability are checked, then the file is stored and hashed (SHA-256).</p></div></div>
          <div class="tip"><div><b>2 · Confirm the fields</b><p>Only the fields required for the selected document type are collected.</p></div></div>
          <div class="tip"><div><b>3 · Compare with records</b><p>Every field is matched against the issuing organization's trusted record.</p></div></div>
          <div class="tip"><div><b>4 · Authenticate</b><p>The digital signature and document hash are verified to detect tampering.</p></div></div>
          <div class="tip"><div><b>5 · Get the report</b><p>A colour-coded verdict plus a downloadable PDF report.</p></div></div>
        </div>
        <div class="note u-margin-top-22px">
          <svg viewBox="0 0 24 24" fill="none" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="4" y="10" width="16" height="11" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3"/></svg>
          <span>The report shows whether each field matches. Only officers and administrators see the issuer's values.</span>
        </div>
      </div>
    </div>
  </div>
</section>

<script src="<?= e(url('assets/ocr-fields.js')) ?>"></script>
<script src="<?= e(url('assets/transcript-table.js')) ?>"></script>
<script src="<?= e(url('assets/verify.js')) ?>"></script>
<?php
View::close();

