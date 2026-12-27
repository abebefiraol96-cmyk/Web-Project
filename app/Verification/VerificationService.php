<?php
declare(strict_types=1);

namespace DocVerify\Verification;

use DocVerify\Core\Audit;
use DocVerify\Core\Database;
use DocVerify\Core\Uploads;
use DocVerify\Core\Validator;
use DocVerify\Integration\AdapterFactory;

/**
 * The heart of the system — orchestrates one verification request.
 *
 *   UC03 / FR11-FR18 : submission (file + fields)
 *   UC04 / FR19-FR29 : record lookup, field-by-field comparison, signature check
 *   FR22-FR25, FR68  : separate data-match and authentication results, single verdict
 *
 * Returns a self-contained result array that the result page and the PDF report
 * both consume, and (optionally) persists a verification_requests row.
 */
final class VerificationService
{
    /** Friendly labels for the canonical field keys. */
    private const LABELS = [
        'holder_name'        => 'Holder name',
        'document_reference' => 'Document reference',
        'document_number'    => 'Document number',
        'document_type'      => 'Document type',
        'institution'        => 'Issuing institution',
        'programme'          => 'Programme',
        'issue_date'         => 'Issue date',
        'result'             => 'Result / classification',
        'nationality'        => 'Nationality',
        'date_of_birth'      => 'Date of birth',
        'sex'                => 'Sex',
        'expiry_date'        => 'Expiry date',
        'employer'           => 'Employer',
        'job_title'          => 'Job title',
        'department'         => 'Department',
        'start_date'         => 'Start date',
        'reference_number'   => 'Reference number',
        'bank_name'          => 'Bank / employer',
        'account_number'     => 'Account number',
        'period_start'       => 'Period start',
        'period_end'         => 'Period end',
        'amount'             => 'Amount',
        'currency'           => 'Currency',
    ];

    /**
     * @param array{
     *   domain:string, document_type:string, purpose:string, reference:string,
     *   institution_code?:string, mrz?:string, fields:array<string,string>
     * } $input
     * @param array|null $file  an entry of $_FILES, or null when only a reference is given
     */
    public static function process(array $input, ?array $file, ?int $requesterId, bool $persist = true): array
    {
        $domain    = (string) ($input['domain'] ?? '');
        $typeName  = (string) ($input['document_type'] ?? '');
        $purpose   = (string) ($input['purpose'] ?? '');
        $reference = trim((string) ($input['reference'] ?? ''));
        $submitted = array_map(static fn ($v) => trim((string) $v), (array) ($input['fields'] ?? []));

        // 1) Store the file if one was uploaded (FR11-FR13).
        $stored = null;
        if ($file !== null && ($file['error'] ?? UPLOAD_ERR_NO_FILE) !== UPLOAD_ERR_NO_FILE) {
            $check = Uploads::validate($file);
            if (!$check['ok']) {
                throw new \InvalidArgumentException((string) ($check['error'] ?? 'Invalid upload.'));
            }
            $stored = Uploads::store($file);
            // Data minimisation: delete the file when this request ends, even after an error.
            if (!config('uploads.keep_files', false)) {
                $path = $stored['path'];
                register_shutdown_function(static function () use ($path): void {
                    if (is_file($path)) {
                        @unlink($path);
                    }
                });
            }
        }

        // 2) Authoritative record lives on the domain server for this domain (FR19/FR66).
        $adapter = AdapterFactory::forDomain($domain);
        $record  = $reference !== '' ? $adapter->findRecord($domain, $reference) : null;

        // 3) Compare submitted fields against the trusted record (FR23-FR25).
        [$rows, $matchResult] = self::compare($domain, $typeName, $submitted, $record);

        // 4) Digital-signature / integrity verification (FR26-FR29, FR62-FR64).
        // The domain server returns the issued hash and, when present, the issuer key.
        $publicKey = null;
        $expectedHash = null;
        if (is_array($record)) {
            $publicKey = is_string($record['public_key'] ?? null) && $record['public_key'] !== ''
                ? $record['public_key']
                : null;
            $expectedHash = is_string($record['file_hash'] ?? null) && $record['file_hash'] !== ''
                ? $record['file_hash']
                : null;
        }

        // Only a signed issuer assertion can authenticate the recorded hash.
        // A PNG need not contain an embedded signature when its exact bytes are
        // bound to the issuer's signed record.
        $signed = is_array($record) && ($record['trust'] ?? '') === 'signed';
        $sigChecks = [[
            'label' => 'Issuer record signature',
            'detail' => $signed ? 'Record signature verified with a registered issuer key.'
                : 'A trusted issuer signature could not be established.',
            'ok' => $signed,
            'skipped' => !$signed,
        ]];
        $authResult = 'not_checked';
        if ($stored !== null) {
            $hasHash = is_string($expectedHash) && preg_match('/\\A[0-9a-fA-F]{64}\\z/D', $expectedHash) === 1;
            if ($signed && $hasHash) {
                $matches = hash_equals(strtolower($expectedHash), strtolower((string) $stored['hash']));
                $authResult = $matches ? 'valid' : 'invalid';
                $sigChecks[] = [
                    'label' => 'Issued file hash comparison',
                    'detail' => $matches ? 'Uploaded bytes match the signed issued-file hash.'
                        : 'Uploaded bytes differ from the signed issued-file hash.',
                    'ok' => $matches,
                ];
            } else {
                $sigChecks[] = [
                    'label' => 'Issued file hash comparison',
                    'detail' => 'No trusted signed hash is available for this file.',
                    'ok' => false,
                    'skipped' => true,
                ];
            }
        }

        // 5) Forgery / tamper signals (FR68) — a risk score, reported separately.
        $forensics = $stored !== null
            ? Forensics::analyze($stored['path'], $reference, $input['qr_host'] ?? null)
            : ['score' => 0, 'signals' => [[
                'label'  => 'Forgery & tamper signals',
                'detail' => 'No file uploaded — tamper analysis was not performed.',
                'ok'     => false,
                'skipped' => true,
            ]]];

        // 6) Structural checks for identity documents (FR43/FR47).
        $structChecks = self::structChecks($domain, $submitted, $input['mrz'] ?? null);
        $structOk     = SignatureVerifier::allOk($structChecks);

        // 7) Single overall verdict (FR24, FR68).
        $status = self::overall($record, $matchResult, $authResult, $structOk, (int) $forensics['score'], $stored !== null);

        // Photos of a registered document go to manual review, not approval.
        if ($stored !== null && str_starts_with((string) $stored['mime'], 'image/')
            && $authResult === 'invalid' && $matchResult === 'match' && $signed && $structOk
            && ($record['status'] ?? '') === 'valid'
            && PhotoReview::qualifies($stored['path'], $reference)) {
            $status = 'PENDING';
            $sigChecks[] = ['label' => 'QR code', 'detail' => 'QR matches this reference. An officer must review the photo.',
                'ok' => true];
        }

        // 7b) Automated rejection rules for the uploaded file itself.
        if ($stored !== null) {
            $text = null;
            if (str_starts_with((string) $stored['mime'], 'image/')) {
                try {
                    $text = \DocVerify\Ocr\Tesseract::extract($stored['path']);
                } catch (\RuntimeException $e) {
                    error_log('Authenticity OCR failed: ' . $e->getMessage());
                }
            }
            if ($stored['mime'] === 'application/pdf') {
                $text = PdfText::extract($stored['path']);
            }
            $gate = AuthenticityGate::apply($status, $text, $authResult);
            $status = $gate['status'];
            $sigChecks = array_merge($sigChecks, $gate['checks']);
        }

        $result = [
            'request_id'    => 0,
            'reference'     => $reference,
            'domain'        => $domain,
            'document_type' => $typeName,
            'purpose'       => $purpose,
            'holder_name'   => is_array($record) ? (string) ($record['holder_name'] ?? ($submitted['holder_name'] ?? '—')) : (string) ($submitted['holder_name'] ?? '—'),
            'institution'   => is_array($record) ? (string) ($record['institution'] ?? '—') : '—',
            'status'        => $status,
            'match_result'  => $matchResult,
            'auth_result'   => $authResult,
            'request_date'  => time(),
            'file_name'     => $stored['name'] ?? '',
            'file_hash'     => $stored['hash'] ?? '',
            'source'        => is_array($record) || $adapter instanceof \DocVerify\Integration\UnavailableAdapter
                ? $adapter->describe()
                : 'No record was retrieved from the issuer source.',
            'source_host'   => is_array($record)
                ? (string) ($record['source_host'] ?? '')
                : (string) (parse_url((string) config('sources.' . $domain . '.base_url', ''), PHP_URL_HOST) ?: ''),
            'record_found'  => is_array($record),
            'assurance'     => is_array($record) ? (string) ($record['trust'] ?? 'unsigned') : 'unsigned',
            'fields'        => $rows,
            'signature'     => array_merge($sigChecks, $structChecks),
            'forensics'     => $forensics,
        ];

        // 8) Persist the verdict on the results host (FR30/FR36).
        if ($persist) {
            $requestId = Database::insert(
                'INSERT INTO verification_requests
                    (document_reference, domain, document_type, issuer_name, source_host,
                     requester_user_id, submitted_fields, result_snapshot,
                     match_result, auth_result, overall_status, purpose)
                 VALUES (:ref, :domain, :type, :issuer, :host, :uid, :fields, :snapshot, :match, :auth, :status, :purpose)',
                [
                    ':ref'      => $reference !== '' ? $reference : null,
                    ':domain'   => $domain !== '' ? $domain : null,
                    ':type'     => $typeName !== '' ? $typeName : null,
                    ':issuer'   => is_array($record) && (string) ($record['institution'] ?? '') !== '' ? (string) $record['institution'] : null,
                    ':host'     => $result['source_host'] !== '' ? $result['source_host'] : null,
                    ':uid'      => $requesterId,
                    ':fields'   => json_encode($submitted, JSON_UNESCAPED_UNICODE),
                    ':snapshot' => json_encode($result, JSON_UNESCAPED_UNICODE),
                    ':match'    => $matchResult,
                    ':auth'     => $authResult,
                    ':status'   => $status,
                    ':purpose'  => $purpose !== '' ? $purpose : null,
                ]
            );
            $result['request_id'] = $requestId;
            Audit::log($requesterId, 'Verification ' . $status . ' — ' . ($reference ?: 'file-only'), 'request', (string) $requestId);
        }

        return $result;
    }

    /**
     * Remove issuer record values before showing a report to anyone who is not
     * an officer or administrator. Otherwise a wrong entry would reveal the right one.
     */
    public static function forViewer(array $result, bool $isStaff): array
    {
        if ($isStaff) {
            return $result;
        }
        $holder = '—';
        foreach ((array) ($result['fields'] ?? []) as $i => $row) {
            if (($row['name'] ?? '') === 'Holder name') {
                $holder = (string) $row['submitted'];
            }
            $result['fields'][$i]['trusted'] = 'Hidden';
        }
        // The holder name may come from the record, so show only what was submitted.
        $result['holder_name'] = $holder; $result['file_hash'] = '';

        return $result;
    }

    /** Rebuild the field table for an existing request (used by the result page). */
    public static function rebuildFields(string $domain, string $typeName, array $submitted, ?string $reference): array
    {
        $record = $reference !== null && $reference !== ''
            ? AdapterFactory::forDomain($domain)->findRecord($domain, $reference)
            : null;
        [$rows, $match] = self::compare($domain, $typeName, $submitted, $record);
        return ['fields' => $rows, 'match_result' => $match, 'record' => $record];
    }

    /**
     * Reconstruct a report array from a stored verification_requests row so the
     * result page and the PDF endpoint can render a historical request.
     */
    public static function fromRow(array $row): array
    {
        $submitted = (array) (json_decode((string) ($row['submitted_fields'] ?? '[]'), true) ?: []);
        $reference = (string) ($row['document_reference'] ?? '');
        $snapshot  = json_decode((string) ($row['result_snapshot'] ?? ''), true);

        if (is_array($snapshot) && isset($snapshot['fields'])) {
            $snapshot['request_id'] = (int) $row['request_id'];
            $snapshot['status']     = (string) ($row['overall_status'] ?? ($snapshot['status'] ?? 'UNABLE TO VERIFY'));
            $snapshot['match_result'] = (string) ($row['match_result'] ?? ($snapshot['match_result'] ?? ''));
            $snapshot['auth_result']  = (string) ($row['auth_result'] ?? ($snapshot['auth_result'] ?? ''));
            $snapshot['purpose']      = (string) ($row['purpose'] ?? ($snapshot['purpose'] ?? ''));
            $snapshot['request_date'] = (int) (strtotime((string) $row['request_date']) ?: ($snapshot['request_date'] ?? time()));
            return $snapshot;
        }

        $domain   = (string) ($row['domain'] ?? '');
        $typeName = (string) ($row['document_type'] ?? '');
        $rebuilt  = self::rebuildFields($domain, $typeName, $submitted, $reference);

        return [
            'request_id'    => (int) $row['request_id'],
            'reference'     => $reference,
            'domain'        => $domain,
            'document_type' => $typeName,
            'purpose'       => (string) ($row['purpose'] ?? ''),
            'holder_name'   => (string) ($rebuilt['record']['holder_name'] ?? ($submitted['holder_name'] ?? '—')),
            'institution'   => (string) ($rebuilt['record']['institution'] ?? ($row['issuer_name'] ?? '—')),
            'source_host'   => (string) ($row['source_host'] ?? ''),
            'status'        => (string) ($row['overall_status'] ?? 'UNABLE TO VERIFY'),
            'match_result'  => (string) ($row['match_result'] ?? ''),
            'auth_result'   => (string) ($row['auth_result'] ?? ''),
            'request_date'  => (int) (strtotime((string) $row['request_date']) ?: time()),
            'file_name'     => '',
            'file_hash'     => '',
            'source'        => 'Stored verification record.',
            'assurance'     => (string) ($rebuilt['record']['trust'] ?? 'unsigned'),
            'fields'        => $rebuilt['fields'],
            'signature'     => [[
                'label'   => 'Digital signature',
                'detail'  => 'Signature authentication was not stored with this request.',
                'ok'      => false,
                'skipped' => true,
            ]],
            'forensics'     => [
                'score'   => 0,
                'signals' => [[
                    'label'   => 'Forgery & tamper signals',
                    'detail'  => 'Not stored with this request.',
                    'ok'      => false,
                    'skipped' => true,
                ]],
            ],
        ];
    }

    /* -------------------------------------------------------------------- */

    /** @return array{0:array<int,array>,1:string} rows + overall match result */
    private static function compare(string $domain, string $typeName, array $submitted, ?array $record): array
    {
        if ($record === null) {
            $rows = [];
            foreach ($submitted as $k => $v) {
                $rows[] = ['name' => self::label($k), 'submitted' => $v !== '' ? $v : '—', 'trusted' => '—', 'pass' => false];
            }
            return [$rows, 'not_found'];
        }

        $trusted  = $record['fields'];
        $required = Validator::requiredFields($domain, $typeName);
        $provided = array_keys(array_filter($submitted, static fn ($v) => $v !== ''));
        $keys = array_values(array_unique(array_merge($required, array_intersect($provided, array_keys($trusted)))));
        $rows = [];
        $allPass = true;
        $compared = 0;
        foreach ($keys as $k) {
            $val = trim((string) ($trusted[$k] ?? ''));
            $sub = trim((string) ($submitted[$k] ?? ''));
            $pass = $val !== '' && $sub !== '' && self::norm($sub) === self::norm($val);
            if (!$pass) {
                $allPass = false;
            }
            if ($val !== '') {
                $compared++;
            }
            $rows[] = ['name' => self::label($k), 'submitted' => $sub !== '' ? $sub : '—',
                'trusted' => $val !== '' ? $val : '—', 'pass' => $pass];
        }
        if (isset($trusted['document_type']) && self::norm((string) $trusted['document_type']) !== self::norm($typeName)) {
            $allPass = false;
            $rows[] = ['name' => 'Document type', 'submitted' => $typeName,
                'trusted' => (string) $trusted['document_type'], 'pass' => false];
        }

        if ($compared === 0) {
            return [$rows, 'not_found'];
        }
        return [$rows, $allPass ? 'match' : 'mismatch'];
    }

    /** @return array<int,array{label:string,detail:string,ok:bool}> */
    private static function structChecks(string $domain, array $submitted, ?string $mrz): array
    {
        $checks = [];

        if ($domain === 'IDENTITY') {
            $number = (string) ($submitted['document_number'] ?? '');
            if ($number !== '') {
                $ok = StructCheck::documentNumberWellFormed($number);
                $checks[] = [
                    'label'  => 'Document number format valid',
                    'detail' => $ok ? 'Number matches the expected structure.' : 'Number does not match the expected structure.',
                    'ok'     => $ok,
                ];
            }

            $mrzResult = StructCheck::mrzValid($mrz);
            if ($mrzResult !== null) {
                $checks[] = [
                    'label'  => 'MRZ check digits valid',
                    'detail' => $mrzResult ? 'All machine-readable-zone check digits pass.' : 'One or more MRZ check digits failed.',
                    'ok'     => $mrzResult,
                ];
            }
        }

        if ($checks === []) {
            $checks[] = [
                'label'  => 'Structural checks',
                'detail' => 'No structural checks apply to this domain.',
                'ok'     => true,
                'skipped' => true,
            ];
        }

        return $checks;
    }

    private static function overall(?array $record, string $match, string $auth, bool $structOk, int $riskScore = 0, bool $fileSubmitted = false): string
    {
        if ($record === null || $match === 'not_found') {
            return 'UNABLE TO VERIFY';
        }
        if (($record['status'] ?? 'valid') === 'revoked') {
            return 'REVOKED';
        }
        if (($record['status'] ?? 'valid') === 'superseded') {
            return 'SUPERSEDED';
        }
        $trust = (string) ($record['trust'] ?? 'unsigned');
        if ($trust === 'tampered' || $match === 'mismatch' || $auth === 'invalid' || !$structOk) {
            return 'INVALID';
        }
        // A submitted file with no confirmed bytes and a high tamper score is rejected.
        if ($fileSubmitted && $auth !== 'valid' && $riskScore >= 45) {
            return 'INVALID';
        }

        $signed = $trust === 'signed';
        $fileProven = !$fileSubmitted || $auth === 'valid';
        if ($signed && $match === 'match' && $structOk && $fileProven) {
            return 'VERIFIED';
        }

        // Classroom mode only. Production never treats an unsigned row as verified.
        $demo = (string) config('app.env', 'production') === 'demo';
        if ($demo && !$fileSubmitted && $match === 'match' && $structOk) {
            return 'VERIFIED';
        }
        if ($match === 'match') {
            return 'PENDING';
        }
        return 'UNABLE TO VERIFY';
    }

    private static function norm(string $v): string
    {
        return mb_strtolower(trim($v));
    }

    private static function label(string $key): string
    {
        return self::LABELS[$key] ?? ucwords(str_replace('_', ' ', $key));
    }
}

