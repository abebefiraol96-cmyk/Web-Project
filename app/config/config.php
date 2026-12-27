<?php
declare(strict_types=1);

/**
 * DocVerify — application configuration.
 *
 * No secret needs to live in the code: passwords, keys and server addresses
 * come from environment variables. Other settings (limits, roles, domains)
 * are fixed here. This
 * file is intentionally OUTSIDE the web root (app/ is not reachable by HTTP).
 *
 * Each key maps to the SRS:
 *   security.*  -> FR4, FR7, FR8, FR10, S2
 *   uploads.*   -> FR12, FR13, P4, S5
 *   mail.*      -> FR8 (OTP delivered by email / SMTP)
 *   domains     -> FR14, FR40
 *   purposes    -> FR59
 *   app.session_idle_timeout -> FR9 (auto sign-out after inactivity)
 */

return [
    'app' => [
        'name'                 => 'DocVerify — Online Document Verification & Authentication',
        'version'              => '1.1',
        // production: VERIFIED only for an issuer-signed record (and a signed file, when one was uploaded).
        // demo: an unsigned sample row may still show VERIFIED, and the report says so.
        'env'                  => getenv('APP_ENV') ?: 'production',
         'base_url' => rtrim((string) (getenv('APP_BASE_URL') ?: '/DocVerify/public'), '/'),
        'timezone'             => getenv('APP_TIMEZONE') ?: 'Africa/Addis_Ababa',
        'session_idle_timeout' => 900,   // FR9: idle sign-out in seconds
        'debug'                => filter_var(getenv('APP_DEBUG') ?: 'false', FILTER_VALIDATE_BOOL),
    ],

    'ocr' => [
        'binary' => getenv('TESSERACT_BIN') ?: 'tesseract',
        'language' => getenv('OCR_LANG') ?: 'eng',
    ],

    // Verification output (users, requests, audit) lives on the results host.
    // Domain servers below hold the authorised records; they are not this database.
    'db' => [
    'host' => getenv('DB_HOST') ?: '127.0.0.1',
    'port' => (int) (getenv('DB_PORT') ?: 3306),
    'name' => getenv('DB_NAME') ?: 'doc_verify',
    'user' => getenv('DB_USER') ?: 'root',
    'pass' => getenv('DB_PASS') ?: '',
    'charset' => 'utf8mb4',
],

    'security' => [
        'bcrypt_cost'         => 12,  // S2: salted bcrypt
        'otp_length'          => 6,   // FR7
        'otp_ttl'             => 300, // FR8: 5 minutes
        'otp_max_attempts'    => 3,   // FR8
        'otp_resend_cooldown' => 30,  // UX guard around FR7/FR8
        'otp_max_total'       => 10,  // wrong codes allowed across resends
        'otp_lock_window'     => 900, // period for that limit (seconds)
        'login_max_attempts'  => 5,   // FR10: brute-force protection
        'login_lockout'       => 600, // FR10: lock-out window (seconds)
    ],

    'uploads' => [
        // FR13 / S5: uploaded files are stored OUTSIDE the web root.
        'dir'       => getenv('UPLOAD_DIR') ?: (static function (): string {
            $dir  = str_replace('\\', '/', dirname(__DIR__, 2)) . '/storage/uploads';
            $root = rtrim(str_replace('\\', '/', (string) ($_SERVER['DOCUMENT_ROOT'] ?? '')), '/');
            // If that folder is inside the web root (e.g. XAMPP htdocs), use one beside the web root.
            return $root !== '' && stripos($dir, $root . '/') === 0 ? dirname($root) . '/docverify-uploads' : $dir;
        })(),
        // PHP has its own limit, which cannot be changed from this file.
        // Keep upload_max_filesize (Dockerfile or php.ini) at least as large as max_bytes.
        'max_bytes' => 10 * 1024 * 1024,                      // P4: 10 MB
        'keep_files' => false,                                // true = keep uploaded files after checking
        'mime'      => ['application/pdf', 'image/jpeg', 'image/png'], // P4
        'ext'       => ['pdf', 'jpg', 'jpeg', 'png'],         // P4
    ],

    'mail' => [
        'transport' => getenv('MAIL_TRANSPORT') ?: 'log',     // smtp | mail | log
        'host'      => getenv('MAIL_HOST') ?: '',
        'port'      => (int) (getenv('MAIL_PORT') ?: 587),
        'user'      => getenv('MAIL_USER') ?: '',
        'pass'      => getenv('MAIL_PASS') ?: '',
        'secure'    => getenv('MAIL_SECURE') ?: 'tls',        // tls | ssl | none
        'from'      => getenv('MAIL_FROM') ?: 'no-reply@docverify.example',
        'from_name' => 'DocVerify',
    ],

    // FR1: the four roles, with the responsibilities from Section 2.3.
    'roles' => [
        'Applicant'     => 'Owns the document being verified and may view only their own results.',
        'Verifier'      => 'Employer or organization that submits a document to confirm authenticity.',
        'Officer'       => 'Issuing-organization officer who maintains records and document status.',
        'Administrator' => 'Operates the platform: users, roles, institutions and the audit trail.',
    ],

    // Roles a visitor may choose at sign-up. Officer and Administrator are assigned by an administrator.
    'public_roles' => ['Applicant', 'Verifier'],

    // FR14 / FR40: the fixed four domains with their matched document types.
    'domains' => [
        'EDUCATIONAL' => ['Degree Certificate', 'Diploma', 'Certificate', 'Transcript', 'Mark Sheet', 'Student ID'],
        'IDENTITY'    => ['Passport', 'National ID', "Driver's Licence"],
        'EMPLOYMENT'  => ['Employment Letter', 'Employment Certificate'],
        'FINANCIAL'   => ['Bank Statement', 'Income Document'],
    ],

    /*
     * Lab topology. Each domain server holds the authorised records for that
     * domain. DocVerify calls GET {base_url}/records?domain=&reference= and
     * writes the verdict to the database on db.host (10.16.201.203).
     * Override a URL with the matching environment variable if the port differs.
     */
    'sources' => [
        'EDUCATIONAL' => [
            'name'     => 'Educational domain',
            'base_url' => getenv('EDU_API_URL') ?: 'https://10.16.201.207',
        ],
        'IDENTITY' => [
            'name'     => 'Identity domain',
            'base_url' => getenv('IDENTITY_API_URL') ?: 'https://10.16.202.71',
        ],
        'EMPLOYMENT' => [
            'name'     => 'Employment domain',
            'base_url' => getenv('EMPLOYMENT_API_URL') ?: 'https://10.16.200.178',
        ],
        'FINANCIAL' => [
            'name'     => 'Financial domain',
            'base_url' => getenv('FINANCIAL_API_URL') ?: 'https://10.16.203.203',
        ],
    ],

    // FR59: verification purpose (application context).
    'purposes' => [
        'Job application',
        'University admission',
        'Scholarship',
        'Passport / Visa',
        'Government service',
        'Bank / Loan application',
        'Other',
    ],

    /*
     * FR19 / FR66: optional integration with issuing organizations' public
     * verification services.
     *
     * The EAES (Ethiopian Educational Assessment and Examinations Service)
     * integration reads the official QR verification web page. EAES publishes
     * no documented API and the page markup is not under our control, so this
     * adapter is UNOFFICIAL and OFF by default. Enable it only with the
     * issuing authority's authorisation and a lawful basis under Ethiopia's
     * Personal Data Protection Proclamation No. 1321/2024.
     */
    'integration' => [
        'eaes' => [
            'enabled'  => filter_var(getenv('EAES_ENABLED') ?: 'false', FILTER_VALIDATE_BOOL),
            'base_url' => getenv('EAES_BASE_URL') ?: 'https://verify.eaes.et',
            'timeout'  => (int) (getenv('EAES_TIMEOUT') ?: 10),
        ],
    ],

    /*
     * FR62 / FR63: the trusted anchor for signing certificates. The CA
     * certificate provides the root of trust; the revocation list holds the
     * hexadecimal serials of certificates that must no longer be accepted.
     * Keep both OUTSIDE the web root (storage/ is already denied by .htaccess).
     * Generate them with: php bin/pki.php init-ca
     */
    'pki' => [
        'trusted_issuers_dir' => getenv('TRUSTED_ISSUERS_DIR') ?: dirname(__DIR__, 2) . '/storage/trusted-issuers',
        'dir'          => getenv('PKI_DIR') ?: dirname(__DIR__, 2) . '/storage/pki',
        'ca_file'      => getenv('PKI_CA_FILE') ?: dirname(__DIR__, 2) . '/storage/pki/ca.crt.pem',
        'revoked_file' => getenv('PKI_REVOKED_FILE') ?: dirname(__DIR__, 2) . '/storage/pki/revoked.serials',
    ],
];

