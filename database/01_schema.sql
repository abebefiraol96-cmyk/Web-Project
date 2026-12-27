-- DocVerify central database. Issuer records live on the issuer machines.
-- For a new installation only. Existing databases are not dropped.
CREATE DATABASE IF NOT EXISTS doc_verify CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
USE doc_verify;
SET NAMES utf8mb4;

CREATE TABLE roles (
    role_id     INT UNSIGNED NOT NULL AUTO_INCREMENT,
    role_name   VARCHAR(50)  NOT NULL,
    description VARCHAR(255) NULL,
    PRIMARY KEY (role_id),
    UNIQUE KEY uq_roles_role_name (role_name)
) ENGINE=InnoDB;

CREATE TABLE users (
    user_id       INT UNSIGNED NOT NULL AUTO_INCREMENT,
    full_name     VARCHAR(100) NOT NULL,
    email         VARCHAR(150) NOT NULL,
    username      VARCHAR(50)  NOT NULL,
    password_hash VARCHAR(255) NOT NULL,          -- bcrypt, produced by PHP password_hash()
    role_id       INT UNSIGNED NOT NULL,
    status        ENUM('active','inactive') NOT NULL DEFAULT 'active',
    created_at    DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (user_id),
    UNIQUE KEY uq_users_email    (email),
    UNIQUE KEY uq_users_username (username),
    KEY idx_users_role (role_id),
    CONSTRAINT fk_users_role
        FOREIGN KEY (role_id) REFERENCES roles (role_id)
        ON UPDATE CASCADE ON DELETE RESTRICT
) ENGINE=InnoDB;

CREATE TABLE institutions (
    institution_id INT UNSIGNED NOT NULL AUTO_INCREMENT,
    name           VARCHAR(150) NOT NULL,
    code           VARCHAR(20)  NOT NULL,
    api_base_url   VARCHAR(255) NULL,             -- base URL of the read-only institution API
    api_key_hash   VARCHAR(255) NULL,             -- hashed API credential (never plain text - FR65)
    public_key     TEXT         NULL,             -- public key used for signature verification
    status         ENUM('active','inactive') NOT NULL DEFAULT 'active',
    PRIMARY KEY (institution_id),
    UNIQUE KEY uq_institutions_code (code)
) ENGINE=InnoDB;

CREATE TABLE document_types (
    type_id        INT UNSIGNED NOT NULL AUTO_INCREMENT,
    domain         ENUM('EDUCATIONAL','IDENTITY','EMPLOYMENT','FINANCIAL') NOT NULL,
    type_name      VARCHAR(50) NOT NULL,
    required_fields JSON NULL,                    -- JSON array of field names that must be present (FR16)
    PRIMARY KEY (type_id),
    UNIQUE KEY uq_document_types_type_name (type_name),
    KEY idx_document_types_domain (domain)
) ENGINE=InnoDB;

CREATE TABLE verification_requests (
    request_id         INT UNSIGNED NOT NULL AUTO_INCREMENT,
    document_reference VARCHAR(50)  NULL,          -- reference being verified (NULL for file-only)
    domain             ENUM('EDUCATIONAL','IDENTITY','EMPLOYMENT','FINANCIAL') NULL,
    document_type      VARCHAR(50)  NULL,
    issuer_name        VARCHAR(150) NULL,          -- name returned by the domain server
    source_host        VARCHAR(64)  NULL,          -- domain server that answered
    requester_user_id  INT UNSIGNED NOT NULL,
    submitted_fields   JSON         NULL,          -- fields submitted for comparison
    result_snapshot    JSON         NULL,          -- full verdict, so a later report does not re-query the domain server
    match_result       ENUM('match','mismatch','not_found') NULL,
    auth_result        ENUM('valid','invalid','not_checked') NULL,
    overall_status     ENUM('VERIFIED','INVALID','PENDING','UNABLE TO VERIFY','REVOKED','SUPERSEDED') NULL,
    request_date       DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
    purpose            VARCHAR(40)  NULL,          -- job application / admission / ... (FR59)
    PRIMARY KEY (request_id),
    KEY idx_requests_requester (requester_user_id),
    KEY idx_requests_reference (document_reference),
    KEY idx_requests_status    (overall_status),
    CONSTRAINT fk_requests_requester
        FOREIGN KEY (requester_user_id) REFERENCES users (user_id)
        ON UPDATE CASCADE ON DELETE RESTRICT
) ENGINE=InnoDB;

CREATE TABLE audit_logs (
    log_id      BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    user_id     INT UNSIGNED NULL,                 -- NULL for system-generated events
    action      VARCHAR(80) NOT NULL,
    entity_type VARCHAR(50) NULL,                  -- affected entity type
    entity_id   VARCHAR(50) NULL,                  -- affected entity identifier
    ip_address  VARCHAR(45) NULL,                  -- IPv4 or IPv6
    created_at  DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (log_id),
    KEY idx_audit_user    (user_id),
    KEY idx_audit_created (created_at),
    CONSTRAINT fk_audit_user
        FOREIGN KEY (user_id) REFERENCES users (user_id)
        ON UPDATE CASCADE ON DELETE SET NULL
) ENGINE=InnoDB;

CREATE OR REPLACE VIEW v_verification_report AS
SELECT vr.request_id, vr.request_date, vr.document_reference,
       vr.document_type, vr.domain AS document_domain, vr.source_host,
       vr.issuer_name AS issuing_organization, u.username AS requested_by,
       vr.match_result, vr.auth_result, vr.overall_status, vr.purpose
FROM verification_requests vr
LEFT JOIN users u ON u.user_id = vr.requester_user_id;

-- Demo accounts use the original placeholder hashes. Set demo passwords before sign-in.
INSERT INTO roles (role_name, description) VALUES
    ('Applicant',     'Owns the document being verified and may view own results.'),
    ('Verifier',      'Employer or body that confirms the authenticity of a document.'),
    ('Officer',       'Officer who manually reviews verification cases.'),
    ('Administrator', 'Operates the platform: users, roles, institutions and audit.');

INSERT INTO users (full_name, email, username, password_hash, role_id, status) VALUES
    ('Abebe Kebede',     'abebe@example.com',      'abebe.k',    '$2y$10$REPLACE_WITH_BCRYPT_HASH', 1, 'active'),
    ('Tech Corp HR',     'hr@techcorp.example',    'employer01', '$2y$10$REPLACE_WITH_BCRYPT_HASH', 2, 'active'),
    ('Registrar Office', 'registrar@au.example',    'officer.au', '$2y$10$REPLACE_WITH_BCRYPT_HASH', 3, 'active'),
    ('System Admin',     'admin@docverify.example','admin',      '$2y$10$REPLACE_WITH_BCRYPT_HASH', 4, 'active');

INSERT INTO institutions (name, code, api_base_url, status) VALUES
    ('Assosa University',            'AU',      'https://10.16.201.207', 'active'),
    ('Immigration & Citizenship',    'ICS',     'https://10.16.202.71',  'active'),
    ('National ID Authority',        'NIDA',    'https://10.16.202.71',  'active'),
    ('Tech Corp',                    'TECHCORP','https://10.16.200.178', 'active'),
    ('Commercial Bank',              'CB',      'https://10.16.203.203', 'active');

INSERT INTO document_types (domain, type_name, required_fields) VALUES
    ('EDUCATIONAL', 'Degree Certificate',    JSON_ARRAY('holder_name','institution','document_reference','issue_date','result')),
    ('EDUCATIONAL', 'Diploma',               JSON_ARRAY('holder_name','institution','document_reference','issue_date','result')),
    ('EDUCATIONAL', 'Certificate',           JSON_ARRAY('holder_name','institution','document_reference','issue_date','result')),
    ('EDUCATIONAL', 'Transcript',            JSON_ARRAY('holder_name','institution','document_reference','issue_date','courses')),
    ('EDUCATIONAL', 'Mark Sheet',            JSON_ARRAY('holder_name','institution','document_reference','issue_date','courses')),
    ('EDUCATIONAL', 'Student ID',            JSON_ARRAY('holder_name','institution','document_reference')),
    ('IDENTITY',    'Passport',              JSON_ARRAY('holder_name','document_number','nationality','date_of_birth','sex','expiry_date','mrz')),
    ('IDENTITY',    'National ID',           JSON_ARRAY('holder_name','document_number','nationality','date_of_birth','sex','expiry_date')),
    ('IDENTITY',    'Driver''s Licence',     JSON_ARRAY('holder_name','document_number','issue_date','expiry_date','issuing_authority')),
    ('EMPLOYMENT',  'Employment Letter',     JSON_ARRAY('holder_name','employer','job_title','start_date','reference_number')),
    ('EMPLOYMENT',  'Employment Certificate',JSON_ARRAY('holder_name','employer','job_title','start_date','reference_number')),
    ('FINANCIAL',   'Bank Statement',        JSON_ARRAY('holder_name','bank_name','account_number','period_start','period_end','amount','currency')),
    ('FINANCIAL',   'Income Document',       JSON_ARRAY('holder_name','employer','gross_income','net_income','period_start','currency'));


-- Manual review storage
CREATE TABLE IF NOT EXISTS document_reviews (
    request_id INT UNSIGNED NOT NULL,
    ocr_text MEDIUMTEXT NULL,
    decision ENUM('PENDING','MATCHES','DIFFERENCES','NEEDS_INFORMATION') NOT NULL DEFAULT 'PENDING',
    notes TEXT NULL,
    reviewer_id INT UNSIGNED NULL,
    reviewed_at DATETIME NULL,
    PRIMARY KEY (request_id),
    CONSTRAINT fk_review_request FOREIGN KEY (request_id)
        REFERENCES verification_requests (request_id) ON DELETE CASCADE,
    CONSTRAINT fk_review_reviewer FOREIGN KEY (reviewer_id)
        REFERENCES users (user_id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
