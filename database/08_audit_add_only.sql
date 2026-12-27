-- Makes the audit trail add-only for the application account. Run once as root,
-- after all other scripts and 07_app_user.sql. Run again only after re-running 07.
REVOKE SELECT, INSERT, UPDATE, DELETE ON doc_verify.* FROM 'docverify'@'127.0.0.1';
GRANT SELECT, INSERT, UPDATE, DELETE ON doc_verify.roles TO 'docverify'@'127.0.0.1';
GRANT SELECT, INSERT, UPDATE, DELETE ON doc_verify.users TO 'docverify'@'127.0.0.1';
GRANT SELECT, INSERT, UPDATE, DELETE ON doc_verify.institutions TO 'docverify'@'127.0.0.1';
GRANT SELECT, INSERT, UPDATE, DELETE ON doc_verify.document_types TO 'docverify'@'127.0.0.1';
GRANT SELECT, INSERT, UPDATE, DELETE ON doc_verify.verification_requests TO 'docverify'@'127.0.0.1';
GRANT SELECT, INSERT, UPDATE, DELETE ON doc_verify.document_reviews TO 'docverify'@'127.0.0.1';
GRANT SELECT, INSERT, UPDATE, DELETE ON doc_verify.otp_codes TO 'docverify'@'127.0.0.1';
GRANT SELECT, INSERT, UPDATE, DELETE ON doc_verify.login_attempts TO 'docverify'@'127.0.0.1';
GRANT SELECT, INSERT ON doc_verify.audit_logs TO 'docverify'@'127.0.0.1';
