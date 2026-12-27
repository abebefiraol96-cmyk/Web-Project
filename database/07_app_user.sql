-- Run once as root on the verifier's MySQL. Replace the password first.
CREATE USER IF NOT EXISTS 'docverify'@'127.0.0.1' IDENTIFIED BY 'CHANGE_ME';
GRANT SELECT, INSERT, UPDATE, DELETE ON doc_verify.* TO 'docverify'@'127.0.0.1';
