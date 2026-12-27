-- =====================================================================
--  DocVerify — auxiliary authentication tables
--  MySQL 8.x  (run AFTER 01_schema.sql, against the same `doc_verify` DB)
--
--  These two tables back the session/2FA layer of the PHP application:
--    * otp_codes      -> one-time passwords for the login challenge (FR7/FR8)
--    * login_attempts -> brute-force protection counters (FR10 / S6)
--
--  They are kept in a separate script because they are not part of the
--  Appendix A data dictionary; they are security-support tables that the
--  application writes to directly. Both are in BCNF (surrogate key only).
--
--  Usage:
--    mysql -u root -p doc_verify < database/02_auth.sql
-- =====================================================================

USE doc_verify;

-- ---------------------------------------------------------------------
--  otp_codes — one-time passwords (FR7 / FR8)
--  Candidate key: {otp_id}                                  -> BCNF
--  Only a bcrypt hash of the code is ever stored (FR8/S2).
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS otp_codes (
    otp_id     BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    user_id    INT UNSIGNED NOT NULL,
    purpose    VARCHAR(20)  NOT NULL DEFAULT 'login',   -- login | reset | ...
    code_hash  VARCHAR(255) NOT NULL,                   -- bcrypt hash of the 6-digit code
    expires_at DATETIME     NOT NULL,                   -- NOW() + security.otp_ttl (FR8)
    attempts   TINYINT UNSIGNED NOT NULL DEFAULT 0,     -- failed verification count (FR8)
    consumed   TINYINT(1)   NOT NULL DEFAULT 0,         -- 1 = used / invalidated
    created_at DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (otp_id),
    KEY idx_otp_user (user_id, purpose, consumed),
    CONSTRAINT fk_otp_user
        FOREIGN KEY (user_id) REFERENCES users (user_id)
        ON UPDATE CASCADE ON DELETE CASCADE
) ENGINE=InnoDB;


-- ---------------------------------------------------------------------
--  login_attempts — brute-force protection (FR10 / S6)
--  Candidate key: {attempt_id}                              -> BCNF
--  Every sign-in attempt (success or failure) is recorded so the service
--  can lock an account/IP after `security.login_max_attempts` failures.
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS login_attempts (
    attempt_id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    username   VARCHAR(150) NOT NULL,                   -- submitted username or email
    ip_address VARCHAR(45)  NULL,                       -- IPv4 or IPv6
    success    TINYINT(1)   NOT NULL DEFAULT 0,
    created_at DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (attempt_id),
    KEY idx_attempt_user_time (username, created_at),
    KEY idx_attempt_ip_time   (ip_address, created_at)
) ENGINE=InnoDB;

-- =====================================================================
--  END OF SCRIPT
-- =====================================================================
