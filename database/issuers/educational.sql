-- EDUCATIONAL issuer database. Run on its own issuer machine.
-- This script does not drop an existing database.
CREATE DATABASE IF NOT EXISTS educational_db CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
USE educational_db;

CREATE TABLE IF NOT EXISTS issuer_records (
    record_reference VARCHAR(100) NOT NULL,
    issuer_code VARCHAR(40) NOT NULL,
    institution VARCHAR(150) NOT NULL,
    status VARCHAR(20) NOT NULL,
    file_hash CHAR(64) NULL,
    assertion TEXT NULL,
    fields JSON NOT NULL,
    PRIMARY KEY (record_reference)
) ENGINE=InnoDB;
