-- Run in the central DocVerify database, after 01_schema.sql.
USE doc_verify;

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
