# Setup order

## Verifier
1. Database (as MySQL root): `01_schema.sql`, then `02_auth.sql`, `06_manual_reviews.sql`, and `07_app_user.sql` (change its password first), then `08_audit_add_only.sql` to make the audit log add-only. All are in `database/`.
2. Copy `.env.example` to `.env` and fill it in.
3. Put the lab CA certificate at `storage/pki/lab-ca.crt`.
4. Put issuer public keys at `storage/trusted-issuers/<DOMAIN>/<issuer_code>.pem`.
5. `docker compose up --build -d`

## Each issuer server (four)
1. Copy `issuer/`; set `domain.txt` to that server's domain.
2. Run `database/issuers/<domain>.sql`.
3. Set `ISSUER_API_KEY` (32+ characters) and database settings (`ISSUER_DB_*`); enable HTTPS.
4. `php manage.php init-key <private> <public>`, with the private key outside `issuer/`.
5. Add each record, then `php manage.php sign <DOMAIN> <reference> <file> <private>`.

## Results
VERIFIED: exact signed file. PENDING: needs an officer. INVALID: rejected.
