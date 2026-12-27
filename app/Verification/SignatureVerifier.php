<?php
declare(strict_types=1);

namespace DocVerify\Verification;

/**
 * Digital-signature and integrity verification using OpenSSL.
 *
 * NOTE: checks() is used by the tests only. The live flow trusts signed issuer
 * records (Assertion + TrustedIssuer); it only calls allOk() from this class.
 *
 *   FR26–FR29 : validate the embedded/attached digital signature
 *   FR62      : validate the signer's certificate (validity period / trust chain)
 *   FR63      : trust-chain handling (root/institutional CA)
 *   FR64      : recompute the SHA-256 hash and compare with the recorded value
 *
 * Signature material, when present, is expected as a sidecar file
 * "<document>.sig" (raw binary signature) plus an optional certificate/PEM
 * public key. Everything is best-effort: when no signature material exists the
 * checks are reported as "not checked" rather than guessed.
 */
final class SignatureVerifier
{
    /**
     * @param string|null $expectedHash  the SHA-256 recorded for the issued file
     *                                   (documents.file_hash) — FR64
     * @return array<int,array{label:string,detail:string,ok:bool}>  ordered checks
     */
    public static function checks(string $filePath, ?string $publicKeyPem, ?string $expectedHash = null): array
    {
        $checks = [];

        // 1) Integrity: SHA-256 of the stored file (FR64).
        $hash = StructCheck::fileHash($filePath);
        $checks[] = [
            'label'  => 'Integrity hash computed (SHA-256)',
            'detail' => $hash !== '' ? substr($hash, 0, 32) . '…' : 'File not readable.',
            'ok'     => $hash !== '',
        ];

        // 1b) Compare the recomputed hash against the hash recorded at issuance (FR64).
        if (is_string($expectedHash) && $expectedHash !== '') {
            $match = $hash !== '' && hash_equals(strtolower($expectedHash), strtolower($hash));
            $checks[] = [
                'label'  => 'Integrity hash matches the issued file',
                'detail' => $match
                    ? 'Recomputed SHA-256 matches the hash recorded for this document.'
                    : 'Recomputed SHA-256 does not match the hash recorded for this document — the file has changed since it was issued.',
                'ok'     => $match,
            ];
        } else {
            $checks[] = [
                'label'  => 'Integrity hash comparison',
                'detail' => 'No issued-file hash is on record for this reference — comparison was skipped.',
                'ok'     => false,
                'skipped' => true,
            ];
        }

        // 2) Signer certificate: validity period + trust chain + revocation
        //    (FR62/FR63), when the key is actually an X.509 certificate.
        if (is_string($publicKeyPem) && str_contains($publicKeyPem, 'BEGIN CERTIFICATE')) {
            $parsed = @openssl_x509_parse($publicKeyPem);
            if (is_array($parsed)) {
                $now       = time();
                $validTo   = (int) ($parsed['validTo_time_t'] ?? 0);
                $validFrom = (int) ($parsed['validFrom_time_t'] ?? 0);
                $withinPeriod = ($validTo === 0 || $validTo > $now) && ($validFrom === 0 || $validFrom <= $now);
                $checks[] = [
                    'label'  => 'Signer certificate valid',
                    'detail' => $withinPeriod
                        ? 'Certificate within its validity period.'
                        : 'Certificate is expired or not yet valid.',
                    'ok'     => $withinPeriod,
                ];

                // Real chain validation against the configured trust anchor (FR63).
                $issuer = (string) ($parsed['issuer']['CN'] ?? 'unknown issuer');
                $chain  = Pki::trustChainOk($publicKeyPem);
                if ($chain === null) {
                    $checks[] = [
                        'label'   => 'Trust chain',
                        'detail'  => 'No trusted CA is configured on this server — the signer certificate is self-asserted and cannot be trusted.',
                        'ok'      => false,
                        'skipped' => true,
                    ];
                } else {
                    $checks[] = [
                        'label'  => 'Trust chain valid',
                        'detail' => $chain
                            ? 'Issued by ' . $issuer . ' and chained to the trusted CA (' . (Pki::caName() ?? 'CA') . ').'
                            : 'Certificate is not chained to the trusted CA — it was issued by "' . $issuer . '".',
                        'ok'     => $chain,
                    ];
                }

                // Revocation status of the signing certificate (FR63).
                $serial  = (string) ($parsed['serialNumberHex'] ?? $parsed['serialNumber'] ?? '');
                $revoked = Pki::isRevoked($serial);
                if ($revoked === null) {
                    $checks[] = [
                        'label'   => 'Certificate not revoked',
                        'detail'  => 'No revocation list is published — status could not be checked.',
                        'ok'      => false,
                        'skipped' => true,
                    ];
                } else {
                    $checks[] = [
                        'label'  => 'Certificate not revoked',
                        'detail' => $revoked
                            ? 'Serial ' . $serial . ' is on the revocation list — the certificate has been revoked.'
                            : 'Serial ' . $serial . ' is not on the revocation list.',
                        'ok'     => !$revoked,
                    ];
                }
            }
        }

        // 3) Signature verification, when a sidecar signature exists (FR27–FR29).
        $sigPath = $filePath . '.sig';
        if (!is_file($sigPath) || !is_string($publicKeyPem) || $publicKeyPem === '') {
            $checks[] = [
                'label'  => 'Digital signature',
                'detail' => 'No signature material supplied — flagged for manual review.',
                'ok'     => false,
                'skipped' => true,
            ];
            return $checks;
        }

        $signature = (string) file_get_contents($sigPath);
        $data      = (string) file_get_contents($filePath);
        $result    = @openssl_verify($data, $signature, $publicKeyPem, OPENSSL_ALGO_SHA256);

        $checks[] = [
            'label'  => 'Signature valid',
            'detail' => $result === 1
                ? "Signature matches the signer's public key (RSA/ECDSA)."
                : 'Signature does not match the document contents.',
            'ok'     => $result === 1,
        ];

        return $checks;
    }

    /** True when the signature sidecar exists and all non-skipped checks passed. */
    public static function allOk(array $checks): bool
    {
        foreach ($checks as $c) {
            if (empty($c['skipped']) && empty($c['ok'])) {
                return false;
            }
        }
        return true;
    }
}
