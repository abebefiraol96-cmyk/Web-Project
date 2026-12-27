<?php
declare(strict_types=1);

namespace DocVerify\Core;

/**
 * Audit trail writer (FR36 / S8).
 *
 * Every login, upload, verification, download and administrative change is
 * recorded with the actor, the action, the affected entity, the client IP and
 * a timestamp.
 */
final class Audit
{
    public static function log(
        ?int $userId,
        string $action,
        ?string $entityType = null,
        ?string $entityId = null,
        ?string $ip = null
    ): void {
        try {
            Database::insert(
                'INSERT INTO audit_logs (user_id, action, entity_type, entity_id, ip_address)
                 VALUES (:uid, :action, :etype, :eid, :ip)',
                [
                    ':uid'    => $userId,
                    ':action' => mb_substr($action, 0, 80),
                    ':etype'  => $entityType,
                    ':eid'    => $entityId,
                    ':ip'     => $ip ?? Security::clientIp(),
                ]
            );
        } catch (\Throwable $e) {
            // Auditing must never break the user flow.
            error_log('audit failed: ' . $e->getMessage());
        }
    }
}
