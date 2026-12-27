<?php
declare(strict_types=1);

/** Read records from the database owned by this issuer. */
final class IssuerRecords
{
    private PDO $db;

    public function __construct(string $domain)
    {
        $names = [
            'EDUCATIONAL' => 'educational_db',
            'IDENTITY' => 'identity_db',
            'EMPLOYMENT' => 'employment_db',
            'FINANCIAL' => 'financial_db',
        ];
        if (!isset($names[$domain])) {
            throw new InvalidArgumentException('Unknown issuer domain.');
        }
        $host = getenv('ISSUER_DB_HOST') ?: '127.0.0.1';
        $port = getenv('ISSUER_DB_PORT') ?: '3306';
        $name = getenv('ISSUER_DB_NAME') ?: $names[$domain];
        $user = getenv('ISSUER_DB_USER') ?: 'root';
        $pass = getenv('ISSUER_DB_PASS');
        $dsn = "mysql:host={$host};port={$port};dbname={$name};charset=utf8mb4";
        $this->db = new PDO($dsn, $user, $pass === false ? '' : $pass, [
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
            PDO::ATTR_EMULATE_PREPARES => false,
        ]);
    }

    public function find(string $reference): ?array
    {
        $stmt = $this->db->prepare('SELECT record_reference, issuer_code, institution, status, file_hash, assertion, fields FROM issuer_records WHERE record_reference = :reference');
        $stmt->execute([':reference' => $reference]);
        $row = $stmt->fetch();
        if ($row === false) return null;
        $fields = json_decode((string) $row['fields'], true, 512, JSON_THROW_ON_ERROR);
        return [
            'reference' => (string) $row['record_reference'],
            'issuer_code' => (string) $row['issuer_code'],
            'institution' => (string) $row['institution'],
            'status' => (string) $row['status'],
            'file_hash' => (string) ($row['file_hash'] ?? ''),
            'assertion' => (string) ($row['assertion'] ?? ''),
            'fields' => is_array($fields) ? $fields : [],
        ];
    }

    public function saveMetadata(string $reference, string $fileHash, string $assertion): void
    {
        $stmt = $this->db->prepare('UPDATE issuer_records SET file_hash = :hash, assertion = :assertion WHERE record_reference = :reference');
        $stmt->execute([':hash' => $fileHash, ':assertion' => $assertion, ':reference' => $reference]);
    }
}
