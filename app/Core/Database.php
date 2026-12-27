<?php
declare(strict_types=1);

namespace DocVerify\Core;

use PDO;
use PDOException;
use RuntimeException;

/**
 * Thin PDO wrapper. Every query is parameterised (S2 / RC6) so the codebase has
 * a single, safe place that talks to MySQL.
 */
final class Database
{
    private static ?PDO $pdo = null;

    /** Lazily create (and reuse) the connection. */
    public static function pdo(): PDO
    {
        if (self::$pdo instanceof PDO) {
            return self::$pdo;
        }

        $dsn = sprintf(
            'mysql:host=%s;port=%d;dbname=%s;charset=%s',
            (string) config('db.host'),
            (int) config('db.port'),
            (string) config('db.name'),
            (string) config('db.charset')
        );

        try {
            self::$pdo = new PDO($dsn, (string) config('db.user'), (string) config('db.pass'), [
                PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
                PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
                PDO::ATTR_EMULATE_PREPARES   => false,
                PDO::ATTR_STRINGIFY_FETCHES  => false,
            ]);
        } catch (PDOException $e) {
            // S6: do not leak internals to the user.
            error_log('DB connection failed: ' . $e->getMessage());
            throw new RuntimeException('Database connection failed.');
        }

        return self::$pdo;
    }

    /** Run a statement and return it. */
    public static function run(string $sql, array $params = []): \PDOStatement
    {
        $stmt = self::pdo()->prepare($sql);
        $stmt->execute($params);
        return $stmt;
    }

    /** Fetch a single row (or null). */
    public static function one(string $sql, array $params = []): ?array
    {
        $row = self::run($sql, $params)->fetch();
        return $row === false ? null : $row;
    }

    /** Fetch all rows. */
    public static function all(string $sql, array $params = []): array
    {
        return self::run($sql, $params)->fetchAll();
    }

    /** Fetch a single scalar value. */
    public static function value(string $sql, array $params = [])
    {
        $value = self::run($sql, $params)->fetchColumn();
        return $value === false ? null : $value;
    }

    /** INSERT helper returning the new id. */
    public static function insert(string $sql, array $params = []): int
    {
        self::run($sql, $params);
        return (int) self::pdo()->lastInsertId();
    }

    /** Exec helper for UPDATE/DELETE returning affected rows. */
    public static function exec(string $sql, array $params = []): int
    {
        return self::run($sql, $params)->rowCount();
    }

    public static function begin(): void     { self::pdo()->beginTransaction(); }
    public static function commit(): void    { self::pdo()->commit(); }
    public static function rollBack(): void  { if (self::pdo()->inTransaction()) { self::pdo()->rollBack(); } }
}
