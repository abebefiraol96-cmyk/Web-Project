<?php
declare(strict_types=1);

namespace DocVerify\Core;

/**
 * Security helpers: CSRF protection, password hashing and input rules.
 *
 *   S2 : passwords stored only as salted hashes (bcrypt)
 *   S7 : session protection / CSRF tokens on all state-changing forms
 *   FR3: password strength rules for registration
 */
final class Security
{
    /* ---------------- CSRF (S7) ------------------------------------------ */

    public static function csrfToken(): string
    {
        if (empty($_SESSION['_csrf'])) {
            $_SESSION['_csrf'] = bin2hex(random_bytes(32));
        }
        return $_SESSION['_csrf'];
    }

    public static function csrfField(): string
    {
        return '<input type="hidden" name="_token" value="' . e(self::csrfToken()) . '">';
    }

    public static function verifyCsrf(?string $token): bool
    {
        return is_string($token)
            && !empty($_SESSION['_csrf'])
            && hash_equals($_SESSION['_csrf'], $token);
    }

    /** Abort the request if the submitted CSRF token is missing/invalid. */
    public static function requireCsrf(?string $token): void
    {
        if (!self::verifyCsrf($token)) {
            http_response_code(419);
            exit('The form session expired. Please go back and try again.');
        }
    }

    /* ---------------- Passwords (S2) ------------------------------------- */

    public static function hashPassword(string $plain): string
    {
        return password_hash($plain, PASSWORD_BCRYPT, ['cost' => (int) config('security.bcrypt_cost', 12)]);
    }

    public static function verifyPassword(string $plain, string $hash): bool
    {
        return password_verify($plain, $hash);
    }

    /** FR3: return a message when the password is too weak, or null when OK. */
    public static function passwordProblem(string $password): ?string
    {
        if (strlen($password) < 8)               return 'Password must be at least 8 characters long.';
        if (!preg_match('/[A-Za-z]/', $password)) return 'Password must contain at least one letter.';
        if (!preg_match('/\d/', $password))       return 'Password must contain at least one number.';
        return null;
    }

    /* ---------------- Input rules ---------------------------------------- */

    public static function emailValid(string $email): bool
    {
        return (bool) filter_var($email, FILTER_VALIDATE_EMAIL);
    }

    public static function usernameValid(string $username): bool
    {
        return (bool) preg_match('/^[A-Za-z0-9._-]{3,50}$/', $username);
    }

    /* ---------------- Session / request context -------------------------- */

    /** Re-generate the session id to prevent fixation (S2). */
    public static function regenerate(): void
    {
        if (session_status() === PHP_SESSION_ACTIVE) {
            session_regenerate_id(true);
        }
    }

    public static function clientIp(): string
    {
        return (string) ($_SERVER['REMOTE_ADDR'] ?? '0.0.0.0');
    }
}
