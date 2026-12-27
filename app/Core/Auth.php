<?php
declare(strict_types=1);

namespace DocVerify\Core;

/**
 * Authentication, two-factor challenge and role-based access control.
 *
 *   UC01 / FR7  : sign-in with username + password + email OTP
 *   FR8         : OTP validity & attempt limits (delegated to Otp)
 *   FR9 / UC02  : sign-out and idle timeout
 *   FR10 / S6   : brute-force protection (login_attempts)
 *   FR5         : role-based access control
 *
 * Two-step flow:
 *   1) attempt()          -> validates credentials, starts an OTP challenge
 *   2) verifyChallenge()  -> checks the OTP and creates the session
 */
final class Auth
{
    private const SESSION_KEY   = 'user';
    private const PENDING_KEY   = 'pending_login';
    private const ATTEMPT_WINDOW = 600; // fallback window (seconds)

    /* ------------- Step 1: credentials ---------------------------------- */

    /** @return array{ok:bool,user?:array,error?:string} */
    public static function attempt(string $login, string $password): array
    {
        $login = trim($login);

        if (self::tooManyAttempts($login)) {
            return ['ok' => false, 'error' => 'Too many failed attempts. Please try again later.'];
        }
        if ($login === '' || $password === '') {
            return ['ok' => false, 'error' => 'Please enter your username and password.'];
        }

        $user = Database::one(
            'SELECT u.*, r.role_name
               FROM users u
               JOIN roles r ON r.role_id = u.role_id
              WHERE u.username = :login1 OR u.email = :login2
              LIMIT 1',
            [':login1' => $login, ':login2' => $login]
        );

        // Generic message on purpose (avoid account enumeration — S2).
        if ($user === null || !Security::verifyPassword($password, (string) $user['password_hash'])) {
            self::recordAttempt($login, false);
            // The typed name is not logged: people sometimes type a password there.
            $uid = $user === null ? null : (int) $user['user_id'];
            Audit::log($uid, 'Sign-in failed: wrong credentials', 'user', $uid === null ? null : (string) $uid);
            return ['ok' => false, 'error' => 'Incorrect username or password.'];
        }
        if (($user['status'] ?? '') !== 'active') {
            self::recordAttempt($login, false);
            Audit::log((int) $user['user_id'], 'Sign-in failed: account deactivated', 'user', (string) $user['user_id']);
            return ['ok' => false, 'error' => 'This account is deactivated. Please contact the administrator.'];
        }

        self::recordAttempt($login, true);
        return ['ok' => true, 'user' => $user];
    }

    /** Issue an OTP, deliver it by email and open the challenge window. */
    public static function beginChallenge(array $user): bool
    {
        $code = Otp::issue((int) $user['user_id'], 'login');

        $body = "Your DocVerify one-time password (OTP) is: {$code}\r\n\r\n"
              . 'It expires in ' . (int) round(((int) config('security.otp_ttl', 300)) / 60) . " minutes.\r\n"
              . 'If you did not try to sign in, please ignore this message.';

        $sent = Mailer::send((string) $user['email'], 'Your DocVerify sign-in code', $body);

        $_SESSION[self::PENDING_KEY] = [
            'user_id'   => (int) $user['user_id'],
            'started'   => time(),
            'last_sent' => $sent ? time() : 0, // failed send: allow an immediate retry
            'sent'      => $sent,
        ];
        return $sent;
    }

    /** @return array{ok:bool,error?:string,user?:array} */
    public static function verifyChallenge(string $code): array
    {
        $pendingId = self::pendingUserId();
        if ($pendingId === null) {
            return ['ok' => false, 'error' => 'No sign-in in progress. Please enter your credentials again.'];
        }

        if (Otp::isLocked($pendingId, 'login')) {
            return ['ok' => false, 'error' => 'Too many wrong codes. Please try again later.'];
        }

        if (!Otp::verify($pendingId, trim($code), 'login')) {
            Audit::log($pendingId, 'Sign-in failed: wrong or expired code', 'user', (string) $pendingId);
            return ['ok' => false, 'error' => 'That code is incorrect or has expired.'];
        }

        $user = Database::one(
            'SELECT u.*, r.role_name FROM users u JOIN roles r ON r.role_id = u.role_id WHERE u.user_id = :id',
            [':id' => $pendingId]
        );
        // The account may have been deactivated between the two steps.
        if ($user === null || $user['status'] !== 'active') {
            self::cancelChallenge();
            return ['ok' => false, 'error' => 'This account is not available.'];
        }

        self::completeLogin($user);
        return ['ok' => true, 'user' => $user];
    }

    /** Re-send an OTP for the in-progress challenge (FR7 helper). */
    public static function resendChallenge(): array
    {
        $pendingId = self::pendingUserId();
        if ($pendingId === null) {
            return ['ok' => false, 'error' => 'No sign-in in progress. Please start again.'];
        }

        $cooldown = (int) config('security.otp_resend_cooldown', 30);
        $lastSent = (int) ($_SESSION[self::PENDING_KEY]['last_sent'] ?? 0);
        if (time() - $lastSent < $cooldown) {
            return ['ok' => false, 'error' => 'Please wait ' . ($cooldown - (time() - $lastSent)) . 's before requesting another code.'];
        }

        if (Otp::isLocked($pendingId, 'login')) {
            return ['ok' => false, 'error' => 'Too many wrong codes. Please try again later.'];
        }

        $user = Database::one('SELECT * FROM users WHERE user_id = :id', [':id' => $pendingId]);
        if ($user === null || $user['status'] !== 'active') {
            self::cancelChallenge();
            return ['ok' => false, 'error' => 'This account is not available.'];
        }

        $code = Otp::issue($pendingId, 'login');
        $sent = Mailer::send(
            (string) $user['email'],
            'Your DocVerify sign-in code',
            "Your new one-time password (OTP) is: {$code}\r\n"
            . 'It expires in ' . (int) round(((int) config('security.otp_ttl', 300)) / 60) . " minutes."
        );
        $_SESSION[self::PENDING_KEY]['sent'] = $sent;
        if (!$sent) {
            return ['ok' => false, 'error' => 'We could not send the email. Please try again.'];
        }
        $_SESSION[self::PENDING_KEY]['last_sent'] = time();

        return ['ok' => true];
    }

    public static function cancelChallenge(): void
    {
        unset($_SESSION[self::PENDING_KEY]);
    }

    public static function pendingUserId(): ?int
    {
        $id = $_SESSION[self::PENDING_KEY]['user_id'] ?? null;
        return $id === null ? null : (int) $id;
    }

    /* ------------- Session ---------------------------------------------- */

    public static function completeLogin(array $user): void
    {
        Security::regenerate(); // prevent session fixation (S2)
        $_SESSION[self::SESSION_KEY] = [
            'id'       => (int) $user['user_id'],
            'name'     => (string) $user['full_name'],
            'username' => (string) $user['username'],
            'email'    => (string) $user['email'],
            'role'     => (string) $user['role_name'],
        ];
        unset($_SESSION[self::PENDING_KEY]);
        $_SESSION['_last_activity'] = time();

        Audit::log((int) $user['user_id'], 'Sign-in (2FA verified)', 'user', (string) $user['user_id']);
    }

    /**
     * Re-read status and role on each request, so that deactivating a user or
     * changing their role takes effect at once.
     */
    public static function refresh(): void
    {
        if (!self::check()) {
            return;
        }
        $user = Database::one(
            'SELECT u.status, r.role_name FROM users u JOIN roles r ON r.role_id = u.role_id WHERE u.user_id = :id',
            [':id' => self::id()]
        );
        if ($user === null || $user['status'] !== 'active') {
            self::logout('Account no longer active');
            flash('info', 'You were signed out because your account is no longer active.');
            return;
        }
        $_SESSION[self::SESSION_KEY]['role'] = (string) $user['role_name'];
    }

    public static function logout(?string $reason = null): void
    {
        if (self::check()) {
            Audit::log(self::id(), 'Sign-out' . ($reason ? ' — ' . $reason : ''), 'user', (string) self::id());
        }
        // Also drop the last report and form values, so the next user cannot see them.
        unset($_SESSION[self::SESSION_KEY], $_SESSION[self::PENDING_KEY],
            $_SESSION['last_result'], $_SESSION['_old'], $_SESSION['_old_fields']);
        Security::regenerate();
    }

    public static function user(): ?array
    {
        return $_SESSION[self::SESSION_KEY] ?? null;
    }

    public static function check(): bool
    {
        return !empty($_SESSION[self::SESSION_KEY]['id']);
    }

    public static function id(): ?int
    {
        $id = $_SESSION[self::SESSION_KEY]['id'] ?? null;
        return $id === null ? null : (int) $id;
    }

    public static function role(): string
    {
        return (string) ($_SESSION[self::SESSION_KEY]['role'] ?? '');
    }

    public static function name(): string
    {
        return (string) ($_SESSION[self::SESSION_KEY]['name'] ?? '');
    }

    /* ------------- RBAC (FR5) ------------------------------------------- */

    /** @param string|string[] $roles */
    public static function hasRole(string|array $roles): bool
    {
        $roles = (array) $roles;
        return self::check() && in_array(self::role(), $roles, true);
    }

    /* ------------- Guards ----------------------------------------------- */

    public static function requireLogin(string $redirectTo = 'login.php'): void
    {
        if (!self::check()) {
            flash('info', 'Please sign in to continue.');
            redirect($redirectTo);
        }
    }

    /** @param string|string[] $roles */
    public static function requireRole(string|array $roles): void
    {
        self::requireLogin();
        if (!self::hasRole($roles)) {
            http_response_code(403);
            exit('403 — You do not have permission to access this page.');
        }
    }

    /* ------------- Brute-force protection (FR10 / S6) -------------------- */

    private static function tooManyAttempts(string $login): bool
    {
        $window = (int) config('security.login_lockout', self::ATTEMPT_WINDOW);
        $fails  = (int) Database::value(
            'SELECT COUNT(*) FROM login_attempts
              WHERE (username = :u OR ip_address = :ip) AND success = 0
                AND created_at > DATE_SUB(NOW(), INTERVAL :w SECOND)',
            [':u' => $login, ':ip' => Security::clientIp(), ':w' => $window]
        );
        return $fails >= (int) config('security.login_max_attempts', 5);
    }

    private static function recordAttempt(string $login, bool $success): void
    {
        Database::insert(
            'INSERT INTO login_attempts (username, ip_address, success) VALUES (:u, :ip, :s)',
            [':u' => mb_substr($login, 0, 150), ':ip' => Security::clientIp(), ':s' => $success ? 1 : 0]
        );
    }
}
