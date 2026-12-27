<?php
declare(strict_types=1);

/**
 * Global helper functions (small, pure utilities used across the app).
 */

if (!function_exists('config')) {
    /** Read a config value using dot notation: config('db.host'). */
    function config(string $key, $default = null)
    {
        $parts  = explode('.', $key);
        $value  = $GLOBALS['__config'] ?? [];
        foreach ($parts as $part) {
            if (is_array($value) && array_key_exists($part, $value)) {
                $value = $value[$part];
            } else {
                return $default;
            }
        }
        return $value;
    }
}

if (!function_exists('e')) {
    /** Escape for HTML output (prevents XSS — RC6). */
    function e($value): string
    {
        return htmlspecialchars((string) ($value ?? ''), ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    }
}

if (!function_exists('url')) {
    /** Build an app URL from a path, using app.base_url. */
    function url(string $path = ''): string
    {
        $base = (string) config('app.base_url', '');
        return $base . '/' . ltrim($path, '/');
    }
}

if (!function_exists('redirect')) {
    /** Redirect and stop. */
    function redirect(string $path): void
    {
        header('Location: ' . (preg_match('#^https?://#', $path) ? $path : url($path)));
        exit;
    }
}

if (!function_exists('flash')) {
    /** Store a one-shot flash message. */
    function flash(string $type, string $message): void
    {
        $_SESSION['_flash'][] = ['type' => $type, 'message' => $message];
    }
}

if (!function_exists('take_flashes')) {
    /** Pull and clear all flash messages. */
    function take_flashes(): array
    {
        $all = $_SESSION['_flash'] ?? [];
        unset($_SESSION['_flash']);
        return $all;
    }
}

if (!function_exists('old')) {
    /** Repopulate a form field after a failed submission. */
    function old(string $key, string $default = ''): string
    {
        return (string) ($_SESSION['_old'][$key] ?? $default);
    }
}

if (!function_exists('keep_old')) {
    /** Remember submitted values for the next render; the page calls clear_old(). */
    function keep_old(array $data): void
    {
        $_SESSION['_old'] = $data;
    }
}

if (!function_exists('clear_old')) {
    function clear_old(): void
    {
        unset($_SESSION['_old']);
    }
}

if (!function_exists('csrf_field')) {
    /** Convenience wrapper around Security::csrfField(). */
    function csrf_field(): string
    {
        return \DocVerify\Core\Security::csrfField();
    }
}

if (!function_exists('client_ip')) {
    function client_ip(): string
    {
        return \DocVerify\Core\Security::clientIp();
    }
}
