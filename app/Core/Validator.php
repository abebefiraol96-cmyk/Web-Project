<?php
declare(strict_types=1);

namespace DocVerify\Core;

/**
 * Input validation for registration (FR3) and document submission (FR16).
 */
final class Validator
{
    /**
     * Validate a registration payload.
     * @return array<string,string> field => message (empty when valid)
     */
    public static function registration(array $in, array $existing): array
    {
        $errors = [];

        $name     = trim((string) ($in['full_name'] ?? ''));
        $email    = trim((string) ($in['email'] ?? ''));
        $username = trim((string) ($in['username'] ?? ''));
        $password = (string) ($in['password'] ?? '');
        $confirm  = (string) ($in['confirm'] ?? '');
        $role     = (string) ($in['role'] ?? '');

        if (mb_strlen($name) < 3) {
            $errors['full_name'] = 'Please enter your full name (at least 3 characters).';
        } elseif (mb_strlen($name) > 100) {
            $errors['full_name'] = 'Your full name can be at most 100 characters.';
        }
        if (mb_strlen($email) > 150 || !Security::emailValid($email)) {
            $errors['email'] = 'Please enter a valid email address.';
        } elseif (in_array(strtolower($email), $existing['emails'] ?? [], true)) {
            $errors['email'] = 'That email address is already registered.';
        }
        if (!Security::usernameValid($username)) {
            $errors['username'] = 'Username must be 3–50 characters using letters, digits, dot, dash or underscore.';
        } elseif (in_array(strtolower($username), $existing['usernames'] ?? [], true)) {
            $errors['username'] = 'That username is already taken.';
        }
        if ($problem = Security::passwordProblem($password)) {
            $errors['password'] = $problem;
        }
        if ($password !== $confirm) {
            $errors['confirm'] = 'The two passwords do not match.';
        }
        if (!in_array($role, (array) config('public_roles', []), true)) {
            $errors['role'] = 'Please choose a valid role.';
        }

        return $errors;
    }

    /**
     * Validate a document submission (FR12 file + FR16 required fields).
     * @return array<string,string>
     */
    public static function submission(array $in): array
    {
        $errors = [];

        $domain = (string) ($in['domain'] ?? '');
        $type   = (string) ($in['document_type'] ?? '');
        $purpose = (string) ($in['purpose'] ?? '');

        $domains = (array) config('domains', []);
        if (!isset($domains[$domain])) {
            $errors['domain'] = 'Please select a verification domain.';
        } elseif (!in_array($type, $domains[$domain], true)) {
            $errors['document_type'] = 'Please choose a document type that matches the selected domain.';
        }
        if (!in_array($purpose, (array) config('purposes', []), true)) {
            $errors['purpose'] = 'Please choose a verification purpose.';
        }

        return $errors;
    }

    /**
     * The catalogue's required fields for a domain/type pair (FR16).
     * @return string[]
     */
    public static function requiredFields(string $domain, string $typeName): array
    {
        $json = Database::value(
            'SELECT required_fields FROM document_types WHERE type_name = :t LIMIT 1',
            [':t' => $typeName]
        );
        if (is_string($json) && $json !== '') {
            $decoded = json_decode($json, true);
            if (is_array($decoded) && $decoded) {
                return array_values(array_map('strval', $decoded));
            }
        }
        return ['holder_name', 'document_reference'];
    }

    /**
     * Which required fields are missing from the submitted values (FR16).
     * @param string[]            $required
     * @param array<string,string> $submitted
     * @return string[]
     */
    public static function missingFields(array $required, array $submitted): array
    {
        $missing = [];
        foreach ($required as $field) {
            if (trim((string) ($submitted[$field] ?? '')) === '') {
                $missing[] = $field;
            }
        }
        return $missing;
    }
}
