<?php
declare(strict_types=1);

namespace DocVerify\Core;

/**
 * Secure handling of uploaded document files (FR11–FR13, FR18, P4, S5).
 *
 * ---------------------------------------------------------------------------
 * Threat model / why this class exists
 * ---------------------------------------------------------------------------
 * An upload handler is the single most attacked surface of a PHP application.
 * The rules enforced here come straight from the SRS and are applied in this
 * order, because each step is cheap and rules out a whole class of attacks
 * before the more expensive ones run:
 *
 *   1. Upload transport        — reject anything that is not a single, clean
 *                                PHP file upload ($_FILES shape + error code).
 *   2. Size limits             — reject empty files and anything over P4's cap,
 *                                before the bytes are copied anywhere.
 *   3. Extension allow-list    — only pdf / jpg / jpeg / png name a supported
 *                                document type.
 *   4. Content (MIME) sniff    — the REAL bytes are inspected with fileinfo;
 *                                the client-supplied name/extension is never
 *                                trusted for the security decision (FR12).
 *   5. Random stored name      — the file is written OUTSIDE the web root under
 *                                a 32-hex-char random name, so the original name
 *                                can never be used for path traversal, and the
 *                                file can never be requested over HTTP (FR13/S5).
 *   6. Recorded integrity hash — a SHA-256 of the stored bytes is returned so
 *                                later verification steps (FR64 / FR70) have a
 *                                baseline to compare against.
 *
 * ---------------------------------------------------------------------------
 * Lifecycle inside the application
 * ---------------------------------------------------------------------------
 *   public/verify.php / VerificationService::process()
 *        └─ Uploads::validate($file)   -> decide accept / reject (no I/O writes)
 *        └─ Uploads::store($file)      -> move + hash + return metadata
 *        └─ VerificationService compares $stored['hash'] with the signed hash
 *        └─ Forensics::analyze($stored['path'], ...)         (FR70)
 *
 * `store()` returns the absolute storage path; that path — not the client's
 * file name — is what every downstream component must use to read the bytes.
 */
final class Uploads
{
    /**
     * Validate an entry from `$_FILES` WITHOUT touching the filesystem beyond
     * the temporary upload PHP already wrote. Validate first, store later, so a
     * rejected upload never reaches the permanent storage directory.
     *
     * Expected `$file` shape (one entry of $_FILES):
     *   [
     *     'name'     => string,  // client-supplied name — untrusted, display only
     *     'type'     => string,  // client-supplied MIME — untrusted, ignored
     *     'tmp_name' => string,  // path to PHP's temp file — trusted
     *     'error'    => int,     // UPLOAD_ERR_* code
     *     'size'     => int,     // byte count as reported by PHP
     *   ]
     *
     * @param array $file One entry from `$_FILES`.
     * @return array{ok:bool,error?:string} `ok=true` when the upload is
     *         acceptable; otherwise `ok=false` plus a user-safe `error` message
     *         (safe to show — it never leaks server paths or internals).
     */
    public static function validate(array $file): array
    {
        // 1. Transport shape: 'error' must be a scalar, not an array. An array
        //    here means a malformed/pre-attack request (e.g. name="x[]").
        if (!isset($file['error']) || is_array($file['error'])) {
            return ['ok' => false, 'error' => 'Invalid upload request.'];
        }
        // No file selected — a normal user outcome, not an error condition.
        if ($file['error'] === UPLOAD_ERR_NO_FILE) {
            return ['ok' => false, 'error' => 'No file was uploaded.'];
        }
        // Any other PHP upload error (size overflow, partial write, no tmp dir…).
        if ($file['error'] !== UPLOAD_ERR_OK) {
            return ['ok' => false, 'error' => 'The upload failed (code ' . (int) $file['error'] . ').'];
        }

        // 2. Size: no zero-byte files, nothing above the configured P4 limit.
        if ((int) $file['size'] <= 0) {
            return ['ok' => false, 'error' => 'The uploaded file is empty.'];
        }
        if ((int) $file['size'] > (int) config('uploads.max_bytes')) {
            return ['ok' => false, 'error' => 'The file exceeds the ' . ((int) config('uploads.max_bytes') / 1048576) . ' MB limit.'];
        }

        // 3. Extension allow-list (uploads.ext). Cheap gate; NOT a security
        //    guarantee on its own, which is why step 4 also inspects content.
        $ext = strtolower(pathinfo((string) $file['name'], PATHINFO_EXTENSION));
        if (!in_array($ext, (array) config('uploads.ext'), true)) {
            return ['ok' => false, 'error' => 'Unsupported file type. Upload a PDF, JPG or PNG.'];
        }

        // 4. Content sniffing: ask fileinfo what the bytes really are. If they
        //    cannot be checked, the upload is rejected (fail closed).
        $mime = self::mimeOf((string) $file['tmp_name']);
        if ($mime === null) {
            return ['ok' => false, 'error' => 'The file content could not be checked, so it was not accepted.'];
        }
        if (!in_array($mime, (array) config('uploads.mime'), true)) {
            return ['ok' => false, 'error' => 'The file content does not look like a PDF/JPG/PNG. Please check the file.'];
        }

        // 5. The content must be the type that the extension claims.
        $expected = ['pdf' => 'application/pdf', 'jpg' => 'image/jpeg', 'jpeg' => 'image/jpeg', 'png' => 'image/png'];
        if (($expected[$ext] ?? '') !== $mime) {
            return ['ok' => false, 'error' => 'The file extension does not match its content.'];
        }

        // 6. Images: a small file can still declare enormous dimensions.
        if (str_starts_with($mime, 'image/')) {
            $size = @getimagesize((string) $file['tmp_name']);
            if ($size === false || $size[0] > 12000 || $size[1] > 12000 || $size[0] * $size[1] > 40000000) {
                return ['ok' => false, 'error' => 'The image is unreadable or its dimensions are too large.'];
            }
        }

        return ['ok' => true];
    }

    /**
     * Move a previously validated upload into the protected storage folder
     * (FR13/S5) and return everything downstream code needs about it.
     *
     * Security decisions made here:
     *   - the destination directory is fixed by config (uploads.dir), which is
     *     OUTSIDE the web root, so the file is unreachable over HTTP;
     *   - the stored file name is `random_bytes(16)` rendered as 32 hex chars
     *     plus the original extension — the client's name never influences the
     *     path, eliminating path traversal and collision/overwrite attacks;
     *   - permissions are tightened to 0640 (owner read/write, group read, no execute);
     *   - the returned hash is a SHA-256 of the bytes AS WRITTEN, giving FR64
     *     and FR70 a trustworthy baseline later.
     *
     * Call `validate()` first: this method assumes the upload already passed.
     *
     * @param array $file One entry from `$_FILES` (same shape as `validate()`).
     * @return array{path:string,name:string,hash:string,size:int,mime:string}
     *         `path`  absolute path on disk — use this to read the bytes;
     *         `name`  the original client name, kept only for display;
     *         `hash`  SHA-256 of the stored bytes ('' if hashing failed);
     *         `size`  byte size as reported by PHP;
     *         `mime`  sniffed MIME, defaulting to application/octet-stream.
     * @throws \RuntimeException When the file cannot be moved into storage
     *         (e.g. permissions). Callers should surface this as a failed
     *         upload, never expose the raw exception to the end user.
     */
    public static function store(array $file): array
    {
        $dir = (string) config('uploads.dir');
        if (!is_dir($dir)) {
            @mkdir($dir, 0770, true);
        }

        // Extension is re-derived here for the stored name. Defaults to 'bin'
        // so an extension-less (but content-valid) file still stores safely.
        $ext      = strtolower(pathinfo((string) $file['name'], PATHINFO_EXTENSION)) ?: 'bin';
        $safeName = bin2hex(random_bytes(16)) . '.' . $ext;
        $target   = rtrim($dir, '/\\') . DIRECTORY_SEPARATOR . $safeName;

        // move_uploaded_file() also guarantees the source really is a PHP
        // upload temp file, defeating LFI tricks that point tmp_name elsewhere.
        if (!move_uploaded_file((string) $file['tmp_name'], $target)) {
            throw new \RuntimeException('Could not store the uploaded file.');
        }
        @chmod($target, 0640);

        return [
            'path' => $target,
            'name' => (string) $file['name'],
            'hash' => hash_file('sha256', $target) ?: '',
            'size' => (int) $file['size'],
            'mime' => self::mimeOf($target) ?? 'application/octet-stream',
        ];
    }

    /**
     * Sniff the MIME type of a file from its contents with fileinfo.
     *
     * @return string|null The detected MIME, or null when the fileinfo
     *         extension is unavailable or detection fails. Callers treat null
     *         as "cannot check", not as "safe".
     */
    private static function mimeOf(string $path): ?string
    {
        if (!function_exists('finfo_open')) {
            return null;
        }
        $finfo = finfo_open(FILEINFO_MIME_TYPE);
        $mime  = finfo_file($finfo, $path) ?: null;
        finfo_close($finfo);
        return $mime === false ? null : $mime;
    }
}
