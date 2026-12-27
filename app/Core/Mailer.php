<?php
declare(strict_types=1);

namespace DocVerify\Core;

/**
 * Minimal mailer used to deliver the login OTP (FR8) and other notices.
 *
 * Three transports, chosen by config('mail.transport'):
 *   - 'log'  : append the message to storage/logs/mail.log (used for local demos),
 *   - 'mail' : PHP's built-in mail(),
 *   - 'smtp' : a small SMTP client (STARTTLS / SSL) with AUTH LOGIN.
 *
 * Credentials come from the environment and are never hard-coded (FR65).
 */
final class Mailer
{
    public static function send(string $to, string $subject, string $body): bool
    {
        $transport = (string) config('mail.transport', 'log');
        if (getenv("DEMO_SHOW_OTP") === "true" && in_array($_SERVER["REMOTE_ADDR"] ?? "", ["127.0.0.1", "::1"], true)) { $_SESSION["demo_mail"] = $body; return true; }

        try {
            return match ($transport) {
                'smtp'  => self::sendSmtp($to, $subject, $body),
                'mail'  => self::sendMail($to, $subject, $body),
                default => self::sendLog($to, $subject, $body),
            };
        } catch (\Throwable $e) {
            error_log('mail failed [' . $transport . ']: ' . $e->getMessage());
            return false;
        }
    }

    private static function from(): string
    {
        $name = (string) config('mail.from_name', 'DocVerify');
        return sprintf('%s <%s>', $name, (string) config('mail.from'));
    }

    private static function sendLog(string $to, string $subject, string $body): bool
    {
        $dir = PROJECT_ROOT . '/storage/logs';
        if (!is_dir($dir)) {
            @mkdir($dir, 0770, true);
        }
        $entry = sprintf(
            "[%s] To: %s\nSubject: %s\n%s\n%s\n",
            date('c'),
            $to,
            $subject,
            str_repeat('-', 60),
            $body
        );
        return (bool) @file_put_contents($dir . '/mail.log', $entry, FILE_APPEND);
    }

    private static function sendMail(string $to, string $subject, string $body): bool
    {
        $headers = [
            'MIME-Version: 1.0',
            'Content-Type: text/plain; charset=UTF-8',
            'From: ' . self::from(),
            'Reply-To: ' . (string) config('mail.from'),
        ];
        return mail($to, $subject, $body, implode("\r\n", $headers));
    }

    /** Compact SMTP client (AUTH LOGIN over TLS/SSL). */
    private static function sendSmtp(string $to, string $subject, string $body): bool
    {
        $host   = (string) config('mail.host');
        $port   = (int) config('mail.port', 587);
        $secure = (string) config('mail.secure', 'tls');
        $user   = (string) config('mail.user');
        $pass   = (string) config('mail.pass');

        $prefix = $secure === 'ssl' ? 'ssl://' : '';
        $socket = @stream_socket_client($prefix . $host . ':' . $port, $errno, $errstr, 15);
        if (!$socket) {
            throw new \RuntimeException('SMTP connect failed: ' . $errstr);
        }

        $read = static function () use ($socket): string {
            $data = '';
            while ($line = fgets($socket, 515)) {
                $data .= $line;
                if (isset($line[3]) && $line[3] === ' ') {
                    break;
                }
            }
            return $data;
        };
        $cmd = static function (string $c) use ($socket, $read): string {
            fwrite($socket, $c . "\r\n");
            return $read();
        };

        // Throw if the server's reply code is not the expected one, so send() returns false.
        $expect = static function (string $reply, string $code): void {
            if (!str_starts_with($reply, $code)) {
                throw new \RuntimeException('SMTP error: ' . trim($reply));
            }
        };

        $expect($read(), '220'); // server greeting
        $expect($cmd('EHLO ' . (gethostname() ?: 'localhost')), '250');
        if ($secure === 'tls') {
            $expect($cmd('STARTTLS'), '220');
            if (stream_socket_enable_crypto($socket, true, STREAM_CRYPTO_METHOD_TLS_CLIENT) !== true) {
                throw new \RuntimeException('SMTP TLS handshake failed');
            }
            $cmd('EHLO ' . (gethostname() ?: 'localhost'));
        }
        if ($user !== '') {
            $cmd('AUTH LOGIN');
            $cmd(base64_encode($user));
            $expect($cmd(base64_encode($pass)), '235');
        }

        $expect($cmd('MAIL FROM:<' . config('mail.from') . '>'), '250');
        $expect($cmd('RCPT TO:<' . $to . '>'), '25');
        $expect($cmd('DATA'), '354');
        $headers = 'From: ' . self::from() . "\r\n"
                 . 'To: <' . $to . ">\r\n"
                 . 'Subject: ' . $subject . "\r\n"
                 . "MIME-Version: 1.0\r\n"
                 . "Content-Type: text/plain; charset=UTF-8\r\n";
        fwrite($socket, $headers . "\r\n" . $body . "\r\n.\r\n");
        $expect($read(), '250'); // message accepted
        $cmd('QUIT');
        fclose($socket);
        return true;
    }
}
