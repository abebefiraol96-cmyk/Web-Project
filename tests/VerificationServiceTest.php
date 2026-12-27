<?php
declare(strict_types=1);

namespace DocVerify\Tests;

use DocVerify\Verification\VerificationService;
use PHPUnit\Framework\TestCase;
use ReflectionMethod;

/**
 * FR24 / FR68 — the single overall verdict, and the rules that keep the
 * data-match result separate from document authentication.
 *
 * The verdict logic is pure, so it is exercised directly through the private
 * `overall()` method rather than through the database-backed pipeline.
 */
final class VerificationServiceTest extends TestCase
{
    private static function overall(?array $record, string $match, string $auth, bool $structOk, int $risk = 0, bool $fileSubmitted = false): string
    {
        $method = new ReflectionMethod(VerificationService::class, 'overall');
        $method->setAccessible(true);
        return (string) $method->invoke(null, $record, $match, $auth, $structOk, $risk, $fileSubmitted);
    }

    public function testUnknownRecordCannotBeVerified(): void
    {
        $this->assertSame('UNABLE TO VERIFY', self::overall(null, 'not_found', 'not_checked', true));
    }

    public function testRevokedRecord(): void
    {
        $this->assertSame('REVOKED', self::overall(['status' => 'revoked'], 'match', 'valid', true));
    }

    public function testSupersededRecord(): void
    {
        $this->assertSame('SUPERSEDED', self::overall(['status' => 'superseded'], 'match', 'valid', true));
    }

    public function testFieldMismatchIsInvalid(): void
    {
        $this->assertSame('INVALID', self::overall(['status' => 'valid'], 'mismatch', 'valid', true));
    }

    public function testInvalidSignatureIsInvalid(): void
    {
        $this->assertSame('INVALID', self::overall(['status' => 'valid'], 'match', 'invalid', true));
    }

    public function testFailedStructuralCheckIsInvalid(): void
    {
        $this->assertSame('INVALID', self::overall(['status' => 'valid'], 'match', 'valid', false));
    }

    public function testFullMatchIsVerified(): void
    {
        $this->assertSame('VERIFIED', self::overall(['status' => 'valid', 'trust' => 'signed'], 'match', 'valid', true, 0, true));
    }

    public function testUnsignedRecordStaysPending(): void
    {
        $this->assertSame('PENDING', self::overall(['status' => 'valid', 'trust' => 'unsigned'], 'match', 'not_checked', true));
    }

    public function testSignedReferenceWithoutAFileIsVerified(): void
    {
        $this->assertSame('VERIFIED', self::overall(['status' => 'valid', 'trust' => 'signed'], 'match', 'not_checked', true, 0, false));
    }

    public function testTamperedAssertionIsInvalid(): void
    {
        $this->assertSame('INVALID', self::overall(['status' => 'valid', 'trust' => 'tampered'], 'match', 'valid', true));
    }

    public function testDemoModeAllowsUnsignedMatch(): void
    {
        $previous = $GLOBALS['__config']['app']['env'] ?? 'production';
        $GLOBALS['__config']['app']['env'] = 'demo';
        try {
            $this->assertSame('VERIFIED', self::overall(['status' => 'valid', 'trust' => 'unsigned'], 'match', 'not_checked', true, 0, false));
        } finally {
            $GLOBALS['__config']['app']['env'] = $previous;
        }
    }

    public function testHighForgeryRiskEscalatesUncheckedFile(): void
    {
        $this->assertSame('INVALID', self::overall(['status' => 'valid'], 'match', 'not_checked', true, 45, true));
    }

    public function testHighForgeryRiskDoesNotOverrideAConfirmedFile(): void
    {
        // When the bytes are confirmed against the issued copy (auth = valid),
        // heuristic risk signals must not reject a genuine issuer-signed file.
        $this->assertSame('VERIFIED', self::overall(['status' => 'valid', 'trust' => 'signed'], 'match', 'valid', true, 80, true));
    }
}
