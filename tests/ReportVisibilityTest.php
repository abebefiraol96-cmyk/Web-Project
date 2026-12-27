<?php
declare(strict_types=1);

use DocVerify\Verification\VerificationService;
use PHPUnit\Framework\TestCase;

final class ReportVisibilityTest extends TestCase
{
    private const REPORT = [
        'holder_name' => 'Real Name',
        'fields' => [['name' => 'Holder name', 'submitted' => 'Guess', 'trusted' => 'Real Name', 'pass' => false]],
    ];

    public function testOtherUsersDoNotSeeIssuerValues(): void
    {
        $shown = VerificationService::forViewer(self::REPORT, false);
        self::assertStringNotContainsString('Real Name', json_encode($shown));
        self::assertFalse($shown['fields'][0]['pass']);
    }

    public function testStaffSeeTheFullReport(): void
    {
        self::assertSame(self::REPORT, VerificationService::forViewer(self::REPORT, true));
    }
}
