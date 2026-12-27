<?php
declare(strict_types=1);

namespace DocVerify\Tests;

use DocVerify\Verification\Forensics;
use PHPUnit\Framework\TestCase;

/**
 * FR70 — the forgery-risk engine reports a score with reasons, not a verdict.
 *
 * The file-based signals (EXIF, ELA) are exercised implicitly: these tests pass
 * a missing path so only the reference-based signals are evaluated, keeping the
 * cases deterministic and independent of the GD/exif extensions.
 */
final class ForensicsTest extends TestCase
{
    /** @return string[] */
    private static function labels(array $result): array
    {
        return array_map(static fn (array $s): string => $s['label'], $result['signals']);
    }

    public function testPlaceholderReferenceRaisesRisk(): void
    {
        $result = Forensics::analyze('/no/such/file', 'SAMPLE-CERT');
        $this->assertGreaterThanOrEqual(45, $result['score']);
        $this->assertContains('Reference is a placeholder, not an issued identifier', self::labels($result));
    }

    public function testWellFormedReferenceIsRecognised(): void
    {
        $result = Forensics::analyze('/no/such/file', 'AU-2026-00417');
        $this->assertContains('Reference format recognised', self::labels($result));
        $this->assertSame(0, $result['score']);
    }

    public function testUnrecognisedReferenceAddsRisk(): void
    {
        $result = Forensics::analyze('/no/such/file', '??');
        $this->assertContains('Reference format not recognised', self::labels($result));
        $this->assertGreaterThan(0, $result['score']);
    }

    public function testMissingFileIsSkippedNotFailed(): void
    {
        // A genuine photographed document has no EXIF; it must be reported as
        // skipped, never as a failure, so real paper documents are not rejected.
        $result = Forensics::analyze('/no/such/file', '');
        $byLabel = [];
        foreach ($result['signals'] as $s) {
            $byLabel[$s['label']] = $s;
        }
        $this->assertArrayHasKey('No embedded document metadata (EXIF)', $byLabel);
        $this->assertArrayHasKey('Image tamper analysis (ELA)', $byLabel);
        $this->assertTrue($byLabel['Image tamper analysis (ELA)']['skipped']);
    }

    public function testQrHostIsReported(): void
    {
        $result = Forensics::analyze('/no/such/file', 'AU-2026-00417', 'verify.eaes.et');
        $this->assertContains('QR resolves to an issuer verification page', self::labels($result));
    }

    public function testPdfJavascriptRaisesRisk(): void
    {
        $path = tempnam(sys_get_temp_dir(), 'dv');
        $pdf  = $path . '.pdf';
        rename($path, $pdf);
        file_put_contents($pdf, "%PDF-1.4\n1 0 obj << /JavaScript (alert) >> endobj\n%%EOF");
        try {
            $result = Forensics::analyze($pdf, 'AU-2026-00417');
            $this->assertContains('PDF contains active content', self::labels($result));
            $this->assertGreaterThanOrEqual(25, $result['score']);
        } finally {
            @unlink($pdf);
        }
    }

    public function testRiskLabels(): void
    {
        $this->assertSame('likely tampered', Forensics::riskLabel(45));
        $this->assertSame('needs review', Forensics::riskLabel(20));
        $this->assertSame('low', Forensics::riskLabel(10));
        $this->assertSame('low', Forensics::riskLabel(0));
    }
}
