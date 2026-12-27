<?php
declare(strict_types=1);

namespace DocVerify\Tests;

use DocVerify\Verification\StructCheck;
use PHPUnit\Framework\TestCase;

/**
 * FR43 / FR47 — structural and check-digit validation.
 */
final class StructCheckTest extends TestCase
{
    public function testMrzCheckDigitMatchesIcaoExample(): void
    {
        // ICAO 9303 worked example: passport number "D23145890" -> check digit 7.
        $this->assertSame(7, StructCheck::mrzCheckDigit('D23145890'));
        $this->assertSame(2, StructCheck::mrzCheckDigit('740812'));
        $this->assertSame(9, StructCheck::mrzCheckDigit('120415'));
    }

    public function testNoMrzIsSkipped(): void
    {
        $this->assertNull(StructCheck::mrzValid(null));
        $this->assertNull(StructCheck::mrzValid(''));
    }

    public function testValidMrzPasses(): void
    {
        $mrz = "P<UTOD23145890<<<<<<<<<<<<<<<0\n"
             . 'D231458907UTO7408122F1204159<<<<<<<6';
        $this->assertTrue(StructCheck::mrzValid($mrz));
    }

    public function testCorruptedMrzFails(): void
    {
        // Same document, but the passport-number check digit is wrong (7 -> 1).
        $mrz = "P<UTOD23145890<<<<<<<<<<<<<<<0\n"
             . 'D231458901UTO7408122F1204159<<<<<<<6';
        $this->assertFalse(StructCheck::mrzValid($mrz));
    }

    public function testSingleLineMrzFails(): void
    {
        $this->assertFalse(StructCheck::mrzValid('D231458907UTO7408122F1204159'));
    }

    public function testDocumentNumberWellFormed(): void
    {
        $this->assertTrue(StructCheck::documentNumberWellFormed('ET-P1234567'));
        $this->assertTrue(StructCheck::documentNumberWellFormed('D23145890'));
        $this->assertFalse(StructCheck::documentNumberWellFormed('ab'));
        $this->assertFalse(StructCheck::documentNumberWellFormed('   '));
    }
}
